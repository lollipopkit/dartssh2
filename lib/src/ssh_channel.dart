import 'dart:async';
import 'dart:math';

import 'dart:typed_data';

import 'package:dartssh2/src/ssh_channel_id.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:dartssh2/src/utils/async_queue.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/utils/stream.dart';
import 'package:dartssh2/src/utils/terminal_state.dart';

const _maxChannelWindow = 0xffffffff;

/// Handler of channel requests. Return true if the request was handled, false
/// if the request was not recognized or could not be handled.
typedef SSHChannelRequestHandler = bool Function(
  SSH_Message_Channel_Request request,
);

class SSHChannelController {
  final int localId;
  final int localMaximumPacketSize;
  final int localInitialWindowSize;

  final int remoteId;
  final int remoteMaximumPacketSize;
  final int remoteInitialWindowSize;

  final SSHPrintHandler? printDebug;

  final void Function(SSHMessage) sendMessage;

  final Future<void> Function()? onFlush;

  SSHChannel get channel => SSHChannel(this);

  SSHChannelController({
    required this.localId,
    required this.localMaximumPacketSize,
    required this.localInitialWindowSize,
    required this.remoteId,
    required this.remoteInitialWindowSize,
    required this.remoteMaximumPacketSize,
    required this.sendMessage,
    this.onFlush,
    this.printDebug,
  }) {
    if (remoteInitialWindowSize > 0) {
      _uploadLoop.activate();
    }
  }

  /// Remaining local receive window size.
  late var _localWindow = localInitialWindowSize;

  /// Remaining remote receive window size.
  late var _remoteWindow = remoteInitialWindowSize;

  /// A [StreamController] that receives data from the remote side.
  ///
  /// Both hooks bypass [_windowAdjustThreshold], and `onListen` has to: a
  /// controller with no listener reports `isPaused`, suppressing grants until
  /// the first subscription arrives (delivered as `onListen`, never
  /// `onResume`). Without this, a peer that filled the window before the
  /// consumer subscribed would stall at zero credit.
  late final _remoteStream = StreamController<SSHChannelData>(
    onListen: () => _sendWindowAdjustIfNeeded(force: true),
    onResume: () => _sendWindowAdjustIfNeeded(force: true),
  );

  /// Admitted receive bytes required before granting window credit back.
  ///
  /// Defers until half the initial window is consumed, while never deferring
  /// past `W - P + 1` so the peer always retains at least one max-size packet
  /// of credit.
  int get _windowAdjustThreshold {
    final half = localInitialWindowSize ~/ 2;
    final keepOnePacket = localInitialWindowSize - localMaximumPacketSize + 1;
    final threshold = half < keepOnePacket ? half : keepOnePacket;
    return threshold < 1 ? 1 : threshold;
  }

  /// Whether [_localStream] has ever been subscribed to.
  var _localStreamListened = false;

  /// A [StreamController] that accepts data from local end of the channel.
  late final _localStream = StreamController<SSHChannelData>(
    onListen: () => _localStreamListened = true,
  );

  late final StreamSink<SSHChannelData> _localSink = _SSHChannelSink(this);

  late final _localStreamConsumer = SSHChannelDataConsumer(_localStream.stream);

  final _onLocalCancel = <void Function()>[];

  SSHChannelData? _pendingUploadData;

  /// Handler of channel requests from the remote side.
  late var _requestHandler = _defaultRequestHandler;

  final _terminalState = TerminalState();

  /// Tracks abnormal destruction or transport failures separately from
  /// [_terminalState] so normal channel completion does not fail an active
  /// [flush] waiting on [onFlush].
  final _flushFailureState = TerminalState();

  /// An [AsyncQueue] of pending request replies from the remote side.
  late final _requestReplyQueue = AsyncQueue<bool>(
    terminalState: _terminalState,
  );

  /// Fails all pending request reply waiters.
  void failPendingRequestReplies(Object error, [StackTrace? stackTrace]) {
    _requestReplyQueue.closeWithError(error, stackTrace);
  }

  /// true if we have sent an EOF message to the remote side.
  var _hasSentEOF = false;

  /// true if we have sent an close message to the remote side.
  var _hasSentClose = false;

  /// true once [_localStreamConsumer] has been drained to EOF by [_uploadLoop].
  var _localDrained = false;

  /// true once [_localStreamConsumer] has been cancelled by [close] or [destroy].
  var _localConsumerCancelled = false;

  final _done = Completer<void>();

  final _flushBarriers = <Completer<void>>{};

  Future<bool> sendExec(String command) {
    return _sendRequest(
      SSH_Message_Channel_Request.exec(
        recipientChannel: remoteId,
        wantReply: true,
        command: command,
      ),
    );
  }

  Future<bool> sendPtyReq({
    String terminalType = 'xterm-256color',
    int terminalWidth = 80,
    int terminalHeight = 25,
    int terminalPixelWidth = 0,
    int terminalPixelHeight = 0,
    Uint8List? terminalModes,
  }) {
    return _sendRequest(
      SSH_Message_Channel_Request.pty(
        recipientChannel: remoteId,
        termType: terminalType,
        termWidth: terminalWidth,
        termHeight: terminalHeight,
        termPixelWidth: terminalPixelWidth,
        termPixelHeight: terminalPixelHeight,
        termModes: terminalModes ?? Uint8List(0),
        wantReply: true,
      ),
    );
  }

  Future<bool> sendShell() {
    return _sendRequest(
      SSH_Message_Channel_Request.shell(
        recipientChannel: remoteId,
        wantReply: true,
      ),
    );
  }

  Future<bool> sendX11Req({
    bool singleConnection = false,
    String authenticationProtocol = 'MIT-MAGIC-COOKIE-1',
    required String authenticationCookie,
    int screenNumber = 0,
  }) {
    return _sendRequest(
      SSH_Message_Channel_Request.x11(
        recipientChannel: remoteId,
        wantReply: true,
        singleConnection: singleConnection,
        x11AuthenticationProtocol: authenticationProtocol,
        x11AuthenticationCookie: authenticationCookie,
        x11ScreenNumber: screenNumber,
      ),
    );
  }

  /// Asks for the agent to be forwarded to this session, as OpenSSH asks:
  /// with no reply wanted. A server that refuses (`AllowAgentForwarding no`)
  /// just never opens an agent channel, and the session goes on.
  void sendAgentForwardingRequest() {
    _terminalState.throwIfTerminated();
    sendMessage(
      SSH_Message_Channel_Request(
        recipientChannel: remoteId,
        requestType: SSHChannelRequestType.authAgent,
        wantReply: false,
      ),
    );
  }

  Future<bool> sendSubsystem(String subsystem) {
    return _sendRequest(
      SSH_Message_Channel_Request.subsystem(
        recipientChannel: remoteId,
        subsystemName: subsystem,
        wantReply: true,
      ),
    );
  }

  Future<bool> sendEnv(String name, String value) {
    return _sendRequest(
      SSH_Message_Channel_Request.env(
        recipientChannel: remoteId,
        variableName: name,
        variableValue: value,
        wantReply: true,
      ),
    );
  }

  void sendSignal(String signal) {
    _terminalState.throwIfTerminated();
    sendMessage(
      SSH_Message_Channel_Request.signal(
        recipientChannel: remoteId,
        signalName: signal,
      ),
    );
  }

  void sendTerminalWindowChange({
    required int width,
    required int height,
    required int pixelWidth,
    required int pixelHeight,
  }) {
    _terminalState.throwIfTerminated();
    sendMessage(
      SSH_Message_Channel_Request.windowChange(
        recipientChannel: remoteId,
        termWidth: width,
        termHeight: height,
        termPixelWidth: pixelWidth,
        termPixelHeight: pixelHeight,
      ),
    );
  }

  void handleMessage(SSHMessage message) {
    if (message is SSH_Message_Channel_Data) {
      _handleDataMessage(message.data);
    } else if (message is SSH_Message_Channel_Extended_Data) {
      _handleDataMessage(message.data, type: message.dataTypeCode);
    } else if (message is SSH_Message_Channel_Window_Adjust) {
      _handleWindowAdjustMessage(message.bytesToAdd);
    } else if (message is SSH_Message_Channel_EOF) {
      _handleEOFMessage();
    } else if (message is SSH_Message_Channel_Close) {
      _handleCloseMessage();
    } else if (message is SSH_Message_Channel_Request) {
      _handleRequestMessage(message);
    } else if (message is SSH_Message_Channel_Success) {
      _handleRequestSuccessMessage();
    } else if (message is SSH_Message_Channel_Failure) {
      _handleRequestFailureMessage();
    } else {
      throw UnimplementedError('Unimplemented message: $message');
    }
  }

  /// Closes our side of the channel. Returns a [Future] that completes when
  /// the remote side has closed the channel.
  Future<void> close() async {
    if (_done.isCompleted) return;

    _failFlushBarriers(SSHStateError('Channel closed before flush completed'));
    _cancelLocalSink();
    _sendEOFIfNeeded();

    if (_remoteStream.isClosed) {
      _sendCloseIfNeeded();
      _finish(SSHStateError('Channel closed before receiving request reply'));
      return;
    }

    return _done.future;
  }

  /// Closes the channel immediately in both directions. This may send a close
  /// message to the remote side. After this no more data can be sent or
  /// received.
  void destroy([Object? error, StackTrace? stackTrace]) {
    final destroyError =
        error ?? SSHStateError('Channel destroyed before flush completed');
    _flushFailureState.terminate(destroyError, stackTrace);
    if (_done.isCompleted) return;
    _failFlushBarriers(destroyError, stackTrace);
    _remoteStream.close();
    _cancelLocalSink();
    _sendEOFIfNeeded();
    _sendCloseIfNeeded();
    _finish(
      error ?? SSHStateError('Channel destroyed before receiving reply'),
      stackTrace,
    );
  }

  void _cancelLocalSink() {
    _localConsumerCancelled = true;
    _localStreamConsumer.cancel();
    if (!_localStreamListened && !_localStream.isClosed) {
      // When remoteInitialWindowSize == 0, _uploadLoop never started
      // _localStreamConsumer so _localStream has never been listened to;
      // attach-and-cancel it so subsequent sink.close() does not hang forever.
      unawaited(_localStream.stream.listen((_) {}, onError: (_) {}).cancel());
    }
    final callbacks = _onLocalCancel.toList(growable: false);
    _onLocalCancel.clear();
    for (final cb in callbacks) {
      cb();
    }
  }

  Future<bool> _sendRequest(SSHMessage request) async {
    final reply = _requestReplyQueue.next;
    try {
      sendMessage(request);
    } catch (error, stackTrace) {
      if (reply is Future<bool>) reply.ignore();
      _requestReplyQueue.closeWithError(error, stackTrace);
      rethrow;
    }
    return await reply;
  }

  void _finish(Object error, [StackTrace? stackTrace]) {
    _requestReplyQueue.closeWithError(error, stackTrace);
    if (!_done.isCompleted) {
      _done.complete();
    }
  }

  void _handleWindowAdjustMessage(int bytesToAdd) {
    printDebug?.call('SSHChannel._handleWindowAdjustMessage: $bytesToAdd');

    if (_hasSentClose || _done.isCompleted) return;

    if (bytesToAdd < 0) {
      throw ArgumentError.value(bytesToAdd, 'bytesToAdd', 'must be positive');
    }

    final adjustedWindow = _remoteWindow + bytesToAdd;
    if (adjustedWindow > _maxChannelWindow) {
      throw SSHStateError(
        'Remote window overflow on channel $localId: '
        '$_remoteWindow + $bytesToAdd exceeds $_maxChannelWindow',
      );
    }

    _remoteWindow = adjustedWindow;

    if (_remoteWindow > 0) {
      _uploadLoop.activate();
    }
  }

  void _handleDataMessage(Uint8List data, {int? type}) {
    printDebug?.call('SSHChannel._handleDataMessage: len=${data.length}');

    if (_remoteStream.isClosed) {
      printDebug?.call('SSHChannel._handleDataMessage: remote already closed');
      return;
    }

    final dataKind = type == null ? 'data' : 'extended data';
    if (data.length > localMaximumPacketSize) {
      _failChannel(
        'Channel $localId closed: peer sent $dataKind packet of '
        '${data.length} bytes, exceeding maximum packet size '
        '$localMaximumPacketSize',
      );
      return;
    }

    if (data.length > _localWindow) {
      _failChannel(
        'Channel $localId closed: peer sent $dataKind packet of '
        '${data.length} bytes, exceeding remaining window $_localWindow',
      );
      return;
    }

    _localWindow -= data.length;
    _remoteStream.add(SSHChannelData(data, type: type));
    _sendWindowAdjustIfNeeded();
  }

  /// Tears down this channel after a peer protocol violation, leaving the SSH
  /// connection and other channels untouched.
  void _failChannel(String message) {
    printDebug?.call('SSHChannel._failChannel: $message');

    final error = SSHStateError(message);
    if (!_remoteStream.isClosed) {
      _remoteStream.addError(error);
    }

    destroy(error);
  }

  void _handleRequestMessage(SSH_Message_Channel_Request request) {
    printDebug?.call('SSHChannel._handleRequest: ${request.requestType}');

    if (_hasSentClose || _done.isCompleted) return;

    final success = _requestHandler(request);
    if (!request.wantReply || _hasSentClose || _done.isCompleted) return;
    success ? _sendRequestSuccess() : _sendRequestFailure();
  }

  void _handleRequestSuccessMessage() {
    printDebug?.call('SSHChannel._handleRequestSuccessMessage');
    _requestReplyQueue.add(true);
  }

  void _handleRequestFailureMessage() {
    printDebug?.call('SSHChannel._handleRequestFailureMessage');
    _requestReplyQueue.add(false);
  }

  void _handleEOFMessage() {
    printDebug?.call('SSHChannel._handleEOFMessage');
    _remoteStream.close();
  }

  void _handleCloseMessage() {
    printDebug?.call('SSHChannel._handleCLoseMessage');
    _remoteStream.close();
    unawaited(close());
  }

  bool _defaultRequestHandler(SSH_Message_Channel_Request request) {
    return false;
  }

  void _sendEOFIfNeeded() {
    printDebug?.call('SSHChannel._sendEOFIfNeeded');
    if (_done.isCompleted) return;
    if (_hasSentEOF) return;
    _hasSentEOF = true;
    try {
      sendMessage(SSH_Message_Channel_EOF(recipientChannel: remoteId));
    } catch (e) {
      printDebug?.call('SSHChannelController._sendEOFIfNeeded - error: $e');
    }
  }

  void _sendCloseIfNeeded() {
    printDebug?.call('SSHChannel._sendCloseIfNeeded');
    if (_done.isCompleted) return;
    if (_hasSentClose) return;
    _hasSentClose = true;

    try {
      sendMessage(SSH_Message_Channel_Close(recipientChannel: remoteId));
    } catch (e) {
      printDebug?.call('SSHChannelController._sendCloseIfNeeded - error: $e');
    }
  }

  void _sendRequestSuccess() {
    printDebug?.call('SSHChannel._sendRequestSuccess');
    sendMessage(SSH_Message_Channel_Success(recipientChannel: remoteId));
  }

  void _sendRequestFailure() {
    printDebug?.call('SSHChannel._sendRequestFailure');
    sendMessage(SSH_Message_Channel_Failure(recipientChannel: remoteId));
  }

  /// Grants admitted receive window back to the peer once
  /// [_windowAdjustThreshold] bytes have accumulated (or immediately when
  /// [force] is set by the [_remoteStream] listen/resume hooks).
  void _sendWindowAdjustIfNeeded({bool force = false}) {
    printDebug?.call('SSHChannel._sendWindowAdjustIfNeeded');

    if (_done.isCompleted) return;
    if (_remoteStream.isPaused) return;

    final targetWindow = (localInitialWindowSize > _maxChannelWindow ||
            localInitialWindowSize < 0)
        ? _maxChannelWindow
        : localInitialWindowSize;

    final bytesToAdd = targetWindow - _localWindow;
    if (bytesToAdd <= 0) return;
    if (!force && bytesToAdd < _windowAdjustThreshold) return;

    _localWindow = targetWindow;

    sendMessage(SSH_Message_Channel_Window_Adjust(
      recipientChannel: remoteId,
      bytesToAdd: bytesToAdd,
    ));
  }

  late final _uploadLoop = OnceSimultaneously(() async {
    while (true) {
      SSHChannelData? data;
      if (_pendingUploadData != null) {
        if (_remoteWindow <= 0) return;
        data = _pendingUploadData;
        _pendingUploadData = null;
      } else {
        final dataToRead =
            _remoteWindow > 0 ? min(_remoteWindow, remoteMaximumPacketSize) : 1;
        data = await _localStreamConsumer.read(dataToRead);
      }

      if (data == null) {
        _localDrained = true;
        final barriers = _flushBarriers.toList(growable: false);
        _flushBarriers.clear();
        for (final barrier in barriers) {
          if (!barrier.isCompleted) {
            barrier.complete();
          }
        }
        _sendEOFIfNeeded();

        if (_remoteStream.isClosed) {
          unawaited(close());
        }
        return;
      }

      if (data is _SSHChannelFlushBarrier) {
        _flushBarriers.remove(data.completer);
        if (!data.completer.isCompleted) {
          data.completer.complete();
        }
        continue;
      }

      if (_remoteWindow <= 0) {
        _pendingUploadData = data;
        return;
      }

      if (_hasSentEOF) {
        return;
      }

      printDebug?.call('SSHChannel._uploadLoop: len=${data.bytes.length}');

      final message = data.isExtendedData
          ? SSH_Message_Channel_Extended_Data(
              recipientChannel: remoteId,
              dataTypeCode: data.type!,
              data: data.bytes,
            )
          : SSH_Message_Channel_Data(
              recipientChannel: remoteId,
              data: data.bytes,
            );

      sendMessage(message);

      _remoteWindow -= data.bytes.length;
    }
  });

  Future<void> flush() {
    return _flushFailureState.bind(() async {
      await sent();
      await onFlush?.call();
    });
  }

  /// Completes once what was added so far has gone out, as the remote window
  /// takes it.
  Future<void> sent() async {
    _flushFailureState.throwIfTerminated();
    if (_localDrained) return;
    if (_localConsumerCancelled) {
      throw SSHStateError('Channel closed before flush completed');
    }
    if (_done.isCompleted) return;
    if (_localStream.isClosed) {
      final barrier = Completer<void>();
      _flushBarriers.add(barrier);
      _uploadLoop.activate();
      await barrier.future;
      return;
    }
    final barrier = Completer<void>();
    _flushBarriers.add(barrier);
    try {
      _localStream.add(_SSHChannelFlushBarrier(barrier));
    } catch (_) {
      _flushBarriers.remove(barrier);
      rethrow;
    }
    _uploadLoop.activate();
    await barrier.future;
  }

  void _failFlushBarriers(Object error, [StackTrace? stackTrace]) {
    for (final barrier in _flushBarriers) {
      if (!barrier.isCompleted) {
        barrier.completeError(error, stackTrace ?? StackTrace.current);
      }
    }
    _flushBarriers.clear();
  }
}

class SSHChannel {
  /// The channel id on the local side.
  SSHChannelId get channelId => _controller.localId;

  /// The channel id on the remote side.
  SSHChannelId get remoteChannelId => _controller.remoteId;

  /// The maximum packet size that the remote side can receive.
  int get maximumPacketSize => _controller.remoteMaximumPacketSize;

  /// A [Stream] of data received from the remote side.
  Stream<SSHChannelData> get stream => _controller._remoteStream.stream;

  /// A [StreamSink] that sends data to the remote side. Chucks must be
  /// equal to or less than [maximumPacketSize].
  StreamSink<SSHChannelData> get sink => _controller._localSink;

  Future<void> get done => _controller._done.future;

  SSHChannel(this._controller);

  final SSHChannelController _controller;

  /// Send data to the remote side.
  void addData(Uint8List data, {int? type}) {
    sink.add(SSHChannelData(data, type: type));
  }

  /// Force flush any buffered outgoing data on this channel to the socket.
  Future<void> flush() => _controller.flush();

  /// Completes once the data added so far has been sent, which the remote
  /// side's window holds back: what keeps a source from being read faster than
  /// it can go out.
  Future<void> get sent => _controller.sent();

  void setRequestHandler(SSHChannelRequestHandler handler) {
    _controller._requestHandler = handler;
  }

  Future<bool> sendExec(String command) async {
    return await _controller.sendExec(command);
  }

  Future<bool> sendShell() async {
    return await _controller.sendShell();
  }

  Future<bool> sendX11Req({
    bool singleConnection = false,
    String authenticationProtocol = 'MIT-MAGIC-COOKIE-1',
    required String authenticationCookie,
    int screenNumber = 0,
  }) async {
    return await _controller.sendX11Req(
      singleConnection: singleConnection,
      authenticationProtocol: authenticationProtocol,
      authenticationCookie: authenticationCookie,
      screenNumber: screenNumber,
    );
  }

  void sendTerminalWindowChange({
    required int width,
    required int height,
    int pixelWidth = 0,
    int pixelHeight = 0,
  }) {
    _controller.sendTerminalWindowChange(
      width: width,
      height: height,
      pixelWidth: pixelWidth,
      pixelHeight: pixelHeight,
    );
  }

  void sendSignal(String signal) {
    _controller.sendSignal(signal);
  }

  /// Closes our side of the channel. Returns a [Future] that completes when
  /// both sides of the channel are closed.
  Future<void> close() {
    _controller._sendEOFIfNeeded();
    return _controller.close();
  }

  /// Destroys the channel in both directions. After calling this method,
  /// no more data can be sent or received.
  void destroy() => _controller.destroy();

  @override
  String toString() => 'SSHChannel($channelId:$remoteChannelId)';
}

class SSHChannelData {
  /// Type of the data. Not null if the data is extended data. See: [SSHChannelExtendedDataType]
  final int? type;

  final Uint8List bytes;

  bool get isExtendedData => type != null;

  SSHChannelData(this.bytes, {this.type});
}

class _SSHChannelFlushBarrier extends SSHChannelData {
  _SSHChannelFlushBarrier(this.completer) : super(Uint8List(0));

  final Completer<void> completer;
}

class _SSHChannelSink implements StreamSink<SSHChannelData> {
  _SSHChannelSink(this._channel);

  final SSHChannelController _channel;

  StreamController<SSHChannelData> get _controller => _channel._localStream;

  bool get _isDiscarding =>
      _channel._localConsumerCancelled ||
      _channel._done.isCompleted ||
      _controller.isClosed;

  @override
  void add(SSHChannelData data) {
    if (_isDiscarding) return;
    _controller.add(data);
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {
    if (_isDiscarding) return;
    _controller.addError(error, stackTrace);
  }

  @override
  Future<void> addStream(Stream<SSHChannelData> stream) {
    if (_isDiscarding) {
      return stream.listen(null).cancel();
    }
    final done = Completer<void>();
    StreamSubscription<SSHChannelData>? sub;
    void onCancel() {
      if (done.isCompleted) return;
      final active = sub;
      sub = null;
      if (active != null) {
        unawaited(active.cancel().catchError((_) {}));
      }
      done.complete();
    }

    sub = stream.listen(
      add,
      onError: (Object error, StackTrace stackTrace) {
        _channel._onLocalCancel.remove(onCancel);
        sub = null;
        if (!done.isCompleted) done.completeError(error, stackTrace);
      },
      onDone: () {
        _channel._onLocalCancel.remove(onCancel);
        sub = null;
        if (!done.isCompleted) done.complete();
      },
      cancelOnError: true,
    );
    if (_isDiscarding) {
      onCancel();
    } else if (!done.isCompleted) {
      _channel._onLocalCancel.add(onCancel);
    }
    return done.future;
  }

  @override
  Future<void> close() {
    if (_controller.isClosed) return _controller.done;
    if ((_channel._localConsumerCancelled || _channel._done.isCompleted) &&
        !_channel._localStreamListened) {
      unawaited(_controller.stream.listen((_) {}, onError: (_) {}).cancel());
    }
    return _controller.close();
  }

  @override
  Future<void> get done => _controller.done;
}

class SSHChannelExtendedDataType {
  static const stderr = 1;
}

class SSHChannelDataSplitter
    extends StreamTransformerBase<SSHChannelData, SSHChannelData> {
  SSHChannelDataSplitter(this.maxSize) {
    if (maxSize <= 0) {
      throw ArgumentError.value(maxSize, 'maxSize', 'must be positive');
    }
  }

  final int maxSize;

  @override
  Stream<SSHChannelData> bind(Stream<SSHChannelData> stream) async* {
    await for (var chunk in stream) {
      if (chunk.bytes.length < maxSize) {
        yield chunk;
        continue;
      }

      final blocks = chunk.bytes.length ~/ maxSize;

      for (var i = 0; i < blocks; i++) {
        yield SSHChannelData(
          Uint8List.sublistView(chunk.bytes, i * maxSize, (i + 1) * maxSize),
          type: chunk.type,
        );
      }

      if (blocks * maxSize < chunk.bytes.length) {
        yield SSHChannelData(
          Uint8List.sublistView(chunk.bytes, blocks * maxSize),
          type: chunk.type,
        );
      }
    }
  }
}

class SSHChannelDataConsumer extends StreamConsumerBase<SSHChannelData> {
  SSHChannelDataConsumer(super.stream);

  @override
  int getLength(SSHChannelData chunk) {
    return chunk.bytes.length;
  }

  @override
  SSHChannelData getSublistView(SSHChannelData chunk, int start, int end) {
    return SSHChannelData(
      Uint8List.sublistView(chunk.bytes, start, end),
      type: chunk.type,
    );
  }
}

/// A function that can be invoked at most once simultaneously.
class OnceSimultaneously {
  OnceSimultaneously(this._fn);

  final Future Function() _fn;

  var _isRunning = false;

  /// Call the function. If the function is already running, this is a no-op.
  void activate() async {
    if (_isRunning) return;
    _isRunning = true;
    try {
      await _fn();
    } finally {
      _isRunning = false;
    }
  }
}
