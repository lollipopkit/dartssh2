import 'dart:async';
import 'dart:math' show max, min;
import 'dart:typed_data';

import 'package:dartssh2/src/sftp/sftp_client.dart';
import 'package:dartssh2/src/sftp/sftp_errors.dart';
import 'package:dartssh2/src/utils/stream.dart';

/// The default amount of data to send in a single SFTP packet.
///
/// From the SFTP spec it's safe to send up to 32KB of data in a single packet.
/// To strike a balance between capability and performance, we choose 16KB.
const defaultChunkSize = 16 * 1024;
@Deprecated('Use defaultChunkSize')
const chunkSize = defaultChunkSize;

/// The default maximum number of unacknowledged SFTP write requests.
///
/// Matches OpenSSH's `DEFAULT_NUM_REQUESTS`.
const defaultMaxPendingRequests = 64;

/// The byte equivalent of the default request window, kept for compatibility.
const defaultMaxBytesOnTheWire = defaultChunkSize * defaultMaxPendingRequests;
@Deprecated('Use defaultMaxPendingRequests instead')
const maxBytesOnTheWire = defaultMaxBytesOnTheWire;

/// Holds the state of a streaming write operation from [stream] to [file].
class SftpFileWriter with DoneFuture {
  /// The remote file to write to.
  final SftpFile file;

  /// The stream of data to write to [file].
  final Stream<Uint8List> stream;

  /// The offset in [file] to start writing to.
  final int offset;

  /// Called when [bytes] of data have been successfully written to [file].
  final Function(int bytes)? onProgress;

  /// Maximum chunk size for individual write requests.
  final int _chunkSize;

  /// Maximum number of write requests waiting for acknowledgement.
  final int _maxPendingRequests;

  /// Creates a new [SftpFileWriter]. The upload process is started immediately
  /// after construction.
  ///
  /// [chunkSize] controls the maximum size of a single SFTP write packet.
  /// [maxPendingRequests] bounds the number of in-flight write requests before
  /// pausing [stream]. For backwards compatibility, [maxBytesOnTheWire] is
  /// converted into a request count if [maxPendingRequests] is omitted.
  SftpFileWriter(
    this.file,
    this.stream,
    this.offset,
    this.onProgress, {
    int chunkSize = defaultChunkSize,
    int? maxPendingRequests,
    @Deprecated('Use maxPendingRequests instead') int? maxBytesOnTheWire,
  })  : _chunkSize = _resolveChunkSize(file, chunkSize),
        _maxPendingRequests = _resolveMaxPendingRequests(
          chunkSize: _resolveChunkSize(file, chunkSize),
          maxPendingRequests: maxPendingRequests,
          maxBytesOnTheWire: maxBytesOnTheWire,
        ) {
    if (offset < 0) {
      throw ArgumentError.value(offset, 'offset', 'must not be negative');
    }

    // Keep cancelOnError: false so _stopWithError owns cancellation and
    // observes any error thrown by the source stream's onCancel handler.
    _subscription = stream.transform(MaxChunkSize(_chunkSize)).listen(
          _handleLocalData,
          onError: _handleSourceError,
          onDone: _handleLocalDone,
        );
  }

  static int _resolveChunkSize(SftpFile file, int chunkSize) {
    if (chunkSize <= 0) {
      throw ArgumentError.value(chunkSize, 'chunkSize', 'must be positive');
    }
    final maxChunk = file.maxWriteChunkSize;
    if (maxChunk <= 0) {
      throw SftpError('SFTP file handle is too large to write');
    }
    return min(chunkSize, maxChunk);
  }

  static int _resolveMaxPendingRequests({
    required int chunkSize,
    required int? maxPendingRequests,
    required int? maxBytesOnTheWire,
  }) {
    if (chunkSize <= 0) {
      throw ArgumentError.value(chunkSize, 'chunkSize', 'must be positive');
    }
    if (maxPendingRequests != null) {
      if (maxPendingRequests <= 0) {
        throw ArgumentError.value(
          maxPendingRequests,
          'maxPendingRequests',
          'must be positive',
        );
      }
      return maxPendingRequests;
    }
    if (maxBytesOnTheWire != null) {
      if (maxBytesOnTheWire <= 0) {
        throw ArgumentError.value(
          maxBytesOnTheWire,
          'maxBytesOnTheWire',
          'must be positive',
        );
      }
      return max(1, (maxBytesOnTheWire + chunkSize - 1) ~/ chunkSize);
    }
    return defaultMaxPendingRequests;
  }

  /// The subscription for [stream]. Used to pause and resume the data source.
  late final StreamSubscription<Uint8List> _subscription;

  final _doneCompleter = Completer<void>();

  /// Bytes assigned an offset and submitted for writing.
  var _bytesScheduled = 0;

  /// Bytes of data that have been acknowledged by the remote host.
  var _bytesAcked = 0;

  /// Number of write requests sent but not yet acknowledged.
  var _pendingWrites = 0;

  /// Whether [stream] has emitted all of its data.
  var _streamDone = false;

  var _userPaused = false;
  var _subscriptionPaused = false;
  var _stopped = false;
  var _aborted = false;
  Object? _error;
  StackTrace? _errorStackTrace;
  Future<void>? _cancelFuture;

  /// A [Future] that completes when:
  ///
  /// - All data from [stream] has been written to [file]
  /// - Or the write operation has been aborted by calling [abort].
  ///
  /// Completes with an error when a write fails, or [stream] does: [file] then
  /// holds only a part of it.
  @override
  Future<void> get done => _doneCompleter.future;

  /// The number of bytes that have been successfully written to [file].
  int get progress => _bytesAcked;

  /// Stops [stream] from emitting more data. Returns a [Future] that completes
  /// when the underlying data source of [stream] has been successfully closed.
  ///
  /// Calling [abort] will make [done] complete immediately.
  Future<void> abort() async {
    if (_aborted) {
      await _cancelFuture;
      return;
    }
    _aborted = true;
    _stopped = true;
    if (!_doneCompleter.isCompleted) {
      _doneCompleter.complete();
    }
    await (_cancelFuture ??= _subscription.cancel());
  }

  /// Pauses [stream] from emitting more data. It's safe to call this even if
  /// the stream is already paused. Use [resume] to resume the operation.
  void pause() {
    _userPaused = true;
    _syncSubscriptionState();
  }

  /// Resumes [stream] after it has been paused. It's safe to call this even if
  /// the stream is not paused. Use [pause] to pause the operation.
  void resume() {
    _userPaused = false;
    _syncSubscriptionState();
  }

  void _handleLocalData(Uint8List chunk) {
    if (_stopped || chunk.isEmpty) return;

    final chunkWriteOffset = offset + _bytesScheduled;
    _bytesScheduled += chunk.length;
    _pendingWrites++;
    _syncSubscriptionState();

    file
        .writeBytes(
      chunk,
      offset: chunkWriteOffset,
      chunkSize: _chunkSize,
      maxPendingRequests: 1,
    )
        .then<void>(
      (_) {
        if (_aborted || _stopped) return;
        try {
          _bytesAcked += chunk.length;
          onProgress?.call(_bytesAcked);
        } catch (error, stackTrace) {
          _stopWithError(error, stackTrace);
        }
      },
      onError: (Object error, StackTrace stackTrace) {
        _stopWithError(error, stackTrace);
      },
    ).whenComplete(() {
      _pendingWrites--;
      _syncSubscriptionState();
      _tryComplete();
    });
  }

  void _handleSourceError(Object error, StackTrace stackTrace) {
    _stopWithError(error, stackTrace);
  }

  void _handleLocalDone() {
    _streamDone = true;
    _tryComplete();
  }

  void _stopWithError(Object error, StackTrace stackTrace) {
    if (_aborted) return;
    _error ??= error;
    _errorStackTrace ??= stackTrace;
    _stopped = true;
    _syncSubscriptionState();

    final cancelFuture = _cancelFuture ??= _subscription.cancel();
    cancelFuture.then<void>(
      (_) {
        _streamDone = true;
        _completeWithError();
      },
      onError: (Object cancelError, StackTrace cancelStackTrace) {
        _error ??= cancelError;
        _errorStackTrace ??= cancelStackTrace;
        _streamDone = true;
        _completeWithError();
      },
    );
  }

  void _completeWithError() {
    if (_doneCompleter.isCompleted || _aborted) return;
    final error = _error;
    if (error != null) {
      _doneCompleter.completeError(error, _errorStackTrace!);
    }
  }

  void _syncSubscriptionState() {
    if (_aborted) return;
    final shouldPause =
        _userPaused || _stopped || _pendingWrites >= _maxPendingRequests;
    if (shouldPause == _subscriptionPaused) return;

    _subscriptionPaused = shouldPause;
    if (shouldPause) {
      _subscription.pause();
    } else {
      _subscription.resume();
    }
  }

  void _tryComplete() {
    if (_doneCompleter.isCompleted || !_streamDone || _pendingWrites != 0) {
      return;
    }

    final error = _error;
    if (error != null) {
      _doneCompleter.completeError(error, _errorStackTrace!);
    } else {
      _doneCompleter.complete();
    }
  }
}

/// Implements [Future] interface for [SftpFileWriter].
///
/// This is for compatibility with earlier versions of dartssh2.
mixin DoneFuture implements Future {
  Future<void> get done;

  @override
  Stream<void> asStream() => done.asStream();

  @override
  Future<void> catchError(
    Function onError, {
    bool Function(Object error)? test,
  }) =>
      done.catchError(onError, test: test);

  @override
  Future<S> then<S>(FutureOr<S> Function(void) onValue, {Function? onError}) =>
      done.then(onValue, onError: onError);

  @override
  Future<void> whenComplete(FutureOr Function() action) =>
      done.whenComplete(action);

  @override
  Future<void> timeout(
    Duration timeLimit, {
    FutureOr<void> Function()? onTimeout,
  }) =>
      done.timeout(timeLimit, onTimeout: onTimeout);
}
