import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/src/sftp/sftp_client.dart';
import 'package:dartssh2/src/utils/stream.dart';

/// The default amount of data to send in a single SFTP packet.
///
/// From the SFTP spec it's safe to send up to 32KB of data in a single packet.
/// To strike a balance between capability and performance, we choose 16KB.
const defaultChunkSize = 16 * 1024;
@Deprecated('Use defaultChunkSize')
const chunkSize = defaultChunkSize;

/// The default maximum amount of data that can be sent to the remote host
/// without receiving an acknowledgement.
const defaultMaxBytesOnTheWire = defaultChunkSize * 64;
@Deprecated('Use defaultMaxBytesOnTheWire')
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

  /// Maximum chunk size for individual write requests. Defaults to
  /// [defaultChunkSize]. Must be positive.
  final int _chunkSize;

  /// Maximum unacknowledged bytes allowed in-flight before pausing the input
  /// stream. Defaults to [defaultMaxBytesOnTheWire]. Must be positive.
  final int _maxBytesOnTheWire;

  /// Creates a new [SftpFileWriter]. The upload process is started immediately
  /// after construction.
  ///
  /// [chunkSize] controls the maximum size of a single SFTP write packet.
  /// [maxBytesOnTheWire] caps the number of in-flight (unacknowledged) bytes
  /// before pausing the source [stream].
  SftpFileWriter(
    this.file,
    this.stream,
    this.offset,
    this.onProgress, {
    int chunkSize = defaultChunkSize,
    int maxBytesOnTheWire = defaultMaxBytesOnTheWire,
  })  : _chunkSize = chunkSize,
        _maxBytesOnTheWire = maxBytesOnTheWire {
    assert(_chunkSize > 0, 'chunkSize must be positive');
    assert(_maxBytesOnTheWire > 0, 'maxBytesOnTheWire must be positive');

    // Keep cancelOnError: false so _handleError owns cancellation and can
    // catch any error thrown by the source stream's onCancel handler.
    _subscription = stream.transform(MaxChunkSize(_chunkSize)).listen(
          _handleLocalData,
          onError: _handleError,
          onDone: _handleLocalDone,
        );
  }

  /// The subscription for [stream]. We use this to pause and resume the data
  /// source.
  late final StreamSubscription<Uint8List> _subscription;

  final _doneCompleter = Completer<void>();

  /// Bytes of data that have been sent to the remote host.
  var _bytesSent = 0;

  /// Bytes of data that have been acknowledged by the remote host.
  var _bytesAcked = 0;

  /// Number of bytes sent to the server but not yet acknowledged.
  ///
  /// This number is used to pause the stream when it gets too high.
  int get _bytesOnTheWire => _bytesSent - _bytesAcked;

  /// Whether [stream] has emitted all of its data.
  var _streamDone = false;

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
  /// Calling [abort] will make [done] to complete immediately.
  Future<void> abort() async {
    if (!_doneCompleter.isCompleted) _doneCompleter.complete();
    await _subscription.cancel();
  }

  /// Pauses [stream] from emitting more data. It's safe to call this even if
  /// the stream is already paused. Use [resume] to resume the operation.
  void pause() {
    if (!_subscription.isPaused) {
      _subscription.pause();
    }
  }

  /// Resumes [stream] after it has been paused. It's safe to call this even if
  /// the stream is not paused. Use [pause] to pause the operation.
  void resume() {
    _subscription.resume();
  }

  /// Handles the incoming data chunks from the stream.
  ///
  /// This function manages the flow control by pausing the stream if the
  /// amount of unacknowledged data (`_bytesOnTheWire`) exceeds the
  /// `maxBytesOnTheWire` limit. It then writes the data chunk to the remote file
  /// at the appropriate offset, updates the counters, and triggers the
  /// progress callback. Finally, it checks if all data has been acknowledged
  /// and completes the operation if done.
  Future<void> _handleLocalData(Uint8List chunk) async {
    if (_doneCompleter.isCompleted) return;
    try {
      if (_bytesOnTheWire >= _maxBytesOnTheWire) {
        _subscription.pause();
      }

      final chunkWriteOffset = offset + _bytesSent;
      _bytesSent += chunk.length;

      int retries = 0;
      const maxRetries = 3;
      while (retries < maxRetries) {
        if (_doneCompleter.isCompleted) return;
        try {
          await file.writeBytes(chunk, offset: chunkWriteOffset);
          break;
        } catch (e) {
          if (_doneCompleter.isCompleted) return;
          retries++;
          if (retries >= maxRetries) rethrow;
          await Future.delayed(Duration(milliseconds: 100 * retries));
        }
      }

      if (_doneCompleter.isCompleted) return;

      _bytesAcked += chunk.length;
      onProgress?.call(_bytesAcked);

      if (_bytesOnTheWire < _maxBytesOnTheWire) {
        _subscription.resume();
      }

      if (_streamDone &&
          _bytesSent == _bytesAcked &&
          !_doneCompleter.isCompleted) {
        _doneCompleter.complete();
      }
    } catch (e, st) {
      await _handleError(e, st);
    }
  }

  /// Ends the operation with [error]: a write failed, or [stream] did.
  Future<void> _handleError(Object error, StackTrace stackTrace) async {
    if (!_doneCompleter.isCompleted) {
      _doneCompleter.completeError(error, stackTrace);
    }
    try {
      await _subscription.cancel();
    } catch (_) {}
  }

  /// Handles the completion of the data stream.
  ///
  /// This function is triggered when the stream has finished emitting all its
  /// data. It checks if all data has been successfully acknowledged and
  /// marks the operation as complete by calling `_doneCompleter.complete()`
  /// if no more data remains to be processed.
  void _handleLocalDone() {
    _streamDone = true;
    if (_bytesSent == _bytesAcked && !_doneCompleter.isCompleted) {
      _doneCompleter.complete();
    }
  }
}

/// Implements [Future] interface for [SftpFileWriter].
///
/// This is for compatibility with earlier versions of dartssh2 and dartssh2.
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
