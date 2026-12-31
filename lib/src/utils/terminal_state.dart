import 'dart:async';

/// Stores the first error that makes an asynchronous component unusable.
class TerminalState {
  bool get isTerminated => _error != null;

  Object get error {
    final error = _error;
    if (error == null) {
      throw StateError('The component has not terminated');
    }
    return error;
  }

  StackTrace get stackTrace {
    if (_error == null) {
      throw StateError('The component has not terminated');
    }
    return _stackTrace!;
  }

  Object? _error;
  StackTrace? _stackTrace;
  final _listeners = <void Function(Object error, StackTrace stackTrace)>{};

  /// Records [error] if this is the first terminal event.
  bool terminate(Object error, [StackTrace? stackTrace]) {
    if (isTerminated) return false;
    final st = stackTrace ?? StackTrace.current;
    _error = error;
    _stackTrace = st;
    final listeners = _listeners.toList(growable: false);
    _listeners.clear();
    for (final listener in listeners) {
      listener(error, st);
    }
    return true;
  }

  /// Throws the recorded terminal error, if any.
  void throwIfTerminated() {
    if (!isTerminated) return;
    Error.throwWithStackTrace(error, stackTrace);
  }

  /// Runs [operation] and fails it if this state terminates first.
  ///
  /// The termination listener is removed as soon as [operation] settles so
  /// long-lived components do not accumulate listeners across repeated calls.
  Future<T> bind<T>(FutureOr<T> Function() operation) {
    if (isTerminated) {
      return Future<T>.error(error, stackTrace);
    }

    final completer = Completer<T>();
    void onTerminate(Object error, StackTrace stackTrace) {
      if (!completer.isCompleted) {
        completer.completeError(error, stackTrace);
      }
    }

    _listeners.add(onTerminate);
    Future<T>.sync(operation).then(
      (value) {
        _listeners.remove(onTerminate);
        if (!completer.isCompleted) {
          completer.complete(value);
        }
      },
      onError: (Object error, StackTrace stackTrace) {
        _listeners.remove(onTerminate);
        if (!completer.isCompleted) {
          completer.completeError(error, stackTrace);
        }
      },
    );
    return completer.future;
  }
}
