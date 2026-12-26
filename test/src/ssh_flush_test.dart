import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:test/test.dart';

void main() {
  group('SSHSocket base class', () {
    test('default flush implementation completes normally', () async {
      final socket = _TestSSHSocket();
      await expectLater(socket.flush(), completes);
    });
  });

  group('SSHNativeSocket', () {
    test('native socket flush works', () async {
      final server = await ServerSocket.bind('127.0.0.1', 0);
      final socket = await SSHSocket.connect('127.0.0.1', server.port);
      await socket.flush();
      await socket.close();
      await server.close();
    });
  });

  group('SSHTransport.flush', () {
    test('delegates to socket.flush', () async {
      final socket = _FakeSSHSocket();
      final transport = SSHTransport(socket);
      await transport.flush();
      expect(socket.flushCount, 1);
      transport.close();
    });
  });

  group('SSHTransport.flush over a socket that takes nothing meanwhile', () {
    late _BindingSocket socket;
    late SSHTransport transport;

    setUp(() {
      socket = _BindingSocket();
      transport = SSHTransport(socket);
      socket.written.clear();
    });
    tearDown(() => transport.close());

    Uint8List packet(int id) => Uint8List.fromList([2, 0, 0, 0, 1, id]);
    List<int> ids() => [for (final p in socket.written) p[10]];

    test('sends what came during it after it, in order', () async {
      transport.sendPacket(packet(1));
      final flushed = transport.flush();
      transport.sendPacket(packet(2));
      transport.sendPacket(packet(3));
      expect(ids(), [1]);
      socket.finishFlush();
      await flushed;
      transport.sendPacket(packet(4));
      expect(ids(), [1, 2, 3, 4]);
    });

    test('a second flush covers what the first did not', () async {
      final first = transport.flush();
      // Nothing was sent since: the same one.
      var same = false;
      unawaited(transport.flush().then((_) => same = true));
      transport.sendPacket(packet(1));
      var second = false;
      unawaited(transport.flush().then((_) => second = true));
      socket.finishFlush();
      await first;
      await pumpEventQueue();
      expect((same, second), (true, false));
      expect(ids(), [1]);
      socket.finishFlush();
      await pumpEventQueue();
      expect(second, isTrue);
    });

    test('one that fails keeps none of the later ones waiting', () async {
      final failed = expectLater(transport.flush(), throwsStateError);
      transport.sendPacket(packet(1));
      socket.failFlush();
      await failed;
      expect(ids(), [1]);
      final next = transport.flush();
      socket.finishFlush();
      await next;
    });
  });

  group('SSHClient.flush and channel callback delegation', () {
    test('delegates to transport and sets up onFlush', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(socket, username: 'demo');
      await client.flush();
      expect(socket.flushCount, 1);

      final channelController = client.acceptChannelForTesting(
        localChannelId: 1,
        remoteChannelId: 2,
        remoteInitialWindowSize: 1024,
        remoteMaximumPacketSize: 1024,
      );

      expect(channelController.onFlush, isNotNull);
      await channelController.flush();
      expect(socket.flushCount, 2);

      client.close();
    });
  });

  group('SSHChannel.flush', () {
    test('delegates to controller.flush', () async {
      var flushed = false;
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (msg) {},
        onFlush: () async {
          flushed = true;
        },
      );
      final channel = controller.channel;
      await channel.flush();
      expect(flushed, isTrue);
    });
  });

  group('SSHSession.flush', () {
    test('exposes channel and delegates flush', () async {
      var flushed = false;
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (msg) {},
        onFlush: () async {
          flushed = true;
        },
      );
      final channel = controller.channel;
      final session = SSHSession(channel);
      expect(session.channel, channel);

      await session.flush();
      expect(flushed, isTrue);
    });
  });

  group('SSHForwardChannel.flush', () {
    test('flushes after data exactly exhausts the remote window', () async {
      var flushed = false;
      final sentData = <int>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 3,
        remoteInitialWindowSize: 3,
        sendMessage: (message) {
          if (message is SSH_Message_Channel_Data) {
            sentData.addAll(message.data);
          }
        },
        onFlush: () async {
          flushed = true;
        },
      );
      final forwardChannel = SSHForwardChannel(controller.channel);
      forwardChannel.sink.add([1, 2, 3]);
      await forwardChannel.flush().timeout(const Duration(seconds: 1));

      expect(sentData, [1, 2, 3]);
      expect(flushed, isTrue);
    });

    test('a stream is read no faster than it goes out', () async {
      const chunk = 32 * 1024;
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: chunk,
        remoteInitialWindowSize: chunk,
        sendMessage: (_) {},
      );
      final forward = SSHForwardChannel(controller.channel);
      var read = 0;
      Stream<List<int>> file() async* {
        for (var i = 0; i < 64; i++) {
          read += chunk;
          yield Uint8List(chunk);
        }
      }

      final piped = file().pipe(forward.sink);
      await pumpEventQueue(times: 500);
      expect(read, lessThanOrEqualTo(256 * 1024 + chunk));

      controller.handleMessage(
        SSH_Message_Channel_Window_Adjust(
          recipientChannel: 1,
          bytesToAdd: 64 * chunk,
        ),
      );
      await piped.timeout(const Duration(seconds: 5));
      expect(read, 64 * chunk);
    });
  });
}

/// As a `dart:io` socket: adding to it while it is flushed throws.
class _BindingSocket extends _TestSSHSocket implements StreamSink<List<int>> {
  final written = <List<int>>[];
  final _in = StreamController<Uint8List>();
  final _done = Completer<void>();
  Completer<void>? _flush;

  void finishFlush() {
    final flush = _flush!;
    _flush = null;
    flush.complete();
  }

  void failFlush() {
    final flush = _flush!;
    _flush = null;
    flush.completeError(StateError('failed'));
  }

  @override
  Stream<Uint8List> get stream => _in.stream;

  @override
  StreamSink<List<int>> get sink => this;

  @override
  void add(List<int> data) {
    if (_flush != null) throw StateError('StreamSink is bound to a stream');
    written.add(data);
  }

  @override
  Future<void> flush() {
    if (_flush != null) throw StateError('StreamSink is bound to a stream');
    return (_flush = Completer<void>()).future;
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) => stream.forEach(add);

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async => destroy();

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
  }
}

class _TestSSHSocket extends SSHSocket {
  @override
  Stream<Uint8List> get stream => throw UnimplementedError();

  @override
  StreamSink<List<int>> get sink => throw UnimplementedError();

  @override
  Future<void> get done => throw UnimplementedError();

  @override
  Future<void> close() => throw UnimplementedError();

  @override
  void destroy() => throw UnimplementedError();
}

class _FakeSSHSocket implements SSHSocket {
  int flushCount = 0;
  final _streamController = StreamController<Uint8List>();
  final _sinkController = StreamController<List<int>>();

  @override
  Stream<Uint8List> get stream => _streamController.stream;

  @override
  StreamSink<List<int>> get sink => _sinkController.sink;

  @override
  Future<void> get done => _streamController.done;

  @override
  Future<void> close() async {
    await _streamController.close();
    await _sinkController.close();
  }

  @override
  void destroy() {}

  @override
  Future<void> flush() async {
    flushCount++;
  }
}
