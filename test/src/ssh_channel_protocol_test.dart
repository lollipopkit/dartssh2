import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:test/test.dart';

void main() {
  group('SSHChannelController window management (#244)', () {
    test('defers WINDOW_ADJUST until half window is consumed', () async {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 32,
        localInitialWindowSize: 128,
        remoteId: 2,
        remoteMaximumPacketSize: 32,
        remoteInitialWindowSize: 128,
        sendMessage: sent.add,
      );

      final received = <Uint8List>[];
      final sub =
          controller.channel.stream.listen((d) => received.add(d.bytes));

      // Threshold is min(128 ~/ 2, 128 - 32 + 1) = 64.
      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(32)),
      );
      expect(sent.whereType<SSH_Message_Channel_Window_Adjust>(), isEmpty);

      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(32)),
      );
      final adjusts =
          sent.whereType<SSH_Message_Channel_Window_Adjust>().toList();
      expect(adjusts, hasLength(1));
      expect(adjusts.single.bytesToAdd, 64);

      await sub.cancel();
      controller.destroy();
    });

    test('forces WINDOW_ADJUST on first listen if peer drained window early',
        () async {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 32,
        localInitialWindowSize: 64,
        remoteId: 2,
        remoteMaximumPacketSize: 32,
        remoteInitialWindowSize: 64,
        sendMessage: sent.add,
      );

      // Data arrives before any listener subscribes.
      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(32)),
      );
      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(32)),
      );
      expect(sent.whereType<SSH_Message_Channel_Window_Adjust>(), isEmpty);

      final sub = controller.channel.stream.listen((_) {});
      final adjusts =
          sent.whereType<SSH_Message_Channel_Window_Adjust>().toList();
      expect(adjusts, hasLength(1));
      expect(adjusts.single.bytesToAdd, 64);

      await sub.cancel();
      controller.destroy();
    });

    test('never defers past W - P + 1 when window < 2 * maxPacket', () async {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 100,
        localInitialWindowSize: 120,
        remoteId: 2,
        remoteMaximumPacketSize: 100,
        remoteInitialWindowSize: 120,
        sendMessage: sent.add,
      );
      final sub = controller.channel.stream.listen((_) {});

      // Threshold = min(60, 120 - 100 + 1) = 21.
      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(20)),
      );
      expect(sent.whereType<SSH_Message_Channel_Window_Adjust>(), isEmpty);

      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(1)),
      );
      final adjusts =
          sent.whereType<SSH_Message_Channel_Window_Adjust>().toList();
      expect(adjusts, hasLength(1));
      expect(adjusts.single.bytesToAdd, 21);

      await sub.cancel();
      controller.destroy();
    });
  });

  group('SSHChannelController protocol bounds and lifecycle (#210/#212/#213)',
      () {
    test('rejects remote window overflow above 2^32 - 1', () {
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 0xFFFFFFFF,
        sendMessage: (_) {},
      );

      expect(
        () => controller.handleMessage(
          SSH_Message_Channel_Window_Adjust(recipientChannel: 1, bytesToAdd: 1),
        ),
        throwsA(isA<SSHStateError>()),
      );
      controller.destroy();
    });

    test('fails only the offending channel on max packet or window violation',
        () async {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 16,
        localInitialWindowSize: 20,
        remoteId: 2,
        remoteMaximumPacketSize: 16,
        remoteInitialWindowSize: 20,
        sendMessage: sent.add,
      );

      final errors = <Object>[];
      final sub = controller.channel.stream.listen(
        (_) {},
        onError: errors.add,
      );

      // Oversized packet does not throw out of handleMessage; it fails channel.
      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(17)),
      );
      await controller.channel.done;
      await pumpEventQueue();

      expect(errors.single, isA<SSHStateError>());
      expect(sent.whereType<SSH_Message_Channel_Close>(), hasLength(1));
      await sub.cancel();
    });

    test('fails only the offending channel on local window overrun', () async {
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 32,
        localInitialWindowSize: 20,
        remoteId: 2,
        remoteMaximumPacketSize: 32,
        remoteInitialWindowSize: 20,
        sendMessage: (_) {},
      );

      final errors = <Object>[];
      final sub = controller.channel.stream.listen(
        (_) {},
        onError: errors.add,
      );
      sub.pause();

      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(12)),
      );
      controller.handleMessage(
        SSH_Message_Channel_Data(recipientChannel: 1, data: Uint8List(9)),
      );
      sub.resume();
      await controller.channel.done;
      await pumpEventQueue();

      expect(errors.single, isA<SSHStateError>());
      await sub.cancel();
    });

    test('fails pending request replies and rejects new requests after destroy',
        () async {
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (_) {},
      );

      final pendingExec = controller.sendExec('ls');
      controller.destroy();

      await expectLater(pendingExec, throwsA(isA<SSHStateError>()));
      await expectLater(controller.sendShell(), throwsA(isA<SSHStateError>()));
      expect(
          () => controller.sendSignal('TERM'), throwsA(isA<SSHStateError>()));
    });

    test('sent() waits for queued data to drain even after sink is closed',
        () async {
      final sentData = <int>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 0,
        sendMessage: (msg) {
          if (msg is SSH_Message_Channel_Data) {
            sentData.addAll(msg.data);
          }
        },
      );

      controller.channel.sink
          .add(SSHChannelData(Uint8List.fromList([1, 2, 3])));
      // Calling sink.close() marks the stream closed synchronously while the
      // returned future waits for the consumer to drain buffered data.
      final sinkClose = controller.channel.sink.close();

      var sentCompleted = false;
      final sentFuture = controller.sent().then((_) => sentCompleted = true);
      await pumpEventQueue();
      // Window is 0: data has not left yet, so sent() must NOT return early.
      expect(sentCompleted, isFalse);
      expect(sentData, isEmpty);

      controller.handleMessage(
        SSH_Message_Channel_Window_Adjust(recipientChannel: 1, bytesToAdd: 16),
      );
      await sentFuture.timeout(const Duration(seconds: 1));
      await sinkClose.timeout(const Duration(seconds: 1));
      expect(sentCompleted, isTrue);
      expect(sentData, [1, 2, 3]);

      // Subsequent sent() after drain returns immediately.
      await expectLater(controller.sent(), completes);
      controller.destroy();
    });

    test('sent() after sink close fails with terminal error if destroyed first',
        () async {
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 0,
        sendMessage: (_) {},
      );

      controller.channel.sink.add(SSHChannelData(Uint8List.fromList([9])));
      final sinkClose = controller.channel.sink.close();

      final sentFuture = controller.sent();
      final flushFuture = controller.flush();
      await pumpEventQueue();

      final terminalError = SSHStateError('transport dropped');
      final sentExpect = expectLater(sentFuture, throwsA(same(terminalError)));
      final flushExpect =
          expectLater(flushFuture, throwsA(same(terminalError)));
      controller.destroy(terminalError);

      await sentExpect;
      await flushExpect;
      await sinkClose.timeout(const Duration(seconds: 1));
    });

    test('normal channel completion does not fail a pending flush()', () async {
      final socketFlush = Completer<void>();
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (_) {},
        onFlush: () => socketFlush.future,
      );

      controller.channel.sink.add(SSHChannelData(Uint8List.fromList([1, 2])));
      final flushFuture = controller.flush();
      await pumpEventQueue();

      // Remote closes and local sink drains -> normal channel completion while
      // onFlush is still pending.
      controller.handleMessage(SSH_Message_Channel_EOF(recipientChannel: 1));
      await controller.channel.sink.close();
      await controller.channel.done.timeout(const Duration(seconds: 1));

      // Pending flush must wait for onFlush and complete normally.
      var completed = false;
      unawaited(flushFuture.then((_) => completed = true));
      await pumpEventQueue();
      expect(completed, isFalse);

      socketFlush.complete();
      await expectLater(flushFuture, completes);
    });

    test('destroy() fails an active flush() waiting on onFlush', () async {
      final socketFlush = Completer<void>();
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (_) {},
        onFlush: () => socketFlush.future,
      );

      final flushFuture = controller.flush();
      await pumpEventQueue();

      final transportError = SSHStateError('socket broken');
      controller.destroy(transportError);

      await expectLater(flushFuture, throwsA(same(transportError)));
    });

    test(
        'SSHSession.destroy sends EOF and CHANNEL_CLOSE immediately and ignores late post-close peer packets',
        () async {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: sent.add,
      );
      final session = SSHSession(controller.channel);
      final stdoutDone = session.stdout.drain<void>();
      final stderrDone = session.stderr.drain<void>();

      session.kill(SSHSignal.HUP);
      session.destroy();
      // Repeated destroy/close calls are idempotent and emit no extra messages.
      session.destroy();
      session.close();

      await session.done.timeout(const Duration(seconds: 1));
      await stdoutDone.timeout(const Duration(seconds: 1));
      await stderrDone.timeout(const Duration(seconds: 1));
      expect(await session.waitForExit().timeout(const Duration(seconds: 1)),
          isNull);

      expect(
        sent.map((m) => m.runtimeType).toList(),
        [
          SSH_Message_Channel_Request,
          SSH_Message_Channel_EOF,
          SSH_Message_Channel_Close,
        ],
      );
      final sigReq = sent.first as SSH_Message_Channel_Request;
      expect(sigReq.requestType, SSHChannelRequestType.signal);
      expect(sigReq.signalName, 'HUP');

      // RFC 4254 §5.3: after sending CHANNEL_CLOSE, late in-flight peer
      // messages must not elicit any further channel packets or throw.
      final countAfterDestroy = sent.length;
      controller.handleMessage(
        SSH_Message_Channel_Request(
          recipientChannel: 1,
          requestType: 'keepalive@openssh.com',
          wantReply: true,
        ),
      );
      controller.handleMessage(
        SSH_Message_Channel_Window_Adjust(
          recipientChannel: 1,
          bytesToAdd: 0xFFFFFFFF,
        ),
      );
      controller.handleMessage(
        SSH_Message_Channel_Data(
          recipientChannel: 1,
          data: Uint8List.fromList([1, 2, 3]),
        ),
      );
      controller.handleMessage(
        SSH_Message_Channel_Close(recipientChannel: 1),
      );
      expect(sent.length, countAfterDestroy);
    });

    test(
        'SSHSession.destroy with zero initial window does not hang sink.close or leak writes, and cancels active stdin.addStream',
        () async {
      // 1) remoteInitialWindowSize == 0: _uploadLoop never started.
      final zeroController = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 0,
        sendMessage: (_) {},
      );
      final zeroSession = SSHSession(zeroController.channel);
      zeroSession.destroy();
      zeroSession.write(Uint8List.fromList([1, 2, 3]));
      await zeroSession.stdin.close().timeout(const Duration(seconds: 1));
      await zeroController.channel.sink
          .close()
          .timeout(const Duration(seconds: 1));

      // 2) Active stdin.addStream is cancelled promptly when destroy() runs.
      final sent = <SSHMessage>[];
      final activeController = SSHChannelController(
        localId: 3,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 4,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: sent.add,
      );
      final activeSession = SSHSession(activeController.channel);
      var sourceCancelled = false;
      final source = StreamController<Uint8List>(
        onCancel: () => sourceCancelled = true,
      );
      final piping = activeSession.stdin.addStream(source.stream);
      await pumpEventQueue();
      activeSession.destroy();
      await pumpEventQueue();
      expect(sourceCancelled, isTrue);
      await piping.timeout(const Duration(seconds: 1));
      await activeSession.stdin.close().timeout(const Duration(seconds: 1));
    });

    test(
        'request handler calling destroy() during wantReply request emits no post-close reply',
        () {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: sent.add,
      );
      controller.channel.setRequestHandler((_) {
        controller.destroy();
        return true;
      });
      controller.handleMessage(
        SSH_Message_Channel_Request(
          recipientChannel: 1,
          requestType: 'keepalive@openssh.com',
          wantReply: true,
        ),
      );
      expect(
        sent.map((m) => m.runtimeType).toList(),
        [SSH_Message_Channel_EOF, SSH_Message_Channel_Close],
      );
    });

    test(
        'addStream handles throwing listen and synchronous destroy inside onListen cleanly',
        () async {
      // 1) A failed listen leaves no stale cancel callback behind on destroy().
      final controller1 = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (_) {},
      );
      final singleSub = StreamController<SSHChannelData>();
      final existingSub = singleSub.stream.listen((_) {});
      addTearDown(() async {
        await existingSub.cancel();
        await singleSub.close();
      });
      expect(
        () => controller1.channel.sink.addStream(singleSub.stream),
        throwsStateError,
      );
      expect(() => controller1.destroy(), returnsNormally);

      // 2) Synchronous destroy() inside source's onListen cancels subscription immediately.
      final controller2 = SSHChannelController(
        localId: 3,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 4,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: (_) {},
      );
      var cancelled = false;
      final source = StreamController<SSHChannelData>(
        onListen: () => controller2.destroy(),
        onCancel: () => cancelled = true,
      );
      await controller2.channel.sink
          .addStream(source.stream)
          .timeout(const Duration(seconds: 1));
      expect(cancelled, isTrue);
    });

    test(
        'active stdin pipeline error surfaces to zone and closes channel, while post-destroy errors stay suppressed',
        () async {
      final sent = <SSHMessage>[];
      final controller = SSHChannelController(
        localId: 1,
        localMaximumPacketSize: 1024,
        localInitialWindowSize: 1024,
        remoteId: 2,
        remoteMaximumPacketSize: 1024,
        remoteInitialWindowSize: 1024,
        sendMessage: sent.add,
      );
      final errors = <Object>[];
      await runZonedGuarded(() async {
        final session = SSHSession(controller.channel);
        session.stdin.addError(StateError('stdin boom'));
        await pumpEventQueue();
      }, (error, _) => errors.add(error));

      expect(errors, hasLength(1));
      expect(errors.single, isA<StateError>());
      expect(sent.whereType<SSH_Message_Channel_EOF>(), hasLength(1));
      controller.destroy();
    });
  });
}
