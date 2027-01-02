import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/ssh_client.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pinenacl/ed25519.dart' show SigningKey;
import 'package:test/test.dart';

import 'helpers/test_kex_server.dart';

void main() {
  Future<void> settle() => Future<void>.delayed(Duration.zero);

  Future<(SSHClient, List<String>, _RecordingSocket)> connectToAuth({
    SSHPasswordRequestHandler? onPassword,
    SSHChangePasswordRequestHandler? onChangePassword,
    SSHUserInfoRequestHandler? onUserInfo,
    List<SSHSigner>? signers,
    Duration? authTimeout,
    Duration? keepAliveInterval,
    SSHAuthenticatedHandler? onAuthenticated,
    SSHAlgorithms algorithms = const SSHAlgorithms(),
    List<String> serverEncryptionAlgorithms = const ['aes128-ctr'],
  }) async {
    final socket = _RecordingSocket();
    final trace = <String>[];
    final client = SSHClient(
      socket,
      username: 'demo',
      keepAliveInterval: keepAliveInterval,
      authTimeout: authTimeout,
      algorithms: algorithms,
      onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
      onAuthenticated: onAuthenticated,
      onPasswordRequest: onPassword,
      onChangePasswordRequest: onChangePassword,
      onUserInfoRequest: onUserInfo,
      signers: signers,
      printTrace: (line) {
        if (line != null) trace.add(line);
      },
    )..transport.receivedVersion(TestKexServer.version);
    addTearDown(client.close);

    await TestKexServer(
      encryptionAlgorithms: serverEncryptionAlgorithms,
    ).exchange(
      client.transport,
      signer: SigningKey.generate(),
    );
    client.handlePacket(SSH_Message_Service_Accept('ssh-userauth').encode());
    await settle();
    return (client, trace, socket);
  }

  group('SSHClient password change without handler (#253)', () {
    test('skips password and falls back to next method when handler is null',
        () async {
      var passwordCalls = 0;
      var kbdCalls = 0;
      final (client, _, _) = await connectToAuth(
        onPassword: () {
          passwordCalls++;
          return 'expired-pass';
        },
        onUserInfo: (_) {
          kbdCalls++;
          return const ['otp'];
        },
      );

      // Fail 'none' -> server offers password & keyboard-interactive.
      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['password', 'keyboard-interactive'],
        partialSuccess: false,
      ).encode());
      await settle();
      expect(passwordCalls, 1);

      // Server asks for password change; no handler set -> must advance to kbd.
      client.handlePacket(SSH_Message_Userauth_Passwd_ChangeReq(
        prompt: 'Password expired',
      ).encode());
      await settle();

      // Now keyboard-interactive should be active and receive InfoRequest.
      client.handlePacket(SSH_Message_Userauth_InfoRequest(
        name: '',
        instruction: '',
        lang: '',
        prompts: [SSHUserInfoPrompt('OTP: ', false)],
      ).encode());
      await settle();
      expect(kbdCalls, 1);

      // Even if keyboard-interactive fails and server still lists 'password',
      // password must not be retried after password change was declined.
      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['password', 'keyboard-interactive'],
        partialSuccess: false,
      ).encode());
      await settle();
      expect(passwordCalls, 1);
    });
  });

  group('SSHClient stale auth callback isolation (#258/#259)', () {
    test('late callback error after auth succeeds does not close connection',
        () async {
      final passwordCompleter = Completer<String?>();
      final (client, _, _) = await connectToAuth(
        onPassword: () => passwordCompleter.future,
      );

      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['password'],
        partialSuccess: false,
      ).encode());
      await settle();

      // Server accepts auth while password callback is still pending.
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      // Stale password callback later throws -> must NOT close the connection.
      passwordCompleter.completeError(StateError('UI dialog disposed'));
      await settle();
      expect(client.isClosed, isFalse);
    });

    test('late callback result after auth moves on sends nothing stale',
        () async {
      final passwordCompleter = Completer<String?>();
      final (client, trace, _) = await connectToAuth(
        onPassword: () => passwordCompleter.future,
        onUserInfo: (_) => const ['code'],
      );

      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['password', 'keyboard-interactive'],
        partialSuccess: false,
      ).encode());
      await settle();

      // Server fails auth and advances to keyboard-interactive while password
      // callback is still unresolved.
      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['keyboard-interactive'],
        partialSuccess: false,
      ).encode());
      await settle();

      final traceBefore = trace.length;
      passwordCompleter.complete('late-password');
      await settle();

      // No stale password request was sent.
      expect(trace.skip(traceBefore), isEmpty);
      expect(client.isClosed, isFalse);
    });

    test(
        'stale password callback settling during active prompt does not start authTimeout',
        () async {
      final passwordCompleter = Completer<String?>();
      final otpCompleter = Completer<List<String>?>();
      final (client, _, _) = await connectToAuth(
        onPassword: () => passwordCompleter.future,
        onUserInfo: (_) => otpCompleter.future,
        authTimeout: const Duration(milliseconds: 50),
      );

      // Start password prompt (Gen 1 pauses authTimeout).
      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['password', 'keyboard-interactive'],
        partialSuccess: false,
      ).encode());
      await settle();

      // Advance to keyboard-interactive (Gen 2) and enter InfoRequest prompt.
      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['keyboard-interactive'],
        partialSuccess: false,
      ).encode());
      await settle();
      client.handlePacket(SSH_Message_Userauth_InfoRequest(
        name: '',
        instruction: '',
        lang: '',
        prompts: [SSHUserInfoPrompt('OTP: ', false)],
      ).encode());
      await settle();

      // Stale Gen 1 password callback settles while Gen 2 OTP prompt is active:
      // must NOT restart authTimeout.
      passwordCompleter.complete('stale');
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(client.isClosed, isFalse);

      // Completing auth succeeds cleanly.
      otpCompleter.complete(const ['123456']);
      await settle();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;
    });
  });

  group('SSHClient channel open & forward lifecycle (#210/#212/#283/#287)', () {
    test('rejects unsolicited channel open confirmation and failure', () async {
      final (client, _, _) = await connectToAuth();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      expect(
        () => client.handlePacket(
          SSH_Message_Channel_Confirmation(
            recipientChannel: 99,
            senderChannel: 1,
            initialWindowSize: 1024,
            maximumPacketSize: 1024,
            data: Uint8List(0),
          ).encode(),
        ),
        throwsA(isA<SSHStateError>()),
      );

      expect(
        () => client.handlePacket(
          SSH_Message_Channel_Open_Failure(
            recipientChannel: 99,
            reasonCode: 2,
            description: 'refused',
          ).encode(),
        ),
        throwsA(isA<SSHStateError>()),
      );
    });

    test('cancelForwardRemote and close end remote forward connections stream',
        () async {
      final (client, _, _) = await connectToAuth();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      final forwardFuture = client.forwardRemote(host: '127.0.0.1', port: 8080);
      await settle();
      client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
      final forward = (await forwardFuture)!;

      final done = forward.connections.drain<void>();

      final cancelFuture = client.cancelForwardRemote(forward);
      await settle();
      client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
      expect(await cancelFuture, isTrue);
      await expectLater(done.timeout(const Duration(seconds: 1)), completes);

      // Second remote forward closed when SSHClient closes.
      final forward2Future =
          client.forwardRemote(host: '127.0.0.1', port: 8081);
      await settle();
      client.handlePacket(SSH_Message_Request_Success(Uint8List(0)).encode());
      final forward2 = (await forward2Future)!;
      final done2 = forward2.connections.drain<void>();

      client.close();
      await expectLater(done2.timeout(const Duration(seconds: 1)), completes);
    });

    test('forwardDynamic closes automatically when SSHClient closes', () async {
      final (client, _, _) = await connectToAuth();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      final forward = await client.forwardDynamic(
        bindHost: '127.0.0.1',
        bindPort: 0,
      );
      final savedHost = forward.host;
      final savedPort = forward.port;
      expect(forward.isClosed, isFalse);

      client.close();
      await client.done;
      await pumpEventQueue();

      expect(forward.isClosed, isTrue);
      // Cached host/port stay readable after ServerSocket closes.
      expect(forward.host, savedHost);
      expect(forward.port, savedPort);
      await expectLater(client.forwardDynamic(), throwsA(isA<SSHStateError>()));
    });
  });

  group('SSHClient.disconnect (#250)', () {
    test('sends SSH_MSG_DISCONNECT (byApplication), flushes, and closes',
        () async {
      final (client, trace, socket) = await connectToAuth();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      final flushesBefore = socket.flushCount;
      await client.disconnect();

      expect(client.isClosed, isTrue);
      expect(socket.flushCount, greaterThan(flushesBefore));
      expect(
        trace.any(
          (line) =>
              line.contains('SSH_Message_Disconnect') &&
              line.contains('reasonCode: 11'),
        ),
        isTrue,
      );

      // Calling disconnect() again on an already-closed client is a safe no-op.
      await expectLater(client.disconnect(), completes);
    });

    test(
        'emits no packets or socket writes after SSH_MSG_DISCONNECT even with active channels and pending operations',
        () async {
      final (client, trace, socket) = await connectToAuth();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      final liveChannel = client.acceptChannelForTesting(
        localChannelId: 0,
        remoteChannelId: 7,
        remoteInitialWindowSize: 65536,
        remoteMaximumPacketSize: 32768,
      );
      final pausedChannel = client.acceptChannelForTesting(
        localChannelId: 1,
        remoteChannelId: 8,
        remoteInitialWindowSize: 65536,
        remoteMaximumPacketSize: 32768,
      );
      final pendingPing = client.ping();
      final pendingExec = client.execute('echo hi');
      final pendingPingError = expectLater(
        pendingPing,
        throwsA(isA<SSHStateError>()),
      );
      final pendingExecError = expectLater(
        pendingExec,
        throwsA(isA<SSHStateError>()),
      );

      final flushGate = Completer<void>();
      socket.pendingFlush = flushGate.future;

      final firstDisconnect = client.disconnect();
      final secondDisconnect = client.disconnect();
      await pumpEventQueue();

      // Client-side operations fail synchronously during disconnect without
      // waiting for the socket flush.
      await pendingPingError;
      await pendingExecError;
      await expectLater(
          liveChannel.channel.sent, throwsA(isA<SSHStateError>()));
      await expectLater(client.forwardDynamic(), throwsA(isA<SSHStateError>()));

      final writesAtFlush = socket.writeCount;
      final disconnectIndex = trace.indexWhere(
        (line) =>
            line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
      );
      expect(disconnectIndex, greaterThanOrEqualTo(0));

      // Neither channel upload loops, window adjust on listen, destroy,
      // inbound socket data, rekey, nor global requests may emit packets after
      // DISCONNECT.
      liveChannel.channel.addData(Uint8List.fromList([1, 2, 3]));
      pausedChannel.channel.stream.listen((_) {});
      pausedChannel.destroy();
      socket.pushInbound(
        SSHPacket.pack(
          SSH_Message_KexInit(
            kexAlgorithms: const ['curve25519-sha256'],
            serverHostKeyAlgorithms: const ['ssh-ed25519'],
            encryptionClientToServer: const ['aes128-ctr'],
            encryptionServerToClient: const ['aes128-ctr'],
            macClientToServer: const ['hmac-sha2-256'],
            macServerToClient: const ['hmac-sha2-256'],
            compressionClientToServer: const ['none'],
            compressionServerToClient: const ['none'],
            firstKexPacketFollows: false,
          ).encode(),
          align: SSHPacket.minAlign,
        ),
      );
      client.handlePacket(SSH_Message_Global_Request.keepAlive().encode());
      client.transport.rekey();
      await expectLater(client.ping(), throwsA(isA<SSHStateError>()));
      await pumpEventQueue();

      flushGate.complete();
      await Future.wait([firstDisconnect, secondDisconnect]);
      await liveChannel.channel.done;
      await pausedChannel.channel.done;
      await expectLater(client.done, completes);

      expect(client.isClosed, isTrue);
      expect(socket.writeCount, writesAtFlush);
      final outgoingAfterDisconnect = trace
          .skip(disconnectIndex + 1)
          .where((line) => line.startsWith('-> '))
          .toList();
      expect(outgoingAfterDisconnect, isEmpty);
      expect(
        trace.where(
          (line) =>
              line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
        ),
        hasLength(1),
      );
    });

    test('never injects CBC SSH_MSG_IGNORE after SSH_MSG_DISCONNECT', () async {
      const cbcAlgorithms = SSHAlgorithms(
        cipher: [SSHCipherType.aes128cbc],
        mac: [SSHMacType.hmacSha256],
      );
      for (var i = 0; i < 30; i++) {
        final (client, trace, _) = await connectToAuth(
          algorithms: cbcAlgorithms,
          serverEncryptionAlgorithms: const ['aes128-cbc'],
        );
        client.handlePacket(SSH_Message_Userauth_Success().encode());
        await client.authenticated;

        await client.disconnect();

        final disconnectIndex = trace.indexWhere(
          (line) =>
              line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
        );
        expect(disconnectIndex, greaterThanOrEqualTo(0));
        final trailing = trace
            .skip(disconnectIndex + 1)
            .where((line) => line.startsWith('-> '))
            .toList();
        expect(trailing, isEmpty, reason: 'iteration $i emitted $trailing');
      }
    });

    test('flushes SSH_MSG_DISCONNECT queued while another flush is in flight',
        () async {
      final (client, trace, socket) = await connectToAuth();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      final firstFlush = Completer<void>();
      socket.pendingFlush = firstFlush.future;
      final inFlightFlush = client.flush();
      await pumpEventQueue();

      final writesBeforeDisconnect = socket.writeCount;
      final disconnecting = client.disconnect();
      await pumpEventQueue();
      // Disconnect packet is held while firstFlush owns socket.sink.
      expect(socket.writeCount, writesBeforeDisconnect);

      socket.pendingFlush = null;
      firstFlush.complete();
      await Future.wait([inFlightFlush, disconnecting]);

      // Exactly the held DISCONNECT frame was drained and flushed.
      expect(socket.writeCount, writesBeforeDisconnect + 1);
      expect(client.isClosed, isTrue);
      final disconnectIndex = trace.indexWhere(
        (line) =>
            line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
      );
      expect(
        trace.skip(disconnectIndex + 1).where((line) => line.startsWith('-> ')),
        isEmpty,
      );
    });

    test(
        'pending password callback completing during disconnect does not restart auth or fail client.done',
        () async {
      final passwordCompleter = Completer<String?>();
      final (client, trace, socket) = await connectToAuth(
        authTimeout: const Duration(milliseconds: 50),
        onPassword: () => passwordCompleter.future,
      );

      client.handlePacket(SSH_Message_Userauth_Failure(
        methodsLeft: const ['password'],
        partialSuccess: false,
      ).encode());
      await settle();

      final flushGate = Completer<void>();
      socket.pendingFlush = flushGate.future;
      final disconnecting = client.disconnect();
      await pumpEventQueue();

      final writesAtFlush = socket.writeCount;
      passwordCompleter.complete('late-password');
      await pumpEventQueue();

      expect(client.isClosed, isFalse);
      expect(socket.writeCount, writesAtFlush);

      flushGate.complete();
      await disconnecting;
      await expectLater(client.done, completes);
      final disconnectIndex = trace.indexWhere(
        (line) =>
            line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
      );
      expect(
        trace.skip(disconnectIndex + 1).where((line) => line.startsWith('-> ')),
        isEmpty,
      );
    });

    test(
        'pending host key verification resolving during disconnect does not emit NEWKEYS or fail client.done',
        () async {
      final hostKeyCompleter = Completer<SSHHostkeyVerdict>();
      final socket = _RecordingSocket();
      final trace = <String>[];
      final client = SSHClient(
        socket,
        username: 'demo',
        keepAliveInterval: null,
        handshakeTimeout: const Duration(milliseconds: 50),
        onCheckHostKey: (_, __) => hostKeyCompleter.future,
        printTrace: (line) {
          if (line != null) trace.add(line);
        },
      )..transport.receivedVersion(TestKexServer.version);
      addTearDown(client.close);

      final exchange = TestKexServer().exchange(
        client.transport,
        signer: SigningKey.generate(),
      );
      await pumpEventQueue();

      final flushGate = Completer<void>();
      socket.pendingFlush = flushGate.future;
      final disconnecting = client.disconnect();
      await pumpEventQueue();

      final writesAtFlush = socket.writeCount;
      hostKeyCompleter.complete(SSHHostkeyVerdict.accept);
      await pumpEventQueue();

      expect(socket.writeCount, writesAtFlush);

      flushGate.complete();
      await disconnecting;
      await exchange.catchError((_) {});
      await expectLater(client.done, completes);
      final disconnectIndex = trace.indexWhere(
        (line) =>
            line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
      );
      expect(
        trace.skip(disconnectIndex + 1).where((line) => line.startsWith('-> ')),
        isEmpty,
      );
    });

    test('disconnect inside onAuthenticated prevents keepalive from starting',
        () async {
      final flushGate = Completer<void>();
      late SSHClient client;
      Future<void>? disconnecting;
      final (c, trace, socket) = await connectToAuth(
        keepAliveInterval: const Duration(milliseconds: 15),
        onAuthenticated: () {
          disconnecting = client.disconnect();
        },
      );
      client = c;
      socket.pendingFlush = flushGate.future;

      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final disconnectIndex = trace.indexWhere(
        (line) =>
            line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
      );
      expect(disconnectIndex, greaterThanOrEqualTo(0));
      expect(
        trace.skip(disconnectIndex + 1).where((line) => line.startsWith('-> ')),
        isEmpty,
      );

      flushGate.complete();
      await disconnecting;
      await expectLater(client.done, completes);
    });

    test('handles flush errors and concurrent close() safely', () async {
      final (client1, _, socket1) = await connectToAuth();
      client1.handlePacket(SSH_Message_Userauth_Success().encode());
      await client1.authenticated;
      socket1.flushError = StateError('broken pipe');

      await expectLater(client1.disconnect(), completes);
      expect(client1.isClosed, isTrue);
      await expectLater(client1.done, completes);

      final (client2, trace2, socket2) = await connectToAuth();
      client2.handlePacket(SSH_Message_Userauth_Success().encode());
      await client2.authenticated;
      final flushGate = Completer<void>();
      socket2.pendingFlush = flushGate.future;

      final disconnecting = client2.disconnect();
      await pumpEventQueue();
      final writesAtFlush = socket2.writeCount;
      client2.close();
      flushGate.complete();

      await expectLater(disconnecting, completes);
      expect(client2.isClosed, isTrue);
      expect(socket2.writeCount, writesAtFlush);
      final disconnectIndex = trace2.indexWhere(
        (line) =>
            line.startsWith('-> ') && line.contains('SSH_Message_Disconnect'),
      );
      expect(
        trace2
            .skip(disconnectIndex + 1)
            .where((line) => line.startsWith('-> ')),
        isEmpty,
      );
    });

    test(
        'tolerates throwing printTrace and shares in-flight SSHTransport.disconnect()',
        () async {
      final socket = _RecordingSocket();
      var throwOnDisconnectTrace = false;
      final client = SSHClient(
        socket,
        username: 'demo',
        keepAliveInterval: null,
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
        printTrace: (line) {
          if (throwOnDisconnectTrace &&
              line != null &&
              line.contains('SSH_Message_Disconnect')) {
            throw StateError('trace logger failed');
          }
        },
      )..transport.receivedVersion(TestKexServer.version);
      addTearDown(client.close);

      await TestKexServer().exchange(
        client.transport,
        signer: SigningKey.generate(),
      );
      client.handlePacket(SSH_Message_Service_Accept('ssh-userauth').encode());
      await settle();
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      final flushGate = Completer<void>();
      socket.pendingFlush = flushGate.future;
      throwOnDisconnectTrace = true;

      final writesBefore = socket.writeCount;
      final clientDisconnecting = client.disconnect();
      var secondTransportDone = false;
      final secondTransportDisconnect = client.transport
          .disconnect(
            SSH_Message_Disconnect.fromReason(SSHDisconnectReason.byApplication)
                .encode(),
          )
          .then((_) => secondTransportDone = true);
      await pumpEventQueue();

      // DISCONNECT packet was still written despite printTrace throwing, and
      // the concurrent transport.disconnect() waits on the same flush.
      expect(socket.writeCount, writesBefore + 1);
      expect(secondTransportDone, isFalse);

      flushGate.complete();
      await Future.wait([clientDisconnecting, secondTransportDisconnect]);
      expect(secondTransportDone, isTrue);
      expect(client.isClosed, isTrue);
      await expectLater(client.done, completes);
    });
  });

  group('SSHSession.destroy client channel lifecycle (ServerBox #2492)', () {
    test(
        'holds channel id until peer CHANNEL_CLOSE, ignores late in-flight packets, and reuses id after peer close',
        () async {
      final (client, trace, socket) = await connectToAuth(
        onPassword: () => 'secret',
      );
      client.handlePacket(SSH_Message_Userauth_Success().encode());
      await client.authenticated;

      // Open session 0 (shell) against a peer that ignores signal requests.
      final shell0Future = client.shell();
      await settle();
      client.handlePacket(
        SSH_Message_Channel_Confirmation(
          recipientChannel: 0,
          senderChannel: 100,
          initialWindowSize: 1024,
          maximumPacketSize: 1024,
          data: Uint8List(0),
        ).encode(),
      );
      await settle();
      // Reply to pty-req and shell requests.
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 0).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 0).encode(),
      );
      final session0 = await shell0Future;
      expect(session0.channel.channelId, 0);

      trace.clear();
      session0.kill(SSHSignal.HUP);
      session0.destroy();
      await session0.done.timeout(const Duration(seconds: 1));
      expect(
        trace.where((l) => l.startsWith('->')).toList(),
        [
          contains('SSH_Message_Channel_Request'),
          contains('SSH_Message_Channel_EOF'),
          contains('SSH_Message_Channel_Close'),
        ],
      );

      // Before peer sends CHANNEL_CLOSE for channel 0, a new channel must NOT
      // reuse channel id 0.
      final shell1Future = client.shell();
      await settle();
      final open1 =
          trace.lastWhere((l) => l.contains('SSH_Message_Channel_Open'));
      expect(open1, contains('senderChannel: 1'));
      client.handlePacket(
        SSH_Message_Channel_Confirmation(
          recipientChannel: 1,
          senderChannel: 101,
          initialWindowSize: 1024,
          maximumPacketSize: 1024,
          data: Uint8List(0),
        ).encode(),
      );
      await settle();
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 1).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 1).encode(),
      );
      final session1 = await shell1Future;
      expect(session1.channel.channelId, 1);

      // Deliver late in-flight peer packets to destroyed channel 0: no
      // outbound packets may be sent and no error may be thrown.
      final writesBefore = socket.writeCount;
      client.handlePacket(
        SSH_Message_Channel_Data(
          recipientChannel: 0,
          data: Uint8List.fromList([1, 2, 3]),
        ).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Extended_Data(
          recipientChannel: 0,
          dataTypeCode: SSHChannelExtendedDataType.stderr,
          data: Uint8List.fromList([4, 5]),
        ).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Window_Adjust(
          recipientChannel: 0,
          bytesToAdd: 0xFFFFFFFF,
        ).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Request(
          recipientChannel: 0,
          requestType: 'keepalive@openssh.com',
          wantReply: true,
        ).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 0).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Failure(recipientChannel: 0).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_EOF(recipientChannel: 0).encode(),
      );
      await settle();
      expect(socket.writeCount, writesBefore);

      // Once peer's CHANNEL_CLOSE arrives for channel 0, channel 0 is torn down
      // without emitting any extra packet and subsequent channels open cleanly.
      client.handlePacket(
        SSH_Message_Channel_Close(recipientChannel: 0).encode(),
      );
      await settle();
      expect(socket.writeCount, writesBefore);

      trace.clear();
      final shell2Future = client.shell();
      await settle();
      final open2 =
          trace.lastWhere((l) => l.contains('SSH_Message_Channel_Open'));
      expect(open2, contains('senderChannel: 2'));
      client.handlePacket(
        SSH_Message_Channel_Confirmation(
          recipientChannel: 2,
          senderChannel: 102,
          initialWindowSize: 1024,
          maximumPacketSize: 1024,
          data: Uint8List(0),
        ).encode(),
      );
      await settle();
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 2).encode(),
      );
      client.handlePacket(
        SSH_Message_Channel_Success(recipientChannel: 2).encode(),
      );
      final session2 = await shell2Future;
      expect(session2.channel.channelId, 2);
      expect(client.isClosed, isFalse);
    });
  });
}

class _RecordingSocket implements SSHSocket {
  final _in = StreamController<Uint8List>();
  final _done = Completer<void>();
  int flushCount = 0;
  int writeCount = 0;
  Future<void>? pendingFlush;
  Object? flushError;

  void pushInbound(Uint8List data) {
    if (!_in.isClosed) _in.add(data);
  }

  @override
  Stream<Uint8List> get stream => _in.stream;

  @override
  late final StreamSink<List<int>> sink = _CountingSink(() => writeCount++);

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
    if (!_in.isClosed) await _in.close();
  }

  @override
  void destroy() {
    if (!_done.isCompleted) _done.complete();
    if (!_in.isClosed) unawaited(_in.close());
  }

  @override
  Future<void> flush() async {
    flushCount++;
    if (flushError case final error?) {
      throw error;
    }
    final pending = pendingFlush;
    if (pending != null) {
      await pending;
    }
  }
}

class _CountingSink implements StreamSink<List<int>> {
  _CountingSink(this.onAdd);

  final void Function() onAdd;

  @override
  void add(List<int> data) {
    onAdd();
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final _ in stream) {
      onAdd();
    }
  }

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
