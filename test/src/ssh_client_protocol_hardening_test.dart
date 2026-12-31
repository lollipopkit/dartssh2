import 'dart:async';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_client.dart';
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
  }) async {
    final socket = _RecordingSocket();
    final trace = <String>[];
    final client = SSHClient(
      socket,
      username: 'demo',
      keepAliveInterval: null,
      authTimeout: authTimeout,
      onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
      onPasswordRequest: onPassword,
      onChangePasswordRequest: onChangePassword,
      onUserInfoRequest: onUserInfo,
      signers: signers,
      printTrace: (line) {
        if (line != null) trace.add(line);
      },
    )..transport.receivedVersion(TestKexServer.version);
    addTearDown(client.close);

    await TestKexServer().exchange(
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
  });
}

class _RecordingSocket implements SSHSocket {
  final _in = StreamController<Uint8List>();
  final _done = Completer<void>();
  int flushCount = 0;

  @override
  Stream<Uint8List> get stream => _in.stream;

  @override
  StreamSink<List<int>> get sink => _NullSink();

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
  }
}

class _NullSink implements StreamSink<List<int>> {
  @override
  void add(List<int> data) {}

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final _ in stream) {}
  }

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
