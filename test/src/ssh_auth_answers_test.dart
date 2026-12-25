import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_client.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pinenacl/ed25519.dart' show SigningKey;
import 'package:test/test.dart';

import 'helpers/test_kex_server.dart';

/// A sign-in up to where the server has said what it takes, with what the
/// client sends from then on: the method names, `password` with its password.
void main() {
  const both = ['password', 'keyboard-interactive'];

  late SSHClient client;
  late List<String> sent;

  Future<void> settle() => Future<void>.delayed(Duration.zero);

  Future<void> signIn({
    SSHPasswordRequestHandler? onPassword,
    SSHUserInfoRequestHandler? onUserInfo,
    SSHUserauthBannerHandler? onBanner,
    SSHAgentClient? identityAgent,
    Duration? authTimeout,
    bool sendServiceAccept = true,
  }) async {
    sent = [];
    client = SSHClient(
      TestKexServer.nullSocket(),
      username: 'demo',
      onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
      onPasswordRequest: onPassword == null
          ? null
          : () async {
              final password = await onPassword();
              sent.add('asked, given $password');
              return password;
            },
      onUserInfoRequest: onUserInfo,
      onUserauthBanner: onBanner,
      identityAgent: identityAgent,
      authTimeout: authTimeout,
      printTrace: (line) {
        final method = RegExp(r'-> .*Userauth_Request\(.*methodName: ([\w-]+)')
            .firstMatch(line ?? '');
        if (method != null) sent.add(method.group(1)!);
      },
    )..transport.receivedVersion(TestKexServer.version);
    addTearDown(client.close);
    await TestKexServer().exchange(
      client.transport,
      signer: SigningKey.generate(),
    );
    if (sendServiceAccept) {
      client.handlePacket(SSH_Message_Service_Accept('ssh-userauth').encode());
      await settle();
    }
  }

  Future<void> refuse({
    List<String> left = both,
    bool partialSuccess = false,
  }) async {
    client.handlePacket(SSH_Message_Userauth_Failure(
      methodsLeft: left,
      partialSuccess: partialSuccess,
    ).encode());
    await settle();
  }

  test('a stored password is sent once, and the next method has its turn',
      () async {
    await signIn(onPassword: () => 'stored', onUserInfo: (_) => ['1']);
    await refuse(); // none
    expect(sent, ['none', 'asked, given stored', 'password']);
    await refuse();
    expect(sent.skip(3), ['asked, given stored', 'keyboard-interactive']);
    await refuse();
    expect(sent.skip(5), ['keyboard-interactive']);
  });

  test('a stored password that is refused fails the sign-in', () async {
    await signIn(onPassword: () => 'stored');
    final failed = expectLater(
      client.authenticated,
      throwsA(isA<SSHAuthFailError>()),
    );
    await refuse();
    await refuse();
    await failed;
    expect(sent.where((s) => s == 'password'), hasLength(1));
  });

  test('another password is sent', () async {
    final typed = ['typo', 'right'].iterator;
    await signIn(onPassword: () => typed.moveNext() ? typed.current : null);
    await refuse();
    await refuse();
    expect(sent.where((s) => s == 'password'), hasLength(2));
    client.handlePacket(SSH_Message_Userauth_Success().encode());
    await client.authenticated;
  });

  test('a password accepted for one step may be asked for in the next',
      () async {
    await signIn(onPassword: () => 'stored', onUserInfo: (_) => ['1']);
    await refuse();
    await refuse(left: ['password'], partialSuccess: true);
    expect(sent.where((s) => s == 'password'), hasLength(2));
  });

  test('authTimeout does not count the time an answer takes', () async {
    final answer = Completer<List<String>?>();
    await signIn(
      onUserInfo: (_) => answer.future,
      authTimeout: const Duration(milliseconds: 40),
    );
    await refuse(left: ['keyboard-interactive']);
    client.handlePacket(SSH_Message_Userauth_InfoRequest(
      name: '',
      instruction: '',
      lang: '',
      prompts: [SSHUserInfoPrompt('Code: ', true)],
    ).encode());

    var failed = false;
    final result = client.authenticated.then<Object?>(
      (_) => null,
      onError: (Object e) {
        failed = true;
        return e;
      },
    );
    await Future<void>.delayed(const Duration(milliseconds: 120));
    expect(failed, isFalse);
    answer.complete(['123456']);

    // The server's own time counts again.
    expect(await result, isA<SSHAuthAbortError>());
  });

  test('authTimeout does not count time waiting for identityAgent.identities()',
      () async {
    final identities = Completer<List<SSHAgentIdentity>>();
    final agent = _DelayedAgentClient(identities.future);
    addTearDown(agent.close);

    await signIn(
      identityAgent: agent,
      authTimeout: const Duration(milliseconds: 40),
      sendServiceAccept: false,
    );
    client.handlePacket(SSH_Message_Service_Accept('ssh-userauth').encode());
    await settle();

    var failed = false;
    final result = client.authenticated.then<Object?>(
      (_) => null,
      onError: (Object e) {
        failed = true;
        return e;
      },
    );
    await Future<void>.delayed(const Duration(milliseconds: 120));
    expect(failed, isFalse);
    identities.complete(const []);

    // Once the agent responds, the server's timeout resumes.
    expect(await result, isA<SSHAuthAbortError>());
  });

  test(
      'transport closed while onPasswordRequest is pending does not throw '
      'StateError', () async {
    for (final reply in <String?>['secret', null]) {
      final uncaught = <Object>[];
      await runZonedGuarded(() async {
        final password = Completer<String?>();
        await signIn(onPassword: () => password.future);
        final aborted = expectLater(
          client.authenticated,
          throwsA(isA<SSHAuthAbortError>()),
        );
        await refuse(left: ['password']);
        client.close();
        await aborted;

        password.complete(reply);
        await settle();
      }, (error, _) => uncaught.add(error));

      expect(uncaught, isEmpty);
    }
  });

  test(
      'transport closed while onUserInfoRequest is pending does not throw '
      'StateError', () async {
    for (final reply in <List<String>?>[
      ['123456'],
      null,
    ]) {
      final uncaught = <Object>[];
      await runZonedGuarded(() async {
        final answer = Completer<List<String>?>();
        await signIn(onUserInfo: (_) => answer.future);
        final aborted = expectLater(
          client.authenticated,
          throwsA(isA<SSHAuthAbortError>()),
        );
        await refuse(left: ['keyboard-interactive']);
        client.handlePacket(SSH_Message_Userauth_InfoRequest(
          name: '',
          instruction: '',
          lang: '',
          prompts: [SSHUserInfoPrompt('Code: ', true)],
        ).encode());
        await settle();

        client.close();
        await aborted;

        answer.complete(reply);
        await settle();
      }, (error, _) => uncaught.add(error));

      expect(uncaught, isEmpty);
    }
  });

  test('auth failure after refused password cancels authTimeout timer cleanly',
      () async {
    final timers = <Timer>[];
    await runZoned(
      () async {
        await signIn(
          onPassword: () => 'stored',
          authTimeout: const Duration(seconds: 30),
        );
        final failed = expectLater(
          client.authenticated,
          throwsA(isA<SSHAuthFailError>()),
        );
        await refuse();
        await refuse();
        await failed;

        expect(timers, isNotEmpty);
        expect(timers.every((t) => !t.isActive), isTrue);
      },
      zoneSpecification: ZoneSpecification(
        createTimer: (self, parent, zone, duration, f) {
          final timer = parent.createTimer(zone, duration, f);
          if (duration == const Duration(seconds: 30)) {
            timers.add(timer);
          }
          return timer;
        },
      ),
    );
  });

  test('text in another encoding is no error', () async {
    final banners = <String>[];
    final prompts = <String>[];
    await signIn(
      onUserInfo: (request) {
        prompts.add(request.prompts.single.promptText);
        return ['1'];
      },
      onBanner: banners.add,
    );
    // GBK, as sshd sends the bytes of /etc/issue.net.
    final hello = [0xc4, 0xe3, 0xba, 0xc3];
    client.handlePacket((SSHMessageWriter()
          ..writeUint8(SSH_Message_Userauth_Banner.messageId)
          ..writeString(Uint8List.fromList([...ascii.encode('hi '), ...hello]))
          ..writeUtf8(''))
        .takeBytes());
    expect(banners.single, startsWith('hi '));

    await refuse(left: ['keyboard-interactive']);
    client.handlePacket((SSHMessageWriter()
          ..writeUint8(SSH_Message_Userauth_InfoRequest.messageId)
          ..writeUtf8('')
          ..writeUtf8('')
          ..writeUtf8('')
          ..writeUint32(1)
          ..writeString(Uint8List.fromList([...hello, ...ascii.encode(': ')]))
          ..writeBool(false))
        .takeBytes());
    await settle();
    expect(prompts.single, endsWith(': '));
    expect(client.isClosed, isFalse);
  });

  test('a refused channel gives its number back', () async {
    await signIn();
    client.handlePacket(SSH_Message_Userauth_Success().encode());
    for (var i = 0; i <= 0xFFFF; i++) {
      final opened = client.forwardLocal('localhost', 1).then<Object?>(
            (_) => null,
            onError: (Object e) => e,
          );
      await null;
      client.handlePacket(SSH_Message_Channel_Open_Failure(
        recipientChannel: i,
        reasonCode: 2,
        description: 'Connection refused',
      ).encode());
      expect(await opened, isA<SSHChannelOpenError>());
    }
    final opened = client.forwardLocal('localhost', 1);
    await null;
    client.handlePacket(SSH_Message_Channel_Confirmation(
      recipientChannel: 0x10000,
      senderChannel: 1,
      initialWindowSize: 1024,
      maximumPacketSize: 1024,
      data: Uint8List(0),
    ).encode());
    await opened;
  });
}

class _DelayedAgentClient extends SSHAgentClient {
  _DelayedAgentClient(this._identitiesFuture)
      : super(TestKexServer.nullSocket());

  final Future<List<SSHAgentIdentity>> _identitiesFuture;

  @override
  Future<bool> bind(
    SSHSessionBinding binding, {
    bool forwarding = true,
  }) async =>
      false;

  @override
  Future<List<SSHAgentIdentity>> identities() => _identitiesFuture;
}
