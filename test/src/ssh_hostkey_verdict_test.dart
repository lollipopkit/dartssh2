import 'dart:async';
import 'dart:convert';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_client.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pinenacl/ed25519.dart';
import 'package:test/test.dart';

import 'helpers/test_kex_server.dart';

/// A host key check that tells a declined key from one that differs from the
/// recorded key, and a client that stops at a verified host key until told to
/// authenticate: what a caller dialling several addresses of one server needs
/// to move on from a mismatch without having sent a credential.
void main() {
  final server = TestKexServer();
  final host = SigningKey.generate();

  /// What [transport] closed with once [server] has run an exchange on it.
  Future<Object?> closedWith(SSHTransport transport) async {
    final done = transport.done.then<Object?>((_) => null, onError: (e) => e);
    await server.exchange(transport, signer: host);
    return done;
  }

  group('SSHTransport host key verdict', () {
    test('accepted, the exchange completes', () async {
      final transport = TestKexServer.client(
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
      );
      addTearDown(transport.close);
      await server.exchange(transport, signer: host);
      expect(transport.isClosed, isFalse);
    });

    test('a mismatch closes with SSHHostkeyMismatch naming the key', () async {
      final transport = TestKexServer.client(
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.mismatch,
      );
      final error = await closedWith(transport);
      expect(error, isA<SSHHostkeyMismatch>());
      final mismatch = error as SSHHostkeyMismatch;
      expect(mismatch.type, SSHHostkeyType.ed25519);
      expect(utf8.decode(mismatch.fingerprint), startsWith('SHA256:'));
      expect(error, isA<SSHHostkeyError>(), reason: 'existing catches hold');
    });

    test('a reject closes with SSHHostkeyRejected', () async {
      final transport = TestKexServer.client(
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.reject,
      );
      expect(await closedWith(transport), isA<SSHHostkeyRejected>());
    });

    test('onVerifyHostKey answering false is a reject', () async {
      final transport = TestKexServer.client(onVerifyHostKey: (_, __) => false);
      expect(await closedWith(transport), isA<SSHHostkeyRejected>());
    });

    test('with no handler, the key is rejected', () async {
      final transport = TestKexServer.client();
      expect(await closedWith(transport), isA<SSHHostkeyRejected>());
    });

    test('onCheckHostKey takes the place of onVerifyHostKey', () async {
      var verifyCalled = false;
      final transport = TestKexServer.client(
        onVerifyHostKey: (_, __) => verifyCalled = true,
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.mismatch,
      );
      expect(await closedWith(transport), isA<SSHHostkeyMismatch>());
      expect(verifyCalled, isFalse);
    });
  });

  group('SSHClient deferAuthentication', () {
    SSHClient client(SSHHostkeyVerdict verdict, {List<String>? log}) =>
        SSHClient(
          TestKexServer.nullSocket(),
          username: 'demo',
          deferAuthentication: true,
          onCheckHostKey: (_, __) => verdict,
          printDebug: log == null ? null : (m) => log.add(m ?? ''),
        )..transport.receivedVersion(TestKexServer.version);

    /// How many times [log] shows the `ssh-userauth` service asked for.
    int authRequests(List<String> log) =>
        log.where((l) => l == 'SSHClient._requestAuthentication').length;

    test('hostVerified completes after the exchange', () async {
      final c = client(SSHHostkeyVerdict.accept);
      addTearDown(c.close);
      await server.exchange(c.transport, signer: host);
      await expectLater(c.hostVerified, completes);
    });

    test('hostVerified fails with the mismatch, and so does authenticated',
        () async {
      final c = client(SSHHostkeyVerdict.mismatch);
      addTearDown(c.close);
      final verified = expectLater(
        c.hostVerified,
        throwsA(isA<SSHHostkeyMismatch>()),
      );
      final authenticated = expectLater(
        c.authenticated,
        throwsA(isA<SSHAuthAbortError>().having(
          (e) => e.reason,
          'reason',
          isA<SSHHostkeyMismatch>(),
        )),
      );
      await server.exchange(c.transport, signer: host);
      await verified;
      await authenticated;
    });

    test('nothing is asked of the server until authenticate()', () async {
      final log = <String>[];
      final c = client(SSHHostkeyVerdict.accept, log: log);
      addTearDown(c.close);

      await server.exchange(c.transport, signer: host);
      await c.hostVerified;
      expect(authRequests(log), 0);

      c.authenticate();
      c.authenticate();
      expect(authRequests(log), 1);
    });

    test('authenticate() before the exchange starts once it is over', () async {
      final log = <String>[];
      final c = client(SSHHostkeyVerdict.accept, log: log);
      addTearDown(c.close);

      c.authenticate();
      expect(authRequests(log), 0);

      await server.exchange(c.transport, signer: host);
      expect(authRequests(log), 1);
    });

    test('a mismatch never reaches authentication', () async {
      final log = <String>[];
      final c = client(SSHHostkeyVerdict.mismatch, log: log);
      addTearDown(c.close);
      c.authenticate();
      final verified = expectLater(c.hostVerified, throwsA(anything));
      await server.exchange(c.transport, signer: host);
      await verified;
      expect(authRequests(log), 0);
    });

    test('authTimeout runs from authenticate()', () async {
      final c = SSHClient(
        TestKexServer.nullSocket(),
        username: 'demo',
        deferAuthentication: true,
        authTimeout: const Duration(milliseconds: 20),
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
      );
      addTearDown(c.close);
      c.handleTransportReady();
      await Future<void>.delayed(const Duration(milliseconds: 60));
      expect(c.isClosed, isFalse, reason: 'not authenticating yet');

      c.authenticate();
      await expectLater(c.authenticated, throwsA(isA<SSHAuthAbortError>()));
    });

    test('handshakeTimeout does not count the time a host key check takes',
        () async {
      final c = SSHClient(
        TestKexServer.nullSocket(),
        username: 'demo',
        deferAuthentication: true,
        handshakeTimeout: const Duration(milliseconds: 30),
        onCheckHostKey: (_, __) async {
          await Future<void>.delayed(const Duration(milliseconds: 90));
          return SSHHostkeyVerdict.accept;
        },
      )..transport.receivedVersion(TestKexServer.version);
      addTearDown(c.close);
      await server.exchange(c.transport, signer: host);
      await expectLater(c.hostVerified, completes);
    });

    test('an unasked service accept does not start authentication', () async {
      final log = <String>[];
      var passwordAsked = false;
      final c = SSHClient(
        TestKexServer.nullSocket(),
        username: 'demo',
        deferAuthentication: true,
        onCheckHostKey: (_, __) => SSHHostkeyVerdict.accept,
        onPasswordRequest: () {
          passwordAsked = true;
          return 'secret';
        },
        printDebug: (m) => log.add(m ?? ''),
      )..transport.receivedVersion(TestKexServer.version);
      addTearDown(c.close);
      final verified = c.hostVerified;
      final closed = c.done.then<Object?>((_) => null, onError: (e) => e);
      await server.exchange(c.transport, signer: host);
      await verified;

      c.handlePacket(SSH_Message_Service_Accept('ssh-userauth').encode());
      expect(await closed, isA<SSHStateError>());
      expect(authRequests(log), 0);
      expect(passwordAsked, isFalse);
    });

    test('without it, authenticate() is a mistake', () {
      final c = SSHClient(TestKexServer.nullSocket(), username: 'demo');
      addTearDown(c.close);
      expect(c.authenticate, throwsStateError);
    });
  });
}
