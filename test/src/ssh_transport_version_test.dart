import 'dart:async';
import 'dart:convert';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pinenacl/ed25519.dart';
import 'package:pointycastle/digests/sha256.dart';
import 'package:test/test.dart';

import 'helpers/test_kex_server.dart';

void main() {
  group('SSH transport version exchange', () {
    test('accepts SSH-1.99 server banner', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
      );

      socket.addIncoming('SSH-1.99-OpenSSH_3.6.1p2\r\n');
      await _pumpUntil(() => client.remoteVersion != null);

      expect(client.remoteVersion, 'SSH-1.99-OpenSSH_3.6.1p2');

      client.close();
    });

    test('rejects non SSH-2 compatible server banners', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
      );

      socket.addIncoming('SSH-1.5-OpenSSH_1.2\r\n');

      await expectLater(
        client.authenticated,
        throwsA(
          predicate((error) {
            return error is SSHAuthAbortError &&
                error.reason is SSHHandshakeError;
          }),
        ),
      );

      client.close();
    });

    test('takes the version after other lines, whole or in parts', () async {
      for (final chunks in [
        ['Authorized use only.\r\n\r\nSSH-2.0-Gateway\r\n'],
        ['Authorized use', ' only.\n', 'SSH-2.0-Gate', 'way\n'],
      ]) {
        final socket = _FakeSSHSocket();
        final client = SSHClient(socket, username: 'demo');
        for (final chunk in chunks) {
          socket.addIncoming(chunk);
          await Future<void>.delayed(Duration.zero);
        }
        await _pumpUntil(() => client.remoteVersion != null);
        expect(client.remoteVersion, 'SSH-2.0-Gateway');
        client.close();
      }
    });

    Matcher handshakeError(String message) => throwsA(
          predicate((error) {
            if (error is! SSHAuthAbortError) return false;
            final reason = error.reason;
            return reason is SSHHandshakeError &&
                reason.message.contains(message);
          }),
        );

    test('says what a server said that closed instead', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(socket, username: 'demo');
      final refused = expectLater(
        client.authenticated,
        handshakeError('Exceeded MaxStartups'),
      );
      socket.addIncoming('Exceeded MaxStartups\r\n');
      await Future<void>.delayed(Duration.zero);
      socket.endIncoming();
      await refused;
    });

    test('says what a server said without a trailing newline before closing',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(socket, username: 'demo');
      final refused = expectLater(
        client.authenticated,
        throwsA(
          predicate((error) {
            if (error is! SSHAuthAbortError) return false;
            final reason = error.reason;
            return reason is SSHHandshakeError &&
                reason.message.contains('Exceeded MaxStartups') &&
                !reason.message.contains('\x1b');
          }),
        ),
      );
      socket.addIncoming('\x1b[31mExceeded MaxStartups');
      await Future<void>.delayed(Duration.zero);
      socket.endIncoming();
      await refused;
    });

    test('gives up on a server that never comes to its version', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(socket, username: 'demo');
      final refused = expectLater(
        client.authenticated,
        handshakeError('too long'),
      );
      for (var i = 0; i < 200; i++) {
        socket.addIncoming('${'x' * 98}\r\n');
      }
      await refused;
    });

    test('does not busy loop on partial packet after handshake', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
      );

      // Complete the version exchange.
      socket.addIncoming('SSH-2.0-OpenSSH_3.6.1p2\r\n');
      await _pumpUntil(() => client.remoteVersion != null);

      // Send the first 4 bytes of a packet indicating a length of 100.
      socket.addRawIncoming(Uint8List.fromList([0, 0, 0, 100]));

      // Wait a moment. If there is a microtask busy loop, the delayed future
      // will never run and the test will timeout.
      await Future<void>.delayed(const Duration(milliseconds: 50));

      client.close();
    });

    test('reschedules processing when more data remains in the buffer',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
      );

      // Send the version banner followed by an invalid packet length in the
      // same chunk. Processing must continue into the queued remainder and
      // surface the packet error instead of stopping after the banner.
      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_3.6.1p2\r\n'),
          0,
          0,
          0,
          0,
        ]),
      );

      await expectLater(
        client.authenticated,
        throwsA(
          predicate((error) {
            return error is SSHAuthAbortError && error.reason is SSHPacketError;
          }),
        ),
      );

      expect(client.remoteVersion, 'SSH-2.0-OpenSSH_3.6.1p2');

      client.close();
    });

    test('waits for server version banner before sending KEXINIT', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
      );

      // Before the server speaks, only the client version banner is sent.
      expect(socket.sentChunks, hasLength(1));
      expect(
        latin1.decode(socket.sentChunks.single),
        startsWith('SSH-2.0-'),
      );
      expect(latin1.decode(socket.sentChunks.single), endsWith('\r\n'));

      socket.addIncoming('SSH-2.0-OpenSSH_9.9p1\r\n');
      await _pumpUntil(() => socket.sentChunks.length >= 2);

      // Second write must be an unencrypted SSH_MSG_KEXINIT (id 20).
      final payload = _decodePlainPacket(socket.sentChunks[1]);
      expect(payload[0], SSH_Message_KexInit.messageId);

      client.close();
    });

    test(
        'sends KEXINIT once after pre-version lines even when server KEXINIT arrives in same chunk',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      socket.addIncoming('Authorized use only.\r\n');
      await Future<void>.delayed(const Duration(milliseconds: 10));
      // Still only the version banner before SSH-2.0- arrives.
      expect(socket.sentChunks, hasLength(1));

      final serverKexInit = SSH_Message_KexInit(
        kexAlgorithms: const ['curve25519-sha256'],
        serverHostKeyAlgorithms: const ['ssh-ed25519'],
        encryptionClientToServer: const ['aes256-ctr'],
        encryptionServerToClient: const ['aes256-ctr'],
        macClientToServer: const ['hmac-sha2-256'],
        macServerToClient: const ['hmac-sha2-256'],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(serverKexInit),
        ]),
      );

      // banner + 1 KEXINIT + 1 KEX_ECDH_INIT = 3 chunks (no duplicate KEXINIT).
      await _pumpUntil(() => socket.sentChunks.length >= 3);
      expect(socket.sentChunks, hasLength(3));
      expect(
        _decodePlainPacket(socket.sentChunks[1])[0],
        SSH_Message_KexInit.messageId,
      );
      expect(_decodePlainPacket(socket.sentChunks[2])[0], 30);

      client.close();
    });
  });

  group('SSH handshake disconnect and close diagnostics', () {
    test('surfaces SSH_MSG_DISCONNECT reason during handshake', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      final disconnect = SSH_Message_Disconnect(
        reasonCode: SSHDisconnectReason.keyExchangeFailed.code,
        description: 'No matching key exchange method\r\n\x1b[31mfound',
      ).encode();

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(disconnect),
        ]),
      );

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            allOf(
              contains('Key exchange failed'),
              contains('code 3'),
              contains('No matching key exchange method [31mfound'),
              isNot(contains('\x1b')),
              isNot(contains('\n')),
            ),
          ),
        ),
      );

      client.close();
    });

    test('tolerates truncated language tag and malformed UTF-8 in DISCONNECT',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      final writer = SSHMessageWriter()
        ..writeUint8(SSH_Message_Disconnect.messageId)
        ..writeUint32(SSHDisconnectReason.tooManyConnections.code)
        ..writeString(Uint8List.fromList([0x62, 0x75, 0x73, 0x79, 0xff]));

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(writer.takeBytes()),
        ]),
      );

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            allOf(
              contains('Too many connections'),
              contains('code 12'),
              contains('busy'),
            ),
          ),
        ),
      );

      client.close();
    });

    test('rejects malformed SSH_MSG_DISCONNECT with SSHPacketError', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(Uint8List.fromList([1, 0])),
        ]),
      );

      await expectLater(
        client.hostVerified,
        throwsA(isA<SSHPacketError>()),
      );

      client.close();
    });

    test('reports close before version exchange', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      await socket.close();

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            'Connection closed before version exchange',
          ),
        ),
      );

      client.close();
    });

    test('includes remote version when peer closes before KEXINIT', () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      socket.addIncoming('SSH-2.0-OpenSSH_8.7p1\r\n');
      await _pumpUntil(() => client.remoteVersion != null);
      await socket.close();

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            'Connection closed before key exchange (remote: SSH-2.0-OpenSSH_8.7p1)',
          ),
        ),
      );

      client.close();
    });

    test('includes negotiated KEX when peer closes during key exchange',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      final kexInit = SSH_Message_KexInit(
        kexAlgorithms: const ['curve25519-sha256'],
        serverHostKeyAlgorithms: const ['ssh-ed25519'],
        encryptionClientToServer: const ['aes256-ctr'],
        encryptionServerToClient: const ['aes256-ctr'],
        macClientToServer: const ['hmac-sha2-256'],
        macServerToClient: const ['hmac-sha2-256'],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(kexInit),
        ]),
      );

      await _pumpUntil(() => socket.sentChunks.length >= 3);
      await socket.close();

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            'Connection closed during key exchange (remote: SSH-2.0-OpenSSH_8.7p1, kex: curve25519-sha256)',
          ),
        ),
      );

      client.close();
    });

    test('surfaces SSHDisconnectError when peer disconnects after handshake',
        () async {
      final server = TestKexServer();
      final transport = TestKexServer.client(
        onVerifyHostKey: (_, __) => true,
      );
      addTearDown(transport.close);

      await server.exchange(transport, signer: SigningKey.generate());

      final done = expectLater(
        transport.done,
        throwsA(
          isA<SSHDisconnectError>()
              .having(
                (e) => e.reasonCode,
                'reasonCode',
                SSHDisconnectReason.tooManyConnections.code,
              )
              .having(
                (e) => e.description,
                'description',
                'Session limit reached',
              ),
        ),
      );

      await transport.handleMessage(
        SSH_Message_Disconnect(
          reasonCode: SSHDisconnectReason.tooManyConnections.code,
          description: 'Session limit reached',
        ).encode(),
      );

      await done;
    });

    test('stops processing trailing packets in the same chunk after DISCONNECT',
        () async {
      final socket = _FakeSSHSocket();
      final received = <Uint8List>[];
      final transport = SSHTransport(
        socket,
        onPacket: received.add,
      );
      addTearDown(transport.close);

      final disconnect = SSH_Message_Disconnect(
        reasonCode: SSHDisconnectReason.protocolError.code,
        description: 'Protocol error',
      ).encode();
      final trailing = Uint8List.fromList([2, 0, 0, 0, 1, 42]);

      final done = expectLater(
        transport.done,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            'Disconnected by peer (code 2): Protocol error',
          ),
        ),
      );

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(disconnect),
          ..._encodePlainPacket(trailing),
        ]),
      );

      await done;
      expect(received, isEmpty);
    });

    test('drains buffered DISCONNECT before closing when EOF arrives during async KEX',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      final kexInit = SSH_Message_KexInit(
        kexAlgorithms: const ['curve25519-sha256'],
        serverHostKeyAlgorithms: const ['ssh-ed25519'],
        encryptionClientToServer: const ['aes256-ctr'],
        encryptionServerToClient: const ['aes256-ctr'],
        macClientToServer: const ['hmac-sha2-256'],
        macServerToClient: const ['hmac-sha2-256'],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();
      final disconnect = SSH_Message_Disconnect(
        reasonCode: SSHDisconnectReason.keyExchangeFailed.code,
        description: 'KEX aborted by peer',
      ).encode();

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(kexInit),
          ..._encodePlainPacket(disconnect),
        ]),
      );
      // Close immediately while async KEX key generation is still running.
      socket.endIncoming();

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('KEX aborted by peer'),
          ),
        ),
      );

      client.close();
    });

    test('sanitizes BiDi controls, exact maxLength, and UTF-16 surrogate pairs in DISCONNECT',
        () async {
      // Exact 256 ASCII characters must not be truncated with "...".
      final exactSocket = _FakeSSHSocket();
      final exactClient = SSHClient(
        exactSocket,
        username: 'demo',
        deferAuthentication: true,
      );
      final exact256 = 'a' * 256;
      exactSocket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(
            SSH_Message_Disconnect(
              reasonCode: 99,
              description: '\u202e$exact256',
            ).encode(),
          ),
        ]),
      );
      await expectLater(
        exactClient.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            'Disconnected by peer (code 99): $exact256',
          ),
        ),
      );
      exactClient.close();

      // 255 ASCII + 4-byte emoji (2 UTF-16 code units) must truncate cleanly
      // without splitting the surrogate pair.
      final emojiSocket = _FakeSSHSocket();
      final emojiClient = SSHClient(
        emojiSocket,
        username: 'demo',
        deferAuthentication: true,
      );
      emojiSocket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(
            SSH_Message_Disconnect(
              reasonCode: 99,
              description: '${'b' * 255}\u{1F600}tail',
            ).encode(),
          ),
        ]),
      );
      await expectLater(
        emojiClient.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            predicate<String>((msg) {
              // Encoding as strict UTF-8 fails if any lone surrogate exists.
              utf8.encode(msg);
              return msg == 'Disconnected by peer (code 99): ${'b' * 255}...';
            }),
          ),
        ),
      );
      emojiClient.close();
    });

    test('formats minimal 5-byte DISCONNECT without description and unknown code',
        () async {
      final socket = _FakeSSHSocket();
      final client = SSHClient(
        socket,
        username: 'demo',
        deferAuthentication: true,
      );

      final writer = SSHMessageWriter()
        ..writeUint8(SSH_Message_Disconnect.messageId)
        ..writeUint32(SSHDisconnectReason.hostNotAllowedToConnect.code);

      socket.addRawIncoming(
        Uint8List.fromList([
          ...latin1.encode('SSH-2.0-OpenSSH_8.7p1\r\n'),
          ..._encodePlainPacket(writer.takeBytes()),
        ]),
      );

      await expectLater(
        client.hostVerified,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            'Disconnected by peer (Host not allowed to connect, code 1)',
          ),
        ),
      );

      client.close();
    });

    test(
        'does not prompt for host key when EOF arrives during async KEX reply',
        () async {
      final server = TestKexServer();
      final signer = SigningKey.generate();
      final hostBlob = ed25519PublicKey(signer);

      Future<void> runCase({
        required Uint8List trailingPacket,
        required String expectedError,
      }) async {
        final socket = _FakeSSHSocket();
        var hostKeyPrompted = false;
        final client = SSHClient(
          socket,
          username: 'demo',
          deferAuthentication: true,
          onVerifyHostKey: (_, __) {
            hostKeyPrompted = true;
            return Completer<bool>().future;
          },
        );

        socket.addRawIncoming(
          Uint8List.fromList([
            ...latin1.encode('${TestKexServer.version}\r\n'),
            ..._encodePlainPacket(server.kexInit),
          ]),
        );

        await _pumpUntil(() => socket.sentChunks.length >= 3);
        final clientVersion =
            latin1.decode(socket.sentChunks[0]).trimRight();
        final clientKexInit = _decodePlainPacket(socket.sentChunks[1]);
        final kexInitMsg = SSH_Message_KexECDH_Init.decode(
          _decodePlainPacket(socket.sentChunks[2]),
        );

        final serverKex = SSHKexX25519();
        final hash = SSHKexUtils.computeExchangeHash(
          digest: SHA256Digest(),
          clientVersion: clientVersion,
          serverVersion: TestKexServer.version,
          clientKexInit: clientKexInit,
          serverKexInit: server.kexInit,
          hostKey: hostBlob,
          clientPublicKey: kexInitMsg.ecdhPublicKey,
          serverPublicKey: serverKex.publicKey,
          sharedSecret: serverKex.computeSecret(kexInitMsg.ecdhPublicKey),
        );
        final kexReply = SSH_Message_KexECDH_Reply(
          hostPublicKey: hostBlob,
          ecdhPublicKey: serverKex.publicKey,
          signature: SSHEd25519Signature(
            signer.sign(hash).signature.asTypedList,
          ).encode(),
        ).encode();

        socket.addRawIncoming(
          Uint8List.fromList([
            ..._encodePlainPacket(kexReply),
            ..._encodePlainPacket(trailingPacket),
          ]),
        );
        socket.endIncoming();

        await expectLater(
          client.hostVerified,
          throwsA(
            isA<SSHHandshakeError>().having(
              (e) => e.message,
              'message',
              expectedError,
            ),
          ),
        );
        expect(hostKeyPrompted, isFalse);

        client.close();
      }

      // Case 1: peer pipelined NEWKEYS + EOF — must not process NEWKEYS
      // unverified or prompt for host key.
      await runCase(
        trailingPacket: SSH_Message_NewKeys().encode(),
        expectedError:
            'Connection closed during key exchange (remote: ${TestKexServer.version}, kex: curve25519-sha256)',
      );

      // Case 2: peer sent plaintext DISCONNECT + EOF right after KEX_REPLY —
      // must drain DISCONNECT and never prompt for host key.
      await runCase(
        trailingPacket: SSH_Message_Disconnect(
          reasonCode: SSHDisconnectReason.hostKeyNotVerifiable.code,
          description: 'Abort before NEWKEYS',
        ).encode(),
        expectedError:
            'Disconnected by peer (Host key not verifiable, code 9): Abort before NEWKEYS',
      );
    });

    test(
        'reports handshake closure on trusted-host fast paths when EOF arrives during async KEX reply',
        () async {
      final ca = SigningKey.generate();
      final host = SigningKey.generate();
      final certBlob = ed25519HostCertificate(
        host: host,
        ca: ca,
        principals: const ['example.com'],
      );
      final caKey = ed25519PublicKey(ca);

      for (final useCert in [false, true]) {
        final server = TestKexServer(
          hostKeyAlgorithms: useCert
              ? const ['ssh-ed25519-cert-v01@openssh.com']
              : const ['ssh-ed25519'],
        );
        final hostBlob = useCert ? certBlob : ed25519PublicKey(host);
        final socket = _FakeSSHSocket();
        final client = SSHClient(
          socket,
          username: 'demo',
          deferAuthentication: true,
          disableHostkeyVerification: !useCert,
          hostCertificateTrust: useCert
              ? SSHHostCertificateTrust(
                  authorities: [caKey],
                  principals: const ['example.com'],
                )
              : null,
        );

        socket.addRawIncoming(
          Uint8List.fromList([
            ...latin1.encode('${TestKexServer.version}\r\n'),
            ..._encodePlainPacket(server.kexInit),
          ]),
        );

        await _pumpUntil(() => socket.sentChunks.length >= 3);
        final sentBeforeReply = socket.sentChunks.length;
        final clientVersion =
            latin1.decode(socket.sentChunks[0]).trimRight();
        final clientKexInit = _decodePlainPacket(socket.sentChunks[1]);
        final kexInitMsg = SSH_Message_KexECDH_Init.decode(
          _decodePlainPacket(socket.sentChunks[2]),
        );

        final serverKex = SSHKexX25519();
        final hash = SSHKexUtils.computeExchangeHash(
          digest: SHA256Digest(),
          clientVersion: clientVersion,
          serverVersion: TestKexServer.version,
          clientKexInit: clientKexInit,
          serverKexInit: server.kexInit,
          hostKey: hostBlob,
          clientPublicKey: kexInitMsg.ecdhPublicKey,
          serverPublicKey: serverKex.publicKey,
          sharedSecret: serverKex.computeSecret(kexInitMsg.ecdhPublicKey),
        );
        final kexReply = SSH_Message_KexECDH_Reply(
          hostPublicKey: hostBlob,
          ecdhPublicKey: serverKex.publicKey,
          signature: SSHEd25519Signature(
            host.sign(hash).signature.asTypedList,
          ).encode(),
        ).encode();

        socket.addRawIncoming(_encodePlainPacket(kexReply));
        socket.endIncoming();

        await expectLater(
          client.hostVerified,
          throwsA(
            isA<SSHHandshakeError>().having(
              (e) => e.message,
              'message',
              'Connection closed during key exchange (remote: ${TestKexServer.version}, kex: curve25519-sha256)',
            ),
          ),
        );
        // Must not have sent NEWKEYS after EOF.
        expect(socket.sentChunks.length, sentBeforeReply);

        client.close();
      }
    });
  });
}

Uint8List _encodePlainPacket(Uint8List payload) {
  final paddingLength = SSHPacket.paddingLength(
    payload.length,
    align: SSHPacket.minAlign,
  );
  final packetLength = payload.length + paddingLength + 1;
  final out = Uint8List(4 + packetLength);
  ByteData.sublistView(out)
    ..setUint32(0, packetLength)
    ..setUint8(4, paddingLength);
  out.setRange(5, 5 + payload.length, payload);
  return out;
}

Uint8List _decodePlainPacket(Uint8List packet) {
  final packetLength = SSHPacket.readPacketLength(packet);
  final paddingLength = SSHPacket.readPaddingLength(packet);
  final payloadLength = packetLength - paddingLength - 1;
  return Uint8List.sublistView(packet, 5, 5 + payloadLength);
}

Future<void> _pumpUntil(bool Function() condition) async {
  for (var i = 0; i < 50; i++) {
    if (condition()) {
      return;
    }
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
  fail('Timed out waiting for condition');
}

class _FakeSSHSocket implements SSHSocket {
  final _inputController = StreamController<Uint8List>();
  final _doneCompleter = Completer<void>();
  final _sink = _RecordingSink();

  List<Uint8List> get sentChunks => _sink.chunks;

  @override
  Stream<Uint8List> get stream => _inputController.stream;

  @override
  StreamSink<List<int>> get sink => _sink;

  @override
  Future<void> get done => _doneCompleter.future;

  void addIncoming(String data) {
    _inputController.add(Uint8List.fromList(latin1.encode(data)));
  }

  /// The server closes its side.
  void endIncoming() => unawaited(_inputController.close());

  void addRawIncoming(Uint8List data) {
    _inputController.add(data);
  }

  @override
  Future<void> close() async {
    if (!_doneCompleter.isCompleted) {
      _doneCompleter.complete();
    }
    await _inputController.close();
  }

  @override
  void destroy() {
    if (!_doneCompleter.isCompleted) {
      _doneCompleter.complete();
    }
    unawaited(_inputController.close());
  }

  @override
  Future<void> flush() async {}
}

class _RecordingSink implements StreamSink<List<int>> {
  final chunks = <Uint8List>[];

  @override
  void add(List<int> data) {
    chunks.add(Uint8List.fromList(data));
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final data in stream) {
      add(data);
    }
  }

  @override
  Future<void> close() async {}

  @override
  Future<void> get done async {}
}
