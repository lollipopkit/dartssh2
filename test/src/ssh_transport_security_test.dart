import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:dartssh2/src/utils/chacha20_poly1305.dart';
import 'package:dartssh2/src/utils/cipher_ext.dart';
import 'package:test/test.dart';

Uint8List _decodePlainPacket(Uint8List packet) {
  final paddingLength = SSHPacket.readPaddingLength(packet);
  return Uint8List.sublistView(
    packet,
    SSHPacket.headerLength,
    packet.length - paddingLength,
  );
}

SSH_Message_KexInit _kexInit({
  List<String> kexAlgorithms = const ['curve25519-sha256'],
  List<String> hostKeys = const ['ssh-ed25519'],
  List<String> ciphers = const ['aes128-ctr'],
  List<String> macs = const ['hmac-sha2-256'],
}) {
  return SSH_Message_KexInit(
    kexAlgorithms: kexAlgorithms,
    serverHostKeyAlgorithms: hostKeys,
    encryptionClientToServer: ciphers,
    encryptionServerToClient: ciphers,
    macClientToServer: macs,
    macServerToClient: macs,
    compressionClientToServer: const ['none'],
    compressionServerToClient: const ['none'],
    firstKexPacketFollows: false,
  );
}

void main() {
  group('Host key signature algorithm verification (#278)', () {
    final exchangeHash = Uint8List.fromList(List.generate(32, (i) => i));

    bool verify(SSHHostkeyType algorithm, Uint8List key, Uint8List signature) {
      final transport = SSHTransport(_CaptureSocket());
      addTearDown(transport.close);
      return transport.verifyHostkey(
        type: algorithm,
        keyBytes: key,
        signatureBytes: signature,
        exchangeHash: exchangeHash,
      );
    }

    test('RSA rejects signature made with a different hash algorithm', () {
      final pem =
          File('test/fixtures/ssh-rsa/id_rsa.openssh').readAsStringSync();
      final rsa = SSHKeyPair.fromPem(pem).single as OpenSSHRsaKeyPair;
      final key = rsa.toPublicKey().encode();

      final sha1 = signRsaWithType(
        n: rsa.n,
        d: rsa.d,
        p: rsa.p,
        q: rsa.q,
        data: exchangeHash,
        signatureType: SSHRsaSignatureType.sha1,
      ).encode();
      final sha256 = signRsaWithType(
        n: rsa.n,
        d: rsa.d,
        p: rsa.p,
        q: rsa.q,
        data: exchangeHash,
        signatureType: SSHRsaSignatureType.sha256,
      ).encode();
      final sha512 = signRsaWithType(
        n: rsa.n,
        d: rsa.d,
        p: rsa.p,
        q: rsa.q,
        data: exchangeHash,
        signatureType: SSHRsaSignatureType.sha512,
      ).encode();

      expect(verify(SSHHostkeyType.rsaSha1, key, sha1), isTrue);
      expect(verify(SSHHostkeyType.rsaSha256, key, sha256), isTrue);
      expect(verify(SSHHostkeyType.rsaSha512, key, sha512), isTrue);

      // Downgrade / algorithm confusion must fail.
      expect(verify(SSHHostkeyType.rsaSha512, key, sha1), isFalse);
      expect(verify(SSHHostkeyType.rsaSha512, key, sha256), isFalse);
      expect(verify(SSHHostkeyType.rsaSha256, key, sha1), isFalse);
      expect(verify(SSHHostkeyType.rsaSha256, key, sha512), isFalse);
      expect(verify(SSHHostkeyType.rsaSha1, key, sha256), isFalse);
    });

    test('ECDSA rejects mismatched curve identifier or negotiated type', () {
      final p256Pem =
          File('test/fixtures/ecdsa-sha2-nistp256/id_ecdsa').readAsStringSync();
      final p384Pem =
          File('test/fixtures/ecdsa-sha2-nistp384/id_ecdsa').readAsStringSync();
      final p256 = SSHKeyPair.fromPem(p256Pem).single as OpenSSHEcdsaKeyPair;
      final p384 = SSHKeyPair.fromPem(p384Pem).single as OpenSSHEcdsaKeyPair;
      final p256Key = p256.toPublicKey().encode();
      final p384Key = p384.toPublicKey().encode();
      final p256Sig = p256.sign(exchangeHash).encode();
      final p384Sig = p384.sign(exchangeHash).encode();

      expect(verify(SSHHostkeyType.ecdsa256, p256Key, p256Sig), isTrue);
      expect(verify(SSHHostkeyType.ecdsa384, p384Key, p384Sig), isTrue);

      // Valid P-256 key/sig presented when P-384 was negotiated.
      expect(verify(SSHHostkeyType.ecdsa384, p256Key, p256Sig), isFalse);

      // Key claiming ecdsa-sha2-nistp256 while naming curve nistp384.
      final decodedP384 = SSHEcdsaPublicKey.decode(p384Key);
      final lyingKey = (SSHMessageWriter()
            ..writeUtf8('ecdsa-sha2-nistp256')
            ..writeUtf8(decodedP384.curveId)
            ..writeString(decodedP384.q))
          .takeBytes();
      expect(
        () => SSHEcdsaPublicKey.decode(lyingKey),
        throwsFormatException,
      );
      final decodedP384Sig = SSHEcdsaSignature.decode(p384Sig);
      final lyingSig = SSHEcdsaSignature(
        'ecdsa-sha2-nistp256',
        decodedP384Sig.r,
        decodedP384Sig.s,
      ).encode();
      expect(verify(SSHHostkeyType.ecdsa256, lyingKey, lyingSig), isFalse);

      // Truncated key or signature yields false rather than unhandled error.
      expect(
        verify(SSHHostkeyType.ecdsa256, Uint8List.fromList([0, 0, 0, 20]),
            p256Sig),
        isFalse,
      );
      expect(
        verify(SSHHostkeyType.ecdsa256, p256Key,
            Uint8List.fromList([0, 0, 0, 20])),
        isFalse,
      );
    });
  });

  group('KEX message ordering state machine (3725dfe)', () {
    test('rejects KEX_REPLY before KEXINIT', () async {
      final transport = SSHTransport(_CaptureSocket());
      addTearDown(transport.close);

      await expectLater(
        transport.handleMessage(Uint8List.fromList([31])),
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('Unexpected key exchange message 31, expected 20'),
          ),
        ),
      );
    });

    test('rejects NEWKEYS before KEX_REPLY', () async {
      final transport = SSHTransport(_CaptureSocket())
        ..receivedVersion('SSH-2.0-test')
        ..kexInProgress = true
        ..sentKexInit = true;
      addTearDown(transport.close);

      await transport.handleMessage(_kexInit().encode());
      await expectLater(
        transport.handleMessage(SSH_Message_NewKeys().encode()),
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('Unexpected key exchange message 21, expected 31'),
          ),
        ),
      );
    });

    test('rejects duplicate KEXINIT during an ongoing exchange', () async {
      final transport = SSHTransport(_CaptureSocket())
        ..receivedVersion('SSH-2.0-test')
        ..kexInProgress = true
        ..sentKexInit = true;
      addTearDown(transport.close);

      await transport.handleMessage(_kexInit().encode());
      await expectLater(
        transport.handleMessage(_kexInit().encode()),
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('Unexpected key exchange message 20, expected 31'),
          ),
        ),
      );
    });

    test('rejects GEX_REPLY (33) for non-GEX exchange', () async {
      final transport = SSHTransport(_CaptureSocket())
        ..receivedVersion('SSH-2.0-test')
        ..kexInProgress = true
        ..sentKexInit = true;
      addTearDown(transport.close);

      await transport.handleMessage(_kexInit().encode());
      await expectLater(
        transport.handleMessage(Uint8List.fromList([33])),
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('Unexpected key exchange message 33, expected 31'),
          ),
        ),
      );
    });

    test('rejects duplicate KEX_REPLY after one has already been processed',
        () async {
      final transport = SSHTransport(_CaptureSocket())
        ..receivedVersion('SSH-2.0-test')
        ..nextKexMessage = SSH_Message_NewKeys.messageId;
      addTearDown(transport.close);

      await expectLater(
        transport.handleMessage(Uint8List.fromList([31])),
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('Unexpected key exchange message 31, expected 21'),
          ),
        ),
      );
    });

    test('rejects GEX re-entry (31 or 33) when expecting KEXINIT', () async {
      final transport = SSHTransport(_CaptureSocket())
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.dhGexSha256
        ..nextKexMessage = SSH_Message_KexInit.messageId;
      addTearDown(transport.close);

      await expectLater(
        transport.handleMessage(Uint8List.fromList([31])),
        throwsA(isA<SSHHandshakeError>()),
      );
      await expectLater(
        transport.handleMessage(Uint8List.fromList([33])),
        throwsA(isA<SSHHandshakeError>()),
      );
    });
  });

  group('Strict KEX (#207), UNIMPLEMENTED (#216), and in-flight rekey (#297)',
      () {
    test('client advertises strict KEX and ext-info on initial KEXINIT only',
        () async {
      final socket = _CaptureSocket();
      final transport = SSHTransport(socket);
      addTearDown(transport.close);

      // Receive banner so the client sends its first KEXINIT.
      socket.feed(Uint8List.fromList(latin1.encode('SSH-2.0-OpenSSH_9.9\r\n')));
      await Future<void>.delayed(Duration.zero);

      expect(socket.packets.length, greaterThanOrEqualTo(2));
      final first = SSH_Message_KexInit.decode(
        _decodePlainPacket(socket.packets[1]),
      );
      expect(
          first.kexAlgorithms, contains(SSHKexPseudoAlgorithm.strictKexClient));
      expect(
          first.kexAlgorithms, contains(SSHKexPseudoAlgorithm.extInfoClient));

      // Simulate rekey after initial KEX completes.
      transport
        ..isFirstKex = false
        ..kexInProgress = false
        ..sentKexInit = false;
      socket.packets.clear();
      transport.sendKexInit();

      final rekey = SSH_Message_KexInit.decode(
        _decodePlainPacket(socket.packets.single),
      );
      expect(
        rekey.kexAlgorithms,
        isNot(contains(SSHKexPseudoAlgorithm.strictKexClient)),
      );
      expect(
        rekey.kexAlgorithms,
        isNot(contains(SSHKexPseudoAlgorithm.extInfoClient)),
      );
    });

    test('rejects strict KEXINIT when sequence number is not zero', () async {
      final socket = _CaptureSocket();
      final transport = SSHTransport(socket);
      addTearDown(transport.close);

      socket.feed(Uint8List.fromList([
        ...latin1.encode('SSH-2.0-OpenSSH_9.9\r\n'),
        ...SSHPacket.pack(
          SSH_Message_Ignore(Uint8List(0)).encode(),
          align: SSHPacket.minAlign,
        ),
        ...SSHPacket.pack(
          _kexInit(kexAlgorithms: const [
            'curve25519-sha256',
            SSHKexPseudoAlgorithm.strictKexServer,
          ]).encode(),
          align: SSHPacket.minAlign,
        ),
      ]));

      await expectLater(
        transport.done,
        throwsA(
          isA<SSHHandshakeError>().having(
            (e) => e.message,
            'message',
            contains('KEXINIT was not the first packet'),
          ),
        ),
      );
    });

    test('rejects IGNORE/DEBUG/UNIMPLEMENTED during strict initial KEX',
        () async {
      for (final msg in [
        SSH_Message_Ignore(Uint8List.fromList([1, 2])).encode(),
        SSH_Message_Unimplemented(0).encode(),
        SSH_Message_Debug(
          alwaysDisplay: false,
          message: Uint8List.fromList(utf8.encode('hi')),
          language: Uint8List(0),
        ).encode(),
      ]) {
        final transport = SSHTransport(_CaptureSocket())
          ..receivedVersion('SSH-2.0-OpenSSH_9.9')
          ..setStrictKex(true)
          ..isFirstKex = true
          ..kexInProgress = true;
        addTearDown(transport.close);

        await expectLater(
          transport.handleMessage(msg),
          throwsA(
            isA<SSHHandshakeError>().having(
              (e) => e.message,
              'message',
              contains('Strict key exchange violation'),
            ),
          ),
        );
      }
    });

    test('replies with SSH_MSG_UNIMPLEMENTED for unrecognized messages',
        () async {
      final socket = _CaptureSocket();
      final transport = SSHTransport(
        socket,
        onMessage: (_) => false,
      );
      addTearDown(transport.close);

      socket.packets.clear();
      transport
        ..isFirstKex = false
        ..kexInProgress = false
        ..remotePacketSN.value = 37;

      await transport.handleMessage(Uint8List.fromList([255]));

      expect(socket.packets, hasLength(1));
      final reply = SSH_Message_Unimplemented.decode(
        _decodePlainPacket(socket.packets.single),
      );
      expect(reply.sequenceNumber, 37);
    });

    test(
        'allows in-flight messages during client-initiated rekey before peer KEXINIT (#297)',
        () async {
      final socket = _CaptureSocket();
      final received = <Uint8List>[];
      final transport = SSHTransport(
        socket,
        onMessage: (payload) {
          received.add(payload);
          return true;
        },
      );
      addTearDown(transport.close);

      // Post-initial-handshake state, client starts a rekey.
      transport
        ..receivedVersion('SSH-2.0-OpenSSH_9.9')
        ..setStrictKex(true)
        ..isFirstKex = false
        ..kexInProgress = false
        ..sentKexInit = false;
      socket.packets.clear();
      transport.sendKexInit();
      expect(transport.kexInProgress, isTrue);

      // Peer's in-flight application message arrives BEFORE peer's KEXINIT.
      final appPayload = Uint8List.fromList([94, 0, 0, 0, 1]);
      await transport.handleMessage(appPayload);
      expect(received, [appPayload]);
      // Only our KEXINIT was sent; no SSH_MSG_UNIMPLEMENTED.
      expect(socket.packets, hasLength(1));

      // Once peer's KEXINIT arrives, non-KEX messages are rejected with UNIMPLEMENTED.
      await transport.handleMessage(_kexInit().encode());
      socket.packets.clear();
      transport.remotePacketSN.value = 99;
      await transport.handleMessage(Uint8List.fromList([94, 0, 0, 0, 2]));
      expect(received, hasLength(1));
      expect(socket.packets, hasLength(1));
      final unimpl = SSH_Message_Unimplemented.decode(
        _decodePlainPacket(socket.packets.single),
      );
      expect(unimpl.sequenceNumber, 99);
    });

    test(
        'resets sequence numbers after every NEWKEYS under strict KEX (initial and rekey)',
        () async {
      final socket = _CaptureSocket();
      final transport = SSHTransport(socket)
        ..receivedVersion('SSH-2.0-OpenSSH_9.9')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(42)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 3))
        ..sessionId = Uint8List.fromList(List.filled(32, 4))
        ..clientCipherType = SSHCipherType.aes128ctr
        ..clientMacType = SSHMacType.hmacSha256
        ..serverCipherType = SSHCipherType.aes128ctr
        ..serverMacType = SSHMacType.hmacSha256
        ..setStrictKex(true)
        ..localPacketSN.value = 3
        ..remotePacketSN.value = 5
        ..nextKexMessage = SSH_Message_NewKeys.messageId;
      addTearDown(transport.close);

      // Initial outgoing NEWKEYS resets localPacketSN to 0.
      transport.sendNewKeys();
      expect(transport.localPacketSN.value, 0);
      transport.applyLocalKeys();

      // Initial incoming NEWKEYS resets remotePacketSN to 0.
      socket.feed(
        SSHPacket.pack(
          SSH_Message_NewKeys().encode(),
          align: SSHPacket.minAlign,
        ),
      );
      while (transport.isFirstKex && !transport.isClosed) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(transport.isClosed, isFalse);
      expect(transport.remotePacketSN.value, 0);

      // Subsequent rekey NEWKEYS ALSO resets sequence numbers under OpenSSH PROTOCOL §1.9.
      transport
        ..sharedSecret = BigInt.from(43)
        ..localPacketSN.value = 17
        ..remotePacketSN.value = 23
        ..kexInProgress = true
        ..nextKexMessage = SSH_Message_NewKeys.messageId;
      transport.sendNewKeys();
      expect(transport.localPacketSN.value, 0);

      // Drive rekey NEWKEYS through _processPackets via an encrypted packet
      // using the active aes128-ctr + hmac-sha2-256 keys.
      final peerSocket = _CaptureSocket();
      final peer = SSHTransport(peerSocket, isServer: true)
        ..receivedVersion('SSH-2.0-OpenSSH_9.9')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(42)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 3))
        ..sessionId = Uint8List.fromList(List.filled(32, 4))
        ..clientCipherType = SSHCipherType.aes128ctr
        ..clientMacType = SSHMacType.hmacSha256
        ..serverCipherType = SSHCipherType.aes128ctr
        ..serverMacType = SSHMacType.hmacSha256
        ..applyLocalKeys()
        ..localPacketSN.value = 23
        ..kexInProgress = false;
      addTearDown(peer.close);

      peer.sendPacket(SSH_Message_NewKeys().encode());
      socket.feed(peerSocket.packets.last);
      while (transport.kexInProgress && !transport.isClosed) {
        await Future<void>.delayed(Duration.zero);
      }
      expect(transport.isClosed, isFalse);
      expect(transport.remotePacketSN.value, 0);
    });

    test('rejects EXT_INFO and application messages during strict initial KEX',
        () async {
      for (final payload in [
        Uint8List.fromList([7, 0, 0, 0, 0]),
        Uint8List.fromList([50, 1, 2]),
        Uint8List.fromList([94, 0, 0, 0, 1]),
      ]) {
        final transport = SSHTransport(_CaptureSocket())
          ..receivedVersion('SSH-2.0-OpenSSH_9.9')
          ..setStrictKex(true)
          ..isFirstKex = true
          ..kexInProgress = true;
        addTearDown(transport.close);

        await expectLater(
          transport.handleMessage(payload),
          throwsA(
            isA<SSHHandshakeError>().having(
              (e) => e.message,
              'message',
              contains('Strict key exchange violation'),
            ),
          ),
        );
      }
    });

    test('sanitizes control characters in incoming SSH_MSG_DEBUG logs',
        () async {
      final logs = <String>[];
      final transport = SSHTransport(
        _CaptureSocket(),
        printDebug: (msg) {
          if (msg != null) logs.add(msg);
        },
      )
        ..receivedVersion('SSH-2.0-OpenSSH_9.9')
        ..isFirstKex = false
        ..kexInProgress = false;
      addTearDown(transport.close);

      await transport.handleMessage(
        SSH_Message_Debug(
          alwaysDisplay: false,
          message: Uint8List.fromList(utf8.encode('\x1b[31mhello\r\nworld')),
          language: Uint8List(0),
        ).encode(),
      );

      final debugLog = logs.firstWhere((l) => l.startsWith('Remote: '));
      expect(debugLog, 'Remote: [31mhello world');
      expect(debugLog, isNot(contains('\x1b')));
      expect(debugLog, isNot(contains('\n')));
    });

    test('does not throw when onMessage closes transport and returns false',
        () async {
      late final SSHTransport transport;
      transport = SSHTransport(
        _CaptureSocket(),
        onMessage: (_) {
          transport.close();
          return false;
        },
      )
        ..isFirstKex = false
        ..kexInProgress = false;

      await expectLater(
        transport.handleMessage(Uint8List.fromList([255])),
        completes,
      );
    });

    test('GEX forward state machine expects 20 -> 31 -> 33 -> 21 -> 20',
        () async {
      final transport = SSHTransport(
        _CaptureSocket(),
        algorithms: const SSHAlgorithms(
          kex: [SSHKexType.dhGexSha256],
          hostkey: [SSHHostkeyType.ed25519],
          cipher: [SSHCipherType.aes128ctr],
          mac: [SSHMacType.hmacSha256],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..kexInProgress = true
        ..sentKexInit = true;
      addTearDown(transport.close);

      expect(transport.nextKexMessage, SSH_Message_KexInit.messageId);
      await transport.handleMessage(
        _kexInit(kexAlgorithms: const ['diffie-hellman-group-exchange-sha256'])
            .encode(),
      );
      expect(transport.nextKexMessage, SSH_Message_KexDH_Reply.messageId);

      // Sending 33 (GEX_REPLY) before 31 (GEX_GROUP) must fail.
      await expectLater(
        transport.handleMessage(Uint8List.fromList([33])),
        throwsA(isA<SSHHandshakeError>()),
      );

      // Delivering 31 (GEX_GROUP) advances next expected message to 33.
      final groupMsg = (SSHMessageWriter()
            ..writeUint8(SSH_Message_KexDH_GexGroup.messageId)
            ..writeMpint(BigInt.from(23))
            ..writeMpint(BigInt.from(5)))
          .takeBytes();
      await transport.handleMessage(groupMsg);
      expect(transport.nextKexMessage, SSH_Message_KexDH_GexReply.messageId);
    });
  });

  group('Transport & message security fixes (#229, #223, #217, #292)', () {
    test('non-ETM verifies MAC before inspecting padding (no padding oracle)',
        () async {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final iv = Uint8List.fromList(List.generate(16, (i) => i + 32));
      final macKey = Uint8List.fromList(List.generate(32, (i) => i + 64));

      final socket = _CaptureSocket();
      final transport = SSHTransport(
        socket,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.aes256ctr],
          mac: [SSHMacType.hmacSha256],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..remoteCipherType = SSHCipherType.aes256ctr
        ..remoteMacType = SSHMacType.hmacSha256
        ..decryptCipher =
            SSHCipherType.aes256ctr.createCipher(key, iv, forEncryption: false)
        ..remoteMac = SSHMacType.hmacSha256.createMac(macKey);
      addTearDown(transport.close);

      // Construct a 32-byte aligned plaintext packet with deliberately INVALID
      // padding_length = 250 (> packetLength 28) AND a wrong MAC.
      final plain = Uint8List(32);
      ByteData.sublistView(plain).setUint32(0, 28);
      plain[4] = 250; // invalid padding!
      final encrypted = SSHCipherType.aes256ctr
          .createCipher(key, iv, forEncryption: true)
          .processAll(plain);
      final badMac = Uint8List(32);

      socket.feed(Uint8List.fromList([...encrypted, ...badMac]));

      await expectLater(
        transport.done,
        throwsA(
          isA<SSHPacketError>().having(
            (e) => e.message,
            'message',
            'MAC mismatch',
          ),
        ),
      );
    });

    test(
        'non-ETM handles split packet when remaining 12-byte MAC is smaller than block size',
        () async {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final iv = Uint8List.fromList(List.generate(16, (i) => i + 32));
      final macKey = Uint8List.fromList(List.generate(32, (i) => i + 64));

      // Build a 16-byte plaintext packet + 12-byte hmac-sha2-256-96 MAC.
      final payload = Uint8List.fromList([94, 1, 2, 3]);
      final plain = SSHPacket.pack(payload, align: 16);
      expect(plain.length, 16);
      final encrypted = SSHCipherType.aes256ctr
          .createCipher(key, iv, forEncryption: true)
          .processAll(plain);
      final macGen = SSHMacType.hmacSha256_96.createMac(macKey)
        ..updateAll(Uint8List(4))
        ..updateAll(plain);
      final mac = macGen.finish();
      expect(mac.length, 12);

      final socket = _CaptureSocket();
      final received = Completer<Uint8List>();
      final transport = SSHTransport(
        socket,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.aes256ctr],
          mac: [SSHMacType.hmacSha256_96],
        ),
        onPacket: received.complete,
      )
        ..receivedVersion('SSH-2.0-test')
        ..remoteCipherType = SSHCipherType.aes256ctr
        ..remoteMacType = SSHMacType.hmacSha256_96
        ..decryptCipher =
            SSHCipherType.aes256ctr.createCipher(key, iv, forEncryption: false)
        ..remoteMac = SSHMacType.hmacSha256_96.createMac(macKey);
      addTearDown(transport.close);

      // Deliver ciphertext (16 bytes) first, then the 12-byte MAC (< blockSize 16).
      socket.feed(encrypted);
      await Future<void>.delayed(Duration.zero);
      socket.feed(mac);

      expect(
          await received.future.timeout(const Duration(seconds: 2)), payload);
    });

    test('non-ETM with valid MAC still rejects invalid padding', () async {
      final key = Uint8List.fromList(List.generate(32, (i) => i));
      final iv = Uint8List.fromList(List.generate(16, (i) => i + 32));
      final macKey = Uint8List.fromList(List.generate(32, (i) => i + 64));

      // 32-byte packet with invalid padding_length = 30 (> packetLength 28).
      final plain = Uint8List(32);
      ByteData.sublistView(plain).setUint32(0, 28);
      plain[4] = 30;
      final encrypted = SSHCipherType.aes256ctr
          .createCipher(key, iv, forEncryption: true)
          .processAll(plain);
      final macGen = SSHMacType.hmacSha256.createMac(macKey)
        ..updateAll(Uint8List(4))
        ..updateAll(plain);
      final mac = macGen.finish();

      final socket = _CaptureSocket();
      final transport = SSHTransport(
        socket,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.aes256ctr],
          mac: [SSHMacType.hmacSha256],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..remoteCipherType = SSHCipherType.aes256ctr
        ..remoteMacType = SSHMacType.hmacSha256
        ..decryptCipher =
            SSHCipherType.aes256ctr.createCipher(key, iv, forEncryption: false)
        ..remoteMac = SSHMacType.hmacSha256.createMac(macKey);
      addTearDown(transport.close);

      socket.feed(Uint8List.fromList([...encrypted, ...mac]));
      await expectLater(
        transport.done,
        throwsA(
          isA<SSHPacketError>().having(
            (e) => e.message,
            'message',
            contains('Invalid payload length'),
          ),
        ),
      );
    });

    test('CBC rekey sending NEWKEYS never emits a trailing old-key IGNORE', () {
      final socket = _CaptureSocket();
      final transport = SSHTransport(
        socket,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.aes128cbc],
          mac: [SSHMacType.hmacSha256],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(11)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 1))
        ..sessionId = Uint8List.fromList(List.filled(32, 2))
        ..clientCipherType = SSHCipherType.aes128cbc
        ..clientMacType = SSHMacType.hmacSha256
        ..applyLocalKeys()
        ..kexInProgress = true;
      addTearDown(transport.close);

      // Run 50 times (at 10% probability, failure rate would be 1 - 0.9^50 = 99.5%).
      for (var i = 0; i < 50; i++) {
        socket.packets.clear();
        transport.sendPacket(SSH_Message_NewKeys().encode());
        expect(socket.packets, hasLength(1));
      }
    });

    test('rejects unaligned clear-text and AES-GCM packet lengths', () async {
      // Clear-text: 4 + 6 = 10, not a multiple of 8.
      final clearSocket = _CaptureSocket();
      final clearTx = SSHTransport(clearSocket)
        ..receivedVersion('SSH-2.0-test');
      addTearDown(clearTx.close);
      final badClear = Uint8List(10);
      ByteData.sublistView(badClear).setUint32(0, 6);
      clearSocket.feed(badClear);
      await expectLater(
        clearTx.done,
        throwsA(
          isA<SSHPacketError>().having(
            (e) => e.message,
            'message',
            contains('not a multiple of 8'),
          ),
        ),
      );

      // AES-GCM: packetLength = 20, not a multiple of blockSize 16.
      final gcmSocket = _CaptureSocket();
      final gcmRx = SSHTransport(
        gcmSocket,
        algorithms: const SSHAlgorithms(cipher: [SSHCipherType.aes256gcm]),
      )
        ..receivedVersion('SSH-2.0-test')
        ..remoteCipherType = SSHCipherType.aes256gcm
        ..remoteAeadKey = Uint8List(32)
        ..remoteAeadFixedNonce = Uint8List(12);
      addTearDown(gcmRx.close);
      final badGcm = Uint8List(4 + 20 + 16);
      ByteData.sublistView(badGcm).setUint32(0, 20);
      gcmSocket.feed(badGcm);
      await expectLater(
        gcmRx.done,
        throwsA(
          isA<SSHPacketError>().having(
            (e) => e.message,
            'message',
            contains('not a multiple of block size 16'),
          ),
        ),
      );
    });

    test(
        'rekey negotiation does not overwrite active cipher/MAC before NEWKEYS (#217)',
        () async {
      final socket = _CaptureSocket();
      final transport = SSHTransport(
        socket,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.aes256ctr, SSHCipherType.chacha20poly1305],
          mac: [SSHMacType.hmacSha256, SSHMacType.hmacSha512],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(7)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 1))
        ..sessionId = Uint8List.fromList(List.filled(32, 2))
        ..clientCipherType = SSHCipherType.aes256ctr
        ..serverCipherType = SSHCipherType.aes256ctr
        ..clientMacType = SSHMacType.hmacSha256
        ..serverMacType = SSHMacType.hmacSha256
        ..isFirstKex = false;
      addTearDown(transport.close);

      transport
        ..applyLocalKeys()
        ..applyRemoteKeys();

      expect(transport.localCipherType, SSHCipherType.aes256ctr);
      expect(transport.remoteCipherType, SSHCipherType.aes256ctr);
      expect(transport.localMacType, SSHMacType.hmacSha256);
      expect(transport.remoteMacType, SSHMacType.hmacSha256);

      // Peer proposes switching to chacha20-poly1305 during rekey.
      await transport.handleMessage(
        _kexInit(
          ciphers: const ['chacha20-poly1305@openssh.com'],
          macs: const ['hmac-sha2-512'],
        ).encode(),
      );

      // Before NEWKEYS, active cipher/MAC must stay aes256-ctr / hmac-sha2-256.
      expect(transport.localCipherType, SSHCipherType.aes256ctr);
      expect(transport.remoteCipherType, SSHCipherType.aes256ctr);
      expect(transport.localMacType, SSHMacType.hmacSha256);
      expect(transport.remoteMacType, SSHMacType.hmacSha256);
    });

    test(
        'ChaCha20-Poly1305 round-trips via fast implementation and rejects unaligned length',
        () async {
      final txSocket = _CaptureSocket();
      final tx = SSHTransport(
        txSocket,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.chacha20poly1305],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(99)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 5))
        ..sessionId = Uint8List.fromList(List.filled(32, 6))
        ..clientCipherType = SSHCipherType.chacha20poly1305
        ..serverCipherType = SSHCipherType.chacha20poly1305
        ..applyLocalKeys()
        ..kexInProgress = false;
      addTearDown(tx.close);

      final payload = Uint8List.fromList([94, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
      tx.sendPacket(payload);
      final wirePacket = txSocket.packets.last;

      final rxSocket = _CaptureSocket();
      final received = Completer<Uint8List>();
      final rx = SSHTransport(
        rxSocket,
        isServer: true,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.chacha20poly1305],
        ),
        onPacket: received.complete,
      )
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(99)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 5))
        ..sessionId = Uint8List.fromList(List.filled(32, 6))
        ..clientCipherType = SSHCipherType.chacha20poly1305
        ..serverCipherType = SSHCipherType.chacha20poly1305
        ..applyRemoteKeys()
        ..kexInProgress = false;
      addTearDown(rx.close);

      rxSocket.feed(wirePacket);
      expect(
          await received.future.timeout(const Duration(seconds: 2)), payload);

      // Craft a ChaCha20 packet whose encrypted length decrypts to 12 (not % 8).
      final badLenSocket = _CaptureSocket();
      final badLenRx = SSHTransport(
        badLenSocket,
        isServer: true,
        algorithms: const SSHAlgorithms(
          cipher: [SSHCipherType.chacha20poly1305],
        ),
      )
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(99)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 5))
        ..sessionId = Uint8List.fromList(List.filled(32, 6))
        ..clientCipherType = SSHCipherType.chacha20poly1305
        ..serverCipherType = SSHCipherType.chacha20poly1305
        ..applyRemoteKeys()
        ..kexInProgress = false;
      addTearDown(badLenRx.close);

      final encLen = Uint8List(4);
      ByteData.sublistView(encLen).setUint32(0, 12);
      chacha20Xor(badLenRx.remoteChaChaLenKey!, Uint8List(8), 0, encLen);
      badLenSocket.feed(Uint8List.fromList([...encLen, ...Uint8List(12 + 16)]));

      await expectLater(
        badLenRx.done,
        throwsA(
          isA<SSHPacketError>().having(
            (e) => e.message,
            'message',
            contains('not a multiple of 8'),
          ),
        ),
      );
    });

    test('SSHPacket.pack uses random non-zero padding', () {
      final p1 = SSHPacket.pack(Uint8List.fromList([1, 2, 3]), align: 16);
      final p2 = SSHPacket.pack(Uint8List.fromList([1, 2, 3]), align: 16);
      final pad1 = p1.sublist(5 + 3);
      final pad2 = p2.sublist(5 + 3);
      expect(pad1.any((b) => b != 0) || pad2.any((b) => b != 0), isTrue);
      expect(pad1, isNot(equals(pad2)));
    });

    test('SSH_Message_Userauth_InfoResponse.toString redacts responses', () {
      final msg = SSH_Message_Userauth_InfoResponse(
        responses: const ['super-secret-password', '123456'],
      );
      final text = msg.toString();
      expect(text, isNot(contains('super-secret-password')));
      expect(text, isNot(contains('123456')));
      expect(text, contains('2'));
    });

    test('SSHMessage and SSHMessageReader boundary fixes (#223, #229)', () {
      expect(
        () => SSHMessage.readMessageId(Uint8List(0)),
        throwsA(isA<SSHPacketError>()),
      );

      final emptyReader = SSHMessageReader(Uint8List(0));
      expect(() => emptyReader.readUint8(), throwsA(isA<SSHPacketError>()));
      expect(() => emptyReader.readUint16(), throwsA(isA<SSHPacketError>()));
      expect(() => emptyReader.readUint32(), throwsA(isA<SSHPacketError>()));
      expect(() => emptyReader.readUint64(), throwsA(isA<SSHPacketError>()));
      expect(() => emptyReader.readBytes(1), throwsA(isA<SSHPacketError>()));
      expect(() => emptyReader.skip(1), throwsA(isA<SSHPacketError>()));
      expect(() => emptyReader.skip(-1), throwsA(isA<SSHPacketError>()));

      // Truncated string length prefix.
      final truncated = SSHMessageReader(Uint8List.fromList([0, 0, 0, 10, 1]));
      expect(() => truncated.readString(), throwsA(isA<SSHPacketError>()));

      // Overflow-safe length check at non-zero offset.
      final nonZeroOffsetReader = SSHMessageReader(Uint8List.fromList([1, 2]))
        ..skip(1);
      expect(
        () => nonZeroOffsetReader.readBytes(0x7fffffffffffffff),
        throwsA(isA<SSHPacketError>()),
      );

      // Empty name-list decodes to empty list, not [''].
      final emptyListReader =
          SSHMessageReader(Uint8List.fromList([0, 0, 0, 0]));
      expect(emptyListReader.readNameList(), isEmpty);

      // RFC 4251 §5: mpint zero encodes as 4 zero length bytes (empty string).
      final writer = SSHMessageWriter()..writeMpint(BigInt.zero);
      expect(writer.takeBytes(), Uint8List.fromList([0, 0, 0, 0]));
    });

    test(
        'hasConfidentiality and hasIntegrityProtection handle asymmetric cipher suites',
        () {
      final transport = SSHTransport(_CaptureSocket())
        ..receivedVersion('SSH-2.0-test')
        ..kexType = SSHKexType.x25519Rfc
        ..sharedSecret = BigInt.from(7)
        ..exchangeHash = Uint8List.fromList(List.filled(32, 1))
        ..sessionId = Uint8List.fromList(List.filled(32, 2))
        ..clientCipherType = SSHCipherType.chacha20poly1305
        ..serverCipherType = SSHCipherType.aes256ctr
        ..serverMacType = SSHMacType.hmacSha256
        ..applyLocalKeys()
        ..applyRemoteKeys();
      addTearDown(transport.close);

      expect(transport.hasConfidentiality, isTrue);
      expect(transport.hasIntegrityProtection, isTrue);
    });

    test('packet lengths under 5 are rejected as SSHPacketError', () async {
      for (final length in [0, 1, 4]) {
        final socket = _CaptureSocket();
        final transport = SSHTransport(socket)..receivedVersion('SSH-2.0-test');
        addTearDown(transport.close);

        final header = Uint8List(4);
        ByteData.sublistView(header).setUint32(0, length);
        socket.feed(Uint8List.fromList([...header, ...Uint8List(length)]));

        await expectLater(transport.done, throwsA(isA<SSHPacketError>()));
      }
    });
  });
}

class _CaptureSocket implements SSHSocket {
  final _incoming = StreamController<Uint8List>();
  final _done = Completer<void>();
  final packets = <Uint8List>[];

  void feed(Uint8List bytes) => _incoming.add(Uint8List.fromList(bytes));

  @override
  Stream<Uint8List> get stream => _incoming.stream;

  @override
  StreamSink<List<int>> get sink => _CaptureSink(packets);

  @override
  Future<void> get done => _done.future;

  @override
  Future<void> close() async {
    if (!_done.isCompleted) _done.complete();
    await _incoming.close();
  }

  @override
  void destroy() => unawaited(close());

  @override
  Future<void> flush() async {}
}

class _CaptureSink implements StreamSink<List<int>> {
  _CaptureSink(this.packets);

  final List<Uint8List> packets;

  @override
  void add(List<int> event) => packets.add(Uint8List.fromList(event));

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future addStream(Stream<List<int>> stream) async {
    await for (final chunk in stream) {
      add(chunk);
    }
  }

  @override
  Future close() async {}

  @override
  Future get done => Future.value();
}
