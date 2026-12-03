import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_cert.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa44_ed25519.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_mlkem768_x25519.dart';
import 'package:dartssh2/src/kex/kex_mlkem_nist.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/kex/kex_sntrup761_x25519.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:pinenacl/ed25519.dart' as ed25519;
import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/digests/sha384.dart';
import 'package:pointycastle/digests/sha512.dart';
import 'package:test/test.dart';

/// Deterministic mock PQC backend for pure-Dart unit tests.
///
/// Uses SHA-256 / SHA-512 to deterministically simulate ML-KEM-768 and
/// ML-DSA-44 with exact FIPS 203 / FIPS 204 wire sizes, so protocol framing,
/// domain separation, capability gating, fail-closed verification, and re-key
/// behavior are tested independently of any native library.
final class _MockPqcBackend extends SSHCryptoBackend {
  _MockPqcBackend({
    this.enableMlKem = true,
    this.enableMlKem1024 = true,
    this.enableSntrup761 = true,
    this.enableMlDsa = true,
    this.forceMlDsaVerifyResult,
    this.overrideX25519Secret,
    this.overrideEcdhSecret,
  });

  final bool enableMlKem;
  final bool enableMlKem1024;
  final bool enableSntrup761;
  final bool enableMlDsa;
  final bool? forceMlDsaVerifyResult;
  final Uint8List? overrideX25519Secret;
  final Uint8List? overrideEcdhSecret;

  Uint8List? lastSignContext;
  Uint8List? lastVerifyContext;

  static Uint8List _expand(int length, int tag, List<Uint8List> inputs) {
    final out = Uint8List(length);
    var offset = 0;
    var counter = 0;
    while (offset < length) {
      final digest = SHA256Digest();
      digest.updateByte(tag);
      digest.updateByte(counter & 0xff);
      digest.updateByte((counter >> 8) & 0xff);
      for (final chunk in inputs) {
        digest.update(chunk, 0, chunk.length);
      }
      final block = Uint8List(digest.digestSize);
      digest.doFinal(block, 0);
      final take =
          (length - offset) < block.length ? (length - offset) : block.length;
      out.setRange(offset, offset + take, block);
      offset += take;
      counter++;
    }
    return out;
  }

  static Uint8List _encapsulationKeyOf(Uint8List decapsulationKey) =>
      _expand(1184, 0x02, [decapsulationKey]);

  @override
  bool get supportsMlKem768 => enableMlKem;

  @override
  (Uint8List, Uint8List)? mlKem768KeyPair() {
    if (!enableMlKem) return null;
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));
    final dk = _expand(64, 0x01, [seed]);
    return (dk, _encapsulationKeyOf(dk));
  }

  @override
  (Uint8List, Uint8List)? mlKem768Encapsulate(Uint8List encapsulationKey) {
    if (!enableMlKem) return null;
    if (encapsulationKey.length != 1184) {
      throw ArgumentError('bad ek length');
    }
    final ct = _expand(1088, 0x03, [encapsulationKey]);
    final ss = _expand(32, 0x04, [encapsulationKey, ct]);
    return (ct, ss);
  }

  @override
  Uint8List? mlKem768Decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) {
    if (!enableMlKem) return null;
    if (ciphertext.length != 1088) {
      throw ArgumentError('bad ct length');
    }
    return _expand(
        32, 0x04, [_encapsulationKeyOf(decapsulationKey), ciphertext]);
  }

  static Uint8List _mlKem1024EkOf(Uint8List decapsulationKey) =>
      _expand(1568, 0x22, [decapsulationKey]);

  @override
  bool get supportsMlKem1024 => enableMlKem1024;

  @override
  (Uint8List, Uint8List)? mlKem1024KeyPair() {
    if (!enableMlKem1024) return null;
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => i + 17));
    final dk = _expand(64, 0x21, [seed]);
    return (dk, _mlKem1024EkOf(dk));
  }

  @override
  (Uint8List, Uint8List)? mlKem1024Encapsulate(Uint8List encapsulationKey) {
    if (!enableMlKem1024) return null;
    if (encapsulationKey.length != 1568) {
      throw ArgumentError('bad mlkem1024 ek length');
    }
    final ct = _expand(1568, 0x23, [encapsulationKey]);
    final ss = _expand(32, 0x24, [encapsulationKey, ct]);
    return (ct, ss);
  }

  @override
  Uint8List? mlKem1024Decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) {
    if (!enableMlKem1024) return null;
    if (ciphertext.length != 1568) {
      throw ArgumentError('bad mlkem1024 ct length');
    }
    return _expand(32, 0x24, [_mlKem1024EkOf(decapsulationKey), ciphertext]);
  }

  static Uint8List _sntrup761EkOf(Uint8List decapsulationKey) =>
      _expand(1158, 0x32, [decapsulationKey]);

  @override
  bool get supportsSntrup761 => enableSntrup761;

  @override
  (Uint8List, Uint8List)? sntrup761KeyPair() {
    if (!enableSntrup761) return null;
    final seed = Uint8List.fromList(List<int>.generate(32, (i) => i + 33));
    final dk = _expand(1763, 0x31, [seed]);
    return (dk, _sntrup761EkOf(dk));
  }

  @override
  (Uint8List, Uint8List)? sntrup761Encapsulate(Uint8List encapsulationKey) {
    if (!enableSntrup761) return null;
    if (encapsulationKey.length != 1158) {
      throw ArgumentError('bad sntrup761 ek length');
    }
    final ct = _expand(1039, 0x33, [encapsulationKey]);
    final ss = _expand(32, 0x34, [encapsulationKey, ct]);
    return (ct, ss);
  }

  @override
  Uint8List? sntrup761Decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) {
    if (!enableSntrup761) return null;
    if (ciphertext.length != 1039) {
      throw ArgumentError('bad sntrup761 ct length');
    }
    return _expand(32, 0x34, [_sntrup761EkOf(decapsulationKey), ciphertext]);
  }

  @override
  Uint8List? ecdhSharedSecret(
    String curveId,
    Uint8List privateKey,
    Uint8List peerPublicKey,
  ) {
    final override = overrideEcdhSecret;
    return override == null ? null : Uint8List.fromList(override);
  }

  @override
  Uint8List? x25519SharedSecret(
    Uint8List privateKey,
    Uint8List peerPublicKey,
  ) {
    final override = overrideX25519Secret;
    return override == null ? null : Uint8List.fromList(override);
  }

  @override
  bool get supportsMlDsa44 => enableMlDsa;

  @override
  Uint8List? mlDsa44PublicKeyFromSeed(Uint8List seed) {
    if (!enableMlDsa) return null;
    return _expand(mldsa44PublicKeyLength, 0x10, [seed]);
  }

  @override
  Uint8List? mlDsa44Sign(
    Uint8List seed,
    Uint8List message,
    Uint8List context,
  ) {
    if (!enableMlDsa) return null;
    lastSignContext = Uint8List.fromList(context);
    final pk = mlDsa44PublicKeyFromSeed(seed)!;
    return _expand(mldsa44SignatureLength, 0x11, [pk, context, message]);
  }

  @override
  bool? mlDsa44Verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List context,
    Uint8List signature,
  ) {
    if (!enableMlDsa) return null;
    lastVerifyContext = Uint8List.fromList(context);
    if (forceMlDsaVerifyResult != null) return forceMlDsaVerifyResult;
    if (publicKey.length != mldsa44PublicKeyLength ||
        signature.length != mldsa44SignatureLength) {
      return false;
    }
    final expected =
        _expand(mldsa44SignatureLength, 0x11, [publicKey, context, message]);
    for (var i = 0; i < expected.length; i++) {
      if (expected[i] != signature[i]) return false;
    }
    return true;
  }
}

class _NullSocket implements SSHSocket {
  final _incoming = StreamController<Uint8List>();
  final _outgoing = StreamController<List<int>>();

  @override
  Stream<Uint8List> get stream => _incoming.stream;

  @override
  StreamSink<List<int>> get sink => _outgoing.sink;

  @override
  Future<void> get done => _incoming.done;

  @override
  Future<void> flush() async {}

  @override
  Future<void> close() async {
    await _incoming.close();
    await _outgoing.close();
  }

  @override
  void destroy() {
    _incoming.close();
    _outgoing.close();
  }
}

Uint8List _mldsaHostCert({
  required OpenSSHMldsa44Ed25519KeyPair host,
  required Uint8List caPublicKey,
  required Uint8List Function(Uint8List signed) signCa,
  List<String> principals = const ['example.test'],
}) {
  final principalList = SSHMessageWriter();
  for (final name in principals) {
    principalList.writeUtf8(name);
  }
  final writer = SSHMessageWriter()
    ..writeUtf8('ssh-mldsa44-ed25519-cert')
    ..writeString(Uint8List(32)) // nonce
    ..writeString(host.publicKey)
    ..writeUint64(1) // serial
    ..writeUint32(SSHHostCertificate.hostType)
    ..writeUtf8('pq-host')
    ..writeString(principalList.takeBytes())
    ..writeUint64(0)
    ..writeUint32(0xFFFFFFFF)
    ..writeUint32(0xFFFFFFFF)
    ..writeString(Uint8List(0))
    ..writeString(Uint8List(0))
    ..writeString(Uint8List(0))
    ..writeString(caPublicKey);
  final signed = writer.takeBytes();
  return (SSHMessageWriter()
        ..writeBytes(signed)
        ..writeString(signCa(signed)))
      .takeBytes();
}

void main() {
  final savedBackend = sshCryptoBackend;
  tearDown(() => sshCryptoBackend = savedBackend);

  group('SSHKexMlKem768X25519', () {
    test('produces 1216-byte C_INIT and derives SHA-256(K_PQ || K_CL)',
        () async {
      final leadingZeroX25519 = Uint8List(32)..[31] = 0x42;
      final backend = _MockPqcBackend(overrideX25519Secret: leadingZeroX25519);
      sshCryptoBackend = backend;

      final kex = await SSHKexMlKem768X25519.createAsync(sshCryptoBackend);
      expect(kex.publicKey.length, 1216);

      final clientEk = kex.publicKey.sublist(0, 1184);
      final (ct, serverKPq) = backend.mlKem768Encapsulate(clientEk)!;
      final serverX25519 = SSHKexX25519();
      final serverReply = Uint8List(1120)
        ..setRange(0, 1088, ct)
        ..setRange(1088, 1120, serverX25519.publicKey);

      final sharedSecret = await kex.computeSecretAsync(serverReply);
      expect(sharedSecret.length, 32);

      // Verify exact SHA-256(K_PQ[32] || K_CL[32]) with leading zero bytes
      // preserved (not mpint-stripped).
      final concat = Uint8List(64)
        ..setRange(0, 32, serverKPq)
        ..setRange(32, 64, leadingZeroX25519);
      final expected = SHA256Digest().process(concat);
      expect(sharedSecret, expected);
    });

    test('rejects invalid S_REPLY lengths and all-zero X25519 secret',
        () async {
      sshCryptoBackend = _MockPqcBackend();
      final kex = await SSHKexMlKem768X25519.createAsync(sshCryptoBackend);

      await expectLater(
        kex.computeSecretAsync(Uint8List(1119)),
        throwsA(isA<SSHHandshakeError>()),
      );
      await expectLater(
        kex.computeSecretAsync(Uint8List(1121)),
        throwsA(isA<SSHHandshakeError>()),
      );

      // Low-order X25519 peer public key (all zeros) must fail.
      final badReply = Uint8List(1120);
      await expectLater(
        kex.computeSecretAsync(badReply),
        throwsA(isA<SSHHandshakeError>()),
      );
    });

    test('the mock decapsulates only with the matching key', () {
      final backend = _MockPqcBackend();
      final (dk, ek) = backend.mlKem768KeyPair()!;
      final (ct, ss) = backend.mlKem768Encapsulate(ek)!;
      expect(backend.mlKem768Decapsulate(dk, ct), ss);
      expect(
        backend.mlKem768Decapsulate(Uint8List(dk.length), ct),
        isNot(ss),
      );
    });

    test('decapsulates on the backend that generated the key', () async {
      final original = _MockPqcBackend();
      final kex = await SSHKexMlKem768X25519.createAsync(original);
      final (ct, serverKPq) =
          original.mlKem768Encapsulate(kex.publicKey.sublist(0, 1184))!;
      final serverX25519 = SSHKexX25519();
      final serverReply = Uint8List(1120)
        ..setRange(0, 1088, ct)
        ..setRange(1088, 1120, serverX25519.publicKey);

      // A backend installed after creation must never see this key.
      sshCryptoBackend = _MockPqcBackend(enableMlKem: false);
      final secret = await kex.computeSecretAsync(serverReply);

      final kCl = await serverX25519.computeRawSecretAsync(
        kex.publicKey.sublist(1184),
      );
      final concat = Uint8List(64)
        ..setRange(0, 32, serverKPq)
        ..setRange(32, 64, kCl);
      expect(secret, SHA256Digest().process(concat));
    });

    test('encodes sharedSecretBytes as SSH string rather than mpint', () {
      // High bit set (0x80) would gain a leading 0x00 byte if encoded as mpint.
      final secret = Uint8List(32)..[0] = 0x80;
      final hashWithString = SSHKexUtils.computeExchangeHash(
        digest: SHA256Digest(),
        clientVersion: 'SSH-2.0-C',
        serverVersion: 'SSH-2.0-S',
        clientKexInit: Uint8List.fromList([1]),
        serverKexInit: Uint8List.fromList([2]),
        hostKey: Uint8List.fromList([3]),
        clientPublicKey: Uint8List.fromList([4]),
        serverPublicKey: Uint8List.fromList([5]),
        sharedSecretBytes: secret,
      );
      final writer = SSHMessageWriter()
        ..writeUtf8('SSH-2.0-C')
        ..writeUtf8('SSH-2.0-S')
        ..writeString(Uint8List.fromList([1]))
        ..writeString(Uint8List.fromList([2]))
        ..writeString(Uint8List.fromList([3]))
        ..writeString(Uint8List.fromList([4]))
        ..writeString(Uint8List.fromList([5]))
        ..writeString(secret);
      expect(hashWithString, SHA256Digest().process(writer.takeBytes()));

      final derived = SSHKexUtils.deriveKey(
        digest: SHA256Digest(),
        sharedSecretBytes: secret,
        exchangeHash: hashWithString,
        keyType: SSHDeriveKeyType.clientKey,
        sessionId: hashWithString,
        keySize: 32,
      );
      final kWriter = SSHMessageWriter()
        ..writeString(secret)
        ..writeBytes(hashWithString)
        ..writeUint8('C'.codeUnitAt(0))
        ..writeBytes(hashWithString);
      expect(derived, SHA256Digest().process(kWriter.takeBytes()));
    });
  });

  group('ssh-mldsa44-ed25519', () {
    test('constructs exact M-prime with prefix, label, context, and SHA-512',
        () {
      final msg = Uint8List.fromList(utf8.encode('hello world'));
      final mPrime = buildMldsa44Ed25519MessageRepresentative(msg);
      final expectedHash = SHA512Digest().process(msg);

      expect(mPrime.length, 32 + 30 + 1 + 64);
      expect(
        ascii.decode(mPrime.sublist(0, 32)),
        'CompositeAlgorithmSignatures2025',
      );
      expect(
        ascii.decode(mPrime.sublist(32, 62)),
        'COMPSIG-MLDSA44-Ed25519-SHA512',
      );
      expect(mPrime[62], 0);
      expect(mPrime.sublist(63), expectedHash);
    });

    test('generate, sign, verify, and plain/encrypted PEM round-trip', () {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;

      final kp = OpenSSHMldsa44Ed25519KeyPair.generate(comment: 'pq@test');
      expect(kp.publicKey.length, 1344);
      expect(kp.privateKey.length, 64);

      final data = Uint8List.fromList(utf8.encode('exchange-hash-bytes'));
      final sig = kp.sign(data);
      expect(sig.signature.length, 2484);
      expect(
        ascii.decode(backend.lastSignContext!),
        'COMPSIG-MLDSA44-Ed25519-SHA512',
      );

      final pub = SSHMldsa44Ed25519PublicKey.decode(kp.toPublicKey().encode());
      final decodedSig = SSHMldsa44Ed25519Signature.decode(sig.encode());
      expect(pub.verify(data, decodedSig), isTrue);
      expect(
        ascii.decode(backend.lastVerifyContext!),
        'COMPSIG-MLDSA44-Ed25519-SHA512',
      );

      // Plain PEM round-trip.
      final plainPem = kp.toPem();
      expect(SSHKeyPair.isEncryptedPem(plainPem), isFalse);
      final decodedPlain =
          SSHKeyPair.fromPem(plainPem).single as OpenSSHMldsa44Ed25519KeyPair;
      expect(decodedPlain.publicKey, kp.publicKey);
      expect(decodedPlain.privateKey, kp.privateKey);
      expect(decodedPlain.comment, 'pq@test');
      expect(pub.verify(data, decodedPlain.sign(data)), isTrue);

      // Encrypted PEM round-trip.
      final encPem = kp.toPem(passphrase: 'hunter2');
      expect(SSHKeyPair.isEncryptedPem(encPem), isTrue);
      final decodedEnc = SSHKeyPair.fromPem(encPem, 'hunter2').single
          as OpenSSHMldsa44Ed25519KeyPair;
      expect(decodedEnc.publicKey, kp.publicKey);
      expect(decodedEnc.privateKey, kp.privateKey);
    });

    test(
        'verify fails closed if backend missing, ML-DSA fails, or Ed25519 fails',
        () {
      sshCryptoBackend = _MockPqcBackend();
      final kp = OpenSSHMldsa44Ed25519KeyPair.generate();
      final data = Uint8List.fromList([1, 2, 3, 4]);
      final sig = kp.sign(data);
      final pub = kp.toPublicKey() as SSHMldsa44Ed25519PublicKey;

      // Corrupt Ed25519 half (last 64 bytes) -> must fail.
      final badEd = Uint8List.fromList(sig.signature)..[2483] ^= 0xff;
      expect(pub.verify(data, SSHMldsa44Ed25519Signature(badEd)), isFalse);

      // Corrupt ML-DSA half (first 2420 bytes) -> must fail.
      final badMl = Uint8List.fromList(sig.signature)..[0] ^= 0xff;
      expect(pub.verify(data, SSHMldsa44Ed25519Signature(badMl)), isFalse);

      // Backend returning false explicitly must also fail even with valid sig.
      sshCryptoBackend = _MockPqcBackend(forceMlDsaVerifyResult: false);
      expect(pub.verify(data, sig), isFalse);

      // Missing ML-DSA backend -> must fail closed (false), never accept.
      sshCryptoBackend = _MockPqcBackend(enableMlDsa: false);
      expect(pub.verify(data, sig), isFalse);
      expect(() => kp.sign(data), throwsUnsupportedError);

      sshCryptoBackend = null;
      expect(pub.verify(data, sig), isFalse);
      expect(() => kp.sign(data), throwsUnsupportedError);
    });

    test(
        'host certificate ssh-mldsa44-ed25519-cert verifies with Ed25519 and ML-DSA CAs',
        () {
      sshCryptoBackend = _MockPqcBackend();
      final host = OpenSSHMldsa44Ed25519KeyPair.generate();

      // Signed by Ed25519 CA.
      final edCa = ed25519.SigningKey.generate();
      final edCaPub = SSHEd25519PublicKey(edCa.verifyKey.asTypedList).encode();
      final certByEd = SSHHostCertificate.decode(
        _mldsaHostCert(
          host: host,
          caPublicKey: edCaPub,
          signCa: (signed) => SSHEd25519Signature(
            edCa.sign(signed).asTypedList.sublist(0, 64),
          ).encode(),
        ),
      );
      expect(certByEd.type, 'ssh-mldsa44-ed25519-cert');
      expect(certByEd.publicKey, host.toPublicKey().encode());
      certByEd.verify(principals: ['example.test']);

      // Signed by ML-DSA-44-Ed25519 CA.
      final pqCa = OpenSSHMldsa44Ed25519KeyPair.generate();
      final certByPq = SSHHostCertificate.decode(
        _mldsaHostCert(
          host: host,
          caPublicKey: pqCa.toPublicKey().encode(),
          signCa: (signed) => pqCa.sign(signed).encode(),
        ),
      );
      certByPq.verify(principals: ['example.test']);

      // Reject non-existent `ssh-mldsa44-ed25519-cert-v01@openssh.com` type.
      final bogusTypeCert = (SSHMessageWriter()
            ..writeUtf8('ssh-mldsa44-ed25519-cert-v01@openssh.com')
            ..writeString(Uint8List(32))
            ..writeString(host.publicKey))
          .takeBytes();
      expect(
        () => SSHHostCertificate.decode(bogusTypeCert),
        throwsA(isA<SSHHostkeyError>()),
      );

      // Reject trailing garbage after signature.
      final rawCert = _mldsaHostCert(
        host: host,
        caPublicKey: pqCa.toPublicKey().encode(),
        signCa: (signed) => pqCa.sign(signed).encode(),
      );
      final trailing = Uint8List.fromList([...rawCert, 0xde, 0xad]);
      final withTrailing = SSHHostCertificate.decode(trailing);
      expect(
        () => withTrailing.verify(principals: ['example.test']),
        throwsA(isA<SSHHostkeyError>()),
      );
    });

    test(
        'hostkeys-00@openssh.com parses valid ML-DSA keys and skips malformed blobs',
        () {
      sshCryptoBackend = _MockPqcBackend();
      final kp = OpenSSHMldsa44Ed25519KeyPair.generate();
      final validBlob = kp.toPublicKey().encode();
      final truncatedBlob = validBlob.sublist(0, 40);
      final tinyBlob = Uint8List.fromList([0, 1]);

      final msgBytes = (SSHMessageWriter()
            ..writeUint8(SSH_Message_Global_Request.messageId)
            ..writeUtf8('hostkeys-00@openssh.com')
            ..writeBool(false)
            ..writeString(truncatedBlob)
            ..writeString(validBlob)
            ..writeString(tinyBlob))
          .takeBytes();

      final decoded = SSH_Message_Global_Request.decode(msgBytes);
      expect(decoded.hostKeys, hasLength(1));
      expect(decoded.hostKeys!.single.encode(), validBlob);
    });

    test('composite domain-separation getters return isolated copies', () {
      final prefix = mldsa44Ed25519CompositePrefix;
      final label = mldsa44Ed25519CompositeLabel;
      final origPrefix0 = prefix[0];
      final origLabel0 = label[0];
      prefix[0] ^= 0xff;
      label[0] ^= 0xff;
      expect(mldsa44Ed25519CompositePrefix[0], origPrefix0);
      expect(mldsa44Ed25519CompositeLabel[0], origLabel0);
    });
  });

  group('SSHTransport PQC negotiation', () {
    test('omits PQC algorithms from KEXINIT when backend is absent', () async {
      sshCryptoBackend = null;
      final transport = SSHTransport(_NullSocket())
        ..receivedVersion('SSH-2.0-TestServer');

      final serverKexInit = SSH_Message_KexInit(
        kexAlgorithms: [
          SSHKexType.mlkem768x25519.name,
          SSHKexType.x25519Rfc.name,
        ],
        serverHostKeyAlgorithms: [
          SSHHostkeyType.mldsa44Ed25519Cert.name,
          SSHHostkeyType.mldsa44Ed25519.name,
          SSHHostkeyType.ed25519.name,
        ],
        encryptionClientToServer: [SSHCipherType.aes128ctr.name],
        encryptionServerToClient: [SSHCipherType.aes128ctr.name],
        macClientToServer: [SSHMacType.hmacSha256.name],
        macServerToClient: [SSHMacType.hmacSha256.name],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();

      await transport.handleMessageKexInit(serverKexInit);
      final clientInit = SSH_Message_KexInit.decode(transport.localKexInit!);
      expect(
          clientInit.kexAlgorithms, isNot(contains('mlkem768x25519-sha256')));
      expect(
        clientInit.serverHostKeyAlgorithms,
        isNot(contains('ssh-mldsa44-ed25519')),
      );
      expect(
        clientInit.serverHostKeyAlgorithms,
        isNot(contains('ssh-mldsa44-ed25519-cert')),
      );
      // Negotiated X25519 (32 bytes), not ML-KEM-768+X25519 (1216 bytes).
      expect(transport.kexPublicKey!.length, 32);

      // Partial backend: ML-DSA enabled, ML-KEM disabled.
      sshCryptoBackend = _MockPqcBackend(enableMlKem: false, enableMlDsa: true);
      final partial = SSHTransport(_NullSocket())
        ..receivedVersion('SSH-2.0-TestServer');
      await partial.handleMessageKexInit(serverKexInit);
      final partialInit = SSH_Message_KexInit.decode(partial.localKexInit!);
      expect(
          partialInit.kexAlgorithms, isNot(contains('mlkem768x25519-sha256')));
      expect(
        partialInit.serverHostKeyAlgorithms,
        containsAll(['ssh-mldsa44-ed25519-cert', 'ssh-mldsa44-ed25519']),
      );
    });

    test(
        'completes full mlkem768x25519-sha256 + ssh-mldsa44-ed25519-cert handshake and re-key',
        () async {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;

      final host = OpenSSHMldsa44Ed25519KeyPair.generate();
      final pqCa = OpenSSHMldsa44Ed25519KeyPair.generate();
      final certBlob = _mldsaHostCert(
        host: host,
        caPublicKey: pqCa.toPublicKey().encode(),
        signCa: (signed) => pqCa.sign(signed).encode(),
      );

      final transport = SSHTransport(
        _NullSocket(),
        hostCertificateTrust: SSHHostCertificateTrust(
          authorities: [pqCa.toPublicKey().encode()],
          principals: const ['example.test'],
        ),
      )..receivedVersion('SSH-2.0-OpenSSH_10.6');

      final serverKexInit = SSH_Message_KexInit(
        kexAlgorithms: [SSHKexType.mlkem768x25519.name],
        serverHostKeyAlgorithms: [SSHHostkeyType.mldsa44Ed25519Cert.name],
        encryptionClientToServer: [SSHCipherType.aes128ctr.name],
        encryptionServerToClient: [SSHCipherType.aes128ctr.name],
        macClientToServer: [SSHMacType.hmacSha256.name],
        macServerToClient: [SSHMacType.hmacSha256.name],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();

      await transport.handleMessageKexInit(serverKexInit);
      final clientInit = SSH_Message_KexInit.decode(transport.localKexInit!);
      expect(clientInit.kexAlgorithms.first, 'mlkem768x25519-sha256');
      expect(
        clientInit.serverHostKeyAlgorithms.first,
        'ssh-mldsa44-ed25519-cert',
      );

      final cInit = transport.kexPublicKey!;
      expect(cInit.length, 1216);

      final clientEk = cInit.sublist(0, 1184);
      final clientX25519Pub = cInit.sublist(1184, 1216);
      final (ct, kPq) = backend.mlKem768Encapsulate(clientEk)!;
      final serverX25519 = SSHKexX25519();
      final kCl = await serverX25519.computeRawSecretAsync(clientX25519Pub);
      final sharedSecret = SHA256Digest().process(
        Uint8List(64)
          ..setRange(0, 32, kPq)
          ..setRange(32, 64, kCl),
      );
      final sReply = Uint8List(1120)
        ..setRange(0, 1088, ct)
        ..setRange(1088, 1120, serverX25519.publicKey);

      final exchangeHash = SSHKexUtils.computeExchangeHash(
        digest: SHA256Digest(),
        clientVersion: transport.localVersion,
        serverVersion: 'SSH-2.0-OpenSSH_10.6',
        clientKexInit: transport.localKexInit!,
        serverKexInit: serverKexInit,
        hostKey: certBlob,
        clientPublicKey: cInit,
        serverPublicKey: sReply,
        sharedSecretBytes: sharedSecret,
      );

      await transport.handleMessageKexReply(
        SSH_Message_KexECDH_Reply(
          hostPublicKey: certBlob,
          ecdhPublicKey: sReply,
          signature: host.sign(exchangeHash).encode(),
        ).encode(),
      );
      await transport.handleMessageNewKeys();
      expect(transport.encryptCipher, isNotNull);
      expect(transport.decryptCipher, isNotNull);
      expect(transport.localMac, isNotNull);
      expect(transport.remoteMac, isNotNull);
      final firstEncrypt = transport.encryptCipher;

      // Re-key onto classical curve25519-sha256 to confirm secret state resets.
      final rekeyInit = SSH_Message_KexInit(
        kexAlgorithms: [SSHKexType.x25519Rfc.name],
        serverHostKeyAlgorithms: [SSHHostkeyType.mldsa44Ed25519.name],
        encryptionClientToServer: [SSHCipherType.aes128ctr.name],
        encryptionServerToClient: [SSHCipherType.aes128ctr.name],
        macClientToServer: [SSHMacType.hmacSha256.name],
        macServerToClient: [SSHMacType.hmacSha256.name],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();

      await transport.handleMessageKexInit(rekeyInit);
      final rekeyClientPub = transport.kexPublicKey!;
      expect(rekeyClientPub.length, 32);
      final rekeyServer = SSHKexX25519();
      final rekeySecret = rekeyServer.computeSecret(rekeyClientPub);
      final rekeyHost = host.toPublicKey().encode();
      final rekeyHash = SSHKexUtils.computeExchangeHash(
        digest: SHA256Digest(),
        clientVersion: transport.localVersion,
        serverVersion: 'SSH-2.0-OpenSSH_10.6',
        clientKexInit: transport.localKexInit!,
        serverKexInit: rekeyInit,
        hostKey: rekeyHost,
        clientPublicKey: rekeyClientPub,
        serverPublicKey: rekeyServer.publicKey,
        sharedSecret: rekeySecret,
      );

      await transport.handleMessageKexReply(
        SSH_Message_KexECDH_Reply(
          hostPublicKey: rekeyHost,
          ecdhPublicKey: rekeyServer.publicKey,
          signature: host.sign(rekeyHash).encode(),
        ).encode(),
      );
      await transport.handleMessageNewKeys();
      expect(transport.encryptCipher, isNotNull);
      expect(transport.encryptCipher, isNot(same(firstEncrypt)));
    });

    test('derives no keys when the connection closes during host key approval',
        () async {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;
      final host = OpenSSHMldsa44Ed25519KeyPair.generate();

      late final SSHTransport transport;
      transport = SSHTransport(
        _NullSocket(),
        onVerifyHostKey: (_, __) async {
          transport.close();
          return true;
        },
      )..receivedVersion('SSH-2.0-OpenSSH_10.6');

      final serverKexInit = SSH_Message_KexInit(
        kexAlgorithms: [SSHKexType.mlkem768x25519.name],
        serverHostKeyAlgorithms: [SSHHostkeyType.mldsa44Ed25519.name],
        encryptionClientToServer: [SSHCipherType.aes128ctr.name],
        encryptionServerToClient: [SSHCipherType.aes128ctr.name],
        macClientToServer: [SSHMacType.hmacSha256.name],
        macServerToClient: [SSHMacType.hmacSha256.name],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();
      await transport.handleMessageKexInit(serverKexInit);

      final cInit = transport.kexPublicKey!;
      final (ct, kPq) = backend.mlKem768Encapsulate(cInit.sublist(0, 1184))!;
      final serverX25519 = SSHKexX25519();
      final kCl = await serverX25519.computeRawSecretAsync(cInit.sublist(1184));
      final sReply = Uint8List(1120)
        ..setRange(0, 1088, ct)
        ..setRange(1088, 1120, serverX25519.publicKey);
      final hostBlob = host.toPublicKey().encode();
      final exchangeHash = SSHKexUtils.computeExchangeHash(
        digest: SHA256Digest(),
        clientVersion: transport.localVersion,
        serverVersion: 'SSH-2.0-OpenSSH_10.6',
        clientKexInit: transport.localKexInit!,
        serverKexInit: serverKexInit,
        hostKey: hostBlob,
        clientPublicKey: cInit,
        serverPublicKey: sReply,
        sharedSecretBytes: SHA256Digest().process(
          Uint8List(64)
            ..setRange(0, 32, kPq)
            ..setRange(32, 64, kCl),
        ),
      );

      await transport.handleMessageKexReply(
        SSH_Message_KexECDH_Reply(
          hostPublicKey: hostBlob,
          ecdhPublicKey: sReply,
          signature: host.sign(exchangeHash).encode(),
        ).encode(),
      );
      expect(transport.isClosed, isTrue);
      expect(transport.encryptCipher, isNull);
      expect(transport.localMac, isNull);
    });
  });

  group('RFC 10042 ML-KEM + NIST and OpenSSH sntrup761 KEX', () {
    test('mlkem1024nistp384-sha384 accepts uncompressed and compressed replies',
        () async {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;

      for (final compressed in [false, true]) {
        final client =
            await SSHKexMlKemNist.createMlKem1024NistP384Async(backend);
        expect(client.publicKey.length, 1568 + 97);

        final clientEk = client.publicKey.sublist(0, 1568);
        final clientEcPub = client.publicKey.sublist(1568);
        final (ct, kPq) = backend.mlKem1024Encapsulate(clientEk)!;

        final serverEc = SSHKexNist.p384();
        final kCl = await serverEc.computeRawSecretAsync(clientEcPub);
        expect(kCl.length, 48);

        final serverEcPoint = serverEc.curve.curve.decodePoint(
          serverEc.publicKey,
        )!;
        final serverEcPub = serverEcPoint.getEncoded(compressed);
        expect(serverEcPub.length, compressed ? 49 : 97);

        final sReply = Uint8List(1568 + serverEcPub.length)
          ..setRange(0, 1568, ct)
          ..setRange(1568, 1568 + serverEcPub.length, serverEcPub);

        final clientSecret = await client.computeSecretAsync(sReply);
        final expected = SHA384Digest().process(
          Uint8List(80)
            ..setRange(0, 32, kPq)
            ..setRange(32, 80, kCl),
        );
        expect(clientSecret, expected);
        expect(clientSecret.length, 48);
        client.clear();
      }
    });

    test('mlkem768nistp256-sha256 round-trips and rejects malformed replies',
        () async {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;

      final client = await SSHKexMlKemNist.createMlKem768NistP256Async(backend);
      expect(client.publicKey.length, 1184 + 65);

      final clientEk = client.publicKey.sublist(0, 1184);
      final clientEcPub = client.publicKey.sublist(1184);
      final (ct, kPq) = backend.mlKem768Encapsulate(clientEk)!;
      final serverEc = SSHKexNist.p256();
      final kCl = await serverEc.computeRawSecretAsync(clientEcPub);
      expect(kCl.length, 32);

      final sReply = Uint8List(1088 + 65)
        ..setRange(0, 1088, ct)
        ..setRange(1088, 1088 + 65, serverEc.publicKey);
      final clientSecret = await client.computeSecretAsync(sReply);
      final expected = SHA256Digest().process(
        Uint8List(64)
          ..setRange(0, 32, kPq)
          ..setRange(32, 64, kCl),
      );
      expect(clientSecret, expected);

      await expectLater(
        client.computeSecretAsync(Uint8List(1088 + 64)),
        throwsA(isA<SSHHandshakeError>()),
      );
      client.clear();
    });

    test('sntrup761x25519-sha512 round-trips and rejects malformed replies',
        () async {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;

      final client = await SSHKexSntrup761X25519.createAsync(backend);
      expect(client.publicKey.length, 1158 + 32);

      final clientPk = client.publicKey.sublist(0, 1158);
      final clientX25519Pub = client.publicKey.sublist(1158);
      final (ct, kPq) = backend.sntrup761Encapsulate(clientPk)!;
      final serverX25519 = SSHKexX25519();
      final kCl = await serverX25519.computeRawSecretAsync(clientX25519Pub);

      final sReply = Uint8List(1039 + 32)
        ..setRange(0, 1039, ct)
        ..setRange(1039, 1039 + 32, serverX25519.publicKey);
      final clientSecret = await client.computeSecretAsync(sReply);
      final expected = SHA512Digest().process(
        Uint8List(64)
          ..setRange(0, 32, kPq)
          ..setRange(32, 64, kCl),
      );
      expect(clientSecret, expected);
      expect(clientSecret.length, 64);

      await expectLater(
        client.computeSecretAsync(Uint8List(100)),
        throwsA(isA<SSHHandshakeError>()),
      );
      client.clear();
    });

    test('SSHTransport filters ML-KEM-1024 and sntrup761 independently',
        () async {
      sshCryptoBackend = _MockPqcBackend(
        enableMlKem: false,
        enableMlKem1024: true,
        enableSntrup761: false,
        enableMlDsa: false,
      );
      final transport = SSHTransport(_NullSocket())
        ..receivedVersion('SSH-2.0-TestServer');
      final serverInit = SSH_Message_KexInit(
        kexAlgorithms: [SSHKexType.mlkem1024nistp384.name],
        serverHostKeyAlgorithms: [SSHHostkeyType.ed25519.name],
        encryptionClientToServer: [SSHCipherType.aes128ctr.name],
        encryptionServerToClient: [SSHCipherType.aes128ctr.name],
        macClientToServer: [SSHMacType.hmacSha256.name],
        macServerToClient: [SSHMacType.hmacSha256.name],
        compressionClientToServer: const ['none'],
        compressionServerToClient: const ['none'],
        firstKexPacketFollows: false,
      ).encode();
      await transport.handleMessageKexInit(serverInit);
      final clientInit = SSH_Message_KexInit.decode(transport.localKexInit!);
      expect(clientInit.kexAlgorithms, contains('mlkem1024nistp384-sha384'));
      expect(
          clientInit.kexAlgorithms, isNot(contains('mlkem768x25519-sha256')));
      expect(
          clientInit.kexAlgorithms, isNot(contains('mlkem768nistp256-sha256')));
      expect(
          clientInit.kexAlgorithms, isNot(contains('sntrup761x25519-sha512')));
      expect(
        clientInit.kexAlgorithms,
        isNot(contains('sntrup761x25519-sha512@openssh.com')),
      );
      expect(transport.kexPublicKey!.length, 1568 + 97);
    });

    test('diffie-hellman-group18-sha512 uses RFC 3526 8192-bit prime',
        () async {
      final alice = await SSHKexDH.group18Async();
      final bob = await SSHKexDH.group18Async();
      expect(alice.p.bitLength, 8192);
      expect(alice.g, BigInt.two);
      expect(
        await alice.computeSecretAsync(bob.e),
        await bob.computeSecretAsync(alice.e),
      );
    });

    test('SSHKexNist rejects invalid peer point encodings and off-curve points',
        () async {
      sshCryptoBackend = null;
      for (final curveName in ['p256', 'p384', 'p521']) {
        final kex = await SSHKexNist.createAsync(curveName);
        final peer = await SSHKexNist.createAsync(curveName);
        final width = kex.secretByteLength;

        // Empty and wrong length.
        await expectLater(
          kex.computeRawSecretAsync(Uint8List(0)),
          throwsA(isA<SSHHandshakeError>()),
        );
        await expectLater(
          kex.computeRawSecretAsync(Uint8List(10)),
          throwsA(isA<SSHHandshakeError>()),
        );
        // Point at infinity (0x00).
        await expectLater(
          kex.computeRawSecretAsync(Uint8List.fromList([0x00])),
          throwsA(isA<SSHHandshakeError>()),
        );
        // Hybrid encoding (0x06 / 0x07) must be rejected on both sync and async.
        final hybrid = Uint8List.fromList(peer.publicKey)..[0] = 0x06;
        expect(
          () => kex.computeSecret(hybrid),
          throwsA(isA<SSHHandshakeError>()),
        );
        await expectLater(
          kex.computeRawSecretAsync(hybrid),
          throwsA(isA<SSHHandshakeError>()),
        );
        // Off-curve uncompressed point: pointycastle alone does not check
        // y^2 == x^3 + a*x + b (mod p), so we verify our explicit check catches it.
        final offCurve = Uint8List.fromList(peer.publicKey)
          ..[1 + 2 * width - 1] ^= 1;
        expect(
          () => kex.computeSecret(offCurve),
          throwsA(isA<SSHHandshakeError>()),
        );
        await expectLater(
          kex.computeRawSecretAsync(offCurve),
          throwsA(isA<SSHHandshakeError>()),
        );

        kex.clear();
        peer.clear();
        expect(() => kex.computeSecret(peer.publicKey), throwsStateError);
        await expectLater(
          kex.computeRawSecretAsync(peer.publicKey),
          throwsStateError,
        );
      }
    });

    test(
        'SSHKexMlKemNist preserves leading zeroes in K_CL, rejects off-curve points, pins backend, and rejects reuse after clear',
        () async {
      final leadingZeroP384 = Uint8List(48)..[47] = 0x5a;
      final backend = _MockPqcBackend(overrideEcdhSecret: leadingZeroP384);
      sshCryptoBackend = backend;

      final client =
          await SSHKexMlKemNist.createMlKem1024NistP384Async(backend);
      // Swap global backend away: pinned backend must still be used.
      sshCryptoBackend = null;

      final clientEk = client.publicKey.sublist(0, 1568);
      final (ct, kPq) = backend.mlKem1024Encapsulate(clientEk)!;
      final serverEc = SSHKexNist.p384();
      final sReply = Uint8List(1568 + 97)
        ..setRange(0, 1568, ct)
        ..setRange(1568, 1568 + 97, serverEc.publicKey);
      final secret = await client.computeSecretAsync(sReply);
      final expected = SHA384Digest().process(
        Uint8List(80)
          ..setRange(0, 32, kPq)
          ..setRange(32, 80, leadingZeroP384),
      );
      expect(secret, expected);
      client.clear();
      await expectLater(client.computeSecretAsync(sReply), throwsStateError);

      // Pure-Dart ECDH path must reject off-curve server EC public keys.
      final plainBackend = _MockPqcBackend();
      final client2 =
          await SSHKexMlKemNist.createMlKem1024NistP384Async(plainBackend);
      final (ct2, _) = plainBackend
          .mlKem1024Encapsulate(client2.publicKey.sublist(0, 1568))!;
      final badEcPub = Uint8List.fromList(serverEc.publicKey)..[96] ^= 1;
      final badReply = Uint8List(1568 + 97)
        ..setRange(0, 1568, ct2)
        ..setRange(1568, 1568 + 97, badEcPub);
      await expectLater(
        client2.computeSecretAsync(badReply),
        throwsA(isA<SSHHandshakeError>()),
      );
      client2.clear();
    });

    test(
        'SSHKexSntrup761X25519 rejects low-order X25519 peer key, pins backend, and rejects reuse after clear',
        () async {
      final fixedX25519 = Uint8List(32)..[31] = 0x77;
      final backend = _MockPqcBackend(overrideX25519Secret: fixedX25519);
      sshCryptoBackend = backend;

      final client = await SSHKexSntrup761X25519.createAsync(backend);
      sshCryptoBackend = null;

      final clientPk = client.publicKey.sublist(0, 1158);
      final (ct, kPq) = backend.sntrup761Encapsulate(clientPk)!;
      final serverX25519 = SSHKexX25519();
      final sReply = Uint8List(1039 + 32)
        ..setRange(0, 1039, ct)
        ..setRange(1039, 1039 + 32, serverX25519.publicKey);
      final secret = await client.computeSecretAsync(sReply);
      final expected = SHA512Digest().process(
        Uint8List(64)
          ..setRange(0, 32, kPq)
          ..setRange(32, 64, fixedX25519),
      );
      expect(secret, expected);
      client.clear();
      await expectLater(client.computeSecretAsync(sReply), throwsStateError);

      // Low-order all-zero X25519 peer public key must be rejected.
      final plainBackend = _MockPqcBackend();
      final client2 = await SSHKexSntrup761X25519.createAsync(plainBackend);
      final (ct2, _) = plainBackend
          .sntrup761Encapsulate(client2.publicKey.sublist(0, 1158))!;
      final badReply = Uint8List(1039 + 32)
        ..setRange(0, 1039, ct2)
        ..setRange(1039, 1039 + 32, Uint8List(32));
      await expectLater(
        client2.computeSecretAsync(badReply),
        throwsA(isA<SSHHandshakeError>()),
      );
      client2.clear();
    });

    test(
        'SSHTransport completes full handshakes for mlkem1024nistp384, mlkem768nistp256, sntrup761, and rejects duplicate KEX_REPLY',
        () async {
      final backend = _MockPqcBackend();
      sshCryptoBackend = backend;
      final edSigning = ed25519.SigningKey.generate();
      final hostKey = OpenSSHEd25519KeyPair(
        Uint8List.fromList(edSigning.verifyKey.asTypedList),
        Uint8List.fromList(edSigning.asTypedList),
        'host',
      );
      final hostBlob = hostKey.toPublicKey().encode();

      for (final kexType in [
        SSHKexType.mlkem1024nistp384,
        SSHKexType.mlkem768nistp256,
        SSHKexType.sntrup761x25519,
        SSHKexType.sntrup761x25519Openssh,
      ]) {
        final transport = SSHTransport(
          _NullSocket(),
          onVerifyHostKey: (_, __) => true,
        )..receivedVersion('SSH-2.0-OpenSSH_10.6');
        final serverKexInit = SSH_Message_KexInit(
          kexAlgorithms: [kexType.name],
          serverHostKeyAlgorithms: [SSHHostkeyType.ed25519.name],
          encryptionClientToServer: [SSHCipherType.aes192ctr.name],
          encryptionServerToClient: [SSHCipherType.aes192ctr.name],
          macClientToServer: [SSHMacType.hmacSha256.name],
          macServerToClient: [SSHMacType.hmacSha256.name],
          compressionClientToServer: const ['none'],
          compressionServerToClient: const ['none'],
          firstKexPacketFollows: false,
        ).encode();
        await transport.handleMessageKexInit(serverKexInit);
        final cInit = transport.kexPublicKey!;

        late Uint8List sReply;
        late Uint8List sharedSecret;
        if (kexType == SSHKexType.mlkem1024nistp384) {
          final (ct, kPq) =
              backend.mlKem1024Encapsulate(cInit.sublist(0, 1568))!;
          final srv = SSHKexNist.p384();
          final kCl = await srv.computeRawSecretAsync(cInit.sublist(1568));
          sReply = Uint8List(1568 + 97)
            ..setRange(0, 1568, ct)
            ..setRange(1568, 1568 + 97, srv.publicKey);
          sharedSecret = SHA384Digest().process(
            Uint8List(80)
              ..setRange(0, 32, kPq)
              ..setRange(32, 80, kCl),
          );
        } else if (kexType == SSHKexType.mlkem768nistp256) {
          final (ct, kPq) =
              backend.mlKem768Encapsulate(cInit.sublist(0, 1184))!;
          final srv = SSHKexNist.p256();
          final kCl = await srv.computeRawSecretAsync(cInit.sublist(1184));
          sReply = Uint8List(1088 + 65)
            ..setRange(0, 1088, ct)
            ..setRange(1088, 1088 + 65, srv.publicKey);
          sharedSecret = SHA256Digest().process(
            Uint8List(64)
              ..setRange(0, 32, kPq)
              ..setRange(32, 64, kCl),
          );
        } else {
          final (ct, kPq) =
              backend.sntrup761Encapsulate(cInit.sublist(0, 1158))!;
          final srv = SSHKexX25519();
          final kCl = await srv.computeRawSecretAsync(cInit.sublist(1158));
          sReply = Uint8List(1039 + 32)
            ..setRange(0, 1039, ct)
            ..setRange(1039, 1039 + 32, srv.publicKey);
          sharedSecret = SHA512Digest().process(
            Uint8List(64)
              ..setRange(0, 32, kPq)
              ..setRange(32, 64, kCl),
          );
        }

        final exchangeHash = SSHKexUtils.computeExchangeHash(
          digest: kexType.createDigest(),
          clientVersion: transport.localVersion,
          serverVersion: 'SSH-2.0-OpenSSH_10.6',
          clientKexInit: transport.localKexInit!,
          serverKexInit: serverKexInit,
          hostKey: hostBlob,
          clientPublicKey: cInit,
          serverPublicKey: sReply,
          sharedSecretBytes: sharedSecret,
        );
        final replyPayload = SSH_Message_KexECDH_Reply(
          hostPublicKey: hostBlob,
          ecdhPublicKey: sReply,
          signature: hostKey.sign(exchangeHash).encode(),
        ).encode();

        await transport.handleMessageKexReply(replyPayload);
        // A duplicate KEX_REPLY before NEWKEYS must be rejected rather than
        // reusing cleared ephemeral secrets.
        await expectLater(
          transport.handleMessageKexReply(replyPayload),
          throwsA(isA<SSHStateError>()),
          reason: '${kexType.name} duplicate KEX_REPLY',
        );
        await transport.handleMessageNewKeys();
        expect(transport.encryptCipher, isNotNull, reason: kexType.name);
        expect(transport.decryptCipher, isNotNull, reason: kexType.name);
      }
    });
  });
}
