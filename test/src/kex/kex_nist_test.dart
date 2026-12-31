import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:pointycastle/ecc/curves/prime256v1.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:test/test.dart';

class _FakeEcdhBackend extends SSHCryptoBackend {
  Uint8List? lastPrivBytes;

  @override
  (Uint8List, Uint8List)? ecdhKeyPair(String curveId) {
    if (curveId != 'nistp256') return null;
    final privBytes = Uint8List(32)..[31] = 7;
    final pubBytes =
        (ECCurve_secp256r1().G * BigInt.from(7))!.getEncoded(false);
    lastPrivBytes = privBytes;
    return (privBytes, pubBytes);
  }
}

void main() {
  test('SSHKexECDH.nistp256', () {
    final kex1 = SSHKexNist.p256();
    final kex2 = SSHKexNist.p256();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });

  test('SSHKexECDH.nistp384', () {
    final kex1 = SSHKexNist.p384();
    final kex2 = SSHKexNist.p384();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });

  test('SSHKexECDH.nistp521', () {
    final kex1 = SSHKexNist.p521();
    final kex2 = SSHKexNist.p521();
    final secret1 = kex1.computeSecret(kex2.publicKey);
    final secret2 = kex2.computeSecret(kex1.publicKey);
    expect(secret1, secret2);
  });

  group('SSHKexNist', () {
    test('generate keys and compute shared secret (P-256)', () {
      final kex = SSHKexNist.p256();
      final remoteKex = SSHKexNist.p256();

      final secret1 = kex.computeSecret(remoteKex.publicKey);
      final secret2 = remoteKex.computeSecret(kex.publicKey);

      expect(secret1, equals(secret2), reason: 'Shared secrets do not match.');
    });

    test('generate keys and compute shared secret (P-384)', () {
      final kex = SSHKexNist.p384();
      final remoteKex = SSHKexNist.p384();

      final secret1 = kex.computeSecret(remoteKex.publicKey);
      final secret2 = remoteKex.computeSecret(kex.publicKey);

      expect(secret1, equals(secret2), reason: 'Shared secrets do not match.');
    });

    test('generate keys and compute shared secret (P-521)', () {
      final kex = SSHKexNist.p521();
      final remoteKex = SSHKexNist.p521();

      final secret1 = kex.computeSecret(remoteKex.publicKey);
      final secret2 = remoteKex.computeSecret(kex.publicKey);

      expect(secret1, equals(secret2), reason: 'Shared secrets do not match.');
    });

    test('generate private key within valid range', () {
      final kex = SSHKexNist.p256();
      final privateKey = kex.privateKey;

      expect(privateKey, isNot(equals(BigInt.zero)),
          reason: 'Private key should not be zero.');
      expect(privateKey < kex.curve.n, isTrue,
          reason: 'Private key should be less than curve order.');
    });

    test('clear releases privateKey on generated and native keypair paths',
        () async {
      final peer = SSHKexNist.p256();

      // Sync generated-key path.
      final syncKex = SSHKexNist.p256();
      expect(syncKex.privateKey, isNot(equals(BigInt.zero)));
      syncKex.clear();
      expect(() => syncKex.privateKey, throwsStateError);
      expect(() => syncKex.computeSecret(peer.publicKey), throwsStateError);
      await expectLater(
        syncKex.computeRawSecretAsync(peer.publicKey),
        throwsStateError,
      );

      // Async generated-key path.
      final asyncKex = await SSHKexNist.p256Async();
      expect(asyncKex.privateKey, isNot(equals(BigInt.zero)));
      asyncKex.clear();
      expect(() => asyncKex.privateKey, throwsStateError);
      expect(() => asyncKex.computeSecret(peer.publicKey), throwsStateError);
      await expectLater(
        asyncKex.computeRawSecretAsync(peer.publicKey),
        throwsStateError,
      );

      // Native-keypair path.
      final backend = _FakeEcdhBackend();
      final nativeKex = await SSHKexNist.p256Async(backend: backend);
      expect(
        nativeKex.privateKey,
        equals(decodeBigIntWithSign(1, backend.lastPrivBytes!)),
      );
      expect(nativeKex.privateKey, equals(BigInt.from(7)));
      nativeKex.clear();
      expect(backend.lastPrivBytes!.every((b) => b == 0), isTrue);
      expect(() => nativeKex.privateKey, throwsStateError);
      expect(() => nativeKex.computeSecret(peer.publicKey), throwsStateError);
      await expectLater(
        nativeKex.computeRawSecretAsync(peer.publicKey),
        throwsStateError,
      );
    });
  });

  group('SSHKexNist (Async)', () {
    test('generate keys and compute shared secret asynchronously (P-256)',
        () async {
      final kex1 = await SSHKexNist.p256Async();
      final kex2 = await SSHKexNist.p256Async();
      final secret1 = await kex1.computeSecretAsync(kex2.publicKey);
      final secret2 = await kex2.computeSecretAsync(kex1.publicKey);
      expect(secret1, equals(secret2));
    });

    test('generate keys and compute shared secret asynchronously (P-384)',
        () async {
      final kex1 = await SSHKexNist.p384Async();
      final kex2 = await SSHKexNist.p384Async();
      final secret1 = await kex1.computeSecretAsync(kex2.publicKey);
      final secret2 = await kex2.computeSecretAsync(kex1.publicKey);
      expect(secret1, equals(secret2));
    });

    test('generate keys and compute shared secret asynchronously (P-521)',
        () async {
      final kex1 = await SSHKexNist.p521Async();
      final kex2 = await SSHKexNist.p521Async();
      final secret1 = await kex1.computeSecretAsync(kex2.publicKey);
      final secret2 = await kex2.computeSecretAsync(kex1.publicKey);
      expect(secret1, equals(secret2));
    });

    test('supports PointyCastle ECCurve_prime256v1 alias via software fallback',
        () {
      final kex1 = SSHKexNist(curve: ECCurve_prime256v1(), secretBits: 256);
      final kex2 = SSHKexNist.p256();
      expect(
        kex1.computeSecret(kex2.publicKey),
        equals(kex2.computeSecret(kex1.publicKey)),
      );
    });
  });
}
