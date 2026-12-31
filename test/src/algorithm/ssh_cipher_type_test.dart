import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/ssh_algorithm.dart';
import 'package:test/test.dart';

void main() {
  testCipher(SSHCipherType.aes128cbc);
  testCipher(SSHCipherType.aes192cbc);
  testCipher(SSHCipherType.aes256cbc);
  testCipher(SSHCipherType.aes128ctr);
  testCipher(SSHCipherType.aes192ctr);
  testCipher(SSHCipherType.aes256ctr);
  testAEADCipher(SSHCipherType.aes128gcm);
  testAEADCipher(SSHCipherType.aes256gcm);
  testAEADCipher(SSHCipherType.chacha20poly1305);
  group('SSHAlgorithm', () {
    test('toString() returns correct format', () {
      final algorithm = SSHKexType.x25519;
      expect(algorithm.toString(), equals(SSHKexType.x25519.toString()));
    });
  });

  group('SSHAlgorithmList extension', () {
    test('toNameList() returns list of names', () {
      final algorithms = [SSHKexType.x25519, SSHKexType.nistp521];
      final names = algorithms.toNameList();
      expect(names, equals([SSHKexType.x25519.name, SSHKexType.nistp521.name]));
    });

    test('getByName() returns correct algorithm', () {
      final algorithms = [SSHKexType.x25519, SSHKexType.nistp521];
      final algorithm = algorithms.getByName(SSHKexType.nistp521.name);
      expect(algorithm, isNotNull);
      expect(algorithm!.name, equals(SSHKexType.nistp521.name));
    });

    test('getByName() returns null when not found', () {
      final algorithms = [SSHKexType.x25519, SSHKexType.nistp521];
      final algorithm = algorithms.getByName('nonexistent');
      expect(algorithm, isNull);
    });
  });

  group('AEAD cipher metadata', () {
    test('AES-GCM ciphers are marked as AEAD', () {
      expect(SSHCipherType.aes128gcm.isAead, isTrue);
      expect(SSHCipherType.aes256gcm.isAead, isTrue);
      expect(SSHCipherType.aes128gcm.ivSize, 12);
      expect(SSHCipherType.aes128gcm.aeadTagSize, 16);
    });

    test('AEAD ciphers do not expose BlockCipher API', () {
      expect(
        () => SSHCipherType.aes128gcm.createCipher(
          Uint8List(SSHCipherType.aes128gcm.keySize),
          Uint8List(SSHCipherType.aes128gcm.ivSize),
          forEncryption: true,
        ),
        throwsA(isA<UnsupportedError>()),
      );
    });

    test('fromName resolves AES-GCM ciphers', () {
      expect(
        SSHCipherType.fromName('aes128-gcm@openssh.com'),
        SSHCipherType.aes128gcm,
      );
      expect(
        SSHCipherType.fromName('aes256-gcm@openssh.com'),
        SSHCipherType.aes256gcm,
      );
    });
  });

  test('Default values are set correctly', () {
    final algorithms = SSHAlgorithms();

    expect(SSHKexType.mlkem768x25519.name, 'mlkem768x25519-sha256');
    expect(SSHKexType.mlkem1024nistp384.name, 'mlkem1024nistp384-sha384');
    expect(SSHKexType.mlkem768nistp256.name, 'mlkem768nistp256-sha256');
    expect(SSHKexType.sntrup761x25519.name, 'sntrup761x25519-sha512');
    expect(
      SSHKexType.sntrup761x25519Openssh.name,
      'sntrup761x25519-sha512@openssh.com',
    );
    expect(SSHKexType.dh18Sha512.name, 'diffie-hellman-group18-sha512');
    expect(SSHKexType.x25519Rfc.name, 'curve25519-sha256');
    expect(algorithms.kex.toNameList().first, 'mlkem768x25519-sha256');

    expect(
        algorithms.kex,
        equals([
          SSHKexType.mlkem768x25519,
          SSHKexType.mlkem1024nistp384,
          SSHKexType.mlkem768nistp256,
          SSHKexType.sntrup761x25519,
          SSHKexType.sntrup761x25519Openssh,
          SSHKexType.nistp384,
          SSHKexType.nistp521,
          SSHKexType.x25519Rfc,
          SSHKexType.x25519,
          SSHKexType.nistp256,
          SSHKexType.dh18Sha512,
          SSHKexType.dh16Sha512,
          SSHKexType.dh14Sha256,
          SSHKexType.dhGexSha256,
        ]));

    expect(
        algorithms.hostkey,
        equals([
          SSHHostkeyType.mldsa44Ed25519Cert,
          SSHHostkeyType.mldsa44Ed25519,
          SSHHostkeyType.mldsa87P384Cert,
          SSHHostkeyType.mldsa87P384,
          SSHHostkeyType.ecdsa384Cert,
          SSHHostkeyType.ecdsa384,
          SSHHostkeyType.ecdsa521Cert,
          SSHHostkeyType.ecdsa521,
          SSHHostkeyType.ed25519Cert,
          SSHHostkeyType.ed25519,
          SSHHostkeyType.ecdsa256Cert,
          SSHHostkeyType.ecdsa256,
          SSHHostkeyType.rsaSha512Cert,
          SSHHostkeyType.rsaSha512,
          SSHHostkeyType.rsaSha256Cert,
          SSHHostkeyType.rsaSha256,
        ]));

    expect(SSHPubkeyType.mldsa87P384.name, 'ssh-mldsa87-p384');
    expect(SSHPubkeyType.mldsa87P384Cert.name, 'ssh-mldsa87-p384-cert');
    expect(SSHPubkeyType.mldsa87P384Cert.certified, SSHPubkeyType.mldsa87P384);
    expect(
        algorithms.pubkey,
        equals([
          SSHPubkeyType.mldsa44Ed25519Cert,
          SSHPubkeyType.mldsa44Ed25519,
          SSHPubkeyType.mldsa87P384Cert,
          SSHPubkeyType.mldsa87P384,
          SSHPubkeyType.ecdsa384Cert,
          SSHPubkeyType.ecdsa384,
          SSHPubkeyType.ecdsa521Cert,
          SSHPubkeyType.ecdsa521,
          SSHPubkeyType.ed25519Cert,
          SSHPubkeyType.ed25519,
          SSHPubkeyType.ecdsa256Cert,
          SSHPubkeyType.ecdsa256,
          SSHPubkeyType.skEd25519Cert,
          SSHPubkeyType.skEd25519,
          SSHPubkeyType.skEcdsa256Cert,
          SSHPubkeyType.skEcdsa256,
          SSHPubkeyType.rsaSha256Cert,
          SSHPubkeyType.rsaSha256,
        ]));

    expect(
        algorithms.cipher,
        equals([
          SSHCipherType.aes256ctr,
          SSHCipherType.aes192ctr,
          SSHCipherType.aes128ctr,
          // ChaCha20-Poly1305 outranks GCM: pointycastle's GHASH is far
          // slower than its ChaCha20, and on an AEAD-only server this order
          // is what decides the connection's throughput.
          SSHCipherType.chacha20poly1305,
          SSHCipherType.aes256gcm,
          SSHCipherType.aes128gcm,
        ]));

    expect(
        algorithms.mac,
        equals([
          SSHMacType.hmacSha256Etm,
          SSHMacType.hmacSha512Etm,
          SSHMacType.hmacSha256,
          SSHMacType.hmacSha512,
        ]));
  });
}

void testCipher(SSHCipherType type) {
  test('$type encrypt/decrypt', () {
    final key = Uint8List(type.keySize);
    final iv = Uint8List(type.blockSize);
    final encrypter = type.createCipher(key, iv, forEncryption: true);
    final decrypter = type.createCipher(key, iv, forEncryption: false);

    final plainText = Uint8List(type.blockSize * 100);
    for (var i = 0; i < plainText.length; i++) {
      plainText[i] = i & 0xff;
    }

    final cipherText = encrypter.processAll(plainText);
    final decrypted = decrypter.processAll(cipherText);

    expect(decrypted, plainText);
  });

  test('$type rejects invalid key length', () {
    expect(
      () => type.createCipher(
        Uint8List(type.keySize - 1),
        Uint8List(type.blockSize),
        forEncryption: true,
      ),
      throwsA(isA<ArgumentError>()),
    );
  });

  test('$type rejects invalid IV length', () {
    expect(
      () => type.createCipher(
        Uint8List(type.keySize),
        Uint8List(type.ivSize - 1),
        forEncryption: true,
      ),
      throwsA(isA<ArgumentError>()),
    );
  });

  // test('$type needs init after reset', () {
  //   final key = Uint8List(type.keySize);
  //   final iv = Uint8List(type.blockSize);
  //   final encrypter = type.createCipher(key, iv, forEncryption: true);
  //   encrypter.processAll(Uint8List(type.blockSize));
  //   encrypter.reset();
  //   expect(
  //     () => encrypter.processAll(Uint8List(type.blockSize)),
  //     throwsA(isA<StateError>()),
  //   );
  // });
}

void testAEADCipher(SSHCipherType type) {
  test('$type AEAD encrypt/decrypt', () {
    expect(type.isAead, isTrue, reason: 'Expected AEAD cipher');

    final key = Uint8List(type.keySize);
    final nonce = Uint8List(
        12); // AEAD (GCM/ChaCha20-Poly1305) typically uses 12-byte nonce
    final aad = Uint8List.fromList('additional data'.codeUnits);
    final plainText = Uint8List.fromList('Hello, AEAD cipher!'.codeUnits);

    // ENCRYPTION (AAD is provided via AEADParameters)
    final encrypter =
        type.createAEADCipher(key, nonce, forEncryption: true, aad: aad);

    Uint8List encryptedWithTag;
    if (type.name.contains('gcm')) {
      // GCM supports one-shot process returning ciphertext+tag
      encryptedWithTag = encrypter.process(plainText);
      expect(
          encryptedWithTag.length, equals(plainText.length + type.aeadTagSize));
    } else {
      // ChaCha20-Poly1305 requires doFinal to append tag
      final outLen = encrypter.getOutputSize(plainText.length);
      encryptedWithTag = Uint8List(outLen);
      var written = encrypter.processBytes(
          plainText, 0, plainText.length, encryptedWithTag, 0);
      written += encrypter.doFinal(encryptedWithTag, written);
      expect(written, equals(plainText.length + type.aeadTagSize));
      // Trim if underlying allocated larger buffer
      if (written != encryptedWithTag.length) {
        encryptedWithTag = Uint8List.sublistView(encryptedWithTag, 0, written);
      }
    }

    // DECRYPTION (AAD is provided via AEADParameters)
    final decrypter =
        type.createAEADCipher(key, nonce, forEncryption: false, aad: aad);

    if (type.name.contains('gcm')) {
      final decrypted = decrypter.process(encryptedWithTag);
      expect(decrypted, equals(plainText));
    } else {
      final decOutLen = decrypter.getOutputSize(encryptedWithTag.length);
      final decrypted = Uint8List(decOutLen);
      var dwritten = decrypter.processBytes(
          encryptedWithTag, 0, encryptedWithTag.length, decrypted, 0);
      dwritten += decrypter.doFinal(decrypted, dwritten);
      expect(dwritten, equals(plainText.length));
      expect(decrypted, equals(plainText));
    }
  });
}
