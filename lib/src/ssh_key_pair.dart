import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:asn1lib/asn1lib.dart';
import 'package:convert/convert.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa44_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa87_p384.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/bcrypt.dart';
import 'package:dartssh2/src/utils/cipher_ext.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pinenacl/ed25519.dart' as ed25519;
import 'package:pointycastle/export.dart';

/// `bcrypt_pbkdf`, through [sshCryptoBackend] when it offers one.
///
/// Both callers want the same thing — a key and an IV cut from one derived
/// buffer — and reading and writing an encrypted key have to derive it the same
/// way or a key this wrote is a key this cannot open. One function is what
/// makes that structural rather than remembered.
Uint8List _bcryptPbkdf(
  Uint8List passphrase,
  Uint8List salt,
  int rounds,
  int outputLength,
) {
  final native = sshCryptoBackend?.bcryptPbkdf(
    passphrase,
    salt,
    rounds,
    outputLength,
  );
  if (native != null) {
    if (native.length != outputLength) {
      throw StateError(
        'SSHCryptoBackend.bcryptPbkdf returned ${native.length} bytes for an '
        'output length of $outputLength',
      );
    }
    // Both callers cut a key and an IV out of this with `Uint8List.view` from
    // offset zero of its *buffer*, which is where the data starts only when
    // the list owns that buffer. A backend may hand back a view into a larger
    // one — FFI bindings often do — and the key and IV would then be read from
    // whatever precedes it, silently and only for that backend.
    return native.offsetInBytes == 0 ? native : Uint8List.fromList(native);
  }

  final out = Uint8List(outputLength);
  bcrypt_pbkdf(
    passphrase,
    passphrase.lengthInBytes,
    salt,
    salt.lengthInBytes,
    out,
    out.lengthInBytes,
    rounds,
  );
  return out;
}

abstract class SSHKeyPair {
  /// Decodes private key pair(s) from [pemText].
  ///
  /// Throws [SSHKeyDecodeError] if [pemText] is malformed, [SSHKeyDecryptError]
  /// if [passphrase] is wrong, and [UnsupportedError] for an unsupported key
  /// type or cipher.
  static List<SSHKeyPair> fromPem(String pemText, [String? passphrase]) =>
      _reportMalformed(() {
        final pem = SSHPem.decode(pemText);
        switch (pem.type) {
          case 'OPENSSH PRIVATE KEY':
            final pairs = OpenSSHKeyPairs.decode(pem.content);
            return pairs.getPrivateKeys(passphrase);
          case 'RSA PRIVATE KEY':
            final pair = RsaKeyPair.decode(pem);
            return [pair.getPrivateKeys(passphrase)];
          case 'EC PRIVATE KEY':
            final pair = EcKeyPair.decode(pem);
            return [pair.getPrivateKeys(passphrase)];
          default:
            throw UnsupportedError('Unsupported key type: ${pem.type}');
        }
      });

  /// Determines whether the private key in [pemText] is passphrase-protected.
  ///
  /// Throws [SSHKeyDecodeError] if [pemText] is malformed, and
  /// [UnsupportedError] for an unsupported key type.
  static bool isEncryptedPem(String pemText) => _reportMalformed(() {
        final pem = SSHPem.decode(pemText);
        switch (pem.type) {
          case 'OPENSSH PRIVATE KEY':
            final pairs = OpenSSHKeyPairs.decode(pem.content);
            return pairs.isEncrypted;
          case 'RSA PRIVATE KEY':
            final pair = RsaKeyPair.decode(pem);
            return pair.isEncrypted;
          case 'EC PRIVATE KEY':
            final pair = EcKeyPair.decode(pem);
            return pair.isEncrypted;
          default:
            throw UnsupportedError('Unsupported key type: ${pem.type}');
        }
      });

  static T _reportMalformed<T>(T Function() decode) {
    try {
      return decode();
    } on FormatException catch (e) {
      throw SSHKeyDecodeError('Malformed private key', e);
    } on SSHPacketError catch (e) {
      throw SSHKeyDecodeError('Malformed private key', e);
    }
  }

  /// [name] is the name of the algorithm used when saving the key. This only
  /// affects how the key is serialized.
  String get name;

  /// [type] indicates not only the encoding of the key, but also the the
  /// algorithm used when signing. Until now only RSA keys have [type]s that are
  /// different from [name].
  String get type;

  SSHHostKey toPublicKey();

  SSHSignature sign(Uint8List data);

  String toPem();
}

/// An RSA key pair capable of signing under any RSA signature algorithm
/// (`rsa-sha2-256`, `rsa-sha2-512`, or legacy SHA-1 `ssh-rsa`).
abstract interface class SSHRsaKeyPair implements SSHKeyPair {
  SSHRsaSignature signWith(Uint8List data, String signatureType);
}

class OpenSSHKeyPairs {
  static const magic = 'openssh-key-v1';

  /// Name of the algorithm used to encrypt the private key. 'none' means no
  /// encryption.
  final String cipherName;

  /// Key derivation function used to derive the encryption key. 'none' means
  /// no key derivation thus no encryption.
  final String kdfName;

  /// Options for the key derivation function.
  final OpenSSHKdfOptions? kdfOptions;

  /// List of public keys.
  final List<Uint8List> publicKeys;

  /// List of private keys.
  final Uint8List privateKeyBlob;

  /// Whether the private key is encrypted.
  bool get isEncrypted => cipherName != 'none';

  OpenSSHKeyPairs({
    required this.cipherName,
    required this.kdfName,
    required this.kdfOptions,
    required this.publicKeys,
    required this.privateKeyBlob,
  });

  OpenSSHKeyPairs.unencrypted({
    required this.publicKeys,
    required this.privateKeyBlob,
  })  : cipherName = 'none',
        kdfName = 'none',
        kdfOptions = null;

  /// The counterpart of [_decryptPrivateKeyBlob]: a container only
  /// [passphrase] can open.
  ///
  /// `aes256-ctr` keyed by `bcrypt_pbkdf`, which is what `ssh-keygen` writes
  /// and therefore what every other tool is known to read. [rounds] is its
  /// default of 16.
  ///
  /// [unencryptedPrivateKeyBlob] is padded here rather than by the caller,
  /// because how much padding it needs depends on the cipher: the whole blob
  /// is encrypted, and a partial block cannot be.
  factory OpenSSHKeyPairs.encrypted({
    required List<Uint8List> publicKeys,
    required Uint8List unencryptedPrivateKeyBlob,
    required String passphrase,
    int rounds = 16,
    Random? random,
  }) {
    if (passphrase.isEmpty) {
      throw ArgumentError.value(passphrase, 'passphrase', 'must not be empty');
    }

    const cipher = SSHCipherType.aes256ctr;
    final rng = random ?? Random.secure();
    final salt = Uint8List.fromList(
      List<int>.generate(16, (_) => rng.nextInt(256)),
    );

    final padded = BytesBuilder()..add(unencryptedPrivateKeyBlob);
    // Bytes 1, 2, 3, … — the same padding the unencrypted form uses, to the
    // cipher's block size rather than to 8.
    for (var i = 0; padded.length % cipher.blockSize != 0; i++) {
      padded.addByte(i + 1);
    }

    final kdfOptions = OpenSSHBcryptKdfOptions(salt, rounds);
    final passphraseBytes = Uint8List.fromList(utf8.encode(passphrase));
    final kdfHash = _bcryptPbkdf(
      passphraseBytes,
      salt,
      rounds,
      cipher.keySize + cipher.ivSize,
    );

    final key = Uint8List.view(kdfHash.buffer, 0, cipher.keySize);
    final iv = Uint8List.view(kdfHash.buffer, cipher.keySize, cipher.ivSize);
    final encrypted = cipher
        .createCipher(key, iv, forEncryption: true)
        .processAll(padded.takeBytes());

    return OpenSSHKeyPairs(
      cipherName: cipher.name,
      kdfName: 'bcrypt',
      kdfOptions: kdfOptions,
      publicKeys: publicKeys,
      privateKeyBlob: encrypted,
    );
  }

  factory OpenSSHKeyPairs.decode(Uint8List keyBlob) {
    final reader = SSHMessageReader(keyBlob);
    final actualMagic = reader.readBytes(magic.length);
    if (!actualMagic.equals(magic.codeUnits)) {
      throw FormatException('Invalid magic: ${latin1.decode(actualMagic)}');
    }
    reader.readUint8(); // terminator of magic
    final cipher = reader.readUtf8();
    final kdfName = reader.readUtf8();

    late final OpenSSHBcryptKdfOptions? kdfOptions;
    final kdfOptionsBlock = reader.readString();

    if (cipher == 'none') {
      kdfOptions = null;
    } else if (kdfName == 'bcrypt') {
      kdfOptions = OpenSSHBcryptKdfOptions.decode(kdfOptionsBlock);
    } else {
      throw UnsupportedError('Unsupported key derivation function: $kdfName');
    }

    final keyCount = reader.readUint32();
    final publicKeys = <Uint8List>[];
    for (var i = 0; i < keyCount; i++) {
      publicKeys.add(reader.readString());
    }

    final privateKeysBlob = reader.readString();

    return OpenSSHKeyPairs(
      cipherName: cipher,
      kdfName: kdfName,
      kdfOptions: kdfOptions,
      publicKeys: publicKeys,
      privateKeyBlob: privateKeysBlob,
    );
  }

  List<SSHKeyPair> getPrivateKeys([String? passphrase]) {
    late Uint8List unencryptedKeys;

    if (isEncrypted) {
      if (passphrase == null) {
        throw SSHKeyDecryptError('Private key is encrypted');
      }
      final passphraseBytes = Utf8Encoder().convert(passphrase);
      unencryptedKeys = _decryptPrivateKeyBlob(privateKeyBlob, passphraseBytes);
    } else {
      if (passphrase != null) {
        throw ArgumentError('Passphrase is not required for unencrypted keys');
      }
      unencryptedKeys = privateKeyBlob;
    }

    final reader = SSHMessageReader(unencryptedKeys);
    final checkInt1 = reader.readUint32();
    final checkInt2 = reader.readUint32();
    if (checkInt1 != checkInt2) {
      if (isEncrypted) {
        throw SSHKeyDecryptError('Invalid passphrase');
      } else {
        throw SSHKeyDecryptError('Invalid private key');
      }
    }

    final keypairs = <SSHKeyPair>[];
    for (var i = 0; i < publicKeys.length; i++) {
      final type = reader.readUtf8();
      switch (type) {
        case 'ssh-rsa':
          keypairs.add(OpenSSHRsaKeyPair.readFrom(reader));
          break;
        case 'ssh-ed25519':
          keypairs.add(OpenSSHEd25519KeyPair.readFrom(reader));
          break;
        case 'ssh-mldsa44-ed25519':
          keypairs.add(OpenSSHMldsa44Ed25519KeyPair.readFrom(reader));
          break;
        case 'ssh-mldsa87-p384':
          keypairs.add(OpenSSHMldsa87P384KeyPair.readFrom(reader));
          break;
        case 'ecdsa-sha2-nistp256':
        case 'ecdsa-sha2-nistp384':
        case 'ecdsa-sha2-nistp521':
          keypairs.add(OpenSSHEcdsaKeyPair.readFrom(reader));
          break;
        default:
          throw UnsupportedError('Unsupported key type: $type');
      }
    }

    return keypairs;
  }

  String toPem() {
    final writer = SSHMessageWriter();
    writer.writeBytes(Uint8List.fromList(magic.codeUnits));
    writer.writeUint8(0); // terminator of magic

    writer.writeUtf8(cipherName);
    writer.writeUtf8(kdfName);
    writer.writeString(kdfOptions?.encode() ?? Uint8List(0));

    writer.writeUint32(publicKeys.length);
    for (var i = 0; i < publicKeys.length; i++) {
      writer.writeString(publicKeys[i]);
    }

    writer.writeString(privateKeyBlob);
    return SSHPem('OPENSSH PRIVATE KEY', {}, writer.takeBytes()).encode(70);
  }

  Uint8List _decryptPrivateKeyBlob(Uint8List blob, Uint8List passphrase) {
    final cipher = SSHCipherType.fromName(cipherName);

    if (cipher == null) {
      throw UnsupportedError('Unsupported cipher: $cipherName');
    }

    if (this.kdfOptions is! OpenSSHBcryptKdfOptions) {
      throw UnsupportedError('Unsupported key derivation function: $kdfName');
    }

    final kdfOptions = this.kdfOptions as OpenSSHBcryptKdfOptions;

    final kdfHash = _bcryptPbkdf(
      passphrase,
      kdfOptions.salt,
      kdfOptions.rounds,
      cipher.keySize + cipher.ivSize,
    );

    final key = Uint8List.view(kdfHash.buffer, 0, cipher.keySize);
    final iv = Uint8List.view(kdfHash.buffer, cipher.keySize, cipher.ivSize);

    try {
      if (cipher.isAead) {
        final decryptCipher = cipher.createAEADCipher(key, iv,
            forEncryption: false) as AEADCipher;
        return decryptCipher.processAll(blob);
      } else {
        final decryptCipher =
            cipher.createCipher(key, iv, forEncryption: false);
        return decryptCipher.processAll(blob);
      }
    } catch (e) {
      throw SSHKeyDecryptError('Failed to decrypt private key', e);
    }
  }

  @override
  String toString() {
    return '$runtimeType{cipher: $cipherName, kdf: $kdfName, kdfOptions: $kdfOptions, keys.length: ${publicKeys.length}}';
  }
}

abstract class OpenSSHKdfOptions {
  Uint8List encode();
}

class OpenSSHBcryptKdfOptions implements OpenSSHKdfOptions {
  final Uint8List salt;
  final int rounds;

  OpenSSHBcryptKdfOptions(this.salt, this.rounds);

  factory OpenSSHBcryptKdfOptions.decode(Uint8List data) {
    final reader = SSHMessageReader(data);
    final salt = reader.readString();
    final rounds = reader.readUint32();
    return OpenSSHBcryptKdfOptions(salt, rounds);
  }

  @override
  Uint8List encode() {
    final writer = SSHMessageWriter();
    writer.writeString(salt);
    writer.writeUint32(rounds);
    return writer.takeBytes();
  }

  @override
  String toString() {
    return '$runtimeType{salt: ${latin1.decode(salt)}, rounds: $rounds}';
  }
}

abstract mixin class OpenSSHKeyPair implements SSHKeyPair {
  void writeTo(SSHMessageWriter writer);

  /// This key pair as an `OPENSSH PRIVATE KEY` PEM.
  ///
  /// With a [passphrase], one that only that passphrase opens — see
  /// [OpenSSHKeyPairs.encrypted]. Without one, the plain form, which is what
  /// re-encoding a key that was read from disk produces.
  @override
  String toPem({String? passphrase}) {
    final writer = SSHMessageWriter();
    final checkInt = ByteData.sublistView(randomBytes(4)).getUint32(0);

    writer.writeUint32(checkInt);
    writer.writeUint32(checkInt);
    writer.writeUtf8(name);
    writeTo(writer);

    if (passphrase != null && passphrase.isNotEmpty) {
      // Padded inside, to the cipher's block size rather than to 8.
      return OpenSSHKeyPairs.encrypted(
        publicKeys: [toPublicKey().encode()],
        unencryptedPrivateKeyBlob: writer.takeBytes(),
        passphrase: passphrase,
      ).toPem();
    }

    // pad with bytes 1, 2, 3, ...
    for (var i = 0; writer.length % 8 != 0; i++) {
      writer.writeUint8(i + 1);
    }

    return OpenSSHKeyPairs.unencrypted(
      publicKeys: [toPublicKey().encode()],
      privateKeyBlob: writer.takeBytes(),
    ).toPem();
  }
}

class OpenSSHRsaKeyPair with OpenSSHKeyPair implements SSHRsaKeyPair {
  @override
  final name = 'ssh-rsa';

  @override
  final type = SSHRsaSignatureType.sha256;

  final BigInt n;
  final BigInt e;

  final BigInt d;
  final BigInt iqmp;
  final BigInt p;
  final BigInt q;

  final String comment;

  OpenSSHRsaKeyPair(
    this.n,
    this.e,
    this.d,
    this.iqmp,
    this.p,
    this.q,
    this.comment,
  );

  factory OpenSSHRsaKeyPair.readFrom(SSHMessageReader reader) {
    final n = reader.readMpint();
    final e = reader.readMpint();
    final d = reader.readMpint();
    final iqmp = reader.readMpint();
    final p = reader.readMpint();
    final q = reader.readMpint();
    final comment = reader.readUtf8(allowMalformed: true);
    return OpenSSHRsaKeyPair(n, e, d, iqmp, p, q, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHRsaPublicKey(e, n);
  }

  @override
  SSHRsaSignature sign(Uint8List data) => signWith(data, type);

  @override
  SSHRsaSignature signWith(Uint8List data, String signatureType) {
    return signRsaWithType(
      n: n,
      d: d,
      p: p,
      q: q,
      data: data,
      signatureType: signatureType,
    );
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeMpint(n);
    writer.writeMpint(e);
    writer.writeMpint(d);
    writer.writeMpint(iqmp);
    writer.writeMpint(p);
    writer.writeMpint(q);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return '$runtimeType(comment: "$comment")';
  }
}

class OpenSSHEd25519KeyPair with OpenSSHKeyPair {
  @override
  final name = 'ssh-ed25519';

  @override
  final type = 'ssh-ed25519';

  final Uint8List publicKey;

  final Uint8List privateKey;

  final String comment;

  OpenSSHEd25519KeyPair(this.publicKey, this.privateKey, this.comment);

  factory OpenSSHEd25519KeyPair.readFrom(SSHMessageReader reader) {
    final publicKey = reader.readString();
    final privateKey = reader.readString();
    final comment = reader.readUtf8(allowMalformed: true);
    return OpenSSHEd25519KeyPair(publicKey, privateKey, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHEd25519PublicKey(publicKey);
  }

  @override
  SSHEd25519Signature sign(Uint8List data) {
    final native = sshCryptoBackend?.ed25519Sign(privateKey, data);
    if (native != null) return SSHEd25519Signature(native);

    final signer = ed25519.SigningKey.fromValidBytes(privateKey);
    return SSHEd25519Signature(signer.sign(data).asTypedList.sublist(0, 64));
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeString(publicKey);
    writer.writeString(privateKey);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return '$runtimeType(comment: "$comment")';
  }
}

/// Composite ML-DSA-44 + Ed25519 OpenSSH key pair (`ssh-mldsa44-ed25519`).
///
/// Matches OpenSSH 10.6 `ssh-mldsa-eddsa.c`:
/// - [publicKey] is 1344 bytes: `mldsa44_pk[1312] || ed25519_pk[32]`.
/// - [privateKey] is 64 bytes: `mldsa44_seed[32] || ed25519_seed[32]`.
class OpenSSHMldsa44Ed25519KeyPair with OpenSSHKeyPair {
  @override
  final name = SSHMldsa44Ed25519PublicKey.type;

  @override
  final type = SSHMldsa44Ed25519PublicKey.type;

  final Uint8List publicKey;

  final Uint8List privateKey;

  final String comment;

  OpenSSHMldsa44Ed25519KeyPair(this.publicKey, this.privateKey, this.comment) {
    if (publicKey.length != mldsa44Ed25519PublicKeyLength) {
      throw ArgumentError.value(
        publicKey.length,
        'publicKey.length',
        'must be $mldsa44Ed25519PublicKeyLength bytes',
      );
    }
    if (privateKey.length != mldsa44Ed25519PrivateKeyLength) {
      throw ArgumentError.value(
        privateKey.length,
        'privateKey.length',
        'must be $mldsa44Ed25519PrivateKeyLength bytes',
      );
    }
  }

  /// Generates a fresh composite key pair using [sshCryptoBackend] for the
  /// ML-DSA-44 component.
  static OpenSSHMldsa44Ed25519KeyPair generate({
    String comment = '',
    Random? random,
  }) {
    final rng = random ?? Random.secure();
    final mldsaSeed = Uint8List.fromList(
      List<int>.generate(mldsa44SeedLength, (_) => rng.nextInt(256)),
    );
    final ed25519Seed = Uint8List.fromList(
      List<int>.generate(ed25519SeedLength, (_) => rng.nextInt(256)),
    );
    try {
      return fromSeeds(
        mldsaSeed: mldsaSeed,
        ed25519Seed: ed25519Seed,
        comment: comment,
      );
    } finally {
      mldsaSeed.fillRange(0, mldsaSeed.length, 0);
      ed25519Seed.fillRange(0, ed25519Seed.length, 0);
    }
  }

  /// Derives a composite key pair deterministically from 32-byte component
  /// seeds.
  static OpenSSHMldsa44Ed25519KeyPair fromSeeds({
    required Uint8List mldsaSeed,
    required Uint8List ed25519Seed,
    String comment = '',
  }) {
    if (mldsaSeed.length != mldsa44SeedLength) {
      throw ArgumentError.value(
        mldsaSeed.length,
        'mldsaSeed.length',
        'must be $mldsa44SeedLength bytes',
      );
    }
    if (ed25519Seed.length != ed25519SeedLength) {
      throw ArgumentError.value(
        ed25519Seed.length,
        'ed25519Seed.length',
        'must be $ed25519SeedLength bytes',
      );
    }
    final mldsaPk = sshCryptoBackend?.mlDsa44PublicKeyFromSeed(mldsaSeed);
    if (mldsaPk == null) {
      throw UnsupportedError(
        'ssh-mldsa44-ed25519 key generation requires an SSHCryptoBackend with '
        'ML-DSA-44 support',
      );
    }
    if (mldsaPk.length != mldsa44PublicKeyLength) {
      throw StateError(
        'SSHCryptoBackend.mlDsa44PublicKeyFromSeed returned '
        '${mldsaPk.length} bytes, expected $mldsa44PublicKeyLength',
      );
    }
    final ed25519Pk =
        ed25519.SigningKey(seed: ed25519Seed).verifyKey.asTypedList;
    final publicKey = Uint8List(mldsa44Ed25519PublicKeyLength)
      ..setRange(0, mldsa44PublicKeyLength, mldsaPk)
      ..setRange(
        mldsa44PublicKeyLength,
        mldsa44Ed25519PublicKeyLength,
        ed25519Pk,
      );
    final privateKey = Uint8List(mldsa44Ed25519PrivateKeyLength)
      ..setRange(0, mldsa44SeedLength, mldsaSeed)
      ..setRange(
        mldsa44SeedLength,
        mldsa44Ed25519PrivateKeyLength,
        ed25519Seed,
      );
    return OpenSSHMldsa44Ed25519KeyPair(publicKey, privateKey, comment);
  }

  factory OpenSSHMldsa44Ed25519KeyPair.readFrom(SSHMessageReader reader) {
    final publicKey = reader.readString();
    final privateKey = reader.readString();
    final comment = reader.readUtf8(allowMalformed: true);
    if (publicKey.length != mldsa44Ed25519PublicKeyLength) {
      throw FormatException(
        'Invalid ssh-mldsa44-ed25519 public key length: ${publicKey.length}',
      );
    }
    if (privateKey.length != mldsa44Ed25519PrivateKeyLength) {
      throw FormatException(
        'Invalid ssh-mldsa44-ed25519 private key length: ${privateKey.length}',
      );
    }
    return OpenSSHMldsa44Ed25519KeyPair(publicKey, privateKey, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHMldsa44Ed25519PublicKey(publicKey);
  }

  @override
  SSHMldsa44Ed25519Signature sign(Uint8List data) {
    final mPrime = buildMldsa44Ed25519MessageRepresentative(data);
    final mldsaSeed = Uint8List.sublistView(privateKey, 0, mldsa44SeedLength);
    final ed25519Seed = Uint8List.sublistView(
      privateKey,
      mldsa44SeedLength,
      mldsa44Ed25519PrivateKeyLength,
    );

    final mldsaSig = sshCryptoBackend?.mlDsa44Sign(
      mldsaSeed,
      mPrime,
      mldsa44Ed25519CompositeLabel,
    );
    if (mldsaSig == null) {
      throw UnsupportedError(
        'ssh-mldsa44-ed25519 signing requires an SSHCryptoBackend with '
        'ML-DSA-44 support',
      );
    }
    if (mldsaSig.length != mldsa44SignatureLength) {
      throw StateError(
        'SSHCryptoBackend.mlDsa44Sign returned ${mldsaSig.length} bytes, '
        'expected $mldsa44SignatureLength',
      );
    }

    final ed25519Pub = Uint8List.sublistView(
      publicKey,
      mldsa44PublicKeyLength,
      mldsa44Ed25519PublicKeyLength,
    );
    final ed25519Key64 = Uint8List(64)
      ..setRange(0, 32, ed25519Seed)
      ..setRange(32, 64, ed25519Pub);
    final Uint8List ed25519Sig;
    try {
      final nativeEd = sshCryptoBackend?.ed25519Sign(ed25519Key64, mPrime);
      if (nativeEd != null) {
        if (nativeEd.length != ed25519SignatureLength) {
          throw StateError(
            'SSHCryptoBackend.ed25519Sign returned ${nativeEd.length} bytes, '
            'expected $ed25519SignatureLength',
          );
        }
        ed25519Sig = nativeEd;
      } else {
        final signer = ed25519.SigningKey(seed: ed25519Seed);
        ed25519Sig = signer.sign(mPrime).asTypedList.sublist(0, 64);
      }
    } finally {
      ed25519Key64.fillRange(0, ed25519Key64.length, 0);
    }

    final combined = Uint8List(mldsa44Ed25519SignatureLength)
      ..setRange(0, mldsa44SignatureLength, mldsaSig)
      ..setRange(
        mldsa44SignatureLength,
        mldsa44Ed25519SignatureLength,
        ed25519Sig,
      );
    return SSHMldsa44Ed25519Signature(combined);
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeString(publicKey);
    writer.writeString(privateKey);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return '$runtimeType(comment: "$comment")';
  }
}

/// Composite ML-DSA-87 + ECDSA NIST P-384 OpenSSH key pair (`ssh-mldsa87-p384`).
///
/// Matches OpenSSH 10.7 `ssh-mldsa-ecdsa.c`:
/// - Wire public blob: `mldsa87_pk[2592] || string(Q[97])` (2693 bytes).
/// - Wire private blob: `mldsa87_seed[32] || mpint(d)`.
class OpenSSHMldsa87P384KeyPair with OpenSSHKeyPair {
  @override
  final name = SSHMldsa87P384PublicKey.type;

  @override
  final type = SSHMldsa87P384PublicKey.type;

  final Uint8List mldsa87PublicKey;

  final Uint8List p384PublicKey;

  final Uint8List mldsa87Seed;

  final BigInt p384D;

  final String comment;

  factory OpenSSHMldsa87P384KeyPair({
    required Uint8List mldsa87PublicKey,
    required Uint8List p384PublicKey,
    required Uint8List mldsa87Seed,
    required BigInt p384D,
    String comment = '',
  }) {
    if (mldsa87PublicKey.length != mldsa87PublicKeyLength) {
      throw ArgumentError.value(
        mldsa87PublicKey.length,
        'mldsa87PublicKey.length',
        'must be $mldsa87PublicKeyLength bytes',
      );
    }
    if (mldsa87Seed.length != mldsa87SeedLength) {
      throw ArgumentError.value(
        mldsa87Seed.length,
        'mldsa87Seed.length',
        'must be $mldsa87SeedLength bytes',
      );
    }
    validateP384PublicPoint(p384PublicKey);
    final curve = p384DomainParameters;
    if (p384D <= BigInt.zero || p384D >= curve.n) {
      throw ArgumentError(
        'p384D must be strictly within (0, secp384r1.n)',
      );
    }
    final derivedQ = (curve.G * p384D)?.getEncoded(false);
    if (derivedQ == null || !derivedQ.equals(p384PublicKey)) {
      throw ArgumentError(
        'NIST P-384 private scalar does not match public point',
      );
    }
    return OpenSSHMldsa87P384KeyPair._validated(
      mldsa87PublicKey: Uint8List.fromList(mldsa87PublicKey),
      p384PublicKey: Uint8List.fromList(p384PublicKey),
      mldsa87Seed: Uint8List.fromList(mldsa87Seed),
      p384D: p384D,
      comment: comment,
    );
  }

  OpenSSHMldsa87P384KeyPair._validated({
    required this.mldsa87PublicKey,
    required this.p384PublicKey,
    required this.mldsa87Seed,
    required this.p384D,
    required this.comment,
  });

  /// Generates a fresh composite key pair using [sshCryptoBackend] for the
  /// ML-DSA-87 component (and native P-384 generation when available).
  static OpenSSHMldsa87P384KeyPair generate({
    String comment = '',
    Random? random,
  }) {
    final rng = random ?? Random.secure();
    final mldsaSeed = Uint8List(mldsa87SeedLength);
    try {
      for (var i = 0; i < mldsaSeed.length; i++) {
        mldsaSeed[i] = rng.nextInt(256);
      }
      final BigInt d;
      final Uint8List q;
      final bool derivedDirectly;
      if (random == null) {
        final nativeEc = sshCryptoBackend?.ecdhKeyPair('nistp384');
        if (nativeEc != null) {
          final (privBytes, pubBytes) = nativeEc;
          try {
            if (privBytes.length != p384ScalarLength ||
                pubBytes.length != p384UncompressedPointLength ||
                pubBytes[0] != 0x04) {
              throw StateError(
                'SSHCryptoBackend.ecdhKeyPair(nistp384) returned invalid key '
                'sizes (priv=${privBytes.length}, pub=${pubBytes.length})',
              );
            }
            d = _bytesToUnsignedBigInt(privBytes);
            q = pubBytes;
            derivedDirectly = false;
          } finally {
            privBytes.fillRange(0, privBytes.length, 0);
          }
        } else {
          (d, q) = _generateP384Dart(rng);
          derivedDirectly = true;
        }
      } else {
        (d, q) = _generateP384Dart(rng);
        derivedDirectly = true;
      }
      if (derivedDirectly) {
        final mldsaPk = _deriveMlDsa87PublicKey(mldsaSeed);
        return OpenSSHMldsa87P384KeyPair._validated(
          mldsa87PublicKey: Uint8List.fromList(mldsaPk),
          p384PublicKey: q,
          mldsa87Seed: Uint8List.fromList(mldsaSeed),
          p384D: d,
          comment: comment,
        );
      }
      return fromComponents(
        mldsa87Seed: mldsaSeed,
        p384D: d,
        p384PublicKey: q,
        comment: comment,
      );
    } finally {
      mldsaSeed.fillRange(0, mldsaSeed.length, 0);
    }
  }

  /// Derives a composite key pair deterministically from a 32-byte ML-DSA-87
  /// seed and a NIST P-384 private scalar [p384D].
  static OpenSSHMldsa87P384KeyPair fromComponents({
    required Uint8List mldsa87Seed,
    required BigInt p384D,
    Uint8List? p384PublicKey,
    String comment = '',
  }) {
    if (mldsa87Seed.length != mldsa87SeedLength) {
      throw ArgumentError.value(
        mldsa87Seed.length,
        'mldsa87Seed.length',
        'must be $mldsa87SeedLength bytes',
      );
    }
    final mldsaPk = _deriveMlDsa87PublicKey(mldsa87Seed);
    final curve = p384DomainParameters;
    if (p384D <= BigInt.zero || p384D >= curve.n) {
      throw ArgumentError(
        'p384D must be strictly within (0, secp384r1.n)',
      );
    }
    if (p384PublicKey == null) {
      final q = (curve.G * p384D)!.getEncoded(false);
      return OpenSSHMldsa87P384KeyPair._validated(
        mldsa87PublicKey: Uint8List.fromList(mldsaPk),
        p384PublicKey: Uint8List.fromList(q),
        mldsa87Seed: Uint8List.fromList(mldsa87Seed),
        p384D: p384D,
        comment: comment,
      );
    }
    return OpenSSHMldsa87P384KeyPair(
      mldsa87PublicKey: mldsaPk,
      p384PublicKey: p384PublicKey,
      mldsa87Seed: mldsa87Seed,
      p384D: p384D,
      comment: comment,
    );
  }

  static Uint8List _deriveMlDsa87PublicKey(Uint8List mldsa87Seed) {
    final mldsaPk = sshCryptoBackend?.mlDsa87PublicKeyFromSeed(mldsa87Seed);
    if (mldsaPk == null) {
      throw UnsupportedError(
        'ssh-mldsa87-p384 key generation requires an SSHCryptoBackend with '
        'ML-DSA-87 support',
      );
    }
    if (mldsaPk.length != mldsa87PublicKeyLength) {
      throw StateError(
        'SSHCryptoBackend.mlDsa87PublicKeyFromSeed returned '
        '${mldsaPk.length} bytes, expected $mldsa87PublicKeyLength',
      );
    }
    return mldsaPk;
  }

  static (BigInt, Uint8List) _generateP384Dart(Random rng) {
    final curve = p384DomainParameters;
    final bytes = Uint8List(p384ScalarLength);
    try {
      while (true) {
        for (var i = 0; i < bytes.length; i++) {
          bytes[i] = rng.nextInt(256);
        }
        final d = _bytesToUnsignedBigInt(bytes);
        if (d > BigInt.zero && d < curve.n) {
          final q = (curve.G * d)!.getEncoded(false);
          return (d, q);
        }
      }
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  static BigInt _bytesToUnsignedBigInt(Uint8List bytes) {
    var result = BigInt.zero;
    for (final b in bytes) {
      result = (result << 8) | BigInt.from(b);
    }
    return result;
  }

  factory OpenSSHMldsa87P384KeyPair.readFrom(SSHMessageReader reader) {
    final Uint8List pkBytes;
    final Uint8List skBytes;
    final String comment;
    try {
      pkBytes = reader.readString();
      skBytes = reader.readString();
      comment = reader.readUtf8(allowMalformed: true);
    } on RangeError catch (e) {
      throw FormatException('Truncated ssh-mldsa87-p384 private key: $e');
    }
    final (mldsaPk, q) = decodeMldsa87P384CompositePublicKey(pkBytes);
    if (skBytes.length < mldsa87SeedLength) {
      throw FormatException(
        'Invalid ssh-mldsa87-p384 private key length: ${skBytes.length}',
      );
    }
    final skReader = SSHMessageReader(skBytes);
    final mldsaSeed = skReader.readBytes(mldsa87SeedLength);
    final d = readCanonicalPositiveP384Mpint(skReader);
    if (!skReader.isDone) {
      throw const FormatException(
        'Unexpected trailing data in ssh-mldsa87-p384 private key',
      );
    }
    try {
      return OpenSSHMldsa87P384KeyPair(
        mldsa87PublicKey: mldsaPk,
        p384PublicKey: q,
        mldsa87Seed: mldsaSeed,
        p384D: d,
        comment: comment,
      );
    } on ArgumentError catch (e) {
      throw FormatException('Invalid ssh-mldsa87-p384 key pair: $e');
    }
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHMldsa87P384PublicKey.validated(
      Uint8List.fromList(mldsa87PublicKey),
      Uint8List.fromList(p384PublicKey),
    );
  }

  @override
  SSHMldsa87P384Signature sign(Uint8List data) {
    final mPrime = buildMldsa87P384MessageRepresentative(data);
    final mldsaSig = sshCryptoBackend?.mlDsa87Sign(
      mldsa87Seed,
      mPrime,
      mldsa87P384CompositeLabel,
    );
    if (mldsaSig == null) {
      throw UnsupportedError(
        'ssh-mldsa87-p384 signing requires an SSHCryptoBackend with '
        'ML-DSA-87 support',
      );
    }
    if (mldsaSig.length != mldsa87SignatureLength) {
      throw StateError(
        'SSHCryptoBackend.mlDsa87Sign returned ${mldsaSig.length} bytes, '
        'expected $mldsa87SignatureLength',
      );
    }
    final ecdsaSig =
        OpenSSHEcdsaKeyPair('nistp384', p384PublicKey, p384D, comment)
            .sign(mPrime);
    return SSHMldsa87P384Signature(
      mldsa87Signature: mldsaSig,
      r: ecdsaSig.r,
      s: ecdsaSig.s,
    );
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    final pkbuf =
        encodeMldsa87P384CompositePublicKey(mldsa87PublicKey, p384PublicKey);
    final dBytes = encodeCanonicalPositiveMpintBytes(p384D);
    final skbuf = SSHMessageWriter(copy: true);
    try {
      skbuf
        ..writeBytes(mldsa87Seed)
        ..writeString(dBytes);
    } finally {
      dBytes.fillRange(0, dBytes.length, 0);
    }
    writer
      ..writeString(pkbuf)
      ..writeString(skbuf.takeBytes())
      ..writeUtf8(comment);
  }

  @override
  String toString() {
    return '$runtimeType(comment: "$comment")';
  }
}

class OpenSSHEcdsaKeyPair with OpenSSHKeyPair {
  @override
  String get name => 'ecdsa-sha2-$curveId';

  @override
  String get type => 'ecdsa-sha2-$curveId';

  final String curveId;

  final Uint8List q;

  final BigInt d;

  final String comment;

  OpenSSHEcdsaKeyPair(this.curveId, this.q, this.d, this.comment);

  factory OpenSSHEcdsaKeyPair.readFrom(SSHMessageReader reader) {
    final curve = reader.readUtf8();
    final q = reader.readString();
    final d = reader.readMpint();
    final comment = reader.readUtf8(allowMalformed: true);
    return OpenSSHEcdsaKeyPair(curve, q, d, comment);
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHEcdsaPublicKey(type: name, curveId: curveId, q: q);
  }

  @override
  SSHEcdsaSignature sign(Uint8List data) {
    // A backend's signature will not match what the code below produces for
    // the same input, and does not have to: ECDSA takes a nonce, and a backend
    // may be deterministic where this is randomised. Both verify.
    final native = sshCryptoBackend?.ecdsaSign(curveId, d, data);
    if (native != null) {
      return SSHEcdsaSignature('ecdsa-sha2-$curveId', native.$1, native.$2);
    }

    late Digest hash;
    late ECDomainParameters curve;

    switch (curveId) {
      case 'nistp256':
        hash = SHA256Digest();
        curve = ECCurve_secp256r1();
        break;
      case 'nistp384':
        hash = SHA384Digest();
        curve = ECCurve_secp384r1();
        break;
      case 'nistp521':
        hash = SHA512Digest();
        curve = ECCurve_secp521r1();
        break;
      default:
        throw UnsupportedError('Unsupported curve: $curveId');
    }

    final signer = ECDSASigner(hash);

    signer.init(
      true,
      ParametersWithRandom(
        PrivateKeyParameter(ECPrivateKey(d, curve)),
        FortunaRandom()..seed(KeyParameter(randomBytes(32))),
      ),
    );

    final signature = signer.generateSignature(data) as ECSignature;
    return SSHEcdsaSignature('ecdsa-sha2-$curveId', signature.r, signature.s);
  }

  @override
  void writeTo(SSHMessageWriter writer) {
    writer.writeUtf8(curveId);
    writer.writeString(q);
    writer.writeMpint(d);
    writer.writeUtf8(comment);
  }

  @override
  String toString() {
    return '$runtimeType(comment: "$comment")';
  }
}

class RsaKeyPair {
  final RsaKeyPairDEKInfo? dekInfo;

  final Uint8List keyBlob;

  const RsaKeyPair(this.dekInfo, this.keyBlob);

  factory RsaKeyPair.decode(SSHPem pem) {
    final dekInfo = _decodeDekInfoHeader(pem);

    final keyBlob = pem.content;

    return RsaKeyPair(dekInfo, keyBlob);
  }

  bool get isEncrypted => dekInfo != null;

  RsaPrivateKey getPrivateKeys([String? passphrase]) {
    var keyBlob = this.keyBlob;

    if (isEncrypted) {
      if (passphrase == null) {
        throw ArgumentError('passphrase is required for encrypted key');
      }
      final passphraseBytes = Utf8Encoder().convert(passphrase);
      try {
        keyBlob = _decryptPrivateKeyBlob(passphraseBytes);
      } on FormatException catch (e) {
        // Ciphertext is not a whole number of cipher blocks.
        throw SSHKeyDecodeError('Failed to decrypt private key', e);
      }
    }

    try {
      return RsaPrivateKey.decode(keyBlob);
    } catch (e) {
      // Nothing in this format says whether the passphrase was right: with
      // another one, what comes out is no key.
      if (isEncrypted) throw SSHKeyDecryptError('Invalid passphrase', e);
      if (e is UnsupportedError) rethrow;
      throw SSHKeyDecodeError('Failed to decode private key', e);
    }
  }

  Uint8List _decryptPrivateKeyBlob(Uint8List passphrase) {
    final cipher = _getCipher(dekInfo!.algorithm);

    if (cipher == null) {
      throw UnsupportedError('Unsupported cipher: ${dekInfo!.algorithm}');
    }

    // Validate IV length from the PEM header instead of letting a truncated IV
    // surface as a RangeError or ArgumentError.
    if (dekInfo!.iv.length != cipher.ivSize) {
      throw SSHKeyDecodeError(
        'Invalid DEK-Info IV length: expected ${cipher.ivSize} bytes, '
        'got ${dekInfo!.iv.length}',
      );
    }

    final kdfHash = _deriveKey(
      Uint8List.sublistView(dekInfo!.iv, 0, 8),
      passphrase,
      cipher.keySize,
    );

    final key = Uint8List.sublistView(kdfHash, 0, cipher.keySize);

    final decryptCipher =
        cipher.createCipher(key, dekInfo!.iv, forEncryption: false);

    return decryptCipher.processAll(keyBlob);
  }

  static SSHCipherType? _getCipher(String name) {
    switch (name.toUpperCase()) {
      case 'AES-128-CBC':
        return SSHCipherType.aes128cbc;
      case 'AES-192-CBC':
        return SSHCipherType.aes192cbc;
      case 'AES-256-CBC':
        return SSHCipherType.aes256cbc;
      case 'AES-128-CTR':
        return SSHCipherType.aes128ctr;
      case 'AES-192-CTR':
        return SSHCipherType.aes192ctr;
      case 'AES-256-CTR':
        return SSHCipherType.aes256ctr;
    }
    return null;
  }

  static Uint8List _deriveKey(Uint8List salt, Uint8List data, int length) {
    final result = BytesBuilder();
    var lastHash = Uint8List(0);

    while (result.length < length) {
      final digest = MD5Digest();
      final hash = Uint8List(digest.digestSize);
      digest.reset();
      digest.update(lastHash, 0, lastHash.length);
      digest.update(data, 0, data.length);
      digest.update(salt, 0, salt.length);
      digest.doFinal(hash, 0);
      result.add(hash);
      lastHash = hash;
    }

    return result.takeBytes();
  }
}

RsaKeyPairDEKInfo? _decodeDekInfoHeader(SSHPem pem) {
  final header = pem.headers['DEK-Info'];
  if (header == null) return null;
  try {
    return RsaKeyPairDEKInfo.parse(header);
  } on FormatException catch (e) {
    throw SSHKeyDecodeError('Invalid DEK-Info header', e);
  }
}

/// Corresponds to the `DEK-Info` header in PEM.
class RsaKeyPairDEKInfo {
  final String algorithm;
  final Uint8List iv;

  RsaKeyPairDEKInfo(this.algorithm, this.iv);

  factory RsaKeyPairDEKInfo.parse(String header) {
    final parts = header.split(',');
    if (parts.length != 2) {
      throw FormatException('Invalid DEK-Info header: $header');
    }
    return RsaKeyPairDEKInfo(
      parts[0],
      Uint8List.fromList(hex.decode(parts[1])),
    );
  }

  @override
  String toString() {
    return '$runtimeType(algorithm: $algorithm, iv: ${hex.encode(iv)})';
  }
}

class RsaPrivateKey implements SSHRsaKeyPair {
  @override
  final name = 'ssh-rsa';

  @override
  final type = SSHRsaSignatureType.sha256;

  final BigInt version;
  final BigInt n;
  final BigInt e;
  final BigInt d;
  final BigInt p;
  final BigInt q;
  final BigInt exponent1;
  final BigInt exponent2;
  final BigInt coefficient;

  RsaPrivateKey(
    this.version,
    this.n,
    this.e,
    this.d,
    this.p,
    this.q,
    this.exponent1,
    this.exponent2,
    this.coefficient,
  );

  factory RsaPrivateKey.decode(Uint8List keyBlob) {
    final parser = ASN1Parser(keyBlob);

    final sequence = parser.nextObject() as ASN1Sequence;
    final version = (sequence.elements[0] as ASN1Integer).valueAsBigInteger;
    final n = (sequence.elements[1] as ASN1Integer).valueAsBigInteger;
    final e = (sequence.elements[2] as ASN1Integer).valueAsBigInteger;
    final d = (sequence.elements[3] as ASN1Integer).valueAsBigInteger;
    final p = (sequence.elements[4] as ASN1Integer).valueAsBigInteger;
    final q = (sequence.elements[5] as ASN1Integer).valueAsBigInteger;
    final exponent1 = (sequence.elements[6] as ASN1Integer).valueAsBigInteger;
    final exponent2 = (sequence.elements[7] as ASN1Integer).valueAsBigInteger;
    final coefficient = (sequence.elements[8] as ASN1Integer).valueAsBigInteger;

    return RsaPrivateKey(
      version,
      n,
      e,
      d,
      p,
      q,
      exponent1,
      exponent2,
      coefficient,
    );
  }

  @override
  SSHHostKey toPublicKey() {
    return SSHRsaPublicKey(e, n);
  }

  @override
  SSHRsaSignature sign(Uint8List data) => signWith(data, type);

  @override
  SSHRsaSignature signWith(Uint8List data, String signatureType) {
    return signRsaWithType(
      n: n,
      d: d,
      p: p,
      q: q,
      data: data,
      signatureType: signatureType,
    );
  }

  @override
  String toPem() {
    final sequence = ASN1Sequence();
    sequence.add(ASN1Integer(version));
    sequence.add(ASN1Integer(n));
    sequence.add(ASN1Integer(e));
    sequence.add(ASN1Integer(d));
    sequence.add(ASN1Integer(p));
    sequence.add(ASN1Integer(q));
    sequence.add(ASN1Integer(exponent1));
    sequence.add(ASN1Integer(exponent2));
    sequence.add(ASN1Integer(coefficient));
    return SSHPem('RSA PRIVATE KEY', {}, sequence.encodedBytes).encode(64);
  }

  @override
  String toString() {
    return '$runtimeType(version: $version)';
  }
}

class EcKeyPair {
  final RsaKeyPairDEKInfo? dekInfo;

  final Uint8List keyBlob;

  const EcKeyPair(this.dekInfo, this.keyBlob);

  factory EcKeyPair.decode(SSHPem pem) {
    final dekInfo = _decodeDekInfoHeader(pem);

    final keyBlob = pem.content;

    return EcKeyPair(dekInfo, keyBlob);
  }

  bool get isEncrypted => dekInfo != null;

  OpenSSHEcdsaKeyPair getPrivateKeys([String? passphrase]) {
    if (isEncrypted) {
      throw UnsupportedError(
        'Encrypted EC PRIVATE KEY is not supported yet',
      );
    }

    if (passphrase != null) {
      throw ArgumentError('Passphrase is not required for unencrypted keys');
    }

    try {
      return _decodeLegacyEcPrivateKey(keyBlob);
    } on UnsupportedError {
      rethrow;
    } catch (e) {
      throw SSHKeyDecodeError('Failed to decode private key', e);
    }
  }

  OpenSSHEcdsaKeyPair _decodeLegacyEcPrivateKey(Uint8List keyBlob) {
    final parser = ASN1Parser(keyBlob);
    final sequence = parser.nextObject() as ASN1Sequence;

    if (sequence.elements.length < 2) {
      throw FormatException('Invalid EC private key sequence');
    }

    final privateKeyOctets = (sequence.elements[1] as ASN1OctetString).octets;
    final d = decodeBigIntWithSign(1, privateKeyOctets);

    Uint8List? publicPoint;
    String? curveId;

    for (var i = 2; i < sequence.elements.length; i++) {
      final element = sequence.elements[i];
      if (element.tag == 0xA0) {
        final inner = ASN1Parser(element.valueBytes()).nextObject();
        if (inner is ASN1ObjectIdentifier && inner.identifier != null) {
          final oid = inner.identifier!;
          curveId = _curveIdFromOid(oid);
          if (curveId == null) {
            throw UnsupportedError(
                'Unsupported EC PRIVATE KEY curve OID: $oid');
          }
        }
      } else if (element.tag == 0xA1) {
        final inner = ASN1Parser(element.valueBytes()).nextObject();
        if (inner is ASN1BitString) {
          publicPoint = inner.contentBytes();
        }
      }
    }

    curveId ??=
        _inferCurveId(publicPoint?.length ?? 0, privateKeyOctets.length);
    if (curveId == null) {
      throw UnsupportedError('Unsupported EC PRIVATE KEY curve');
    }

    if (publicPoint != null) {
      final expectedPublicPoint = _derivePublicPoint(curveId, d);
      if (publicPoint.length != expectedPublicPoint.length ||
          !publicPoint.equals(expectedPublicPoint)) {
        throw UnsupportedError(
            'EC PRIVATE KEY public point does not match curve $curveId');
      }
    }

    final q = publicPoint ?? _derivePublicPoint(curveId, d);

    return OpenSSHEcdsaKeyPair(curveId, q, d, '');
  }

  String? _curveIdFromOid(String oid) {
    if (oid == '1.2.840.10045.3.1.7') return 'nistp256';
    if (oid == '1.3.132.0.34') return 'nistp384';
    if (oid == '1.3.132.0.35') return 'nistp521';
    return null;
  }

  String? _inferCurveId(int publicPointLength, int privateKeyLength) {
    if (publicPointLength == 65 || privateKeyLength == 32) {
      return 'nistp256';
    }
    if (publicPointLength == 97 || privateKeyLength == 48) {
      return 'nistp384';
    }
    if (publicPointLength == 133 || privateKeyLength == 66) {
      return 'nistp521';
    }
    return null;
  }

  Uint8List _derivePublicPoint(String curveId, BigInt d) {
    final curve = _curveForId(curveId);
    final point = curve.G * d;
    if (point == null) {
      throw FormatException('Failed to derive public EC point');
    }
    return point.getEncoded(false);
  }

  ECDomainParameters _curveForId(String curveId) {
    switch (curveId) {
      case 'nistp256':
        return ECCurve_secp256r1();
      case 'nistp384':
        return ECCurve_secp384r1();
      case 'nistp521':
        return ECCurve_secp521r1();
      default:
        throw UnsupportedError('Unsupported curve: $curveId');
    }
  }
}
