import 'dart:convert';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa44_ed25519.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:pointycastle/export.dart';

/// Composite ML-DSA-87 + ECDSA NIST P-384 public key and signature support
/// (`ssh-mldsa87-p384`), matching OpenSSH 10.7 `ssh-mldsa-ecdsa.c` and
/// `draft-ietf-sshm-composite-sigs-01`.

const mldsa87PublicKeyLength = 2592;
const mldsa87SeedLength = 32;
const mldsa87SignatureLength = 4627;
const p384ScalarLength = 48;
const p384UncompressedPointLength = 1 + p384ScalarLength * 2; // 97

/// Wire length of the inner composite public key blob:
/// `mldsa87_pk[2592] || string(Q[97])` = `2592 + 4 + 97 = 2693`.
const mldsa87P384CompositePublicKeyLength =
    mldsa87PublicKeyLength + 4 + p384UncompressedPointLength;

final List<int> _mldsa87P384CompositeLabelBytes =
    List<int>.unmodifiable(ascii.encode('COMPSIG-MLDSA87-ECDSA-P384-SHA512'));

Uint8List get mldsa87P384CompositePrefix => mldsa44Ed25519CompositePrefix;

Uint8List get mldsa87P384CompositeLabel =>
    Uint8List.fromList(_mldsa87P384CompositeLabelBytes);

/// Constructs the domain-separated composite message representative `M'`:
/// `Prefix || Label || uint8(ctx.length) || ctx || SHA-512(message)`.
Uint8List buildMldsa87P384MessageRepresentative(
  Uint8List message, [
  Uint8List? context,
]) =>
    buildMldsaCompositeMessageRepresentative(
      _mldsa87P384CompositeLabelBytes,
      message,
      context,
    );

final ECDomainParameters p384DomainParameters = ECCurve_secp384r1();

final _p384FieldModulus = BigInt.parse(
  'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe'
  'ffffffff0000000000000000ffffffff',
  radix: 16,
);

BigInt _bytesToBigInt(Uint8List bytes, int start, int end) {
  var result = BigInt.zero;
  for (var i = start; i < end; i++) {
    result = (result << 8) | BigInt.from(bytes[i]);
  }
  return result;
}

/// Reads a strictly canonical RFC 4251 §5 positive `mpint` bounded to a P-384
/// scalar width (at most `p384ScalarLength + 1` bytes including sign byte).
///
/// Rejects truncated streams, zero/empty values, negative sign bits, redundant
/// leading zeroes, and oversized integers with [FormatException].
BigInt readCanonicalPositiveP384Mpint(SSHMessageReader reader) {
  final Uint8List bytes;
  try {
    bytes = reader.readString();
  } on RangeError catch (e) {
    throw FormatException('Truncated P-384 mpint: $e');
  }
  if (bytes.isEmpty || bytes.length > p384ScalarLength + 1) {
    throw FormatException('Invalid P-384 mpint length: ${bytes.length}');
  }
  if ((bytes[0] & 0x80) != 0) {
    throw const FormatException('Negative P-384 mpint is not allowed');
  }
  if (bytes[0] == 0x00 && (bytes.length == 1 || (bytes[1] & 0x80) == 0)) {
    throw const FormatException('Non-canonical leading zero in P-384 mpint');
  }
  return _bytesToBigInt(bytes, 0, bytes.length);
}

/// Encodes a strictly positive [BigInt] as canonical RFC 4251 §5 `mpint`
/// payload bytes (without the 4-byte length prefix).
Uint8List encodeCanonicalPositiveMpintBytes(BigInt value) {
  if (value <= BigInt.zero) {
    throw ArgumentError('mpint value must be strictly positive');
  }
  final byteCount = (value.bitLength + 7) >> 3;
  final needsSignByte = (value.bitLength & 7) == 0;
  final out = Uint8List(byteCount + (needsSignByte ? 1 : 0));
  var x = value;
  for (var i = out.length - 1; i >= (needsSignByte ? 1 : 0); i--) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x = x >> 8;
  }
  return out;
}

/// Validates that [q] is a canonical 97-byte uncompressed SEC1 point on
/// NIST P-384 (`secp384r1`), non-infinity, and on the curve.
void validateP384PublicPoint(Uint8List q) {
  if (q.length != p384UncompressedPointLength || q[0] != 0x04) {
    throw FormatException(
      'Invalid NIST P-384 uncompressed public point length/prefix: '
      'len=${q.length}',
    );
  }
  final rawX = _bytesToBigInt(q, 1, 1 + p384ScalarLength);
  final rawY = _bytesToBigInt(
    q,
    1 + p384ScalarLength,
    p384UncompressedPointLength,
  );
  if (rawX >= _p384FieldModulus || rawY >= _p384FieldModulus) {
    throw const FormatException('NIST P-384 public point out of field range');
  }
  final ECPoint? point;
  try {
    point = p384DomainParameters.curve.decodePoint(q);
  } catch (e) {
    throw FormatException('Invalid NIST P-384 public point: $e');
  }
  if (point == null || point.isInfinity) {
    throw const FormatException('NIST P-384 public point is at infinity');
  }
  final x = point.x;
  final y = point.y;
  final a = p384DomainParameters.curve.a;
  final b = p384DomainParameters.curve.b;
  if (x == null || y == null || a == null || b == null) {
    throw const FormatException('Invalid NIST P-384 public point coordinates');
  }
  final lhs = y.square();
  final rhs = x.square() * x + a * x + b;
  if (lhs != rhs) {
    throw const FormatException('NIST P-384 public point is not on secp384r1');
  }
}

/// Decodes and validates the inner composite public key blob
/// `mldsa87_pk[2592] || string(Q[97])`, returning owned copies of both parts.
(Uint8List, Uint8List) decodeMldsa87P384CompositePublicKey(Uint8List blob) {
  if (blob.length != mldsa87P384CompositePublicKeyLength) {
    throw FormatException(
      'Invalid ssh-mldsa87-p384 composite public key length: ${blob.length}',
    );
  }
  final Uint8List mldsaPk;
  final Uint8List q;
  try {
    final reader = SSHMessageReader(blob);
    mldsaPk = reader.readBytes(mldsa87PublicKeyLength);
    q = reader.readString();
    if (!reader.isDone) {
      throw const FormatException(
        'Unexpected trailing data in ssh-mldsa87-p384 composite public key',
      );
    }
  } on RangeError catch (e) {
    throw FormatException(
      'Malformed ssh-mldsa87-p384 composite public key: $e',
    );
  }
  validateP384PublicPoint(q);
  return (Uint8List.fromList(mldsaPk), Uint8List.fromList(q));
}

/// Encodes the inner composite public key blob `mldsa87_pk[2592] || string(Q)`.
Uint8List encodeMldsa87P384CompositePublicKey(
  Uint8List mldsa87PublicKey,
  Uint8List p384PublicKey,
) {
  final writer = SSHMessageWriter()
    ..writeBytes(mldsa87PublicKey)
    ..writeString(p384PublicKey);
  return writer.takeBytes();
}

class SSHMldsa87P384PublicKey implements SSHHostKey {
  static const type = 'ssh-mldsa87-p384';

  /// Raw 2592-byte FIPS 204 ML-DSA-87 verifying key.
  final Uint8List mldsa87PublicKey;

  /// Canonical 97-byte uncompressed SEC1 NIST P-384 point (`0x04 || x || y`).
  final Uint8List p384PublicKey;

  factory SSHMldsa87P384PublicKey({
    required Uint8List mldsa87PublicKey,
    required Uint8List p384PublicKey,
  }) {
    if (mldsa87PublicKey.length != mldsa87PublicKeyLength) {
      throw ArgumentError.value(
        mldsa87PublicKey.length,
        'mldsa87PublicKey.length',
        'must be $mldsa87PublicKeyLength bytes',
      );
    }
    validateP384PublicPoint(p384PublicKey);
    return SSHMldsa87P384PublicKey.validated(
      Uint8List.fromList(mldsa87PublicKey),
      Uint8List.fromList(p384PublicKey),
    );
  }

  /// Internal constructor for callers that already hold validated, owned
  /// buffers (e.g. [decode] and [OpenSSHMldsa87P384KeyPair.toPublicKey]).
  SSHMldsa87P384PublicKey.validated(
    this.mldsa87PublicKey,
    this.p384PublicKey,
  );

  /// Inner composite blob: `mldsa87_pk[2592] || string(Q[97])` (2693 bytes).
  Uint8List get compositePublicKey =>
      encodeMldsa87P384CompositePublicKey(mldsa87PublicKey, p384PublicKey);

  factory SSHMldsa87P384PublicKey.decode(Uint8List data) {
    final String keyType;
    final Uint8List composite;
    try {
      final reader = SSHMessageReader(data);
      keyType = reader.readUtf8();
      if (keyType != SSHMldsa87P384PublicKey.type) {
        throw FormatException('Invalid key type: $keyType');
      }
      composite = reader.readString();
      if (!reader.isDone) {
        throw const FormatException('Unexpected trailing data in public key');
      }
    } on RangeError catch (e) {
      throw FormatException('Truncated $type public key: $e');
    }
    final (mldsaPk, q) = decodeMldsa87P384CompositePublicKey(composite);
    return SSHMldsa87P384PublicKey.validated(mldsaPk, q);
  }

  @override
  Uint8List encode() {
    final writer = SSHMessageWriter()
      ..writeUtf8(type)
      ..writeString(compositePublicKey);
    return writer.takeBytes();
  }

  /// Verifies both the ML-DSA-87 and ECDSA P-384 (SHA-384) halves over `M'`.
  ///
  /// Fails closed (`false`) if no ML-DSA-87 backend is installed or if either
  /// component signature is invalid.
  bool verify(Uint8List message, SSHMldsa87P384Signature signature) =>
      verifyWithBackend(message, signature, sshCryptoBackend);

  /// Verifies both halves over `M'` using [backend] (pinned per transport)
  /// rather than the global [sshCryptoBackend].
  bool verifyWithBackend(
    Uint8List message,
    SSHMldsa87P384Signature signature,
    SSHCryptoBackend? backend,
  ) {
    final order = p384DomainParameters.n;
    if (signature.mldsa87Signature.length != mldsa87SignatureLength ||
        signature.r <= BigInt.zero ||
        signature.r >= order ||
        signature.s <= BigInt.zero ||
        signature.s >= order) {
      return false;
    }
    final mPrime = buildMldsa87P384MessageRepresentative(message);
    final mldsaOk = backend?.mlDsa87Verify(
      mldsa87PublicKey,
      mPrime,
      mldsa87P384CompositeLabel,
      signature.mldsa87Signature,
    );
    if (mldsaOk != true) {
      return false;
    }
    try {
      return SSHEcdsaPublicKey(
        type: 'ecdsa-sha2-nistp384',
        curveId: 'nistp384',
        q: p384PublicKey,
      ).verifyWithBackend(
        mPrime,
        SSHEcdsaSignature('ecdsa-sha2-nistp384', signature.r, signature.s),
        backend,
      );
    } catch (_) {
      return false;
    }
  }

  @override
  String toString() {
    return 'SSHMldsa87P384PublicKey(${hex.encode(p384PublicKey.sublist(0, 16))}...)';
  }
}

class SSHMldsa87P384Signature implements SSHSignature {
  static const type = 'ssh-mldsa87-p384';

  /// Raw 4627-byte FIPS 204 ML-DSA-87 signature.
  final Uint8List mldsa87Signature;

  /// Classical ECDSA NIST P-384 signature integers `(r, s)`.
  final BigInt r;
  final BigInt s;

  factory SSHMldsa87P384Signature({
    required Uint8List mldsa87Signature,
    required BigInt r,
    required BigInt s,
  }) {
    if (mldsa87Signature.length != mldsa87SignatureLength) {
      throw ArgumentError.value(
        mldsa87Signature.length,
        'mldsa87Signature.length',
        'must be $mldsa87SignatureLength bytes',
      );
    }
    return SSHMldsa87P384Signature._validated(
      Uint8List.fromList(mldsa87Signature),
      r,
      s,
    );
  }

  SSHMldsa87P384Signature._validated(this.mldsa87Signature, this.r, this.s);

  factory SSHMldsa87P384Signature.decode(Uint8List data) {
    final Uint8List sigBytes;
    try {
      final reader = SSHMessageReader(data);
      final sigType = reader.readUtf8();
      if (sigType != SSHMldsa87P384Signature.type) {
        throw FormatException('Invalid signature type: $sigType');
      }
      sigBytes = reader.readString();
      if (!reader.isDone) {
        throw const FormatException('Unexpected trailing data in signature');
      }
    } on RangeError catch (e) {
      throw FormatException('Truncated $type signature: $e');
    }
    if (sigBytes.length < mldsa87SignatureLength) {
      throw FormatException(
        'Invalid $type signature length: ${sigBytes.length}',
      );
    }
    final sigReader = SSHMessageReader(sigBytes);
    final mldsaSig = sigReader.readBytes(mldsa87SignatureLength);
    final r = readCanonicalPositiveP384Mpint(sigReader);
    final s = readCanonicalPositiveP384Mpint(sigReader);
    if (!sigReader.isDone) {
      throw const FormatException(
        'Unexpected trailing data in composite signature',
      );
    }
    return SSHMldsa87P384Signature._validated(
      Uint8List.fromList(mldsaSig),
      r,
      s,
    );
  }

  @override
  Uint8List encode() {
    final csig = SSHMessageWriter()
      ..writeBytes(mldsa87Signature)
      ..writeMpint(r)
      ..writeMpint(s);
    final writer = SSHMessageWriter()
      ..writeUtf8(type)
      ..writeString(csig.takeBytes());
    return writer.takeBytes();
  }

  @override
  String toString() {
    return 'SSHMldsa87P384Signature(${mldsa87Signature.length}+ecdsa bytes)';
  }
}
