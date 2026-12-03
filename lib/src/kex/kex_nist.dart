import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/compute.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:pointycastle/pointycastle.dart';

/// The Elliptic Curve Diffie-Hellman (ECDH) key exchange method generates a
/// shared secret from an ephemeral local elliptic curve private key and
/// ephemeral remote elliptic curve public key.
class SSHKexNist implements SSHKexECDH {
  /// The elliptic curve domain parameters.
  final ECDomainParameters curve;

  /// The length of the shared secret in bits.
  final int secretBits;

  /// Secret random number; released by [clear].
  BigInt? _privateKey;

  /// Fixed-width big-endian private scalar bytes for native backends and
  /// explicit wiping.
  late final Uint8List _privateKeyBytes;

  final SSHCryptoBackend? _backend;
  var _cleared = false;

  /// Secret random number. Throws [StateError] after [clear].
  BigInt get privateKey {
    final key = _privateKey;
    if (_cleared || key == null) {
      throw StateError('ECDH key exchange secrets have already been cleared');
    }
    return key;
  }

  /// Public key (uncompressed SEC1: `0x04 || X || Y`).
  @override
  late final Uint8List publicKey;

  /// Fixed-width coordinate / shared secret byte length (32, 48, or 66).
  int get secretByteLength => (secretBits + 7) ~/ 8;

  /// SSH curve identifier (`nistp256`, `nistp384`, `nistp521`).
  String get sshCurveId => _sshCurveIdByCurve(curve);

  SSHKexNist({
    required this.curve,
    required this.secretBits,
    SSHCryptoBackend? backend,
  }) : _backend = backend ?? sshCryptoBackend {
    final key = _generatePrivateKey();
    _privateKey = key;
    _privateKeyBytes = _bigIntToFixedBytes(key, secretByteLength);
    final c = curve.G * key;
    publicKey = c!.getEncoded(false);
  }

  SSHKexNist._({
    required this.curve,
    required this.secretBits,
    required BigInt privateKey,
    required Uint8List privateKeyBytes,
    required this.publicKey,
    SSHCryptoBackend? backend,
  })  : _privateKey = privateKey,
        _privateKeyBytes = privateKeyBytes,
        _backend = backend;

  SSHKexNist.p256({SSHCryptoBackend? backend})
      : this(curve: ECCurve_secp256r1(), secretBits: 256, backend: backend);

  SSHKexNist.p384({SSHCryptoBackend? backend})
      : this(curve: ECCurve_secp384r1(), secretBits: 384, backend: backend);

  SSHKexNist.p521({SSHCryptoBackend? backend})
      : this(curve: ECCurve_secp521r1(), secretBits: 521, backend: backend);

  static Future<SSHKexNist> p256Async({SSHCryptoBackend? backend}) =>
      createAsync('p256', backend: backend);

  static Future<SSHKexNist> p384Async({SSHCryptoBackend? backend}) =>
      createAsync('p384', backend: backend);

  static Future<SSHKexNist> p521Async({SSHCryptoBackend? backend}) =>
      createAsync('p521', backend: backend);

  static Future<SSHKexNist> createAsync(
    String curveName, {
    SSHCryptoBackend? backend,
  }) async {
    final curve = _getCurveByName(curveName);
    final secretBits = _getSecretBitsByName(curveName);
    final sshCurve = _sshCurveIdByName(curveName);
    final width = (secretBits + 7) ~/ 8;
    final pinned = backend ?? sshCryptoBackend;
    final native = pinned?.ecdhKeyPair(sshCurve);
    if (native != null) {
      final (privBytes, pubBytes) = native;
      final expectedPubLen = 1 + 2 * width;
      if (privBytes.length != width ||
          pubBytes.length != expectedPubLen ||
          pubBytes[0] != 0x04) {
        privBytes.fillRange(0, privBytes.length, 0);
        throw StateError(
          'SSHCryptoBackend.ecdhKeyPair($sshCurve) returned invalid key sizes '
          '(priv=${privBytes.length}, pub=${pubBytes.length})',
        );
      }
      return SSHKexNist._(
        curve: curve,
        secretBits: secretBits,
        privateKey: decodeBigIntWithSign(1, privBytes),
        privateKeyBytes: privBytes,
        publicKey: pubBytes,
        backend: pinned,
      );
    }
    final (privateKey, publicKey) =
        await sshCompute(_computeNistKeyPair, curveName);
    return SSHKexNist._(
      curve: curve,
      secretBits: secretBits,
      privateKey: privateKey,
      privateKeyBytes: _bigIntToFixedBytes(privateKey, width),
      publicKey: publicKey,
      backend: pinned,
    );
  }

  /// Wipes ephemeral private key bytes and releases the scalar reference
  /// after key exchange completes or fails.
  void clear() {
    _cleared = true;
    _privateKeyBytes.fillRange(0, _privateKeyBytes.length, 0);
    _privateKey = null;
  }

  /// Compute shared secret as an integer (RFC 5656 standalone ECDH).
  @override
  BigInt computeSecret(Uint8List remotePubilcKey) {
    final key = _privateKey;
    if (_cleared || key == null) {
      throw StateError('ECDH key exchange secrets have already been cleared');
    }
    return _computeNistSecretSync(curve, key, remotePubilcKey);
  }

  Future<BigInt> computeSecretAsync(Uint8List remotePublicKey) async {
    return decodeBigIntWithSign(
      1,
      await computeRawSecretAsync(remotePublicKey),
    );
  }

  /// Computes the fixed-width big-endian ECDH shared secret (32 bytes for
  /// P-256, 48 bytes for P-384, 66 bytes for P-521) with leading zeroes intact.
  ///
  /// Required by RFC 10042 hybrid key exchanges (`mlkem768nistp256-sha256` and
  /// `mlkem1024nistp384-sha384`), which hash the fixed-width byte array rather
  /// than an mpint.
  Future<Uint8List> computeRawSecretAsync(Uint8List remotePublicKey) async {
    final key = _privateKey;
    if (_cleared || key == null) {
      throw StateError('ECDH key exchange secrets have already been cleared');
    }
    final width = secretByteLength;
    _validatePeerPointEncoding(remotePublicKey, width);
    final native = _backend?.ecdhSharedSecret(
      sshCurveId,
      _privateKeyBytes,
      remotePublicKey,
    );
    if (native != null) {
      if (native.length != width) {
        throw SSHHandshakeError(
          '$sshCurveId shared secret must be $width bytes, got ${native.length}',
        );
      }
      return native;
    }
    final curveName = _getNameByCurve(curve);
    final secret = await sshCompute(
      _computeNistSecret,
      (curveName, key, remotePublicKey),
    );
    return _bigIntToFixedBytes(secret, width);
  }

  BigInt _generatePrivateKey() {
    late BigInt x;
    do {
      x = decodeBigIntWithSign(1, randomBytes(secretByteLength)) % curve.n;
    } while (x == BigInt.zero);
    return x;
  }
}

void _validatePeerPointEncoding(Uint8List encoded, int fieldWidth) {
  if (encoded.isEmpty) {
    throw SSHHandshakeError('ECDH peer public key is empty');
  }
  final prefix = encoded[0];
  final validUncompressed =
      prefix == 0x04 && encoded.length == 1 + 2 * fieldWidth;
  final validCompressed =
      (prefix == 0x02 || prefix == 0x03) && encoded.length == 1 + fieldWidth;
  if (!validUncompressed && !validCompressed) {
    throw SSHHandshakeError(
      'Invalid ECDH peer public key encoding (prefix 0x${prefix.toRadixString(16)}, length ${encoded.length})',
    );
  }
}

BigInt _computeNistSecretSync(
  ECDomainParameters curve,
  BigInt privateKey,
  Uint8List remotePublicKey,
) {
  final fieldWidth = (curve.curve.fieldSize + 7) ~/ 8;
  _validatePeerPointEncoding(remotePublicKey, fieldWidth);
  final ECPoint? s;
  try {
    s = curve.curve.decodePoint(remotePublicKey);
  } catch (e) {
    throw SSHHandshakeError('Invalid ECDH peer public key: $e');
  }
  if (s == null || s.isInfinity || s.x == null || s.y == null) {
    throw SSHHandshakeError('Invalid ECDH peer public key');
  }
  // Pointycastle's `decodePoint` does not check the curve equation for
  // uncompressed (`0x04`) points; verify `y^2 == x^3 + a*x + b (mod p)`
  // explicitly. All NIST prime curves (P-256, P-384, P-521) have cofactor 1.
  final x = s.x!;
  final y = s.y!;
  final lhs = y.square();
  final rhs = ((x.square() + curve.curve.a!) * x) + curve.curve.b!;
  if (lhs != rhs) {
    throw SSHHandshakeError('ECDH peer public key is not on curve');
  }
  final shared = s * privateKey;
  if (shared == null || shared.isInfinity || shared.x == null) {
    throw SSHHandshakeError('ECDH produced point at infinity');
  }
  return shared.x!.toBigInteger()!;
}

Uint8List _bigIntToFixedBytes(BigInt value, int width) {
  final out = Uint8List(width);
  var v = value;
  for (var i = width - 1; i >= 0 && v > BigInt.zero; i--) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v = v >> 8;
  }
  return out;
}

ECDomainParameters _getCurveByName(String name) {
  switch (name) {
    case 'p256':
      return ECCurve_secp256r1();
    case 'p384':
      return ECCurve_secp384r1();
    case 'p521':
      return ECCurve_secp521r1();
    default:
      throw ArgumentError('Unknown curve name: $name');
  }
}

int _getSecretBitsByName(String name) {
  switch (name) {
    case 'p256':
      return 256;
    case 'p384':
      return 384;
    case 'p521':
      return 521;
    default:
      throw ArgumentError('Unknown curve name: $name');
  }
}

String _sshCurveIdByName(String name) {
  switch (name) {
    case 'p256':
      return 'nistp256';
    case 'p384':
      return 'nistp384';
    case 'p521':
      return 'nistp521';
    default:
      throw ArgumentError('Unknown curve name: $name');
  }
}

String _getNameByCurve(ECDomainParameters curve) {
  if (curve is ECCurve_secp256r1) return 'p256';
  if (curve is ECCurve_secp384r1) return 'p384';
  if (curve is ECCurve_secp521r1) return 'p521';
  throw ArgumentError('Unknown curve type: $curve');
}

String _sshCurveIdByCurve(ECDomainParameters curve) =>
    _sshCurveIdByName(_getNameByCurve(curve));

(BigInt, Uint8List) _computeNistKeyPair(String curveName) {
  final curve = _getCurveByName(curveName);
  final secretBits = _getSecretBitsByName(curveName);

  late BigInt x;
  do {
    x = decodeBigIntWithSign(
          1,
          randomBytes((secretBits + 7) ~/ 8),
        ) %
        curve.n;
  } while (x == BigInt.zero);

  final c = curve.G * x;
  final publicKey = c!.getEncoded(false);

  return (x, publicKey);
}

BigInt _computeNistSecret((String, BigInt, Uint8List) args) {
  final curveName = args.$1;
  final privateKey = args.$2;
  final remotePublicKey = args.$3;

  final curve = _getCurveByName(curveName);
  return _computeNistSecretSync(curve, privateKey, remotePublicKey);
}
