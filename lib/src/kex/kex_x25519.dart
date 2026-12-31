import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:pinenacl/tweetnacl.dart';

class SSHKexX25519 implements SSHKexECDH {
  /// Randomly generated private key.
  final Uint8List privateKey;

  /// Public key computed from the private key.
  @override
  final Uint8List publicKey;

  final SSHCryptoBackend? _backend;
  var _cleared = false;

  factory SSHKexX25519({SSHCryptoBackend? backend}) {
    final pinned = backend ?? sshCryptoBackend;
    final native = pinned?.x25519KeyPair();
    if (native != null) {
      return SSHKexX25519._(
        privateKey: native.$1,
        publicKey: native.$2,
        backend: pinned,
      );
    }
    final privateKey = randomBytes(32);
    final publicKey = _ScalarMult.scalseMultBase(privateKey);
    return SSHKexX25519._(
      privateKey: privateKey,
      publicKey: publicKey,
      backend: pinned,
    );
  }

  SSHKexX25519._({
    required this.privateKey,
    required this.publicKey,
    SSHCryptoBackend? backend,
  }) : _backend = backend;

  /// Runs synchronously without isolate spawn overhead: X25519 scalar
  /// multiplication is sub-millisecond even in pure Dart, much faster than
  /// spawning an isolate. Kept async for caller compatibility.
  static Future<SSHKexX25519> createAsync({SSHCryptoBackend? backend}) async {
    return SSHKexX25519(backend: backend);
  }

  /// Wipes ephemeral private key bytes after key exchange completes or fails.
  void clear() {
    _cleared = true;
    privateKey.fillRange(0, privateKey.length, 0);
  }

  @override
  BigInt computeSecret(Uint8List remotePublicKey) {
    return decodeBigIntWithSign(1, _computeRawSecretSync(remotePublicKey));
  }

  Future<BigInt> computeSecretAsync(Uint8List remotePublicKey) async {
    return decodeBigIntWithSign(
      1,
      await computeRawSecretAsync(remotePublicKey),
    );
  }

  /// Raw 32-byte X25519 shared secret with leading zero bytes intact, refusing
  /// an all-zero low-order output.
  ///
  /// Needed by hybrid key exchanges such as `mlkem768x25519-sha256` (RFC
  /// 10042), which hash the fixed-width 32-byte `K_CL` rather than an mpint.
  Future<Uint8List> computeRawSecretAsync(Uint8List remotePublicKey) async {
    return _computeRawSecretSync(remotePublicKey);
  }

  Uint8List _computeRawSecretSync(Uint8List remotePublicKey) {
    if (_cleared) {
      throw StateError('X25519 key exchange secrets have already been cleared');
    }
    if (remotePublicKey.length != _ScalarMult.groupElementLength) {
      throw SSHHandshakeError(
        'curve25519 peer public key must be 32 bytes, '
        'got ${remotePublicKey.length}',
      );
    }
    final native = _backend?.x25519SharedSecret(
      privateKey,
      remotePublicKey,
    );
    if (native != null) return _validateRawSecret(native);
    return _validateRawSecret(
      _ScalarMult.scalseMult(privateKey, remotePublicKey),
    );
  }

  static Uint8List _validateRawSecret(Uint8List secret) {
    if (secret.length != _ScalarMult.groupElementLength) {
      throw SSHHandshakeError(
        'curve25519 shared secret must be 32 bytes, got ${secret.length}',
      );
    }
    var nonZero = 0;
    for (final byte in secret) {
      nonZero |= byte;
    }
    if (nonZero == 0) {
      throw SSHHandshakeError('curve25519 peer sent a low-order point');
    }
    return secret;
  }
}

/// Scalar multiplication, Implements curve25519.
class _ScalarMult {
  /// Length of scalar in bytes.
  static final int _scalarLength = 32;

  /// Length of group element in bytes.
  static final int groupElementLength = 32;

  /// Multiplies an integer n by a group element p and returns the resulting
  /// group element.
  static Uint8List scalseMult(Uint8List n, Uint8List p) {
    if (n.length != _scalarLength) {
      throw ArgumentError('n must be 32 bytes long');
    }

    if (p.length != groupElementLength) {
      throw ArgumentError('p must be 32 bytes long');
    }

    final q = Uint8List(_scalarLength);

    TweetNaCl.crypto_scalarmult(q, n, p);

    return q;
  }

  /// Multiplies an integer n by a standard group element and returns the
  /// resulting group element.
  static Uint8List scalseMultBase(Uint8List n) {
    if (n.length != _scalarLength) {
      throw ArgumentError('n must be 32 bytes long');
    }

    final q = Uint8List(_scalarLength);

    TweetNaCl.crypto_scalarmult_base(q, n);

    return q;
  }
}
