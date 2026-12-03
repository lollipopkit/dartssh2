import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/compute.dart';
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
    final privateKey = randomBytes(32);
    final publicKey = _ScalarMult.scalseMultBase(privateKey);
    return SSHKexX25519._(
      privateKey: privateKey,
      publicKey: publicKey,
      backend: backend ?? sshCryptoBackend,
    );
  }

  SSHKexX25519._({
    required this.privateKey,
    required this.publicKey,
    SSHCryptoBackend? backend,
  }) : _backend = backend;

  /// The isolate is what makes this async, and a backend removes the need
  /// for one: scalar multiplication is sub-millisecond in Dart, which is worth
  /// hiding behind `Isolate.run` and not worth spawning an isolate for once it
  /// is microseconds. The signature stays a `Future` so callers do not have to
  /// know which happened.
  static Future<SSHKexX25519> createAsync({SSHCryptoBackend? backend}) async {
    final pinned = backend ?? sshCryptoBackend;
    final native = pinned?.x25519KeyPair();
    if (native != null) {
      return SSHKexX25519._(
        privateKey: native.$1,
        publicKey: native.$2,
        backend: pinned,
      );
    }
    final (privateKey, publicKey) =
        await sshCompute(_computeX25519KeyPair, null);
    return SSHKexX25519._(
      privateKey: privateKey,
      publicKey: publicKey,
      backend: pinned,
    );
  }

  /// Wipes ephemeral private key bytes after key exchange completes or fails.
  void clear() {
    _cleared = true;
    privateKey.fillRange(0, privateKey.length, 0);
  }

  @override
  BigInt computeSecret(Uint8List remotePublicKey) {
    if (_cleared) {
      throw StateError('X25519 key exchange secrets have already been cleared');
    }
    return _secretFrom(_ScalarMult.scalseMult(privateKey, remotePublicKey));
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
    if (_cleared) {
      throw StateError('X25519 key exchange secrets have already been cleared');
    }
    // Checked here and not only in `_ScalarMult`, which a backend does not go
    // through: a peer key of the wrong length should fail the same way with a
    // backend installed as without one.
    if (remotePublicKey.length != _ScalarMult.groupElementLength) {
      throw ArgumentError('p must be 32 bytes long');
    }
    final native = _backend?.x25519SharedSecret(
      privateKey,
      remotePublicKey,
    );
    if (native != null) return _validateRawSecret(native);
    final secret = await sshCompute(
      _computeX25519Secret,
      (privateKey, remotePublicKey),
    );
    return _validateRawSecret(secret);
  }

  /// The exchange hash input, refusing a secret the peer chose.
  ///
  /// RFC 8731 requires this: a peer that sends a low-order point forces a
  /// shared secret that it knows too, and curve25519 signals that as an
  /// all-zero output. `TweetNaCl.crypto_scalarmult` returns it without
  /// complaint, so the check has to be here — on the path every caller takes,
  /// rather than inside whichever implementation happened to run.
  static BigInt _secretFrom(Uint8List secret) {
    return decodeBigIntWithSign(1, _validateRawSecret(secret));
  }

  static Uint8List _validateRawSecret(Uint8List secret) {
    if (secret.length != _ScalarMult.groupElementLength) {
      throw SSHHandshakeError(
        'curve25519 shared secret must be 32 bytes, got ${secret.length}',
      );
    }
    for (final byte in secret) {
      if (byte != 0) return secret;
    }
    throw SSHHandshakeError('curve25519 peer sent a low-order point');
  }
}

(Uint8List, Uint8List) _computeX25519KeyPair(void _) {
  final privateKey = randomBytes(32);
  final publicKey = _ScalarMult.scalseMultBase(privateKey);
  return (privateKey, publicKey);
}

Uint8List _computeX25519Secret((Uint8List, Uint8List) data) {
  return _ScalarMult.scalseMult(data.$1, data.$2);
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
