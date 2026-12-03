import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:pointycastle/export.dart';

/// Client side of `mlkem768x25519-sha256` hybrid PQ/T key exchange (RFC 10042).
///
/// Wire layout matches OpenSSH `kexmlkem768x25519.c`:
/// - `C_INIT  = mlkem768_ek[1184] || x25519_pk[32]` (1216 bytes)
/// - `S_REPLY = mlkem768_ct[1088] || x25519_pk[32]` (1120 bytes)
/// - `K       = SHA-256(K_PQ[32] || K_CL[32])` (32 bytes, encoded as an SSH
///   `string` rather than an `mpint` in both exchange hash and key derivation).
class SSHKexMlKem768X25519 implements SSHKexHybrid {
  static const mlKemPublicKeyLength = 1184;
  static const mlKemCiphertextLength = 1088;
  static const mlKemSharedSecretLength = 32;
  static const x25519KeyLength = 32;
  static const clientPublicKeyLength = mlKemPublicKeyLength + x25519KeyLength;
  static const serverReplyLength = mlKemCiphertextLength + x25519KeyLength;

  /// The backend that generated [_mlKemDecapsulationKey]; the only one it is
  /// ever handed back to.
  final SSHCryptoBackend _backend;
  final Uint8List _mlKemDecapsulationKey;
  final SSHKexX25519 _x25519;
  var _cleared = false;

  /// Concatenation `mlkem768_ek[1184] || x25519_pk[32]` sent in `C_INIT`.
  @override
  final Uint8List publicKey;

  SSHKexMlKem768X25519._({
    required SSHCryptoBackend backend,
    required Uint8List mlKemDecapsulationKey,
    required SSHKexX25519 x25519,
    required this.publicKey,
  })  : _backend = backend,
        _mlKemDecapsulationKey = mlKemDecapsulationKey,
        _x25519 = x25519;

  /// A fresh exchange whose ML-KEM-768 half runs on [backend] throughout.
  static Future<SSHKexMlKem768X25519> createAsync(
    SSHCryptoBackend? backend,
  ) async {
    final mlKemPair = backend?.mlKem768KeyPair();
    if (backend == null || mlKemPair == null) {
      throw UnsupportedError(
        'mlkem768x25519-sha256 requires an SSHCryptoBackend with ML-KEM-768 support',
      );
    }
    final (dk, ek) = mlKemPair;
    if (ek.length != mlKemPublicKeyLength) {
      dk.fillRange(0, dk.length, 0);
      throw StateError(
        'SSHCryptoBackend.mlKem768KeyPair returned ${ek.length}-byte '
        'encapsulation key, expected $mlKemPublicKeyLength',
      );
    }
    final SSHKexX25519 x25519;
    try {
      x25519 = await SSHKexX25519.createAsync(backend: backend);
    } catch (_) {
      dk.fillRange(0, dk.length, 0);
      rethrow;
    }
    final combined = Uint8List(clientPublicKeyLength)
      ..setRange(0, mlKemPublicKeyLength, ek)
      ..setRange(mlKemPublicKeyLength, clientPublicKeyLength, x25519.publicKey);
    return SSHKexMlKem768X25519._(
      backend: backend,
      mlKemDecapsulationKey: dk,
      x25519: x25519,
      publicKey: combined,
    );
  }

  /// Wipes ephemeral private key material after key exchange completes or fails.
  @override
  void clear() {
    _cleared = true;
    _mlKemDecapsulationKey.fillRange(0, _mlKemDecapsulationKey.length, 0);
    _x25519.clear();
  }

  /// Computes the 32-byte `K = SHA-256(K_PQ || K_CL)` from the server's
  /// 1120-byte `S_REPLY`.
  @override
  Future<Uint8List> computeSecretAsync(Uint8List serverReply) async {
    if (_cleared) {
      throw StateError(
        'mlkem768x25519-sha256 secrets have already been cleared',
      );
    }
    if (serverReply.length != serverReplyLength) {
      throw SSHHandshakeError(
        'mlkem768x25519-sha256 reply must be $serverReplyLength bytes, '
        'got ${serverReply.length}',
      );
    }
    final ciphertext = Uint8List.sublistView(
      serverReply,
      0,
      mlKemCiphertextLength,
    );
    final serverX25519Pub = Uint8List.sublistView(
      serverReply,
      mlKemCiphertextLength,
      serverReplyLength,
    );

    final kPq = _backend.mlKem768Decapsulate(
      _mlKemDecapsulationKey,
      ciphertext,
    );
    if (kPq == null) {
      throw UnsupportedError(
        'mlkem768x25519-sha256 requires an SSHCryptoBackend with ML-KEM-768 support',
      );
    }
    if (kPq.length != mlKemSharedSecretLength) {
      kPq.fillRange(0, kPq.length, 0);
      throw StateError(
        'SSHCryptoBackend.mlKem768Decapsulate returned ${kPq.length} bytes, '
        'expected $mlKemSharedSecretLength',
      );
    }

    Uint8List? kCl;
    Uint8List? concat;
    try {
      // Raw 32-byte X25519 secret with low-order point rejection.
      kCl = await _x25519.computeRawSecretAsync(serverX25519Pub);

      concat = Uint8List(mlKemSharedSecretLength + x25519KeyLength)
        ..setRange(0, mlKemSharedSecretLength, kPq)
        ..setRange(
          mlKemSharedSecretLength,
          mlKemSharedSecretLength + x25519KeyLength,
          kCl,
        );
      final digest = SHA256Digest();
      digest.update(concat, 0, concat.length);
      final out = Uint8List(digest.digestSize);
      digest.doFinal(out, 0);
      return out;
    } finally {
      kPq.fillRange(0, kPq.length, 0);
      kCl?.fillRange(0, kCl.length, 0);
      concat?.fillRange(0, concat.length, 0);
    }
  }
}
