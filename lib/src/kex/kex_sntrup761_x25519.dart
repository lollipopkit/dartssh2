import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:pointycastle/export.dart';

/// Client side of `sntrup761x25519-sha512` /
/// `sntrup761x25519-sha512@openssh.com` hybrid PQ/T key exchange.
///
/// Wire layout matches OpenSSH `kexsntrup761x25519.c`:
/// - `C_INIT  = sntrup761_pk[1158] || x25519_pk[32]` (1190 bytes)
/// - `S_REPLY = sntrup761_ct[1039] || x25519_pk[32]` (1071 bytes)
/// - `K       = SHA-512(K_PQ[32] || K_CL[32])` (64 bytes, encoded as an SSH
///   `string` rather than an `mpint` in both exchange hash and key derivation).
class SSHKexSntrup761X25519 implements SSHKexHybrid {
  static const sntrupPublicKeyLength = 1158;
  static const sntrupCiphertextLength = 1039;
  static const sntrupSharedSecretLength = 32;
  static const x25519KeyLength = 32;
  static const clientPublicKeyLength = sntrupPublicKeyLength + x25519KeyLength;
  static const serverReplyLength = sntrupCiphertextLength + x25519KeyLength;

  final SSHCryptoBackend _backend;
  final Uint8List _sntrupDecapsulationKey;
  final SSHKexX25519 _x25519;
  var _cleared = false;

  /// Concatenation `sntrup761_pk[1158] || x25519_pk[32]` sent in `C_INIT`.
  @override
  final Uint8List publicKey;

  SSHKexSntrup761X25519._({
    required SSHCryptoBackend backend,
    required Uint8List sntrupDecapsulationKey,
    required SSHKexX25519 x25519,
    required this.publicKey,
  })  : _backend = backend,
        _sntrupDecapsulationKey = sntrupDecapsulationKey,
        _x25519 = x25519;

  /// A fresh exchange whose sntrup761 half runs on [backend] throughout.
  static Future<SSHKexSntrup761X25519> createAsync(
    SSHCryptoBackend? backend,
  ) async {
    final sntrupPair = backend?.sntrup761KeyPair();
    if (backend == null || sntrupPair == null) {
      throw UnsupportedError(
        'sntrup761x25519-sha512 requires an SSHCryptoBackend with sntrup761 support',
      );
    }
    final (dk, ek) = sntrupPair;
    if (ek.length != sntrupPublicKeyLength) {
      dk.fillRange(0, dk.length, 0);
      throw StateError(
        'SSHCryptoBackend.sntrup761KeyPair returned ${ek.length}-byte '
        'encapsulation key, expected $sntrupPublicKeyLength',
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
      ..setRange(0, sntrupPublicKeyLength, ek)
      ..setRange(
        sntrupPublicKeyLength,
        clientPublicKeyLength,
        x25519.publicKey,
      );
    return SSHKexSntrup761X25519._(
      backend: backend,
      sntrupDecapsulationKey: dk,
      x25519: x25519,
      publicKey: combined,
    );
  }

  @override
  void clear() {
    _cleared = true;
    _sntrupDecapsulationKey.fillRange(0, _sntrupDecapsulationKey.length, 0);
    _x25519.clear();
  }

  /// Computes the 64-byte `K = SHA-512(K_PQ || K_CL)` from the server's
  /// 1071-byte `S_REPLY`.
  @override
  Future<Uint8List> computeSecretAsync(Uint8List serverReply) async {
    if (_cleared) {
      throw StateError(
        'sntrup761x25519-sha512 secrets have already been cleared',
      );
    }
    if (serverReply.length != serverReplyLength) {
      throw SSHHandshakeError(
        'sntrup761x25519-sha512 reply must be $serverReplyLength bytes, '
        'got ${serverReply.length}',
      );
    }
    final ciphertext = Uint8List.sublistView(
      serverReply,
      0,
      sntrupCiphertextLength,
    );
    final serverX25519Pub = Uint8List.sublistView(
      serverReply,
      sntrupCiphertextLength,
      serverReplyLength,
    );

    final kPq = _backend.sntrup761Decapsulate(
      _sntrupDecapsulationKey,
      ciphertext,
    );
    if (kPq == null) {
      throw UnsupportedError(
        'sntrup761x25519-sha512 requires an SSHCryptoBackend with sntrup761 support',
      );
    }
    if (kPq.length != sntrupSharedSecretLength) {
      kPq.fillRange(0, kPq.length, 0);
      throw StateError(
        'SSHCryptoBackend.sntrup761Decapsulate returned ${kPq.length} bytes, '
        'expected $sntrupSharedSecretLength',
      );
    }

    Uint8List? kCl;
    Uint8List? concat;
    try {
      kCl = await _x25519.computeRawSecretAsync(serverX25519Pub);

      concat = Uint8List(sntrupSharedSecretLength + x25519KeyLength)
        ..setRange(0, sntrupSharedSecretLength, kPq)
        ..setRange(
          sntrupSharedSecretLength,
          sntrupSharedSecretLength + x25519KeyLength,
          kCl,
        );
      final digest = SHA512Digest();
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
