import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:pointycastle/export.dart';

/// Client side of RFC 10042 ML-KEM + NIST ECDH hybrid key exchanges:
/// - `mlkem768nistp256-sha256` (§2.3.1): ML-KEM-768 + NIST P-256 + SHA-256
/// - `mlkem1024nistp384-sha384` (§2.3.2): ML-KEM-1024 + NIST P-384 + SHA-384
///
/// Wire layout (RFC 10042 §2.1 & §2.4):
/// - `C_INIT  = mlkem_ek || nist_pk` (uncompressed SEC1 point `0x04 || X || Y`)
/// - `S_REPLY = mlkem_ct || nist_pk` (uncompressed or compressed SEC1 point)
/// - `K       = HASH(K_PQ[32] || K_CL[field_width])` encoded as an SSH `string`.
class SSHKexMlKemNist implements SSHKexHybrid {
  static const mlKemSharedSecretLength = 32;

  static const mlKem768PublicKeyLength = 1184;
  static const mlKem768CiphertextLength = 1088;
  static const nistP256UncompressedLength = 65;
  static const nistP256CompressedLength = 33;
  static const nistP256SecretLength = 32;

  static const mlKem1024PublicKeyLength = 1568;
  static const mlKem1024CiphertextLength = 1568;
  static const nistP384UncompressedLength = 97;
  static const nistP384CompressedLength = 49;
  static const nistP384SecretLength = 48;

  final String methodName;
  final SSHCryptoBackend _backend;
  final Uint8List _mlKemDecapsulationKey;
  final SSHKexNist _nist;
  var _cleared = false;
  final int _ciphertextLength;
  final int _uncompressedEcLength;
  final int _compressedEcLength;
  final int _ecSecretLength;
  final Digest Function() _digestFactory;
  final Uint8List? Function(
    SSHCryptoBackend backend,
    Uint8List dk,
    Uint8List ct,
  ) _decapsulate;

  @override
  final Uint8List publicKey;

  SSHKexMlKemNist._({
    required this.methodName,
    required SSHCryptoBackend backend,
    required Uint8List mlKemDecapsulationKey,
    required SSHKexNist nist,
    required int ciphertextLength,
    required int uncompressedEcLength,
    required int compressedEcLength,
    required int ecSecretLength,
    required Digest Function() digestFactory,
    required Uint8List? Function(
      SSHCryptoBackend backend,
      Uint8List dk,
      Uint8List ct,
    ) decapsulate,
    required this.publicKey,
  })  : _backend = backend,
        _mlKemDecapsulationKey = mlKemDecapsulationKey,
        _nist = nist,
        _ciphertextLength = ciphertextLength,
        _uncompressedEcLength = uncompressedEcLength,
        _compressedEcLength = compressedEcLength,
        _ecSecretLength = ecSecretLength,
        _digestFactory = digestFactory,
        _decapsulate = decapsulate;

  /// Creates a `mlkem768nistp256-sha256` exchange pinned to [backend].
  static Future<SSHKexMlKemNist> createMlKem768NistP256Async(
    SSHCryptoBackend? backend,
  ) =>
      _create(
        methodName: 'mlkem768nistp256-sha256',
        backend: backend,
        keyPair: (b) => b.mlKem768KeyPair(),
        decapsulate: (b, dk, ct) => b.mlKem768Decapsulate(dk, ct),
        curveName: 'p256',
        expectedEkLength: mlKem768PublicKeyLength,
        ciphertextLength: mlKem768CiphertextLength,
        uncompressedEcLength: nistP256UncompressedLength,
        compressedEcLength: nistP256CompressedLength,
        ecSecretLength: nistP256SecretLength,
        digestFactory: SHA256Digest.new,
      );

  /// Creates a `mlkem1024nistp384-sha384` exchange pinned to [backend].
  static Future<SSHKexMlKemNist> createMlKem1024NistP384Async(
    SSHCryptoBackend? backend,
  ) =>
      _create(
        methodName: 'mlkem1024nistp384-sha384',
        backend: backend,
        keyPair: (b) => b.mlKem1024KeyPair(),
        decapsulate: (b, dk, ct) => b.mlKem1024Decapsulate(dk, ct),
        curveName: 'p384',
        expectedEkLength: mlKem1024PublicKeyLength,
        ciphertextLength: mlKem1024CiphertextLength,
        uncompressedEcLength: nistP384UncompressedLength,
        compressedEcLength: nistP384CompressedLength,
        ecSecretLength: nistP384SecretLength,
        digestFactory: SHA384Digest.new,
      );

  static Future<SSHKexMlKemNist> _create({
    required String methodName,
    required SSHCryptoBackend? backend,
    required (Uint8List, Uint8List)? Function(SSHCryptoBackend) keyPair,
    required Uint8List? Function(
      SSHCryptoBackend backend,
      Uint8List dk,
      Uint8List ct,
    ) decapsulate,
    required String curveName,
    required int expectedEkLength,
    required int ciphertextLength,
    required int uncompressedEcLength,
    required int compressedEcLength,
    required int ecSecretLength,
    required Digest Function() digestFactory,
  }) async {
    final pair = backend == null ? null : keyPair(backend);
    if (backend == null || pair == null) {
      throw UnsupportedError(
        '$methodName requires an SSHCryptoBackend with ML-KEM support',
      );
    }
    final (dk, ek) = pair;
    if (ek.length != expectedEkLength) {
      dk.fillRange(0, dk.length, 0);
      throw StateError(
        '$methodName encapsulation key is ${ek.length} bytes, '
        'expected $expectedEkLength',
      );
    }
    final SSHKexNist nist;
    try {
      nist = await SSHKexNist.createAsync(curveName, backend: backend);
    } catch (_) {
      dk.fillRange(0, dk.length, 0);
      rethrow;
    }
    if (nist.publicKey.length != uncompressedEcLength) {
      dk.fillRange(0, dk.length, 0);
      nist.clear();
      throw StateError(
        '$methodName ECDH public key is ${nist.publicKey.length} bytes, '
        'expected $uncompressedEcLength',
      );
    }
    final combined = Uint8List(expectedEkLength + uncompressedEcLength)
      ..setRange(0, expectedEkLength, ek)
      ..setRange(
        expectedEkLength,
        expectedEkLength + uncompressedEcLength,
        nist.publicKey,
      );
    return SSHKexMlKemNist._(
      methodName: methodName,
      backend: backend,
      mlKemDecapsulationKey: dk,
      nist: nist,
      ciphertextLength: ciphertextLength,
      uncompressedEcLength: uncompressedEcLength,
      compressedEcLength: compressedEcLength,
      ecSecretLength: ecSecretLength,
      digestFactory: digestFactory,
      decapsulate: decapsulate,
      publicKey: combined,
    );
  }

  @override
  void clear() {
    _cleared = true;
    _mlKemDecapsulationKey.fillRange(0, _mlKemDecapsulationKey.length, 0);
    _nist.clear();
  }

  @override
  Future<Uint8List> computeSecretAsync(Uint8List serverReply) async {
    if (_cleared) {
      throw StateError('$methodName secrets have already been cleared');
    }
    final expectedUncompressed = _ciphertextLength + _uncompressedEcLength;
    final expectedCompressed = _ciphertextLength + _compressedEcLength;
    if (serverReply.length != expectedUncompressed &&
        serverReply.length != expectedCompressed) {
      throw SSHHandshakeError(
        '$methodName reply must be $expectedUncompressed (or compressed '
        '$expectedCompressed) bytes, got ${serverReply.length}',
      );
    }
    final ciphertext = Uint8List.sublistView(serverReply, 0, _ciphertextLength);
    final serverEcPub = Uint8List.sublistView(
      serverReply,
      _ciphertextLength,
      serverReply.length,
    );

    final kPq = _decapsulate(_backend, _mlKemDecapsulationKey, ciphertext);
    if (kPq == null) {
      throw UnsupportedError(
        '$methodName requires an SSHCryptoBackend with ML-KEM support',
      );
    }
    if (kPq.length != mlKemSharedSecretLength) {
      kPq.fillRange(0, kPq.length, 0);
      throw StateError(
        '$methodName decapsulation returned ${kPq.length} bytes, '
        'expected $mlKemSharedSecretLength',
      );
    }

    Uint8List? kCl;
    Uint8List? concat;
    try {
      kCl = await _nist.computeRawSecretAsync(serverEcPub);
      if (kCl.length != _ecSecretLength) {
        throw StateError(
          '$methodName ECDH shared secret is ${kCl.length} bytes, '
          'expected $_ecSecretLength',
        );
      }

      concat = Uint8List(mlKemSharedSecretLength + _ecSecretLength)
        ..setRange(0, mlKemSharedSecretLength, kPq)
        ..setRange(
          mlKemSharedSecretLength,
          mlKemSharedSecretLength + _ecSecretLength,
          kCl,
        );
      final digest = _digestFactory();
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
