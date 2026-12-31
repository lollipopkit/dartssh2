import 'dart:convert';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:pointycastle/export.dart';

/// Composite ML-DSA-44 + Ed25519 public key and signature support
/// (`ssh-mldsa44-ed25519`), matching OpenSSH 10.6 `ssh-mldsa-eddsa.c` and
/// `draft-ietf-sshm-composite-sigs` / `draft-ietf-lamps-pq-composite-sigs-18`.

const mldsa44PublicKeyLength = 1312;
const mldsa44SeedLength = 32;
const mldsa44SignatureLength = 2420;
const ed25519PublicKeyLength = 32;
const ed25519SeedLength = 32;
const ed25519SignatureLength = 64;

const mldsa44Ed25519PublicKeyLength =
    mldsa44PublicKeyLength + ed25519PublicKeyLength; // 1344
const mldsa44Ed25519PrivateKeyLength =
    mldsa44SeedLength + ed25519SeedLength; // 64
const mldsa44Ed25519SignatureLength =
    mldsa44SignatureLength + ed25519SignatureLength; // 2484

final List<int> _mldsa44Ed25519CompositePrefixBytes =
    List<int>.unmodifiable(ascii.encode('CompositeAlgorithmSignatures2025'));

final List<int> _mldsa44Ed25519CompositeLabelBytes =
    List<int>.unmodifiable(ascii.encode('COMPSIG-MLDSA44-Ed25519-SHA512'));

Uint8List get mldsa44Ed25519CompositePrefix =>
    Uint8List.fromList(_mldsa44Ed25519CompositePrefixBytes);

Uint8List get mldsa44Ed25519CompositeLabel =>
    Uint8List.fromList(_mldsa44Ed25519CompositeLabelBytes);

/// Constructs the domain-separated composite message representative `M'`:
/// `Prefix || label || uint8(ctx.length) || ctx || SHA-512(message)`.
///
/// Shared by `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` per
/// `draft-ietf-sshm-composite-sigs-01` (`ssh_mldsa_composite_m_prime`).
Uint8List buildMldsaCompositeMessageRepresentative(
  List<int> label,
  Uint8List message, [
  Uint8List? context,
]) {
  final ctx = context ?? Uint8List(0);
  if (label.isEmpty) {
    throw ArgumentError.value(
        label.length, 'label.length', 'must not be empty');
  }
  if (ctx.length > 255) {
    throw ArgumentError.value(
      ctx.length,
      'context.length',
      'must not exceed 255 bytes',
    );
  }
  final sha512 = SHA512Digest();
  sha512.update(message, 0, message.length);
  final hash = Uint8List(sha512.digestSize);
  sha512.doFinal(hash, 0);

  final out = Uint8List(
    _mldsa44Ed25519CompositePrefixBytes.length +
        label.length +
        1 +
        ctx.length +
        hash.length,
  );
  var offset = 0;
  out.setRange(
    offset,
    offset + _mldsa44Ed25519CompositePrefixBytes.length,
    _mldsa44Ed25519CompositePrefixBytes,
  );
  offset += _mldsa44Ed25519CompositePrefixBytes.length;
  out.setRange(offset, offset + label.length, label);
  offset += label.length;
  out[offset++] = ctx.length;
  out.setRange(offset, offset + ctx.length, ctx);
  offset += ctx.length;
  out.setRange(offset, offset + hash.length, hash);
  return out;
}

/// Constructs the domain-separated composite message representative `M'`:
/// `Prefix || Label || uint8(ctx.length) || ctx || SHA-512(message)`.
Uint8List buildMldsa44Ed25519MessageRepresentative(
  Uint8List message, [
  Uint8List? context,
]) =>
    buildMldsaCompositeMessageRepresentative(
      _mldsa44Ed25519CompositeLabelBytes,
      message,
      context,
    );

class SSHMldsa44Ed25519PublicKey implements SSHHostKey {
  static const type = 'ssh-mldsa44-ed25519';

  /// Composite public key: `mldsa44_pk[1312] || ed25519_pk[32]` (1344 bytes).
  final Uint8List key;

  SSHMldsa44Ed25519PublicKey(this.key) {
    if (key.length != mldsa44Ed25519PublicKeyLength) {
      throw ArgumentError.value(
        key.length,
        'key.length',
        'must be $mldsa44Ed25519PublicKeyLength bytes',
      );
    }
  }

  Uint8List get mldsa44PublicKey =>
      Uint8List.sublistView(key, 0, mldsa44PublicKeyLength);

  Uint8List get ed25519PublicKey => Uint8List.sublistView(
        key,
        mldsa44PublicKeyLength,
        mldsa44Ed25519PublicKeyLength,
      );

  factory SSHMldsa44Ed25519PublicKey.decode(Uint8List data) {
    final reader = SSHMessageReader(data);
    final keyType = reader.readUtf8();
    if (keyType != SSHMldsa44Ed25519PublicKey.type) {
      throw FormatException('Invalid key type: $keyType');
    }
    final key = reader.readString();
    if (!reader.isDone) {
      throw const FormatException('Unexpected trailing data in public key');
    }
    if (key.length != mldsa44Ed25519PublicKeyLength) {
      throw FormatException(
        'Invalid $type public key length: ${key.length}',
      );
    }
    return SSHMldsa44Ed25519PublicKey(key);
  }

  @override
  Uint8List encode() {
    final writer = SSHMessageWriter();
    writer.writeUtf8(type);
    writer.writeString(key);
    return writer.takeBytes();
  }

  /// Verifies both the ML-DSA-44 and Ed25519 halves over `M'`.
  ///
  /// Fails closed (`false`) if no ML-DSA-44 backend is installed or if either
  /// component signature is invalid.
  bool verify(Uint8List message, SSHMldsa44Ed25519Signature signature) =>
      verifyWithBackend(message, signature, sshCryptoBackend);

  /// Verifies both halves over `M'` using [backend] (pinned per transport)
  /// rather than the global [sshCryptoBackend].
  bool verifyWithBackend(
    Uint8List message,
    SSHMldsa44Ed25519Signature signature,
    SSHCryptoBackend? backend,
  ) {
    if (signature.signature.length != mldsa44Ed25519SignatureLength) {
      return false;
    }
    final mPrime = buildMldsa44Ed25519MessageRepresentative(message);
    final mldsaSig = Uint8List.sublistView(
      signature.signature,
      0,
      mldsa44SignatureLength,
    );
    final ed25519Sig = Uint8List.sublistView(
      signature.signature,
      mldsa44SignatureLength,
      mldsa44Ed25519SignatureLength,
    );

    final mldsaOk = backend?.mlDsa44Verify(
      mldsa44PublicKey,
      mPrime,
      mldsa44Ed25519CompositeLabel,
      mldsaSig,
    );
    if (mldsaOk != true) {
      return false;
    }

    try {
      return SSHEd25519PublicKey(ed25519PublicKey).verifyWithBackend(
        mPrime,
        SSHEd25519Signature(ed25519Sig),
        backend,
      );
    } catch (_) {
      return false;
    }
  }

  @override
  String toString() {
    return 'SSHMldsa44Ed25519PublicKey(${hex.encode(ed25519PublicKey)})';
  }
}

class SSHMldsa44Ed25519Signature implements SSHSignature {
  static const type = 'ssh-mldsa44-ed25519';

  /// Composite signature: `mldsa44_sig[2420] || ed25519_sig[64]` (2484 bytes).
  final Uint8List signature;

  SSHMldsa44Ed25519Signature(this.signature) {
    if (signature.length != mldsa44Ed25519SignatureLength) {
      throw ArgumentError.value(
        signature.length,
        'signature.length',
        'must be $mldsa44Ed25519SignatureLength bytes',
      );
    }
  }

  factory SSHMldsa44Ed25519Signature.decode(Uint8List data) {
    final reader = SSHMessageReader(data);
    final sigType = reader.readUtf8();
    if (sigType != SSHMldsa44Ed25519Signature.type) {
      throw FormatException('Invalid signature type: $sigType');
    }
    final signature = reader.readString();
    if (!reader.isDone) {
      throw const FormatException('Unexpected trailing data in signature');
    }
    if (signature.length != mldsa44Ed25519SignatureLength) {
      throw FormatException(
        'Invalid $type signature length: ${signature.length}',
      );
    }
    return SSHMldsa44Ed25519Signature(signature);
  }

  @override
  Uint8List encode() {
    final writer = SSHMessageWriter();
    writer.writeUtf8(type);
    writer.writeString(signature);
    return writer.takeBytes();
  }

  @override
  String toString() {
    return 'SSHMldsa44Ed25519Signature(${signature.length} bytes)';
  }
}
