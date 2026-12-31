import 'dart:typed_data';

import 'package:pointycastle/api.dart';

/// A faster source for the record layer's symmetric primitives.
///
/// dartssh2 computes AES and HMAC with pointycastle — pure Dart, on whichever
/// isolate owns the connection. That is the right default: it needs nothing
/// from the embedder and runs on every platform Dart does. But in an app that
/// isolate is usually the one drawing frames, and a terminal streaming output
/// or a poll across many servers then puts AES and SHA-2 in front of layout.
/// There is nowhere to move the work to either — the socket under a transport
/// may be a jump connection wrapping a second `SSHClient` or a `ProxyCommand`
/// wrapping a `Process`, neither of which can be sent to another isolate.
///
/// So an embedder that has a native implementation registers it in
/// [sshCryptoBackend] and the work stops being expensive where it is. Every
/// method may answer `null` for something it does not implement, and the
/// built-in is used for those unchanged — a backend covering one cipher is a
/// valid backend, and one covering nothing behaves exactly like no backend.
///
/// Whatever is returned is used for one direction of one connection and is
/// never handed to another, so it may hold as much state as it needs to.
///
/// Every method has a default that answers `null`, rather than being abstract.
/// The seam grows — it started at the record cipher and has since taken on the
/// key exchange, signatures and the key-encryption KDF — and an added method
/// that were abstract would break every implementer on a release that has
/// nothing to do with them.
abstract class SSHCryptoBackend {
  const SSHCryptoBackend();

  /// A cipher for [algorithm] under [key] and [iv], or `null` to leave it to
  /// pointycastle.
  ///
  /// [algorithm] is the SSH name as it appears on the wire — `aes256-ctr`,
  /// `aes128-cbc`. The result is already keyed: [BlockCipher.init] is not
  /// called on it afterwards.
  ///
  /// Implement [SSHBulkBlockCipher] as well when a call is not free, or every
  /// packet is walked a block at a time.
  BlockCipher? createBlockCipher(
    String algorithm,
    Uint8List key,
    Uint8List iv, {
    required bool forEncryption,
  }) =>
      null;

  /// AES-GCM for [algorithm] under [key], or `null` to leave it to
  /// pointycastle.
  ///
  /// [algorithm] is `aes128-gcm@openssh.com` or `aes256-gcm@openssh.com`.
  /// pointycastle's GHASH runs a bit at a time — 1.9 MiB/s where AES-CTR with
  /// HMAC does 58, as #19 measured them — and doing better in constant time
  /// takes the CPU's carry-less multiply, which Dart cannot reach.
  ///
  /// Keyed once per direction of a connection, then given each packet with
  /// its own nonce; the tag is 16 bytes, after the ciphertext.
  SSHAeadCipher? createAead(String algorithm, Uint8List key) => null;

  /// A MAC for [algorithm] under [key], or `null` to leave it to pointycastle.
  ///
  /// [algorithm] is the name of the underlying HMAC — `hmac-sha2-256` — with
  /// any `-etm@openssh.com` suffix already removed, since encrypt-then-MAC
  /// changes what is fed in rather than how the tag is computed. [macSize] is
  /// the tag length in bytes *after* truncation, which is the only thing the
  /// `-96` variants change.
  ///
  /// The result is already keyed: [Mac.init] is not called on it afterwards.
  Mac? createMac(String algorithm, Uint8List key, int macSize) => null;

  /// A fresh x25519 keypair as `(privateKey, publicKey)`, or `null`.
  ///
  /// The private key is the backend's to generate: a key exchange scalar a
  /// caller could supply is one an attacker could replay. Both halves are 32
  /// bytes.
  (Uint8List, Uint8List)? x25519KeyPair() => null;

  /// The x25519 shared secret, or `null` to leave it to the built-in.
  ///
  /// Throws rather than answering `null` when [peerPublicKey] is a low-order
  /// point: that is a peer forcing a known secret, and a caller that read it
  /// as "unsupported" would fall back and complete the exchange anyway.
  Uint8List? x25519SharedSecret(
          Uint8List privateKey, Uint8List peerPublicKey) =>
      null;

  /// A fresh ephemeral NIST ECDH keypair as `(privateKey, publicKey)` for
  /// [curveId] (`nistp256`, `nistp384`, `nistp521`), or `null` to leave it to
  /// pointycastle.
  ///
  /// `privateKey` is the fixed-width big-endian scalar (32/48/66 bytes) and
  /// `publicKey` is the uncompressed SEC1 point (`0x04 || X || Y`: 65/97/133
  /// bytes).
  (Uint8List, Uint8List)? ecdhKeyPair(String curveId) => null;

  /// The fixed-width big-endian NIST ECDH shared secret (32/48/66 bytes) for
  /// [curveId], or `null` to leave it to pointycastle.
  ///
  /// Implementations MUST accept both uncompressed (`0x04 || X || Y`) and
  /// compressed (`0x02`/`0x03 || X`) SEC1 peer points (RFC 5656 / RFC 10042)
  /// and throw rather than answering `null` when [peerPublicKey] is invalid
  /// (off-curve or the point at infinity).
  Uint8List? ecdhSharedSecret(
    String curveId,
    Uint8List privateKey,
    Uint8List peerPublicKey,
  ) =>
      null;

  /// An Ed25519 signature over [message], or `null`.
  ///
  /// [privateKey] is the 64-byte blob OpenSSH stores — a 32-byte seed followed
  /// by the public key it expands to.
  Uint8List? ed25519Sign(Uint8List privateKey, Uint8List message) => null;

  /// Whether [signature] is [message] signed by [publicKey], or `null`.
  ///
  /// The three-valued result is the point: `null` means this backend does not
  /// do Ed25519 and the built-in should answer, `false` means the signature is
  /// not valid. Collapsing them would turn "unsupported" into "trusted".
  bool? ed25519Verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List signature,
  ) =>
      null;

  /// An ECDSA signature over [message] as `(r, s)`, or `null`.
  ///
  /// [curveId] is the SSH name — `nistp256` and so on — which fixes the hash
  /// with it. The result need not match what the built-in would produce for
  /// the same input: ECDSA admits a nonce, and a backend may well be
  /// deterministic where pointycastle is randomised.
  (BigInt, BigInt)? ecdsaSign(String curveId, BigInt d, Uint8List message) =>
      null;

  /// Whether `(r, s)` is [message] signed by [q], or `null`.
  ///
  /// [q] is the uncompressed SEC1 point as SSH sends it, `0x04` prefix
  /// included. Three-valued for the reason [ed25519Verify] gives.
  bool? ecdsaVerify(
    String curveId,
    Uint8List q,
    Uint8List message,
    BigInt r,
    BigInt s,
  ) =>
      null;

  /// `bcrypt_pbkdf` of [passphrase] under [salt], or `null`.
  ///
  /// [rounds] comes out of the key file and is not a backend's to choose: the
  /// cost is the point, and only who pays it faster changes.
  Uint8List? bcryptPbkdf(
    Uint8List passphrase,
    Uint8List salt,
    int rounds,
    int outputLength,
  ) =>
      null;

  /// Whether this backend implements ML-KEM-768 (FIPS 203).
  ///
  /// Checked before advertising `mlkem768x25519-sha256` in `KEXINIT` so
  /// pure-Dart callers without a native backend do not negotiate a key
  /// exchange they cannot run.
  bool get supportsMlKem768 => false;

  /// A fresh ML-KEM-768 keypair as `(decapsulationKey, encapsulationKey)`,
  /// or `null`.
  ///
  /// The encapsulation (public) key must be 1184 bytes (FIPS 203). The
  /// decapsulation key is opaque to dartssh2 and is only passed back to
  /// [mlKem768Decapsulate].
  (Uint8List, Uint8List)? mlKem768KeyPair() => null;

  /// Decapsulates a 1088-byte ML-KEM-768 [ciphertext] using
  /// [decapsulationKey], returning the 32-byte shared secret, or `null` when
  /// unsupported.
  Uint8List? mlKem768Decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) =>
      null;

  /// Encapsulates a fresh 32-byte shared secret to a 1184-byte ML-KEM-768
  /// [encapsulationKey], returning `(ciphertext, sharedSecret)`, or `null`.
  (Uint8List, Uint8List)? mlKem768Encapsulate(Uint8List encapsulationKey) =>
      null;

  /// Whether this backend implements ML-KEM-1024 (FIPS 203).
  ///
  /// Checked before advertising `mlkem1024nistp384-sha384` in `KEXINIT`.
  bool get supportsMlKem1024 => false;

  /// A fresh ML-KEM-1024 keypair as `(decapsulationKey, encapsulationKey)`,
  /// or `null`.
  ///
  /// The encapsulation (public) key must be 1568 bytes (FIPS 203).
  (Uint8List, Uint8List)? mlKem1024KeyPair() => null;

  /// Decapsulates a 1568-byte ML-KEM-1024 [ciphertext] using
  /// [decapsulationKey], returning the 32-byte shared secret, or `null` when
  /// unsupported.
  Uint8List? mlKem1024Decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) =>
      null;

  /// Encapsulates a fresh 32-byte shared secret to a 1568-byte ML-KEM-1024
  /// [encapsulationKey], returning `(ciphertext, sharedSecret)`, or `null`.
  (Uint8List, Uint8List)? mlKem1024Encapsulate(Uint8List encapsulationKey) =>
      null;

  /// Whether this backend implements Streamlined NTRU Prime 761 (`sntrup761`).
  ///
  /// Checked before advertising `sntrup761x25519-sha512` and
  /// `sntrup761x25519-sha512@openssh.com` in `KEXINIT`.
  bool get supportsSntrup761 => false;

  /// A fresh sntrup761 keypair as `(decapsulationKey, encapsulationKey)`, or
  /// `null`.
  ///
  /// The encapsulation (public) key must be 1158 bytes.
  (Uint8List, Uint8List)? sntrup761KeyPair() => null;

  /// Decapsulates a 1039-byte sntrup761 [ciphertext] using [decapsulationKey],
  /// returning the 32-byte shared secret, or `null` when unsupported.
  Uint8List? sntrup761Decapsulate(
    Uint8List decapsulationKey,
    Uint8List ciphertext,
  ) =>
      null;

  /// Encapsulates a fresh 32-byte shared secret to a 1158-byte sntrup761
  /// [encapsulationKey], returning `(ciphertext, sharedSecret)`, or `null`.
  (Uint8List, Uint8List)? sntrup761Encapsulate(Uint8List encapsulationKey) =>
      null;

  /// Whether this backend implements ML-DSA-44 (FIPS 204).
  ///
  /// Checked before advertising `ssh-mldsa44-ed25519` and
  /// `ssh-mldsa44-ed25519-cert` in `KEXINIT`.
  bool get supportsMlDsa44 => false;

  /// Derives the 1312-byte ML-DSA-44 verifying key from a 32-byte [seed]
  /// (FIPS 204 `ML-DSA.KeyGen_internal`), or `null` when unsupported.
  Uint8List? mlDsa44PublicKeyFromSeed(Uint8List seed) => null;

  /// Signs [message] with [context] under FIPS 204 ML-DSA-44 using the key
  /// expanded from 32-byte [seed], returning the 2420-byte signature, or
  /// `null` when unsupported.
  Uint8List? mlDsa44Sign(
    Uint8List seed,
    Uint8List message,
    Uint8List context,
  ) =>
      null;

  /// Whether [signature] (2420 bytes) is a valid FIPS 204 ML-DSA-44 signature
  /// over [message] with [context] under [publicKey] (1312 bytes), or `null`
  /// when unsupported.
  ///
  /// Three-valued for the same reason as [ed25519Verify].
  bool? mlDsa44Verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List context,
    Uint8List signature,
  ) =>
      null;

  /// Whether this backend implements ML-DSA-87 (FIPS 204).
  ///
  /// Checked before advertising `ssh-mldsa87-p384` and
  /// `ssh-mldsa87-p384-cert` in `KEXINIT`.
  bool get supportsMlDsa87 => false;

  /// Derives the 2592-byte ML-DSA-87 verifying key from a 32-byte [seed]
  /// (FIPS 204 `ML-DSA.KeyGen_internal`), or `null` when unsupported.
  Uint8List? mlDsa87PublicKeyFromSeed(Uint8List seed) => null;

  /// Signs [message] with [context] under FIPS 204 ML-DSA-87 using the key
  /// expanded from 32-byte [seed], returning the 4627-byte signature, or
  /// `null` when unsupported.
  Uint8List? mlDsa87Sign(
    Uint8List seed,
    Uint8List message,
    Uint8List context,
  ) =>
      null;

  /// Whether [signature] (4627 bytes) is a valid FIPS 204 ML-DSA-87 signature
  /// over [message] with [context] under [publicKey] (2592 bytes), or `null`
  /// when unsupported.
  ///
  /// Three-valued for the same reason as [ed25519Verify].
  bool? mlDsa87Verify(
    Uint8List publicKey,
    Uint8List message,
    Uint8List context,
    Uint8List signature,
  ) =>
      null;
}

/// The backend in force, or `null` for pointycastle throughout.
///
/// Read when a connection installs its keys, so a change takes effect on the
/// next connection and never mid-session.
SSHCryptoBackend? sshCryptoBackend;

/// An AEAD keyed for one direction of a connection — see
/// [SSHCryptoBackend.createAead].
abstract interface class SSHAeadCipher {
  /// [plaintext] encrypted under [nonce], with [aad] authenticated alongside:
  /// the ciphertext, then the tag.
  Uint8List seal(Uint8List nonce, Uint8List aad, Uint8List plaintext);

  /// [sealed] — ciphertext, then tag — decrypted under [nonce]; `null` when
  /// the tag does not cover it and [aad].
  Uint8List? open(Uint8List nonce, Uint8List aad, Uint8List sealed);
}

/// A [BlockCipher] that can transform a whole packet in one call.
///
/// `BlockCipherX.processAll` otherwise walks its input a block at a time. For
/// an implementation in this isolate that is the cheapest thing to do; for one
/// that has to cross a boundary it is the most expensive, turning a 32 KB
/// packet into two thousand crossings.
abstract interface class SSHBulkBlockCipher implements BlockCipher {
  /// [data], transformed and the cipher advanced past it.
  ///
  /// Length is a whole number of [BlockCipher.blockSize] blocks, which is what
  /// the packet framing guarantees.
  Uint8List processBulk(Uint8List data);
}
