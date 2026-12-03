import 'dart:typed_data';

/// Interface for a class that implements key exchange logic.
abstract class SSHKex {}

/// Interface for a class that implements ECDH key exchange.
abstract class SSHKexECDH implements SSHKex {
  /// Public key computed from the private key.
  Uint8List get publicKey;

  BigInt computeSecret(Uint8List remotePublicKey);
}

/// Interface for PQ/T hybrid key exchanges (RFC 10042 / OpenSSH sntrup761)
/// whose wire messages carry concatenated client/server blobs and whose
/// shared secret `K` is encoded as an SSH `string`.
abstract class SSHKexHybrid implements SSHKex {
  /// Client init payload (`C_INIT`) sent in `SSH_MSG_KEX_HYBRID_INIT`.
  Uint8List get publicKey;

  /// Computes the hashed hybrid shared secret `K` from the server's `S_REPLY`.
  Future<Uint8List> computeSecretAsync(Uint8List serverReply);

  /// Wipes ephemeral private key material after key exchange completes or fails.
  void clear();
}
