import 'package:dartssh2/src/ssh_algorithm.dart';
import 'package:pointycastle/export.dart';

class SSHKexType extends SSHAlgorithm {
  /// RFC 10042 hybrid ML-KEM-768 + X25519 key exchange (SHA-256).
  ///
  /// Offered only when an [SSHCryptoBackend] with
  /// [SSHCryptoBackend.supportsMlKem768] is installed.
  static const mlkem768x25519 = SSHKexType._(
    name: 'mlkem768x25519-sha256',
    digestFactory: SHA256Digest.new,
    isHybrid: true,
  );

  /// RFC 10042 hybrid ML-KEM-1024 + NIST P-384 key exchange (SHA-384).
  ///
  /// Offered only when an [SSHCryptoBackend] with
  /// [SSHCryptoBackend.supportsMlKem1024] is installed.
  static const mlkem1024nistp384 = SSHKexType._(
    name: 'mlkem1024nistp384-sha384',
    digestFactory: SHA384Digest.new,
    isHybrid: true,
  );

  /// RFC 10042 hybrid ML-KEM-768 + NIST P-256 key exchange (SHA-256).
  ///
  /// Offered only when an [SSHCryptoBackend] with
  /// [SSHCryptoBackend.supportsMlKem768] is installed.
  static const mlkem768nistp256 = SSHKexType._(
    name: 'mlkem768nistp256-sha256',
    digestFactory: SHA256Digest.new,
    isHybrid: true,
  );

  /// OpenSSH hybrid Streamlined NTRU Prime 761 + X25519 key exchange (SHA-512),
  /// IANA-registered name (OpenSSH 9.9+).
  ///
  /// Offered only when an [SSHCryptoBackend] with
  /// [SSHCryptoBackend.supportsSntrup761] is installed.
  static const sntrup761x25519 = SSHKexType._(
    name: 'sntrup761x25519-sha512',
    digestFactory: SHA512Digest.new,
    isHybrid: true,
  );

  /// OpenSSH hybrid Streamlined NTRU Prime 761 + X25519 key exchange (SHA-512),
  /// OpenSSH vendor-scoped name (OpenSSH 8.5+).
  ///
  /// Offered only when an [SSHCryptoBackend] with
  /// [SSHCryptoBackend.supportsSntrup761] is installed.
  static const sntrup761x25519Openssh = SSHKexType._(
    name: 'sntrup761x25519-sha512@openssh.com',
    digestFactory: SHA512Digest.new,
    isHybrid: true,
  );

  static const x25519 = SSHKexType._(
    name: 'curve25519-sha256@libssh.org',
    digestFactory: SHA256Digest.new,
  );

  /// RFC 8731 name for the same algorithm as [x25519]. Servers hardened to a
  /// single kex commonly offer only this spelling, and OpenSSH matches names
  /// literally; without it the handshake dies with "no matching key exchange
  /// method found".
  static const x25519Rfc = SSHKexType._(
    name: 'curve25519-sha256',
    digestFactory: SHA256Digest.new,
  );

  static const nistp256 = SSHKexType._(
    name: 'ecdh-sha2-nistp256',
    digestFactory: SHA256Digest.new,
  );

  static const nistp384 = SSHKexType._(
    name: 'ecdh-sha2-nistp384',
    digestFactory: SHA384Digest.new,
  );

  static const nistp521 = SSHKexType._(
    name: 'ecdh-sha2-nistp521',
    digestFactory: SHA512Digest.new,
  );

  static const dhGexSha256 = SSHKexType._(
    name: 'diffie-hellman-group-exchange-sha256',
    digestFactory: SHA256Digest.new,
    isGroupExchange: true,
  );

  static const dhGexSha1 = SSHKexType._(
    name: 'diffie-hellman-group-exchange-sha1',
    digestFactory: SHA1Digest.new,
    isGroupExchange: true,
  );

  static const dh14Sha1 = SSHKexType._(
    name: 'diffie-hellman-group14-sha1',
    digestFactory: SHA1Digest.new,
  );

  static const dh14Sha256 = SSHKexType._(
    name: 'diffie-hellman-group14-sha256',
    digestFactory: SHA256Digest.new,
  );

  static const dh16Sha512 = SSHKexType._(
    name: 'diffie-hellman-group16-sha512',
    digestFactory: SHA512Digest.new,
  );

  static const dh18Sha512 = SSHKexType._(
    name: 'diffie-hellman-group18-sha512',
    digestFactory: SHA512Digest.new,
  );

  static const dh1Sha1 = SSHKexType._(
    name: 'diffie-hellman-group1-sha1',
    digestFactory: SHA1Digest.new,
  );

  const SSHKexType._({
    required this.name,
    required this.digestFactory,
    this.isGroupExchange = false,
    this.isHybrid = false,
  });

  /// The name of the algorithm. For example, `"ecdh-sha2-nistp256"`.
  @override
  final String name;

  final Digest Function() digestFactory;

  final bool isGroupExchange;

  /// Whether this key exchange encodes its shared secret `K` as an SSH
  /// `string` rather than an `mpint` (RFC 10042 / OpenSSH PQ/T hybrid KEX).
  final bool isHybrid;

  bool get requiresMlKem768 =>
      this == mlkem768x25519 || this == mlkem768nistp256;

  bool get requiresMlKem1024 => this == mlkem1024nistp384;

  bool get requiresSntrup761 =>
      this == sntrup761x25519 || this == sntrup761x25519Openssh;

  Digest createDigest() => digestFactory();
}
