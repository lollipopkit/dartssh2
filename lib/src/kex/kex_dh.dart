import 'dart:typed_data';

import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:dartssh2/src/utils/compute.dart';

/// The Diffie-Hellman (DH) key exchange provides a shared secret that
/// cannot be determined by either party alone.
/// https://tools.ietf.org/html/rfc4253#section-8
class SSHKexDH implements SSHKex {
  static const gexMin = 1024;
  static const gexPref = 2048;
  static const gexMax = 8192;

  /// p is a large safe prime
  final BigInt p;

  /// g is a generator for a subgroup of GF(p)
  final BigInt g;

  /// Length of the random number x
  final int secretBits;

  /// Random number, used as private key
  late final BigInt x;

  /// e = g^x mod p, used as public key
  late final BigInt e;

  SSHKexDH({required this.p, required this.g, required this.secretBits}) {
    if (secretBits % 8 != 0) {
      throw ArgumentError('secretBits must be a multiple of 8');
    }
    x = decodeBigIntWithSign(1, randomBytes(secretBits ~/ 8));
    e = g.modPow(x, p);
  }

  SSHKexDH._({
    required this.p,
    required this.g,
    required this.secretBits,
    required this.x,
    required this.e,
  });

  /// https://tools.ietf.org/html/rfc2409 Second Oakley Group
  factory SSHKexDH.group1() {
    return SSHKexDH(p: _group1Prime, g: BigInt.from(2), secretBits: 160);
  }

  /// https://tools.ietf.org/html/rfc3526 Oakley Group 14
  factory SSHKexDH.group14() {
    return SSHKexDH(p: _group14Prime, g: BigInt.from(2), secretBits: 224);
  }

  /// https://tools.ietf.org/html/rfc3526 Oakley Group 16
  factory SSHKexDH.group16() {
    return SSHKexDH(p: _group16Prime, g: BigInt.from(2), secretBits: 256);
  }

  /// https://tools.ietf.org/html/rfc3526 Oakley Group 18 (8192-bit MODP)
  factory SSHKexDH.group18() {
    return SSHKexDH(p: _group18Prime, g: BigInt.from(2), secretBits: 512);
  }

  static Future<SSHKexDH> createAsync({
    required BigInt p,
    required BigInt g,
    required int secretBits,
  }) async {
    if (secretBits % 8 != 0) {
      throw ArgumentError('secretBits must be a multiple of 8');
    }
    final (x, e) = await sshCompute(_computeDHKeyPair, (p, g, secretBits));
    return SSHKexDH._(
      p: p,
      g: g,
      secretBits: secretBits,
      x: x,
      e: e,
    );
  }

  static Future<SSHKexDH> group1Async() {
    return createAsync(p: _group1Prime, g: BigInt.from(2), secretBits: 160);
  }

  static Future<SSHKexDH> group14Async() {
    return createAsync(p: _group14Prime, g: BigInt.from(2), secretBits: 224);
  }

  static Future<SSHKexDH> group16Async() {
    return createAsync(p: _group16Prime, g: BigInt.from(2), secretBits: 256);
  }

  static Future<SSHKexDH> group18Async() {
    return createAsync(p: _group18Prime, g: BigInt.from(2), secretBits: 512);
  }

  /// Compute the shared secret K
  BigInt computeSecret(BigInt f) {
    _validateRemotePublicValue(f);
    return f.modPow(x, p);
  }

  Future<BigInt> computeSecretAsync(BigInt f) async {
    _validateRemotePublicValue(f);
    return sshCompute(_computeDHSecret, (f, x, p));
  }

  /// Validates the peer's public value `f` strictly within `1 < f < p - 1`
  /// (rejecting degenerate `1` and `p - 1` per OpenSSH / RFC 4253 §8).
  void _validateRemotePublicValue(BigInt f) {
    if (f <= BigInt.one || f >= p - BigInt.one) {
      throw SSHHandshakeError(
        'Invalid DH public value: f must satisfy 1 < f < p - 1',
      );
    }
  }
}

(BigInt, BigInt) _computeDHKeyPair((BigInt, BigInt, int) args) {
  final p = args.$1;
  final g = args.$2;
  final secretBits = args.$3;

  final x = decodeBigIntWithSign(1, randomBytes(secretBits ~/ 8));
  final e = g.modPow(x, p);
  return (x, e);
}

BigInt _computeDHSecret((BigInt, BigInt, BigInt) args) {
  final f = args.$1;
  final x = args.$2;
  final p = args.$3;
  return f.modPow(x, p);
}

final _group1Prime = decodeBigIntWithSign(
  1,
  Uint8List.fromList([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, //
    0xda, 0xa2, 0x21, 0x68, 0xc2, 0x34, 0xc4, 0xc6, 0x62, 0x8b, //
    0x80, 0xdc, 0x1c, 0xd1, 0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67, //
    0xcc, 0x74, 0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22, //
    0x51, 0x4a, 0x08, 0x79, 0x8e, 0x34, 0x04, 0xdd, 0xef, 0x95, //
    0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b, 0x30, 0x2b, 0x0a, 0x6d, //
    0xf2, 0x5f, 0x14, 0x37, 0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, //
    0xc2, 0x45, 0xe4, 0x85, 0xb5, 0x76, 0x62, 0x5e, 0x7e, 0xc6, //
    0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b, 0x0b, 0xff, //
    0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed, 0xee, 0x38, 0x6b, 0xfb, //
    0x5a, 0x89, 0x9f, 0xa5, 0xae, 0x9f, 0x24, 0x11, 0x7c, 0x4b, //
    0x1f, 0xe6, 0x49, 0x28, 0x66, 0x51, 0xec, 0xe6, 0x53, 0x81, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  ]),
);

/// RFC 3526 - Group 16: 4096-bit MODP Group
/// https://tools.ietf.org/html/rfc3526#section-5
final _group16Prime = BigInt.parse(
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1'
  '29024E088A67CC74020BBEA63B139B22514A08798E3404DD'
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245'
  'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D'
  'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F'
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D'
  '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B'
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9'
  'DE2BCBF6955817183995497CEA956AE515D2261898FA0510'
  '15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64'
  'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7'
  'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B'
  'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C'
  'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31'
  '43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7'
  '88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA'
  '2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6'
  '287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED'
  '1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9'
  '93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199'
  'FFFFFFFFFFFFFFFF',
  radix: 16,
);

final _group14Prime = decodeBigIntWithSign(
  1,
  Uint8List.fromList([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, //
    0xda, 0xa2, 0x21, 0x68, 0xc2, 0x34, 0xc4, 0xc6, 0x62, 0x8b, //
    0x80, 0xdc, 0x1c, 0xd1, 0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67, //
    0xcc, 0x74, 0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22, //
    0x51, 0x4a, 0x08, 0x79, 0x8e, 0x34, 0x04, 0xdd, 0xef, 0x95, //
    0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b, 0x30, 0x2b, 0x0a, 0x6d, //
    0xf2, 0x5f, 0x14, 0x37, 0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, //
    0xc2, 0x45, 0xe4, 0x85, 0xb5, 0x76, 0x62, 0x5e, 0x7e, 0xc6, //
    0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b, 0x0b, 0xff, //
    0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed, 0xee, 0x38, 0x6b, 0xfb, //
    0x5a, 0x89, 0x9f, 0xa5, 0xae, 0x9f, 0x24, 0x11, 0x7c, 0x4b, //
    0x1f, 0xe6, 0x49, 0x28, 0x66, 0x51, 0xec, 0xe4, 0x5b, 0x3d, //
    0xc2, 0x00, 0x7c, 0xb8, 0xa1, 0x63, 0xbf, 0x05, 0x98, 0xda, //
    0x48, 0x36, 0x1c, 0x55, 0xd3, 0x9a, 0x69, 0x16, 0x3f, 0xa8, //
    0xfd, 0x24, 0xcf, 0x5f, 0x83, 0x65, 0x5d, 0x23, 0xdc, 0xa3, //
    0xad, 0x96, 0x1c, 0x62, 0xf3, 0x56, 0x20, 0x85, 0x52, 0xbb, //
    0x9e, 0xd5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6d, 0x67, 0x0c, //
    0x35, 0x4e, 0x4a, 0xbc, 0x98, 0x04, 0xf1, 0x74, 0x6c, 0x08, //
    0xca, 0x18, 0x21, 0x7c, 0x32, 0x90, 0x5e, 0x46, 0x2e, 0x36, //
    0xce, 0x3b, 0xe3, 0x9e, 0x77, 0x2c, 0x18, 0x0e, 0x86, 0x03, //
    0x9b, 0x27, 0x83, 0xa2, 0xec, 0x07, 0xa2, 0x8f, 0xb5, 0xc5, //
    0x5d, 0xf0, 0x6f, 0x4c, 0x52, 0xc9, 0xde, 0x2b, 0xcb, 0xf6, //
    0x95, 0x58, 0x17, 0x18, 0x39, 0x95, 0x49, 0x7c, 0xea, 0x95, //
    0x6a, 0xe5, 0x15, 0xd2, 0x26, 0x18, 0x98, 0xfa, 0x05, 0x10, //
    0x15, 0x72, 0x8e, 0x5a, 0x8a, 0xac, 0xaa, 0x68, 0xff, 0xff, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  ]),
);

/// RFC 3526 - Group 18: 8192-bit MODP Group
/// https://tools.ietf.org/html/rfc3526#section-7
final _group18Prime = BigInt.parse(
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1'
  '29024E088A67CC74020BBEA63B139B22514A08798E3404DD'
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245'
  'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D'
  'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F'
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D'
  '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B'
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9'
  'DE2BCBF6955817183995497CEA956AE515D2261898FA0510'
  '15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64'
  'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7'
  'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B'
  'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C'
  'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31'
  '43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7'
  '88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA'
  '2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6'
  '287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED'
  '1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9'
  '93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934028492'
  '36C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BD'
  'F8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831'
  '179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B'
  'DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF'
  '5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6'
  'D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F3'
  '23A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA'
  'CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE328'
  '06A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55C'
  'DA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE'
  '12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4'
  '38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300'
  '741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F568'
  '3423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD9'
  '22222E04A4037C0713EB57A81A23F0C73473FC646CEA306B'
  '4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A'
  '062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A36'
  '4597E899A0255DC164F31CC50846851DF9AB48195DED7EA1'
  'B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92'
  '4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E47'
  '9558E4475677E9AA9E3050E2765694DFC81F56E880B96E71'
  '60C980DD98EDD3DFFFFFFFFFFFFFFFFF',
  radix: 16,
);
