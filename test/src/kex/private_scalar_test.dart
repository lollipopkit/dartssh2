import 'dart:typed_data';

import 'package:dartssh2/src/kex/private_scalar.dart';
import 'package:pointycastle/ecc/curves/secp256r1.dart';
import 'package:pointycastle/ecc/curves/secp384r1.dart';
import 'package:pointycastle/ecc/curves/secp521r1.dart';
import 'package:test/test.dart';

void main() {
  group('generateEcPrivateScalar', () {
    test('produces scalars in [1, n - 1] for NIST P-256, P-384, and P-521', () {
      for (final curve in [
        ECCurve_secp256r1(),
        ECCurve_secp384r1(),
        ECCurve_secp521r1(),
      ]) {
        final n = curve.n;
        for (var i = 0; i < 16; i++) {
          final d = generateEcPrivateScalar(n);
          expect(d >= BigInt.one, isTrue);
          expect(d < n, isTrue);
        }
      }
    });

    test('masks unused top bits on non-byte-aligned orders like P-521', () {
      final n = ECCurve_secp521r1()
          .n; // 521 bits -> 66 bytes, top byte masked to 0x01
      var calls = 0;
      final d = generateEcPrivateScalar(
        n,
        randomBytes: (len) {
          calls++;
          expect(len, 66);
          // All 0xFF except lowest byte 0x01 -> after masking top byte to 0x01,
          // value is 2^521 - 255 which is >= n (since n = 2^521 - ...), so 1st
          // draw rejects; 2nd draw has 0xFE in top byte -> masked to 0x00 -> valid.
          final out = Uint8List(len);
          if (calls == 1) {
            out.fillRange(0, len, 0xFF);
          } else {
            out[0] = 0xFE; // masked with 0x01 -> 0x00
            out[len - 1] = 0x2A;
          }
          return out;
        },
      );
      expect(calls, 2);
      expect(d, BigInt.from(0x2A));
    });

    test('rejects zero and values >= order via rejection sampling', () {
      final order = BigInt.from(10); // bitLength == 4 -> mask 0x0F
      final draws = <int>[
        0x00, // 0 -> rejected
        0xFA, // masked to 0x0A == 10 >= order -> rejected
        0xFF, // masked to 0x0F == 15 >= order -> rejected
        0xF7, // masked to 0x07 == 7 -> accepted
      ];
      var index = 0;
      final d = generateEcPrivateScalar(
        order,
        randomBytes: (len) {
          expect(len, 1);
          return Uint8List.fromList([draws[index++]]);
        },
      );
      expect(index, draws.length);
      expect(d, BigInt.from(7));
    });

    test('throws ArgumentError when order <= 1', () {
      expect(() => generateEcPrivateScalar(BigInt.zero), throwsArgumentError);
      expect(() => generateEcPrivateScalar(BigInt.one), throwsArgumentError);
    });
  });
}
