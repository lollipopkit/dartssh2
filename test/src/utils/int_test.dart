import 'dart:typed_data';

import 'package:dartssh2/src/utils/int.dart';
import 'package:test/test.dart';

void main() {
  group('Uint64ByteData split helpers', () {
    test('combineUint32Pair and splitUint32Pair round-trip exact values', () {
      final values = <int>[
        0,
        1,
        0xFFFFFFFF,
        0x100000000,
        0x123456789ABC,
        9007199254740992, // 2^53
      ];
      for (final value in values) {
        final pair = splitUint32Pair(value);
        expect(combineUint32Pair(pair.high, pair.low), value);
      }
    });

    test('getUint64Split and setUint64Split round-trip in both endians', () {
      for (final endian in [Endian.big, Endian.little]) {
        final buf = ByteData(16);
        for (final value in [0, 42, 0x100000001, 0x00123456789ABCDE]) {
          buf.setUint64Split(4, value, endian);
          expect(buf.getUint64Split(4, endian), value);
        }
      }
    });

    test('getUint64Split matches native ByteData.getUint64 on VM', () {
      for (final endian in [Endian.big, Endian.little]) {
        final buf = ByteData(16);
        for (final value in [0, 42, 0x100000001, 0x00123456789ABCDE]) {
          buf.setUint64Split(4, value, endian);
          expect(buf.getUint64(4, endian), value);
        }
      }
    }, testOn: 'vm');

    test('supports full 64-bit values including bit 63 set on VM', () {
      const highBitSet = -1; // 0xFFFFFFFFFFFFFFFF
      final pair = splitUint32Pair(highBitSet);
      expect(pair.high, 0xFFFFFFFF);
      expect(pair.low, 0xFFFFFFFF);
      expect(combineUint32Pair(pair.high, pair.low), highBitSet);

      final bytes = highBitSet.toUint64();
      expect(bytes, Uint8List.fromList(List.filled(8, 0xFF)));
    }, testOn: 'vm');

    test('addToUint64Split handles carry across 32-bit boundary and 2^64 wrap',
        () {
      final buf = ByteData(8);
      // 0x00000001_FFFFFFFE + 5 -> 0x00000002_00000003
      buf.setUint32(0, 0x00000001);
      buf.setUint32(4, 0xFFFFFFFE);
      buf.addToUint64Split(0, 5);
      expect(buf.getUint32(0), 0x00000002);
      expect(buf.getUint32(4), 0x00000003);

      // Wrap modulo 2^64: 0xFFFFFFFF_FFFFFFFE + 3 -> 0x00000000_00000001
      buf.setUint32(0, 0xFFFFFFFF);
      buf.setUint32(4, 0xFFFFFFFE);
      buf.addToUint64Split(0, 3);
      expect(buf.getUint32(0), 0x00000000);
      expect(buf.getUint32(4), 0x00000001);

      // Little endian carry
      buf.setUint32(0, 0xFFFFFFFF, Endian.little);
      buf.setUint32(4, 0x80000000, Endian.little);
      buf.addToUint64Split(0, 1, Endian.little);
      expect(buf.getUint32(0, Endian.little), 0x00000000);
      expect(buf.getUint32(4, Endian.little), 0x80000001);
    });
  });
}
