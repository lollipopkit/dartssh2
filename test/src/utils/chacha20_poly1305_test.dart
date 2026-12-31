import 'dart:math';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/src/utils/chacha20_poly1305.dart';
import 'package:pointycastle/export.dart';
import 'package:test/test.dart';

import 'rfc8439_vectors.dart';

Uint8List _hex(String text) => Uint8List.fromList(hex.decode(text));

void main() {
  test('ChaCha20 gives the vectors of RFC 8439 (32-bit counter)', () {
    for (final (key, nonce, counter, text, result) in chacha20Vectors) {
      final whole = _hex(nonce);
      final upper = ByteData.sublistView(whole).getUint32(0, Endian.little);
      if (upper != 0) continue;
      final data = text.isEmpty ? Uint8List(64) : _hex(text);
      chacha20Xor(_hex(key), Uint8List.sublistView(whole, 4), counter, data);
      expect(hex.encode(data), result);
    }
  });

  test('ChaCha20 gives all vectors of RFC 8439 including 64-bit counter', () {
    for (final (key, nonce, counter, text, result) in chacha20Vectors) {
      // The RFC counts blocks in 32 bits and has 96 bits of nonce. Its first
      // word is the upper half of the counter here: the same place in the state.
      final whole = _hex(nonce);
      final upper = ByteData.sublistView(whole).getUint32(0, Endian.little);
      final data = text.isEmpty ? Uint8List(64) : _hex(text);
      chacha20Xor(
        _hex(key),
        Uint8List.sublistView(whole, 4),
        upper << 32 | counter,
        data,
      );
      expect(hex.encode(data), result);
    }
  }, testOn: 'vm');

  test('the counter goes on past 32 bits within one packet', () {
    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final nonce = Uint8List(8);
    final both = Uint8List(128);
    chacha20Xor(key, nonce, 0xffffffff, both);
    final first = Uint8List(64), second = Uint8List(64);
    chacha20Xor(key, nonce, 0xffffffff, first);
    chacha20Xor(key, nonce, 0x100000000, second);
    expect(both, [...first, ...second]);
    final start = Uint8List(64);
    chacha20Xor(key, nonce, 0, start);
    expect(second, isNot(start));
  }, testOn: 'vm');

  test('Poly1305 gives the vectors of RFC 8439', () {
    for (final (key, text, tag) in poly1305Vectors) {
      expect(hex.encode(poly1305(_hex(key), _hex(text))), tag);
    }
  });

  test('ChaCha20 agrees with PointyCastle across block boundaries', () {
    final random = Random(1);
    Uint8List some(int length) =>
        Uint8List.fromList(List.generate(length, (_) => random.nextInt(256)));
    for (final length in [0, 1, 4, 15, 16, 63, 64, 65, 128, 300, 4096]) {
      final key = some(32);
      final nonce = some(8);
      final plain = some(length);

      final fast = Uint8List.fromList(plain);
      chacha20Xor(key, nonce, 0, fast);

      final pc = ChaCha20Engine()
        ..init(true, ParametersWithIV(KeyParameter(key), nonce));
      final ref = Uint8List(length);
      if (length > 0) {
        pc.processBytes(plain, 0, length, ref, 0);
      }

      expect(fast, ref, reason: 'length $length');
    }
  });

  test('Poly1305 agrees with BigInt at the edges of its limbs', () {
    for (final fill in [0x00, 0x01, 0xfb, 0xfc, 0xff]) {
      for (final keyFill in [0x00, 0x01, 0x0f, 0xff]) {
        for (var length = 0; length <= 130; length++) {
          final key = Uint8List(32)..fillRange(0, 32, keyFill);
          final data = Uint8List(length)..fillRange(0, length, fill);
          expect(
            poly1305(key, data),
            _poly1305ByDefinition(key, data),
            reason: '$fill $keyFill $length',
          );
        }
      }
    }
  });

  test('ChaCha20 portable fallback matches RFC 8439 32-bit vectors', () {
    for (final (key, nonce, counter, text, result) in chacha20Vectors) {
      final whole = _hex(nonce);
      final upper = ByteData.sublistView(whole).getUint32(0, Endian.little);
      if (upper != 0) continue;
      final data = text.isEmpty ? Uint8List(64) : _hex(text);
      chacha20XorPortable(
        _hex(key),
        Uint8List.sublistView(whole, 4),
        counter,
        data,
      );
      expect(hex.encode(data), result);
    }
  });

  test(
      'ChaCha20 portable fallback matches all RFC 8439 vectors and 64-bit counters (including bit 63 set)',
      () {
    for (final (key, nonce, counter, text, result) in chacha20Vectors) {
      final whole = _hex(nonce);
      final upper = ByteData.sublistView(whole).getUint32(0, Endian.little);
      final data = text.isEmpty ? Uint8List(64) : _hex(text);
      chacha20XorPortable(
        _hex(key),
        Uint8List.sublistView(whole, 4),
        upper << 32 | counter,
        data,
      );
      expect(hex.encode(data), result);
    }

    final key = Uint8List.fromList(List.generate(32, (i) => i));
    final nonce = Uint8List(8);
    for (final counter in [
      0xffffffff,
      (0x80000000 << 32) | 1,
      (0xffffffff << 32) | 1,
    ]) {
      final fast = Uint8List(128);
      final portable = Uint8List(128);
      chacha20Xor(key, nonce, counter, fast);
      chacha20XorPortable(key, nonce, counter, portable);
      expect(portable, fast, reason: 'counter $counter');
    }
  }, testOn: 'vm');

  test('Poly1305 portable fallback matches RFC 8439 vectors and fast path', () {
    for (final (key, text, tag) in poly1305Vectors) {
      expect(hex.encode(poly1305Portable(_hex(key), _hex(text))), tag);
    }
    final key = Uint8List.fromList(List.generate(32, (i) => (i * 7) & 0xff));
    for (final length in [0, 1, 15, 16, 17, 63, 64, 130]) {
      final data =
          Uint8List.fromList(List.generate(length, (i) => (i * 13) & 0xff));
      expect(poly1305Portable(key, data), poly1305(key, data));
    }
  });

  test('rejects wrong key or nonce lengths', () {
    expect(
      () => chacha20Xor(Uint8List(31), Uint8List(8), 0, Uint8List(1)),
      throwsArgumentError,
    );
    expect(
      () => chacha20Xor(Uint8List(32), Uint8List(12), 0, Uint8List(1)),
      throwsArgumentError,
    );
    expect(
      () => poly1305(Uint8List(31), Uint8List(1)),
      throwsArgumentError,
    );
  });
}

/// Section 2.5 of RFC 8439 as it is written there, in whole numbers.
Uint8List _poly1305ByDefinition(Uint8List key, Uint8List data) {
  BigInt number(Iterable<int> bytes) => bytes
      .toList()
      .reversed
      .fold(BigInt.zero, (sum, byte) => (sum << 8) | BigInt.from(byte));
  final p = (BigInt.one << 130) - BigInt.from(5);
  final r = number(key.take(16)) &
      BigInt.parse('0ffffffc0ffffffc0ffffffc0fffffff', radix: 16);
  var sum = BigInt.zero;
  for (var at = 0; at < data.length; at += 16) {
    sum = (sum + number([...data.skip(at).take(16), 1])) * r % p;
  }
  sum += number(key.skip(16));
  return Uint8List.fromList([
    for (var i = 0; i < 16; i++) ((sum >> (8 * i)) & BigInt.from(255)).toInt(),
  ]);
}
