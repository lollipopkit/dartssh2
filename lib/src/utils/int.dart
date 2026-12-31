import 'dart:typed_data';

/// True on platforms where [int] cannot represent every integer in the
/// 64-bit range exactly (dart2js / dartdevc back [int] with a 53-bit double).
const bool kIntIsImprecise = identical(1, 1.0);

/// A pair of 32-bit unsigned words making up a 64-bit value, most significant
/// first.
typedef Uint32Pair = ({int high, int low});

/// Combines a `(high, low)` pair of 32-bit unsigned words (`0..0xFFFFFFFF`)
/// into the 64-bit integer they represent.
///
/// Exact across the entire 64-bit range on the Dart VM (including bit-63-set
/// negative values). On JS runtimes ([kIntIsImprecise]), throws
/// [UnsupportedError] for values above `2^53` instead of silently rounding.
int combineUint32Pair(int high, int low) {
  // coverage:ignore-start
  if (kIntIsImprecise) {
    final fitsExactly = high < 0x200000 || (high == 0x200000 && low == 0);
    if (!fitsExactly) {
      throw UnsupportedError(
        'Cannot represent the 64-bit value 0x'
        '${high.toRadixString(16)}${low.toRadixString(16).padLeft(8, '0')} '
        'exactly: it needs more than 53 bits on JavaScript runtimes.',
      );
    }
  }
  // coverage:ignore-end
  return high * 0x100000000 + low;
}

/// Splits a 64-bit integer into the `(high, low)` pair of 32-bit unsigned
/// words that [ByteData.setUint64] would write.
///
/// Exact across the entire 64-bit range on the Dart VM. On JS runtimes, throws
/// [UnsupportedError] for negative values or values above `2^53`.
Uint32Pair splitUint32Pair(int value) {
  // coverage:ignore-start
  if (kIntIsImprecise) {
    if (value < 0 || value > 9007199254740992 /* 2^53 */) {
      throw UnsupportedError(
        'Cannot represent $value exactly as a 64-bit value on JavaScript '
        'runtimes (integers are exact only up to 2^53).',
      );
    }
    final high = value ~/ 0x100000000;
    final low = value - high * 0x100000000;
    return (high: high, low: low);
  }
  // coverage:ignore-end
  final high = (value >> 32) & 0xFFFFFFFF;
  final low = value & 0xFFFFFFFF;
  return (high: high, low: low);
}

/// 64-bit unsigned integer access for [ByteData] implemented as two 32-bit
/// accesses so wire serialization keeps working when compiled to JavaScript.
extension Uint64ByteData on ByteData {
  /// Reads a 64-bit unsigned integer at [byteOffset] via two 32-bit reads.
  int getUint64Split(int byteOffset, [Endian endian = Endian.big]) {
    final int high;
    final int low;
    if (endian == Endian.big) {
      high = getUint32(byteOffset, endian);
      low = getUint32(byteOffset + 4, endian);
    } else {
      low = getUint32(byteOffset, endian);
      high = getUint32(byteOffset + 4, endian);
    }
    return combineUint32Pair(high, low);
  }

  /// Writes [value] as a 64-bit unsigned integer at [byteOffset] via two
  /// 32-bit writes.
  void setUint64Split(
    int byteOffset,
    int value, [
    Endian endian = Endian.big,
  ]) {
    final pair = splitUint32Pair(value);
    if (endian == Endian.big) {
      setUint32(byteOffset, pair.high, endian);
      setUint32(byteOffset + 4, pair.low, endian);
    } else {
      setUint32(byteOffset, pair.low, endian);
      setUint32(byteOffset + 4, pair.high, endian);
    }
  }

  /// Adds [addend] to the 64-bit unsigned integer stored at [byteOffset],
  /// wrapping modulo `2^64`, without combining the counter into a single [int].
  void addToUint64Split(
    int byteOffset,
    int addend, [
    Endian endian = Endian.big,
  ]) {
    final addendWords = splitUint32Pair(addend);
    final highOffset = endian == Endian.big ? byteOffset : byteOffset + 4;
    final lowOffset = endian == Endian.big ? byteOffset + 4 : byteOffset;

    final low = getUint32(lowOffset, endian);
    final high = getUint32(highOffset, endian);

    var newLow = low + addendWords.low;
    var carry = 0;
    if (newLow > 0xFFFFFFFF) {
      newLow -= 0x100000000;
      carry = 1;
    }

    var newHigh = high + addendWords.high + carry;
    if (newHigh > 0xFFFFFFFF) {
      newHigh -= 0x100000000;
    }

    setUint32(lowOffset, newLow, endian);
    setUint32(highOffset, newHigh, endian);
  }
}

extension IntX on int {
  /// Returns a [Uint8List] with the bytes of the integer encoded in [endian].
  Uint8List toUint32([Endian endian = Endian.big]) {
    final result = ByteData(4);
    result.setUint32(0, this, endian);
    return result.buffer.asUint8List();
  }

  /// Returns a [Uint8List] with the bytes of the integer encoded in [endian].
  Uint8List toUint64([Endian endian = Endian.big]) {
    final result = ByteData(8);
    result.setUint64Split(0, this, endian);
    return result.buffer.asUint8List();
  }

  /// Returns the octal representation of this integer.
  String toOctal() {
    return toRadixString(8);
  }

  /// Returns a colon-separated hex representation of this integer.
  String toColonHex() {
    return toRadixString(16)
        .padLeft(8, '0')
        .replaceAllMapped(RegExp(r'(..)'), (match) => ':${match[1]}');
  }
}
