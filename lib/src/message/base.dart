import 'dart:convert';
import 'dart:typed_data';

import 'package:convert/convert.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa44_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa87_p384.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/utils/int.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:dartssh2/src/utils/utf8.dart';

part 'msg_channel.dart';
part 'msg_debug.dart';
part 'msg_disconnect.dart';
part 'msg_ignore.dart';
part 'msg_kex_dh.dart';
part 'msg_kex_ecdh.dart';
part 'msg_kex.dart';
part 'msg_request.dart';
part 'msg_service.dart';
part 'msg_unimplemented.dart';
part 'msg_userauth.dart';

sealed class SSHMessage {
  Uint8List encode();

  static int readMessageId(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw SSHPacketError(
        'Malformed packet: message payload is empty, cannot read message id',
      );
    }
    return bytes[0];
  }

  // RFC 4251 Section 7: Message number validation
  static bool isValidMessageId(int messageId) {
    return messageId >= 1 && messageId <= 255;
  }

  static bool isTransportMessage(int messageId) {
    return (messageId >= 1 && messageId <= 19) || // Generic
        (messageId >= 20 && messageId <= 29) || // Algorithm negotiation
        (messageId >= 30 && messageId <= 49); // Key exchange
  }

  static bool isUserAuthMessage(int messageId) {
    return (messageId >= 50 && messageId <= 59) || // Generic
        (messageId >= 60 && messageId <= 79); // Method specific
  }

  static bool isConnectionMessage(int messageId) {
    return (messageId >= 80 && messageId <= 89) || // Generic
        (messageId >= 90 && messageId <= 127); // Channel related
  }
}

class SSHMessageReader {
  /// Message data.
  final Uint8List data;

  SSHMessageReader(this.data) : _byteData = ByteData.sublistView(data);

  /// Throws [SSHPacketError] unless [length] more bytes are available.
  void _require(int length) {
    if (length < 0 || length > data.length - _offset) {
      throw SSHPacketError(
        'Malformed packet: tried to read $length bytes at offset $_offset '
        'of a ${data.length} byte message',
      );
    }
  }

  /// ByteData view of [data], used for reading numbers.
  final ByteData _byteData;

  /// The current position in the message.
  var _offset = 0;

  bool get isDone => _offset >= data.length;

  /// How far into [data] reading has got.
  int get offset => _offset;

  void skip(int bytes) {
    _require(bytes);
    _offset += bytes;
  }

  bool readBool() {
    return readUint8() != 0;
  }

  int readUint8() {
    _require(1);
    return _byteData.getUint8(_offset++);
  }

  int readUint16() {
    _require(2);
    final value = _byteData.getUint16(_offset);
    _offset += 2;
    return value;
  }

  int readUint32() {
    _require(4);
    final value = _byteData.getUint32(_offset);
    _offset += 4;
    return value;
  }

  int readUint64() {
    _require(8);
    // Two 32-bit reads rather than getUint64 so JS runtimes are supported.
    final value = _byteData.getUint64Split(_offset);
    _offset += 8;
    return value;
  }

  Uint8List readBytes(int length) {
    _require(length);
    // Relative to [data], which may itself be a view into a larger buffer.
    final value = Uint8List.sublistView(data, _offset, _offset + length);
    _offset += length;
    return value;
  }

  Uint8List readString() {
    final length = readUint32();
    _require(length);
    final value = Uint8List.sublistView(data, _offset, _offset + length);
    _offset += length;
    return value;
  }

  String readUtf8({bool allowMalformed = false}) {
    return utf8.decode(readString(), allowMalformed: allowMalformed);
  }

  /// Text for a person to read. Often the bytes of a file on the server
  /// (`/etc/issue.net`), in whatever encoding that is: not a protocol error.
  String readText() => readUtf8(allowMalformed: true);

  List<String> readNameList() {
    final string = utf8.decode(readString());
    // RFC 4251 §5: an empty name-list is encoded as a zero-length string.
    if (string.isEmpty) {
      return const [];
    }
    return string.split(',');
  }

  List<Uint8List> readStringList() {
    final list = <Uint8List>[];
    while (!isDone) {
      list.add(readString());
    }
    return list;
  }

  BigInt readMpint() {
    final magnitude = readString();
    final value = decodeBigIntWithSign(1, magnitude);
    return value;
  }

  Uint8List readToEnd() {
    final value = Uint8List.sublistView(data, _offset);
    _offset = data.length;
    return value;
  }
}

class SSHMessageWriter {
  SSHMessageWriter({bool copy = false}) : _builder = BytesBuilder(copy: copy);

  final BytesBuilder _builder;

  int get length => _builder.length;

  void writeBool(bool value) {
    // RFC 4251: applications MUST NOT store values other than 0 and 1
    _builder.addByte(value ? 1 : 0);
  }

  void writeUint8(int value) {
    _builder.addByte(value);
  }

  // void writeUint16(int value) {
  //   _builder.addByte(value >> 8);
  //   _builder.addByte(value);
  // }

  void writeUint32(int value) {
    _builder.add(value.toUint32());
  }

  void writeUint64(int value) {
    _builder.add(value.toUint64());
  }

  /// Write fixed length string.
  void writeBytes(Uint8List value) {
    _builder.add(value);
  }

  /// Write variable length string.
  void writeString(Uint8List value) {
    writeUint32(value.length);
    writeBytes(value);
  }

  void writeUtf8(String value) {
    writeString(utf8Encode(value));
  }

  /// Write comma separated list of names as a string.
  void writeNameList(List<String> value) {
    // RFC 4251: A name MUST have a non-zero length, and it MUST NOT contain a comma
    for (final name in value) {
      if (name.isEmpty) {
        throw ArgumentError('Name in name-list cannot be empty');
      }
      if (name.contains(',')) {
        throw ArgumentError('Name in name-list cannot contain comma: $name');
      }
      // Names must be US-ASCII
      if (!_isUsAscii(name)) {
        throw ArgumentError('Name in name-list must be US-ASCII: $name');
      }
    }
    writeString(Utf8Encoder().convert(value.join(',')));
  }

  bool _isUsAscii(String str) {
    for (int i = 0; i < str.length; i++) {
      if (str.codeUnitAt(i) > 127) return false;
    }
    return true;
  }

  /// Write multiple precision integer as a string.
  void writeMpint(BigInt value) {
    // RFC 4251 §5: zero is encoded as a zero-length string, not a single 0x00.
    if (value == BigInt.zero) {
      writeUint32(0);
      return;
    }
    writeString(encodeBigInt(value));
  }

  Uint8List takeBytes() {
    return _builder.takeBytes();
  }
}
