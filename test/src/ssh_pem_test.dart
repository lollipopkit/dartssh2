import 'package:dartssh2/dartssh2.dart';

import 'package:test/test.dart';
import 'dart:typed_data';

const _openSshPrivateKeyPem = r'''-----BEGIN OPENSSH PRIVATE KEY-----
AA==
-----END OPENSSH PRIVATE KEY-----''';

void main() {
  test('SSHPem.decode works', () {
    final pem = SSHPem.decode(_openSshPrivateKeyPem);

    expect(pem.type, 'OPENSSH PRIVATE KEY');
  });

  test('SSHPem.decode works with crlf not just lf', () {
    final pem = SSHPem.decode(
      '${_openSshPrivateKeyPem.replaceAll('\n', '\r\n')}\r\n',
    );

    expect(pem.type, 'OPENSSH PRIVATE KEY');
  });

  test('SSHPem.decode can parse header', () {
    final pem = SSHPem.decode(r'''-----BEGIN OPENSSH PRIVATE KEY-----
Header1: Value1
Header2: Value2
AA==
-----END OPENSSH PRIVATE KEY-----''');

    expect(pem.headers, {
      'Header1': 'Value1',
      'Header2': 'Value2',
    });
  });

  test('SSHPem.decode throws on invalid PEM', () {
    expect(() => SSHPem.decode(''), throwsA(isA<FormatException>()));
  });

  test('SSHPem.encode rejects non-positive lineLength', () {
    expect(
      () => SSHPem('TEST', {}, Uint8List.fromList([1, 2, 3])).encode(0),
      throwsA(isA<ArgumentError>()),
    );
    expect(
      () => SSHPem('TEST', {}, Uint8List.fromList([1, 2, 3])).encode(-1),
      throwsA(isA<ArgumentError>()),
    );
  });

  test('SSHPem preserves colons in header values and round-trips headers', () {
    const raw = '''-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-128-CBC,00112233:44556677

AA==
-----END RSA PRIVATE KEY-----''';
    final decoded = SSHPem.decode(raw);
    expect(decoded.headers['Proc-Type'], '4,ENCRYPTED');
    expect(decoded.headers['DEK-Info'], 'AES-128-CBC,00112233:44556677');

    final reencoded = decoded.encode(64);
    final reparsed = SSHPem.decode(reencoded);
    expect(reparsed.headers, decoded.headers);
    expect(reparsed.content, decoded.content);
  });

  test('SSHPem.encode rejects malformed header names and values', () {
    final content = Uint8List.fromList([1, 2, 3]);
    expect(
      () => SSHPem('TEST', {'Bad:Name': 'v'}, content).encode(64),
      throwsArgumentError,
    );
    expect(
      () => SSHPem('TEST', {'Bad\nName': 'v'}, content).encode(64),
      throwsArgumentError,
    );
    expect(
      () => SSHPem('TEST', {'Name': 'bad\rvalue'}, content).encode(64),
      throwsArgumentError,
    );
  });
}
