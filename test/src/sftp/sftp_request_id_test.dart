import 'package:dartssh2/src/sftp/sftp_request_id.dart';
import 'package:test/test.dart';

void main() {
  group('SftpRequestId', () {
    test('increments sequentially from zero', () {
      final ids = SftpRequestId();
      expect(ids.next, 0);
      expect(ids.next, 1);
      expect(ids.next, 2);
    });

    test('wraps cleanly at SftpRequestId.max without unbounded growth', () {
      final ids = SftpRequestId(initial: SftpRequestId.max - 2);
      expect(ids.next, SftpRequestId.max - 2);
      expect(ids.next, SftpRequestId.max - 1);
      expect(ids.next, 0);
      expect(ids.next, 1);
    });
  });
}
