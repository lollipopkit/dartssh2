import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dartssh2/src/sftp/sftp_client.dart';
import 'package:dartssh2/src/sftp/sftp_errors.dart';
import 'package:dartssh2/src/sftp/sftp_file_attrs.dart';
import 'package:dartssh2/src/sftp/sftp_packet.dart';
import 'package:dartssh2/src/sftp/sftp_status_code.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:test/test.dart';

void main() {
  group('SftpClient protocol', () {
    test('handshake completes with version packet', () async {
      final harness = _SftpHarness();
      final initPayload = await harness.nextOutgoingPacket();
      final init = SftpInitPacket.decode(initPayload);
      expect(init.version, 3);

      harness.sendResponsePacket(
        SftpVersionPacket(3, {'fstatvfs@openssh.com': '2'}),
      );

      final handshake = await harness.client.handshake;
      expect(handshake.version, 3);
      expect(handshake.extensions['fstatvfs@openssh.com'], '2');

      harness.dispose();
    });

    test('a channel that answers with text fails the handshake', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();

      // What a login script printing to stdout puts on the channel. Read as a
      // packet length it is 0x4E6F7720 — over a gigabyte, and the number is
      // what the error used to be about.
      harness.sendRawData(ascii.encode('Now entering the shell\r\n'));

      await expectLater(
        harness.client.handshake,
        throwsA(
          isA<SftpError>().having(
            (e) => e.message,
            'message',
            contains('Not an SFTP stream'),
          ),
        ),
      );

      harness.dispose();
    });

    test('and closes the channel it can no longer read', () async {
      // `close()` returns early once the failure has completed `_done`, so if
      // this did not happen here nothing would ever close it — the far side's
      // process outlives the client that gave up on it.
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendRawData(ascii.encode('Now entering the shell\r\n'));
      await harness.client.handshake.then((_) {}, onError: (Object _) {});
      await pumpEventQueue();

      // The half of closing that is this side's. `done` is not the assertion:
      // a channel stays open until the peer closes it back, and this harness
      // has no peer to do that.
      expect(
        harness.outgoingMessages.whereType<SSH_Message_Channel_EOF>(),
        isNotEmpty,
      );

      harness.dispose();
    });

    test('and reports it nowhere else', () async {
      // The same failure is completed onto a private `_done` that nothing can
      // await, so it used to reach the zone as an uncaught error — a crash
      // report in the host application for a listing that simply failed.
      final uncaught = <Object>[];
      await runZonedGuarded(() async {
        final harness = _SftpHarness();
        await harness.nextOutgoingPacket();
        harness.sendRawData(ascii.encode('Now entering the shell\r\n'));
        await harness.client.handshake.then((_) {}, onError: (Object _) {});
        harness.dispose();
        // Unhandled errors are reported a turn after the completion.
        await Future<void>.delayed(Duration.zero);
      }, (error, _) => uncaught.add(error));

      expect(uncaught, isEmpty);
    });

    test('a channel closed before version fails handshake and requests',
        () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();

      // OpenSSH with force_pwchange = 1 accepts the sftp subsystem request,
      // writes the expiry notice to stderr, and closes the channel without
      // ever sending SSH_FXP_VERSION.
      harness.closeRemote();

      await expectLater(
        harness.client.handshake,
        throwsA(
          isA<SftpError>().having(
            (e) => e.message,
            'message',
            'Stream closed',
          ),
        ),
      );
      await expectLater(
        harness.client.listdir('/'),
        throwsA(isA<SftpError>()),
      );

      harness.dispose();
    });

    test('a channel closed before handshake does not leak an unhandled error',
        () async {
      final uncaught = <Object>[];
      await runZonedGuarded(() async {
        final harness = _SftpHarness();
        await harness.nextOutgoingPacket();
        harness.closeRemote();
        await Future<void>.delayed(Duration.zero);
        await expectLater(
          harness.client.handshake,
          throwsA(isA<SftpError>()),
        );
        harness.dispose();
      }, (error, _) => uncaught.add(error));

      expect(uncaught, isEmpty);
    });

    test('stat uses lstat when followLink is false', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final statFuture = harness.client.stat('/tmp/file', followLink: false);
      final packet = await harness.nextOutgoingPacket();
      final lstat = SftpLStatPacket.decode(packet);

      harness.sendResponsePacket(
        SftpAttrsPacket(
          lstat.requestId,
          SftpFileAttrs(size: 55, mode: const SftpFileMode.value(1 << 15)),
        ),
      );

      final attrs = await statFuture;
      expect(attrs.size, 55);
      expect(attrs.isFile, isTrue);

      harness.dispose();
    });

    test('stat throws SftpStatusError on failure status', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final statFuture = harness.client.stat('/tmp/file');
      final packet = await harness.nextOutgoingPacket();
      final stat = SftpStatPacket.decode(packet);

      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: stat.requestId,
          code: SftpStatusCode.permissionDenied,
          message: 'denied',
        ),
      );

      await expectLater(
        statFuture,
        throwsA(
          isA<SftpStatusError>()
              .having((e) => e.code, 'code', SftpStatusCode.permissionDenied),
        ),
      );

      harness.dispose();
    });

    test('close aborts pending requests', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final openFuture = harness.client.open('/tmp/f');
      await harness.nextOutgoingPacket();

      harness.client.close();

      await expectLater(openFuture, throwsA(isA<SftpAbortError>()));
      harness.dispose();
    });

    test('close aborts a pending handshake', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();

      final handshakeExpectation = expectLater(
        harness.client.handshake,
        throwsA(isA<SftpAbortError>()),
      );
      final closeFuture = harness.client.close();
      harness.closeRemote();

      await closeFuture;
      await handshakeExpectation;
      harness.dispose();
    });

    test('close closes the underlying channel', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final closeFuture = harness.client.close();
      // The server acks the channel close, letting the teardown complete.
      harness.closeRemote();
      await closeFuture;

      await expectLater(harness.channelDone, completes);
      harness.dispose();
    });

    test('request waiter is registered before packet is sent', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      harness.respondDuringOutbound((payload) {
        final stat = SftpStatPacket.decode(payload);
        return SftpAttrsPacket(
          stat.requestId,
          SftpFileAttrs(size: 9, mode: const SftpFileMode.value(1 << 15)),
        );
      });

      final attrs = await harness.client.stat('/tmp/file');
      expect(attrs.size, 9);

      harness.dispose();
    });

    test('read ramps pipeline after first data packet', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final sink = _CollectingSink();
      final downloadFuture = harness.client.download(
        '/tmp/file',
        sink,
        length: 8,
        chunkSize: 4,
        maxPendingRequests: 2,
      );

      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );

      final read1 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read1.offset, 0);

      harness.sendResponsePacket(
        SftpDataPacket(read1.requestId, Uint8List.fromList('ABCD'.codeUnits)),
      );

      final read2 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read2.offset, 4);

      harness.sendResponsePacket(
        SftpDataPacket(read2.requestId, Uint8List.fromList('EFGH'.codeUnits)),
      );

      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      final bytes = await downloadFuture;
      expect(bytes, 8);
      expect(sink.bytes, Uint8List.fromList('ABCDEFGH'.codeUnits));

      harness.dispose();
    });

    test('read replenishes pipeline when later reply completes first',
        () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final sink = _CollectingSink();
      final downloadFuture = harness.client.download(
        '/tmp/file',
        sink,
        length: 12,
        chunkSize: 4,
        maxPendingRequests: 2,
      );

      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );

      final read1 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read1.offset, 0);

      harness.sendResponsePacket(
        SftpDataPacket(read1.requestId, Uint8List.fromList('ABCD'.codeUnits)),
      );

      final read2 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      final read3 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read2.offset, 4);
      expect(read3.offset, 8);

      harness.sendResponsePacket(
        SftpDataPacket(read3.requestId, Uint8List.fromList('IJKL'.codeUnits)),
      );
      harness.sendResponsePacket(
        SftpDataPacket(read2.requestId, Uint8List.fromList('EFGH'.codeUnits)),
      );

      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      final bytes = await downloadFuture;
      expect(bytes, 12);
      expect(sink.bytes, Uint8List.fromList('ABCDEFGHIJKL'.codeUnits));

      harness.dispose();
    });

    test('read retries missing range after short data packet', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final sink = _CollectingSink();
      final downloadFuture = harness.client.download(
        '/tmp/file',
        sink,
        length: 8,
        chunkSize: 4,
        maxPendingRequests: 2,
      );

      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );

      final read1 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read1.offset, 0);
      expect(read1.length, 4);

      harness.sendResponsePacket(
        SftpDataPacket(read1.requestId, Uint8List.fromList('AB'.codeUnits)),
      );
      final retry = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      final read2 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(retry.offset, 2);
      expect(retry.length, 2);
      // Short replies below _kMinReadSize (512B) do not shrink later reads.
      expect(read2.offset, 4);
      expect(read2.length, 4);

      harness.sendResponsePacket(
        SftpDataPacket(read2.requestId, Uint8List.fromList('EFGH'.codeUnits)),
      );
      harness.sendResponsePacket(
        SftpDataPacket(retry.requestId, Uint8List.fromList('CD'.codeUnits)),
      );

      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      final bytes = await downloadFuture;
      expect(bytes, 8);
      expect(sink.bytes, Uint8List.fromList('ABCDEFGH'.codeUnits));

      harness.dispose();
    });

    test('downloadToRandomAccess writes out-of-order replies by offset',
        () async {
      final harness = _SftpHarness();
      final outputFile = _tempOutputFile('random_access_out_of_order');
      RandomAccessFile? output;

      try {
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/file');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
        );
        final file = await fileFuture;
        output = await outputFile.open(mode: FileMode.write);
        final progress = <int>[];

        final downloadFuture = file.downloadToRandomAccess(
          output,
          length: 12,
          chunkSize: 4,
          maxPendingRequests: 2,
          onProgress: progress.add,
        );

        final read1 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        expect(read1.offset, 0);
        harness.sendResponsePacket(
          SftpDataPacket(read1.requestId, Uint8List.fromList('ABCD'.codeUnits)),
        );

        final read2 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        final read3 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        expect(read2.offset, 4);
        expect(read3.offset, 8);

        harness.sendResponsePacket(
          SftpDataPacket(read3.requestId, Uint8List.fromList('IJKL'.codeUnits)),
        );
        await _waitUntil(() => progress.contains(8));
        expect(progress, contains(8));

        harness.sendResponsePacket(
          SftpDataPacket(read2.requestId, Uint8List.fromList('EFGH'.codeUnits)),
        );

        final bytes = await downloadFuture;
        await output.close();
        output = null;
        expect(bytes, 12);
        expect(
          await outputFile.readAsBytes(),
          Uint8List.fromList('ABCDEFGHIJKL'.codeUnits),
        );

        final closeFuture = file.close();
        final close =
            SftpClosePacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: close.requestId,
            code: SftpStatusCode.ok,
            message: 'ok',
          ),
        );
        await closeFuture;
      } finally {
        await output?.close();
        if (await outputFile.exists()) {
          await outputFile.delete();
        }
        harness.dispose();
      }
    });

    test('downloadToRandomAccess retries missing range after short data packet',
        () async {
      final harness = _SftpHarness();
      final outputFile = _tempOutputFile('random_access_short_data');
      RandomAccessFile? output;

      try {
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/file');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
        );
        final file = await fileFuture;
        output = await outputFile.open(mode: FileMode.write);

        final downloadFuture = file.downloadToRandomAccess(
          output,
          length: 8,
          chunkSize: 4,
          maxPendingRequests: 2,
        );

        final read1 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        expect(read1.offset, 0);
        expect(read1.length, 4);

        harness.sendResponsePacket(
          SftpDataPacket(read1.requestId, Uint8List.fromList('AB'.codeUnits)),
        );
        final retry = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        final read2 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        expect(retry.offset, 2);
        expect(retry.length, 2);
        // Short replies below _kMinReadSize (512B) do not shrink later reads.
        expect(read2.offset, 4);
        expect(read2.length, 4);

        harness.sendResponsePacket(
          SftpDataPacket(read2.requestId, Uint8List.fromList('EFGH'.codeUnits)),
        );
        harness.sendResponsePacket(
          SftpDataPacket(retry.requestId, Uint8List.fromList('CD'.codeUnits)),
        );

        final bytes = await downloadFuture;
        await output.close();
        output = null;
        expect(bytes, 8);
        expect(
          await outputFile.readAsBytes(),
          Uint8List.fromList('ABCDEFGH'.codeUnits),
        );

        final closeFuture = file.close();
        final close =
            SftpClosePacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: close.requestId,
            code: SftpStatusCode.ok,
            message: 'ok',
          ),
        );
        await closeFuture;
      } finally {
        await output?.close();
        if (await outputFile.exists()) {
          await outputFile.delete();
        }
        harness.dispose();
      }
    });

    group('a file whose size is not its length', () {
      // What `/proc` and `/sys` say, and a file cut short meanwhile.
      for (final (name, size, content) in [
        ('says 0', 0, 'MemTotal: 16 kB'),
        ('says a page', 4096, '52:54:00:12:34:56'),
        ('is empty', 0, ''),
      ]) {
        test('$name: read and downloaded to its end', () async {
          final harness = _SftpHarness();
          final outputFile = _tempOutputFile('unsized_${name.hashCode}');
          try {
            harness.serve(size: size, content: content);
            await harness.client.handshake;
            final file = await harness.client.open('/proc/x');
            expect(String.fromCharCodes(await file.readBytes()), content);

            final output = await outputFile.open(mode: FileMode.write);
            final written = await file.downloadToRandomAccess(
              output,
              chunkSize: 4,
              maxPendingRequests: 8,
            );
            await output.close();
            expect(written, content.length);
            expect(await outputFile.readAsString(), content);

            // One that was asked for a length is held to it.
            expect(
              file.downloadToRandomAccess(_NullFile(), length: 5000),
              throwsA(isA<SftpError>()),
            );
          } finally {
            if (await outputFile.exists()) await outputFile.delete();
            harness.dispose();
          }
        });
      }
    });

    test('a request on a session that has ended fails', () async {
      final harness = _SftpHarness();
      try {
        harness.serve(size: 4, content: 'abcd');
        await harness.client.handshake;
        final file = await harness.client.open('/tmp/file');
        harness.closeRemote();
        await pumpEventQueue();
        final soon = const Duration(seconds: 1);
        await expectLater(
          file.close().timeout(soon),
          throwsA(isA<SftpError>()),
        );
        await expectLater(
          harness.client.stat('/tmp/file').timeout(soon),
          throwsA(isA<SftpError>()),
        );
      } finally {
        harness.dispose();
      }
    });

    test('downloadToRandomAccess throws on incomplete download', () async {
      final harness = _SftpHarness();
      final outputFile = _tempOutputFile('random_access_incomplete');
      RandomAccessFile? output;

      try {
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/file');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
        );
        final file = await fileFuture;
        output = await outputFile.open(mode: FileMode.write);

        final downloadFuture = file.downloadToRandomAccess(
          output,
          length: 8,
          chunkSize: 4,
          maxPendingRequests: 1,
        );

        final read = SftpReadPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: read.requestId,
            code: SftpStatusCode.eof,
            message: 'eof',
          ),
        );

        await expectLater(downloadFuture, throwsA(isA<SftpError>()));

        final closeFuture = file.close();
        final close =
            SftpClosePacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: close.requestId,
            code: SftpStatusCode.ok,
            message: 'ok',
          ),
        );
        await closeFuture;
      } finally {
        await output?.close();
        if (await outputFile.exists()) {
          await outputFile.delete();
        }
        harness.dispose();
      }
    });

    test('read rejects invalid pipeline settings', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/file');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );
      final file = await fileFuture;

      await expectLater(
        file.read(chunkSize: 0).toList(),
        throwsA(isA<ArgumentError>()),
      );
      await expectLater(
        file.read(maxPendingRequests: 0).toList(),
        throwsA(isA<ArgumentError>()),
      );

      final closeFuture = file.close();
      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      await closeFuture;
      harness.dispose();
    });

    test('downloadToRandomAccess rejects invalid pipeline settings', () async {
      final harness = _SftpHarness();
      final outputFile = _tempOutputFile('random_access_invalid_args');
      RandomAccessFile? output;

      try {
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/file');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
        );
        final file = await fileFuture;
        output = await outputFile.open(mode: FileMode.write);

        await expectLater(
          file.downloadToRandomAccess(output, length: 1, chunkSize: 0),
          throwsA(isA<ArgumentError>()),
        );
        await expectLater(
          file.downloadToRandomAccess(
            output,
            length: 1,
            maxPendingRequests: 0,
          ),
          throwsA(isA<ArgumentError>()),
        );

        final closeFuture = file.close();
        final close =
            SftpClosePacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: close.requestId,
            code: SftpStatusCode.ok,
            message: 'ok',
          ),
        );
        await closeFuture;
      } finally {
        await output?.close();
        if (await outputFile.exists()) {
          await outputFile.delete();
        }
        harness.dispose();
      }
    });

    test('downloadTo can close destination sink', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/file');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );
      final file = await fileFuture;

      final sink = _CollectingSink();
      final downloadFuture = file.downloadTo(
        sink,
        length: 4,
        chunkSize: 4,
        maxPendingRequests: 1,
        closeDestination: true,
      );

      final read = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpDataPacket(read.requestId, Uint8List.fromList('ABCD'.codeUnits)),
      );

      final bytes = await downloadFuture;
      expect(bytes, 4);
      expect(sink.bytes, Uint8List.fromList('ABCD'.codeUnits));
      expect(sink.isClosed, isTrue);

      final closeFuture = file.close();
      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      await closeFuture;
      harness.dispose();
    });

    test('downloadTo reports progress callback', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/file');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );
      final file = await fileFuture;

      var progress = -1;
      final sink = _CollectingSink();
      final downloadFuture = file.downloadTo(
        sink,
        length: 4,
        chunkSize: 4,
        maxPendingRequests: 1,
        onProgress: (value) => progress = value,
      );

      final read = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpDataPacket(read.requestId, Uint8List.fromList('ABCD'.codeUnits)),
      );

      final bytes = await downloadFuture;
      expect(bytes, 4);
      expect(progress, 4);

      final closeFuture = file.close();
      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      await closeFuture;
      harness.dispose();
    });

    test('download infers length from stat when not provided', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final sink = _CollectingSink();
      final downloadFuture = harness.client.download('/tmp/file', sink);

      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );

      final fstat = SftpFStatPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpAttrsPacket(
          fstat.requestId,
          SftpFileAttrs(size: 4, mode: const SftpFileMode.value(1 << 15)),
        ),
      );

      final read = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpDataPacket(read.requestId, Uint8List.fromList('WXYZ'.codeUnits)),
      );

      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      final bytes = await downloadFuture;
      expect(bytes, 4);
      expect(sink.bytes, Uint8List.fromList('WXYZ'.codeUnits));
      harness.dispose();
    });

    test('write() returns writer and writes streamed data', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/file');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );
      final file = await fileFuture;

      final writer = file.write(
        Stream.value(Uint8List.fromList('ABCD'.codeUnits)),
      );

      final write = SftpWritePacket.decode(await harness.nextOutgoingPacket());
      expect(write.offset, 0);
      expect(write.data, Uint8List.fromList('ABCD'.codeUnits));

      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: write.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      await writer.done;
      expect(writer.progress, 4);

      final closeFuture = file.close();
      final close = SftpClosePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: close.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      await closeFuture;
      harness.dispose();
    });

    test('write() fails when its source does', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/file');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
      );
      final file = await fileFuture;

      final source = StreamController<Uint8List>();
      final writer = file.write(source.stream);
      final failed = expectLater(writer.done, throwsA(isA<StateError>()));
      source.add(Uint8List.fromList('ABCD'.codeUnits));
      final write = SftpWritePacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: write.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      source.addError(StateError('disk pulled out'));
      unawaited(source.close());

      await failed;
      // Ending it again is no error of its own.
      await writer.abort();
      harness.dispose();
    });

    test('write() does not leak unhandled error when onCancel fails', () async {
      final uncaught = <Object>[];
      await runZonedGuarded(() async {
        final harness = _SftpHarness();
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/file');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
        );
        final file = await fileFuture;

        final source = StreamController<Uint8List>(
          onCancel: () => Future<void>.error(StateError('cancel failed')),
        );
        final writer = file.write(source.stream);
        final failed = expectLater(
          writer.done,
          throwsA(
            isA<StateError>()
                .having((e) => e.message, 'message', 'disk pulled out'),
          ),
        );
        source.addError(StateError('disk pulled out'));
        await failed;
        await Future<void>.delayed(Duration.zero);
        harness.dispose();
      }, (error, _) => uncaught.add(error));

      expect(uncaught, isEmpty);
    });

    test(
      'write() ignores late in-flight ack and stops retrying after settling',
      () async {
        final harness = _SftpHarness();
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/file');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1, 2, 3])),
        );
        final file = await fileFuture;

        // Case 1: in-flight write completes after source error must not fire
        // onProgress.
        final progress = <int>[];
        final source = StreamController<Uint8List>();
        final writer = file.write(
          source.stream,
          onProgress: progress.add,
        );
        final failed = expectLater(writer.done, throwsA(isA<StateError>()));
        source.add(Uint8List.fromList('ABCD'.codeUnits));
        final write =
            SftpWritePacket.decode(await harness.nextOutgoingPacket());
        source.addError(StateError('source broke'));
        unawaited(source.close());
        await failed;

        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: write.requestId,
            code: SftpStatusCode.ok,
            message: 'ok',
          ),
        );
        await pumpEventQueue();
        expect(progress, isEmpty);

        // Case 2: failed write must not retry after abort().
        final source2 = StreamController<Uint8List>();
        final writer2 = file.write(source2.stream);
        var writesSent = 0;
        final sub = harness.outgoingPackets.listen((_) => writesSent++);
        source2.add(Uint8List.fromList('EFGH'.codeUnits));
        final write2 =
            SftpWritePacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: write2.requestId,
            code: SftpStatusCode.failure,
            message: 'transient failure',
          ),
        );
        await writer2.abort();
        await Future<void>.delayed(const Duration(milliseconds: 200));
        expect(writesSent, 1);
        await sub.cancel();
        unawaited(source2.close());

        harness.dispose();
      },
    );

    test('rename uses posix-rename extension when advertised', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(
        SftpVersionPacket(3, {'posix-rename@openssh.com': '1'}),
      );
      await harness.client.handshake;

      final renameFuture = harness.client.rename('/tmp/a', '/tmp/b');
      final packet = await harness.nextOutgoingPacket();
      final extended = SftpExtendedPacket.decode(packet);

      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: extended.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      await renameFuture;
      harness.dispose();
    });

    test('rename falls back to SSH_FXP_RENAME without extension', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final renameFuture = harness.client.rename('/tmp/a', '/tmp/b');
      final packet = await harness.nextOutgoingPacket();
      final rename = SftpRenamePacket.decode(packet);
      expect(rename.oldPath, '/tmp/a');
      expect(rename.newPath, '/tmp/b');

      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: rename.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      await renameFuture;
      harness.dispose();
    });

    test('short read < 512B does not shrink later reads; >= 512B clamps (#203)',
        () async {
      Future<List<int>> recordLengths(int firstReplyLength) async {
        final harness = _SftpHarness();
        await harness.nextOutgoingPacket();
        harness.sendResponsePacket(SftpVersionPacket(3));
        await harness.client.handshake;

        final fileFuture = harness.client.open('/tmp/f');
        final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
        harness.sendResponsePacket(
          SftpHandlePacket(open.requestId, Uint8List.fromList([1])),
        );
        final file = await fileFuture;

        final lengths = <int>[];
        var first = true;
        final sub = harness.outgoingPackets.listen((payload) {
          if (payload[0] != SftpReadPacket.packetType) return;
          final read = SftpReadPacket.decode(payload);
          lengths.add(read.length);
          final replyLen = first ? firstReplyLength : read.length;
          first = false;
          harness.sendResponsePacket(
            SftpDataPacket(read.requestId, Uint8List(replyLen)),
          );
        });

        final totalLength = 8192 * 3;
        final builder = BytesBuilder(copy: false);
        await for (final chunk in file.read(
          length: totalLength,
          chunkSize: 8192,
          maxPendingRequests: 2,
        )) {
          builder.add(chunk);
        }
        expect(builder.length, totalLength);
        await sub.cancel();
        harness.dispose();
        return lengths;
      }

      // Single 1-byte hiccup retries the remaining 8191 bytes and keeps 8192.
      final tiny = await recordLengths(1);
      expect(tiny, [8192, 8191, 8192, 8192]);

      // A 4096-byte short reply (>= 512B) clamps subsequent reads to 4096.
      final large = await recordLengths(4096);
      expect(large, [8192, 4096, 4096, 4096, 4096, 4096]);
    });

    test('rejects oversized SFTP read data reply (#203)', () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/f');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1])),
      );
      final file = await fileFuture;

      final readFuture = file.readBytes(length: 4);
      final read = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpDataPacket(read.requestId, Uint8List(5)),
      );

      await expectLater(readFuture, throwsA(isA<SftpError>()));
      harness.dispose();
    });

    test('enforces 256 KiB incoming and outgoing SFTP packet limits (#215)',
        () async {
      const limit = 256 * 1024;

      // Incoming packet at exact limit succeeds; limit + 1 fails & destroys.
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      final atLimit = Uint8List(limit)..[0] = 0xff;
      harness.sendResponsePayload(atLimit);
      harness.sendResponsePacket(SftpVersionPacket(3));
      await expectLater(harness.client.handshake, completes);

      final openFuture = harness.client.open('/tmp/f');
      await harness.nextOutgoingPacket();
      final openExpect = expectLater(
        openFuture,
        throwsA(
          isA<SftpError>().having(
            (e) => e.message,
            'message',
            contains('${limit + 1} bytes'),
          ),
        ),
      );
      harness.sendResponseLength(limit + 1);
      await openExpect;
      await expectLater(harness.channelDone, completes);
      harness.dispose();

      // Outgoing packet over limit is rejected without sending on channel.
      final outHarness = _SftpHarness();
      await outHarness.nextOutgoingPacket();
      outHarness.sendResponsePacket(SftpVersionPacket(3));
      await outHarness.client.handshake;
      final dataPacketsBefore = outHarness.outgoingMessages
          .whereType<SSH_Message_Channel_Data>()
          .length;
      final hugePath = 'x' * limit;

      await expectLater(
        outHarness.client.stat(hugePath),
        throwsA(
          isA<SftpError>().having(
            (e) => e.message,
            'message',
            contains('Outgoing SFTP packet is too large'),
          ),
        ),
      );
      expect(
        outHarness.outgoingMessages
            .whereType<SSH_Message_Channel_Data>()
            .length,
        dataPacketsBefore,
      );
      await expectLater(outHarness.channelDone, completes);
      outHarness.dispose();
    });

    test(
        'writeBytes bounds concurrency, drains on error, and validates args (#237)',
        () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/f');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1])),
      );
      final file = await fileFuture;

      await expectLater(
        file.writeBytes(Uint8List(1), offset: -1),
        throwsArgumentError,
      );
      await expectLater(
        file.writeBytes(Uint8List(1), chunkSize: 0),
        throwsArgumentError,
      );
      await expectLater(
        file.writeBytes(Uint8List(1), maxPendingRequests: 0),
        throwsArgumentError,
      );

      final sentWrites = <SftpWritePacket>[];
      final sub = harness.outgoingPackets.listen((payload) {
        if (payload[0] == SftpWritePacket.packetType) {
          sentWrites.add(SftpWritePacket.decode(payload));
        }
      });

      final writeFuture = file.writeBytes(
        Uint8List.fromList([1, 2, 3, 4, 5]),
        chunkSize: 1,
        maxPendingRequests: 2,
      );
      await pumpEventQueue();
      expect(sentWrites, hasLength(2));
      expect(sentWrites.map((w) => w.offset), [0, 1]);

      // Fail first write: must stop scheduling further writes and drain second.
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: sentWrites[0].requestId,
          code: SftpStatusCode.failure,
          message: 'disk full',
        ),
      );
      await pumpEventQueue();
      expect(sentWrites, hasLength(2));

      final errExpect =
          expectLater(writeFuture, throwsA(isA<SftpStatusError>()));
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: sentWrites[1].requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      await errExpect;
      expect(sentWrites, hasLength(2));

      await sub.cancel();
      harness.dispose();
    });

    test('SftpFileWriter pause is not overridden by write ACKs (#237)',
        () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/f');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1])),
      );
      final file = await fileFuture;

      final source = StreamController<Uint8List>();
      final writer = file.write(
        source.stream,
        chunkSize: 4,
        maxPendingRequests: 2,
      );

      source.add(Uint8List.fromList('AAAA'.codeUnits));
      final write1 = SftpWritePacket.decode(await harness.nextOutgoingPacket());

      writer.pause();
      expect(source.isPaused, isTrue);

      // ACK for write1 must NOT unpause the user-paused stream.
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: write1.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );
      await pumpEventQueue();
      expect(source.isPaused, isTrue);

      writer.resume();
      expect(source.isPaused, isFalse);

      await source.close();
      await writer.done;
      expect(writer.progress, 4);
      harness.dispose();
    });

    test('SftpFileWriter ignores empty chunks without failing upload',
        () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/f');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1])),
      );
      final file = await fileFuture;

      final writer = file.write(
        Stream.fromIterable([
          Uint8List(0),
          Uint8List.fromList('ABCD'.codeUnits),
          Uint8List(0),
        ]),
      );

      final write = SftpWritePacket.decode(await harness.nextOutgoingPacket());
      expect(write.offset, 0);
      expect(write.data, Uint8List.fromList('ABCD'.codeUnits));
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: write.requestId,
          code: SftpStatusCode.ok,
          message: 'ok',
        ),
      );

      await writer.done;
      expect(writer.progress, 4);
      harness.dispose();
    });

    test('out-of-order EOF does not truncate earlier in-flight short read',
        () async {
      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/f');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(
        SftpHandlePacket(open.requestId, Uint8List.fromList([1])),
      );
      final file = await fileFuture;

      // File actually has 7 bytes ("ABCDEFG"), caller asks for 12 bytes.
      final readFuture = file
          .read(length: 12, chunkSize: 4, maxPendingRequests: 2)
          .fold<List<int>>(<int>[], (acc, c) => acc..addAll(c));

      final read0 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read0.offset, 0);
      harness.sendResponsePacket(
        SftpDataPacket(read0.requestId, Uint8List.fromList('ABCD'.codeUnits)),
      );

      final read1 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      final read2 = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(read1.offset, 4);
      expect(read2.offset, 8);

      // Later offset (8) returns EOF BEFORE offset 4 finishes.
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: read2.requestId,
          code: SftpStatusCode.eof,
          message: 'eof',
        ),
      );

      // Earlier offset (4) returns a short read ("EF"); must still retry [6, 8).
      harness.sendResponsePacket(
        SftpDataPacket(read1.requestId, Uint8List.fromList('EF'.codeUnits)),
      );

      final retry = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(retry.offset, 6);
      expect(retry.length, 2);
      harness.sendResponsePacket(
        SftpDataPacket(retry.requestId, Uint8List.fromList('G'.codeUnits)),
      );

      final tail = SftpReadPacket.decode(await harness.nextOutgoingPacket());
      expect(tail.offset, 7);
      expect(tail.length, 1);
      harness.sendResponsePacket(
        SftpStatusPacket(
          requestId: tail.requestId,
          code: SftpStatusCode.eof,
          message: 'eof',
        ),
      );

      final bytes = await readFuture;
      expect(utf8.decode(bytes), 'ABCDEFG');
      harness.dispose();
    });

    test(
        'caps oversized transfer chunk sizes to stay within 256 KiB SFTP limit',
        () async {
      const limit = 256 * 1024;
      final handle = Uint8List.fromList([1, 2, 3, 4]);
      final maxRead = limit - 9;
      final maxWrite = limit - 21 - handle.length;

      final harness = _SftpHarness();
      await harness.nextOutgoingPacket();
      harness.sendResponsePacket(SftpVersionPacket(3));
      await harness.client.handshake;

      final fileFuture = harness.client.open('/tmp/big');
      final open = SftpOpenPacket.decode(await harness.nextOutgoingPacket());
      harness.sendResponsePacket(SftpHandlePacket(open.requestId, handle));
      final file = await fileFuture;

      // Oversized read chunkSize is capped at _kMaxPacketLength - 9.
      final readLengths = <int>[];
      final readSub = harness.outgoingPackets.listen((payload) {
        if (payload[0] != SftpReadPacket.packetType) return;
        final read = SftpReadPacket.decode(payload);
        readLengths.add(read.length);
        harness.sendResponsePacket(
          SftpDataPacket(read.requestId, Uint8List(read.length)),
        );
      });
      final totalRead = maxRead + 100;
      final got = await file
          .read(length: totalRead, chunkSize: 512 * 1024)
          .fold<int>(0, (acc, c) => acc + c.length);
      expect(got, totalRead);
      expect(readLengths, [maxRead, 100]);
      await readSub.cancel();

      // Oversized writeBytes and SftpFileWriter chunkSize is capped at
      // _kMaxPacketLength - 21 - handle.length.
      final writeLengths = <int>[];
      final writeSub = harness.outgoingPackets.listen((payload) {
        if (payload[0] != SftpWritePacket.packetType) return;
        final write = SftpWritePacket.decode(payload);
        writeLengths.add(write.data.length);
        harness.sendResponsePacket(
          SftpStatusPacket(
            requestId: write.requestId,
            code: SftpStatusCode.ok,
            message: 'ok',
          ),
        );
      });

      final bigPayload = Uint8List(maxWrite + 50);
      await file.writeBytes(bigPayload, chunkSize: 512 * 1024);
      expect(writeLengths, [maxWrite, 50]);

      writeLengths.clear();
      final writer = file.write(
        Stream.value(bigPayload),
        chunkSize: 512 * 1024,
      );
      await writer.done;
      expect(writeLengths, [maxWrite, 50]);
      expect(writer.progress, bigPayload.length);

      await writeSub.cancel();
      harness.dispose();
    });
  });
}

File _tempOutputFile(String name) {
  return File(
    '${Directory.systemTemp.path}/dartssh2_${name}_${DateTime.now().microsecondsSinceEpoch}.bin',
  );
}

Future<void> _waitUntil(bool Function() condition) async {
  final deadline = DateTime.now().add(const Duration(seconds: 1));
  while (!condition()) {
    if (DateTime.now().isAfter(deadline)) {
      throw TimeoutException('Condition was not met');
    }
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
}

class _CollectingSink implements StreamSink<List<int>> {
  final BytesBuilder _builder = BytesBuilder(copy: false);
  final Completer<void> _done = Completer<void>();
  var _isClosed = false;

  Uint8List get bytes => _builder.toBytes();

  bool get isClosed => _isClosed;

  @override
  void add(List<int> event) {
    _builder.add(event);
  }

  @override
  void addError(Object error, [StackTrace? stackTrace]) {}

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    await for (final chunk in stream) {
      add(chunk);
    }
  }

  @override
  Future<void> close() async {
    _isClosed = true;
    if (!_done.isCompleted) {
      _done.complete();
    }
  }

  @override
  Future<void> get done => _done.future;
}

class _SftpHarness {
  _SftpHarness() {
    _controller = SSHChannelController(
      localId: 1,
      localMaximumPacketSize: 1024 * 1024,
      localInitialWindowSize: 1024 * 1024,
      remoteId: 2,
      remoteMaximumPacketSize: 1024 * 1024,
      remoteInitialWindowSize: 1024 * 1024,
      sendMessage: _handleOutboundMessage,
    );
    client = SftpClient(_controller.channel);
  }

  late final SSHChannelController _controller;
  late final SftpClient client;

  final _outgoing = StreamController<Uint8List>.broadcast();
  SftpPacket? Function(Uint8List payload)? _outboundResponder;
  var _disposed = false;

  /// Everything sent, for a test about a message that is not channel data.
  final outgoingMessages = <SSHMessage>[];

  void _handleOutboundMessage(SSHMessage message) {
    outgoingMessages.add(message);
    if (message is! SSH_Message_Channel_Data) return;
    final reader = SSHMessageReader(message.data);
    final length = reader.readUint32();
    final payload = reader.readBytes(length);
    final response = _outboundResponder?.call(payload);
    if (response != null) {
      sendResponsePacket(response);
    }
    _outgoing.add(payload);
  }

  /// Answers as a server with one regular file of [content] that says it has
  /// [size] bytes.
  void serve({required int size, required String content}) {
    final bytes = Uint8List.fromList(content.codeUnits);
    sendResponsePacket(SftpVersionPacket(3));
    _outboundResponder = (payload) => switch (payload.first) {
          SftpOpenPacket.packetType => SftpHandlePacket(
              SftpOpenPacket.decode(payload).requestId,
              Uint8List.fromList([1]),
            ),
          SftpFStatPacket.packetType => SftpAttrsPacket(
              SftpFStatPacket.decode(payload).requestId,
              SftpFileAttrs(
                size: size,
                mode: const SftpFileMode.value(1 << 15),
              ),
            ),
          SftpReadPacket.packetType => _read(payload, bytes),
          _ => null,
        };
  }

  SftpPacket _read(Uint8List payload, Uint8List bytes) {
    final read = SftpReadPacket.decode(payload);
    if (read.offset >= bytes.length) {
      return SftpStatusPacket(
        requestId: read.requestId,
        code: SftpStatusCode.eof,
        message: 'eof',
      );
    }
    final end = min(read.offset + read.length, bytes.length);
    return SftpDataPacket(
      read.requestId,
      Uint8List.sublistView(bytes, read.offset, end),
    );
  }

  Stream<Uint8List> get outgoingPackets => _outgoing.stream;

  Future<Uint8List> nextOutgoingPacket() => _outgoing.stream.first;

  Future<void> get channelDone => _controller.channel.done;

  void closeRemote() {
    _controller.handleMessage(
      SSH_Message_Channel_Close(recipientChannel: _controller.localId),
    );
  }

  void respondDuringOutbound(SftpPacket Function(Uint8List payload) responder) {
    _outboundResponder = responder;
  }

  void sendResponsePacket(SftpPacket packet) {
    sendResponsePayload(packet.encode());
  }

  void sendResponsePayload(Uint8List payload) {
    final writer = SSHMessageWriter();
    writer.writeUint32(payload.length);
    writer.writeBytes(payload);

    sendRawData(writer.takeBytes());
  }

  void sendResponseLength(int length) {
    final writer = SSHMessageWriter();
    writer.writeUint32(length);
    sendRawData(writer.takeBytes());
  }

  /// Whatever the far side put on the channel, framed by nobody — which is the
  /// case worth testing, a server that answers the subsystem with text.
  void sendRawData(List<int> bytes) {
    _controller.handleMessage(
      SSH_Message_Channel_Data(
        recipientChannel: _controller.localId,
        data: Uint8List.fromList(bytes),
      ),
    );
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;

    try {
      client.close();
    } catch (_) {
      // SftpClient.close is not idempotent when already completed with error.
    }
    _controller.destroy();
    _outgoing.close();
  }
}

/// Takes what is written, and keeps none of it.
class _NullFile implements RandomAccessFile {
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);

  @override
  Future<RandomAccessFile> setPosition(int position) async => this;

  @override
  Future<RandomAccessFile> writeFrom(
    List<int> buffer, [
    int start = 0,
    int? end,
  ]) async =>
      this;
}
