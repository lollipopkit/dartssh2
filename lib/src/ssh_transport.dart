import 'dart:async';
import 'dart:convert';
import 'dart:math' show Random, max;
import 'dart:typed_data';

import 'package:dartssh2/src/hostkey/hostkey_cert.dart';
import 'package:dartssh2/src/hostkey/hostkey_ecdsa.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa44_ed25519.dart';
import 'package:dartssh2/src/hostkey/hostkey_mldsa87_p384.dart';
import 'package:dartssh2/src/hostkey/hostkey_rsa.dart';
import 'package:dartssh2/src/kex/kex_dh.dart';
import 'package:dartssh2/src/kex/kex_mlkem768_x25519.dart';
import 'package:dartssh2/src/kex/kex_mlkem_nist.dart';
import 'package:dartssh2/src/kex/kex_nist.dart';
import 'package:dartssh2/src/kex/kex_sntrup761_x25519.dart';
import 'package:dartssh2/src/kex/kex_x25519.dart';
import 'package:dartssh2/src/ssh_algorithm.dart';
import 'package:dartssh2/src/ssh_kex.dart';
import 'package:dartssh2/src/utils/bigint.dart';
import 'package:dartssh2/src/utils/cipher_ext.dart';
import 'package:dartssh2/src/utils/chacha.dart';
import 'package:dartssh2/src/utils/chacha20_poly1305.dart';
import 'package:dartssh2/src/utils/chunk_buffer.dart';
import 'package:dartssh2/src/ssh_kex_utils.dart';
import 'package:dartssh2/src/ssh_packet.dart';
import 'package:dartssh2/src/utils/int.dart';
import 'package:dartssh2/src/hostkey/hostkey_ed25519.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:meta/meta.dart';
import 'package:pointycastle/export.dart';

import '../dartssh2.dart';

part 'ssh_transport_testing.dart';

typedef SSHPrintHandler = void Function(String?);

/// Function called when host key is received.
/// [type] is the type of the host key, for example 'ssh-rsa'.
/// [fingerprint] is the OpenSSH-style SHA256 fingerprint of the host key,
/// UTF-8 encoded as `SHA256:<base64-without-padding>`.
Uint8List _hostkeyFingerprint(Uint8List hostkey) {
  final fingerprint = SHA256Digest().process(hostkey);
  final encoded = base64.encode(fingerprint).replaceAll('=', '');
  return Uint8List.fromList(utf8.encode('SHA256:$encoded'));
}

typedef SSHHostkeyVerifyHandler = FutureOr<bool> Function(
  String type,
  Uint8List fingerprint,
);

/// What a host key check decided.
enum SSHHostkeyVerdict {
  /// Trusted: the key exchange completes.
  accept,

  /// Declined: the connection closes with [SSHHostkeyRejected].
  reject,

  /// Differs from the key recorded for this host: the connection closes with
  /// [SSHHostkeyMismatch].
  mismatch,
}

/// [SSHHostkeyVerifyHandler] that tells a declined key from one that differs
/// from the recorded key. [type] is a certificate's as the key inside.
typedef SSHHostkeyCheckHandler = FutureOr<SSHHostkeyVerdict> Function(
  SSHHostkeyType type,
  Uint8List fingerprint,
);

typedef SSHTransportReadyHandler = void Function();

typedef SSHPacketHandler = void Function(Uint8List payload);

/// Handles a decoded SSH message payload and returns whether it was recognized.
///
/// Returning `false` causes [SSHTransport] to reply with
/// `SSH_MSG_UNIMPLEMENTED` per RFC 4253 §11.4.
typedef SSHMessageHandler = bool Function(Uint8List payload);

/// Pseudo-algorithms advertised in the initial `SSH_MSG_KEXINIT` name-list.
abstract class SSHKexPseudoAlgorithm {
  static const strictKexClient = 'kex-strict-c-v00@openssh.com';
  static const strictKexServer = 'kex-strict-s-v00@openssh.com';
  static const extInfoClient = 'ext-info-c';
  static const extInfoServer = 'ext-info-s';
}

class SSHTransport {
  /// Version of the SSH software. By default "DartSSH_2.0"
  final String version;

  /// The socket to read and write data to.
  final SSHSocket socket;

  /// Whether the transport acts as a server.
  final bool isServer;

  /// Whether the transport acts as a client. This is equal to `!isServer`.
  bool get isClient => !isServer;

  /// Function invoked with debug logging.
  final SSHPrintHandler? printDebug;

  /// Function invoked with trace logging.
  final SSHPrintHandler? printTrace;

  final SSHAlgorithms algorithms;

  /// Function called when the hostkey has been received. Returns true if the
  /// hostkey is valid, false to reject key and disconnect.
  ///
  /// Security note: This callback is required for clients. If null, the
  /// transport rejects the connection by default rather than implicitly
  /// trusting the host key.
  final SSHHostkeyVerifyHandler? onVerifyHostKey;

  /// Takes the place of [onVerifyHostKey] when given, telling a declined key
  /// ([SSHHostkeyRejected]) from one that differs from the recorded key
  /// ([SSHHostkeyMismatch]).
  final SSHHostkeyCheckHandler? onCheckHostKey;

  /// Function called when the transport is ready to send data.
  final SSHTransportReadyHandler? onReady;

  /// Function called when a packet is received.
  final SSHPacketHandler? onPacket;

  /// Function called when a message is received. Takes precedence over
  /// [onPacket] and lets the transport answer unrecognized messages with
  /// `SSH_MSG_UNIMPLEMENTED`.
  final SSHMessageHandler? onMessage;

  /// Authorities trusted to sign this host's certificate, and the names it
  /// is reached by. A certificate one of them signed that verifies in full is
  /// trusted without asking; any other host key is asked about
  /// ([onCheckHostKey], else [onVerifyHostKey]), a certificate's as its plain
  /// key.
  final SSHHostCertificateTrust? hostCertificateTrust;

  final bool disableHostkeyVerification;

  /// A [Future] that completes when the transport is closed, or when an error
  /// occurs. After this [Future] completes, [isClosed] will be true and no
  /// more data can be sent or received.
  Future<void> get done => _doneCompleter.future;

  /// `true` if the connection is closed normally or due to an error.
  bool get isClosed => _doneCompleter.isCompleted;

  var _disconnecting = false;

  Future<void>? _disconnectFuture;

  /// `true` once [disconnect] has initiated protocol teardown.
  bool get isDisconnecting => _disconnecting;

  bool get _isShuttingDown => isClosed || _disconnecting;

  /// Identification string sent by the other side. For example, "SSH-2.0-OpenSSH_7.4p1".
  /// May be `null` if the handshake has not yet completed.
  String? get remoteVersion => _remoteVersion;

  SSHTransport(
    this.socket, {
    this.isServer = false,
    this.version = 'DartSSH_2.0',
    this.printDebug,
    this.printTrace,
    this.algorithms = const SSHAlgorithms(),
    this.onVerifyHostKey,
    this.onCheckHostKey,
    this.onReady,
    this.onPacket,
    this.onMessage,
    Duration reKeyInterval = const Duration(hours: 1),
    this.disableHostkeyVerification = false,
    this.hostCertificateTrust,
  }) : _reKeyInterval = reKeyInterval {
    _initSocket();
    _startHandshake();
  }

  final _doneCompleter = Completer<void>();

  /// The backend this connection negotiates and runs its key exchange with,
  /// taken once so a backend installed later only affects later connections.
  final SSHCryptoBackend? _kexBackend = sshCryptoBackend;

  /// The key exchange and host key algorithms our KEXINIT offered this round:
  /// what selection picks from, so it cannot choose one that was not offered.
  List<SSHKexType>? _offeredKex;
  List<SSHHostkeyType>? _offeredHostkey;

  /// Contains unprocessed data from the socket.
  final _buffer = ChunkBuffer();

  /// Contains decrypted packet data. May be partial.
  final _decryptBuffer = ChunkBuffer();

  /// Subscription to the socket's [Stream]. It should be closed when the
  /// transport is closed.
  StreamSubscription? _socketSubscription;

  /// Guards asynchronous packet processing to preserve message order.
  var _isProcessingData = false;

  /// Tracks whether new socket data was received since packet processing started.
  var _hasNewData = false;

  /// True once the socket stream delivered `onDone` while async packet
  /// processing was still draining buffered packets (e.g. a DISCONNECT that
  /// arrived with TCP FIN while KEX key generation was running).
  var _socketDone = false;

  /// True while awaiting an external host-key verification callback so a peer
  /// EOF is not delayed behind a user prompt.
  var _awaitingHostKeyCheck = false;

  /// Identification string sent by us without trailing \r\n. For example,
  /// "SSH-2.0-DartSSH_2.0".
  String get _localVersion => 'SSH-2.0-$version';

  /// Identification string sent by the other side. For example, "SSH-2.0-OpenSSH_7.4p1".
  /// May be `null` if the handshake has not yet completed.
  /// This is kept to compute [_exchangeHash]
  String? _remoteVersion;

  /// How much the server may send up to and including its version.
  static const _maxVersionExchange = 10240;

  /// The first line that came before the version and says something, and the
  /// length of all of them.
  String? _beforeVersion;
  int _beforeVersionLength = 0;

  /// Payload of the [SSH_Message_KexInit] sent by us. Kept to compute the
  /// exchange hash.
  late Uint8List _localKexInit;

  /// Payload of the [SSH_Message_KexInit] sent by the other side. Kept to
  /// compute the exchange hash.
  late Uint8List _remoteKexInit;

  SSHKexType? _kexType;

  SSHHostkeyType? _hostkeyType;

  SSHCipherType? _clientCipherType;

  SSHCipherType? _serverCipherType;

  /// Cipher active for outgoing packets; updated only when [_applyLocalKeys]
  /// activates newly negotiated keys so a re-key never corrupts in-flight
  /// traffic before NEWKEYS.
  SSHCipherType? _localCipherType;

  /// Cipher active for incoming packets; updated only in [_applyRemoteKeys].
  SSHCipherType? _remoteCipherType;

  SSHMacType? _clientMacType;

  SSHMacType? _serverMacType;

  /// MAC active for outgoing packets; updated only in [_applyLocalKeys].
  SSHMacType? _localMacType;

  /// MAC active for incoming packets; updated only in [_applyRemoteKeys].
  SSHMacType? _remoteMacType;

  SSHKex? _kex;

  /// [_exchangeHash] of the first key exchange is used as session identifier.
  /// Used to derive the cipher IV, cipher key and MAC key.
  Uint8List? _sessionId;

  /// A hash value of various parameters (defined in rfc4253). Kept to derive the
  /// cipher IV, cipher key and MAC key.
  Uint8List? _exchangeHash;

  /// What the first key exchange proved: the host key and its signature over
  /// [_sessionId]. Null until it is over.
  SSHSessionBinding? _binding;

  /// What an ssh-agent is told to bind a connection to this session with
  /// (`session-bind@openssh.com`), so a key added for some hosts only is
  /// refused for others. Null until the first key exchange is over.
  SSHSessionBinding? get sessionBinding => _binding;

  /// Whether the hostkey of the server has been verified. This is always false
  /// when the transport is acting as a server.
  var _hostkeyVerified = false;

  /// The key [_hostkeyVerified] was decided on — a certificate's certified
  /// key — so a re-key cannot bring a different one in without being asked.
  Uint8List? _verifiedHostPublicKey;

  /// RFC 8308 `SSH_MSG_EXT_INFO` message number.
  static const _msgExtInfo = 7;

  /// Whether the transport ready callback has been dispatched.
  var _readyDispatched = false;

  /// Whether the initial `SSH_MSG_NEWKEYS` from the peer has been processed.
  var _initialNewKeysDone = false;

  /// True immediately after the initial `SSH_MSG_NEWKEYS` until the first
  /// non-ignore/non-debug message arrives, which is the only window where
  /// RFC 8308 §2.4 permits the server's `SSH_MSG_EXT_INFO` (`server-sig-algs`).
  var _extInfoExpected = false;

  /// Signature algorithms advertised by the server in RFC 8308
  /// `SSH_MSG_EXT_INFO` (`server-sig-algs`), or `null` when the server did not
  /// send one.
  Set<String>? _serverSigAlgs;

  /// Signature algorithms the server advertised via RFC 8308 `server-sig-algs`,
  /// or `null` if the server did not send `EXT_INFO` with `server-sig-algs`.
  Set<String>? get serverSigAlgs => _serverSigAlgs;

  /// Shared secret derived from the key exchange process. Kept to derive the
  /// cipher IV, cipher key and MAC key.
  BigInt? _sharedSecret;

  /// Raw string-encoded shared secret for hybrid PQ/T key exchanges (RFC 10042).
  /// Mutually exclusive with [_sharedSecret].
  Uint8List? _sharedSecretBytes;

  /// A [BlockCipher] to encrypt data sent to the other side.
  BlockCipher? _encryptCipher;

  /// A [BlockCipher] to decrypt data sent from the other side.
  BlockCipher? _decryptCipher;

  // AEAD (GCM / ChaCha20-Poly1305) keys and nonces (per direction)
  Uint8List? _localAeadKey; // key for data we send
  Uint8List? _remoteAeadKey; // key for data we receive

  /// The backend's AES-GCM for each direction, made where the key is derived
  /// and dropped with it; null for pointycastle, or another cipher.
  SSHAeadCipher? _localAead;
  SSHAeadCipher? _remoteAead;
  Uint8List?
      _remoteAeadFixedNonce; // 12-byte fixed part of nonce for data we receive

  // OpenSSH chacha20-poly1305 uses two 32-byte keys per direction
  Uint8List?
      _localChaChaEncKey; // payload encryption / poly1305 one-time key generator
  Uint8List? _localChaChaLenKey; // length field encryption key
  Uint8List? _remoteChaChaEncKey; // payload decryption / poly1305 key generator
  Uint8List? _remoteChaChaLenKey; // length field decryption key

  Uint8List? _localCipherKey;

  Uint8List? _remoteCipherKey;

  Uint8List? _localIV;

  Uint8List? _remoteIV;

  /// A [Mac] used to authenticate data sent to the other side.
  Mac? _localMac;

  /// A [Mac] used to authenticate data sent from the other side.
  Mac? _remoteMac;

  final _localPacketSN = SSHPacketSN.fromZero();

  final _remotePacketSN = SSHPacketSN.fromZero();

  int _localAeadPacketCount = 0;

  int _remoteAeadPacketCount = 0;

  final _paddingRandom = Random.secure();

  /// Whether a key exchange is currently in progress (initial or re-key).
  bool _kexInProgress = false;

  /// Whether we have already sent our SSH_MSG_KEXINIT for the ongoing key
  /// exchange round. This is reset when the exchange finishes.
  bool _sentKexInit = false;

  /// Whether the peer has sent its SSH_MSG_KEXINIT for the ongoing key
  /// exchange round. Until then, in-flight non-KEX messages during a rekey
  /// remain valid per RFC 4253 §7.1.
  bool _receivedKexInit = false;

  /// Whether the initial key exchange is still running.
  var _isFirstKex = true;

  /// Whether strict key exchange (Terrapin / CVE-2023-48795 mitigation) was
  /// negotiated with the peer.
  bool get strictKex => _strictKex;
  var _strictKex = false;

  /// The single key exchange message type the peer may send next.
  int _nextKexMessage = SSH_Message_KexInit.messageId;

  /// Deferred reset of [_remotePacketSN] after processing `SSH_MSG_NEWKEYS`
  /// under strict key exchange.
  var _resetRemotePacketSN = false;

  /// Packets queued during key exchange that will be sent after NEW_KEYS
  final List<Uint8List> _rekeyPendingPackets = [];

  Timer? _reKeyTimer;
  final Duration _reKeyInterval;
  var _bytesSent = 0;
  var _bytesReceived = 0;
  static const _dataLimitForRekey = 1024 * 1024 * 1024;

  void sendPacket(Uint8List data) {
    if (_isShuttingDown) {
      throw SSHStateError('Transport is closed');
    }

    if (_kexInProgress && !_shouldBypassRekeyBuffer(data)) {
      _rekeyPendingPackets.add(Uint8List.fromList(data));
      return;
    }

    _sendPacketRaw(data, allowSideEffects: true);
  }

  /// Sends a terminal `SSH_MSG_DISCONNECT` packet, stops reading/processing
  /// inbound data and rekey timers, flushes the socket, and closes the
  /// transport (RFC 4253 §11.1).
  Future<void> disconnect(Uint8List disconnectPacket) {
    final existing = _disconnectFuture;
    if (existing != null) return existing;
    if (isClosed) return Future.value();
    return _disconnectFuture = _disconnect(disconnectPacket);
  }

  Future<void> _disconnect(Uint8List disconnectPacket) async {
    _disconnecting = true;
    _clearEphemeralKexSecrets();
    _socketSubscription?.cancel();
    _socketSubscription = null;
    _reKeyTimer?.cancel();
    _reKeyTimer = null;
    _rekeyPendingPackets.clear();
    _buffer.clear();
    try {
      _sendPacketRaw(disconnectPacket, allowSideEffects: false);
      await flush();
    } catch (_) {
      // The socket may already be tearing down; close() below is enough.
    } finally {
      try {
        close();
      } catch (_) {}
    }
  }

  void _sendPacketRaw(Uint8List data, {required bool allowSideEffects}) {
    final macType = _localMacType;
    final localCipherType = _localCipherType;

    final usingAead = localCipherType?.isAead ?? false;
    final isChaCha = localCipherType?.name == 'chacha20-poly1305@openssh.com';
    final aeadReady = isChaCha
        ? (_localChaChaEncKey != null && _localChaChaLenKey != null)
        : (localCipherType != null &&
            _localCipherKey != null &&
            _localIV != null);

    if (usingAead && aeadReady) {
      if (isChaCha) {
        final encKey = _localChaChaEncKey!;
        final lenKey = _localChaChaLenKey!;
        // The 4-byte length field is encrypted separately under K_1, so it
        // does not take part in the body's block alignment — unlike the
        // non-AEAD path, where `SSHPacket.pack` folds those 4 bytes in via
        // `headerLength`. Getting this wrong makes sshd report
        // "padding error: need N block 8 mod 4".
        final packet = _packChaChaPacket(data);
        final out =
            _encryptChaChaOpenSSH(packet, encKey, lenKey, _localPacketSN.value);
        _bytesSent += packet.length + localCipherType!.aeadTagSize;
        _write(out);
      } else {
        _sendAeadPacket(data, localCipherType!);
      }
      _localPacketSN.increase();
      if (allowSideEffects && _bytesSent >= _dataLimitForRekey) {
        _reKeyTimer?.cancel();
        _sendKexInit();
        _bytesSent = 0;
      }
      return;
    }

    final isEtm = _encryptCipher != null && macType != null && macType.isEtm;

    if (isEtm) {
      final blockSize = _encryptCipher!.blockSize;

      final paddingLength = blockSize - ((data.length + 1) % blockSize);
      // Ensure padding is at least 4 bytes as per SSH spec
      final adjustedPaddingLength =
          paddingLength < 4 ? paddingLength + blockSize : paddingLength;

      final packetLength = 1 + data.length + adjustedPaddingLength;

      final packetLengthBytes = Uint8List(4);
      packetLengthBytes.buffer.asByteData().setUint32(0, packetLength);

      final payloadToEncrypt = Uint8List(packetLength);
      payloadToEncrypt[0] = adjustedPaddingLength;
      payloadToEncrypt.setRange(1, 1 + data.length, data);

      final paddingBytes = randomBytes(adjustedPaddingLength);
      payloadToEncrypt.setRange(1 + data.length, packetLength, paddingBytes);

      // Verify that the payload length is a multiple of the block size
      assert(payloadToEncrypt.length % blockSize == 0,
          'Payload length ${payloadToEncrypt.length} is not a multiple of block size $blockSize');

      // Encrypt the payload
      final encryptedPayload = _encryptCipher!.processAll(payloadToEncrypt);

      final mac = _localMac!;
      mac.updateAll(_localPacketSN.value.toUint32());
      mac.updateAll(packetLengthBytes);
      mac.updateAll(encryptedPayload);
      final macBytes = mac.finish();

      final buffer = BytesBuilder(copy: false);
      buffer.add(packetLengthBytes);
      buffer.add(encryptedPayload);
      buffer.add(macBytes);

      _bytesSent +=
          packetLengthBytes.length + encryptedPayload.length + macBytes.length;

      _write(buffer.takeBytes());
    } else if (_encryptCipher == null) {
      final packet = SSHPacket.pack(data, align: SSHPacket.minAlign);
      _bytesSent += packet.length;
      _write(packet);
    } else {
      final packetAlign = max(SSHPacket.minAlign, _encryptCipher!.blockSize);
      final packet = SSHPacket.pack(data, align: packetAlign);

      final mac = _localMac!;
      final encryptedPacket = _encryptCipher!.processAll(packet);

      final buffer = BytesBuilder(copy: false);
      buffer.add(encryptedPacket);

      mac.updateAll(_localPacketSN.value.toUint32());
      mac.updateAll(packet);
      final macBytes = mac.finish();
      buffer.add(macBytes);

      _bytesSent += encryptedPacket.length + macBytes.length;

      _write(buffer.takeBytes());
    }

    _localPacketSN.increase();

    if (allowSideEffects && _bytesSent >= _dataLimitForRekey) {
      _reKeyTimer?.cancel();
      _sendKexInit();
      _bytesSent = 0;
    }

    if (allowSideEffects &&
        !_kexInProgress &&
        _encryptCipher != null &&
        (_localCipherType?.name.endsWith('-cbc') ?? false) &&
        data.isNotEmpty &&
        data[0] != SSH_Message_Disconnect.messageId &&
        data[0] != SSH_Message_Ignore.messageId &&
        data[0] != SSH_Message_NewKeys.messageId &&
        _paddingRandom.nextInt(10) == 0) {
      _sendIgnoreMessageIfNeeded();
    }
  }

  void _sendAeadPacket(Uint8List data, SSHCipherType cipherType) {
    final paddingLength =
        _alignedPaddingLength(data.length, cipherType.blockSize);
    final packetLength = 1 + data.length + paddingLength;

    final aad = Uint8List(4)..buffer.asByteData().setUint32(0, packetLength);

    final plaintext = Uint8List(packetLength)
      ..[0] = paddingLength
      ..setRange(1, 1 + data.length, data);

    for (var i = 0; i < paddingLength; i++) {
      plaintext[1 + data.length + i] = _paddingRandom.nextInt(256);
    }

    final encrypted = _processAead(
      native: _localAead,
      key: _localCipherKey!,
      iv: _localIV!,
      sequence: _localAeadPacketCount++,
      aad: aad,
      input: plaintext,
      forEncryption: true,
    );

    final buffer = BytesBuilder(copy: false)
      ..add(aad)
      ..add(encrypted);

    final bytes = buffer.takeBytes();
    _bytesSent += bytes.length;
    _write(bytes);
  }

  int _alignedPaddingLength(int payloadLength, int align) {
    final paddingLength = align - ((payloadLength + 1) % align);
    return paddingLength < 4 ? paddingLength + align : paddingLength;
  }

  Uint8List _processAead({
    required SSHAeadCipher? native,
    required Uint8List key,
    required Uint8List iv,
    required int sequence,
    required Uint8List aad,
    required Uint8List input,
    required bool forEncryption,
  }) {
    final nonce = _nonceForSequence(iv, sequence);
    if (native != null) {
      if (forEncryption) return native.seal(nonce, aad, input);
      return native.open(nonce, aad, input) ??
          (throw InvalidCipherTextException('mac check in GCM failed'));
    }
    final cipher = GCMBlockCipher(AESEngine());
    cipher.init(
      forEncryption,
      AEADParameters(KeyParameter(key), 128, nonce, aad),
    );
    return cipher.process(input);
  }

  Uint8List _nonceForSequence(Uint8List iv, int sequence) {
    if (iv.length != 12) {
      throw ArgumentError.value(iv, 'iv', 'AEAD IV must be 12 bytes long');
    }

    final nonce = Uint8List.fromList(iv);
    final view = ByteData.sublistView(nonce);
    // Two 32-bit words with carry rather than getUint64/setUint64 so AES-GCM
    // works on JavaScript runtimes and handles top-bit-set IV counters cleanly.
    view.addToUint64Split(4, sequence);
    return nonce;
  }

  void _clearEphemeralKexSecrets() {
    final kex = _kex;
    if (kex is SSHKexHybrid) {
      kex.clear();
    } else if (kex is SSHKexNist) {
      kex.clear();
    } else if (kex is SSHKexX25519) {
      kex.clear();
    }
    _kex = null;
    final secretBytes = _sharedSecretBytes;
    if (secretBytes != null) {
      secretBytes.fillRange(0, secretBytes.length, 0);
      _sharedSecretBytes = null;
    }
    _sharedSecret = null;
  }

  void close() {
    printDebug?.call('SSHTransport.close');
    if (isClosed) return;
    _clearEphemeralKexSecrets();
    _held.clear();
    _socketSubscription?.cancel();
    _socketSubscription = null;
    _reKeyTimer?.cancel();
    _reKeyTimer = null;
    _localAead = _remoteAead = null;
    _doneCompleter.complete();
    socket.destroy();
  }

  void closeWithError(SSHError error, [StackTrace? stackTrace]) {
    printDebug?.call('SSHTransport.closeWithError $error');
    if (_isShuttingDown) return;
    _clearEphemeralKexSecrets();
    _held.clear();
    _socketSubscription?.cancel();
    _socketSubscription = null;
    _reKeyTimer?.cancel();
    _reKeyTimer = null;
    _localAead = _remoteAead = null;
    _doneCompleter.completeError(error, stackTrace ?? StackTrace.current);
    socket.destroy();
  }

  /// Whether the socket is being flushed. A `dart:io` one takes nothing then
  /// ("StreamSink is bound to a stream"), and a packet that is lost once it is
  /// encrypted puts both sides' ciphers out of step.
  var _isFlushing = false;

  /// The flush under way, while [_isFlushing].
  var _flushing = Future<void>.value();

  /// The one that follows it, for what is [_held].
  Future<void>? _flushNext;

  /// What was sent while [_isFlushing], in order.
  final _held = <List<int>>[];

  void _write(List<int> bytes) {
    if (_isFlushing) {
      _held.add(bytes);
    } else {
      socket.sink.add(bytes);
    }
  }

  /// Force flush any buffered outgoing data to the socket.
  Future<void> flush() {
    if (isClosed) return Future.value();
    if (!_isFlushing) return _flushing = _flushSocket();
    if (_held.isEmpty) return _flushing;
    return _flushNext ??= _flushing.then((_) {}, onError: (_) {}).then((_) {
      _flushNext = null;
      return flush();
    });
  }

  Future<void> _flushSocket() async {
    _isFlushing = true;
    var failed = false;
    try {
      await socket.flush();
    } catch (_) {
      failed = true;
      rethrow;
    } finally {
      _isFlushing = false;
      final held = [..._held];
      _held.clear();
      if (!isClosed) {
        for (final bytes in held) {
          try {
            socket.sink.add(bytes);
          } catch (error, stackTrace) {
            if (_disconnecting) {
              close();
            } else {
              closeWithError(SSHSocketError(error), stackTrace);
            }
            if (!failed) {
              Error.throwWithStackTrace(error, stackTrace);
            }
            break;
          }
        }
      }
    }
  }

  /// Subscribes to the underlying socket stream to handle incoming data and status events.
  void _initSocket() {
    _socketSubscription = socket.stream.listen(
      _onSocketData,
      onError: _onSocketError,
      onDone: _onSocketDone,
    );

    socket.done.catchError(_onSocketError);
  }

  void _onSocketData(Uint8List data) {
    if (_isShuttingDown) return;
    _buffer.add(data);
    _hasNewData = true;
    _scheduleProcessData();
  }

  void _onSocketError(Object error, StackTrace stackTrace) {
    printDebug?.call('SSHTransport._onSocketError($error)');
    if (_isShuttingDown) return;
    closeWithError(SSHSocketError(error), stackTrace);
  }

  void _onSocketDone() {
    printDebug?.call('SSHTransport._onSocketDone');
    if (_isShuttingDown) return;
    if (_isProcessingData && !_awaitingHostKeyCheck) {
      _socketDone = true;
      return;
    }
    _finishSocketDone();
  }

  void _finishSocketDone() {
    if (_isShuttingDown) return;
    // A server that turns a connection away says why in such a line
    // ("Exceeded MaxStartups"), and closes — sometimes without a trailing LF.
    if (_remoteVersion == null) {
      var line = _beforeVersion;
      if (line == null && _buffer.isNotEmpty) {
        final trailing = _sanitizeVersionText(latin1.decode(_buffer.data));
        if (trailing.isNotEmpty) line = trailing;
      }
      if (line != null) {
        closeWithError(SSHHandshakeError('Invalid version: $line'));
        return;
      }
    }
    close();
  }

  void _scheduleProcessData() {
    if (_isProcessingData || _isShuttingDown) {
      return;
    }

    _isProcessingData = true;
    final lengthBefore = _buffer.length;
    _hasNewData = false;

    _processDataAsync().catchError((error, stackTrace) {
      if (_isShuttingDown) return;
      if (error is SSHError) {
        closeWithError(error, stackTrace);
      } else {
        closeWithError(SSHInternalError(error), stackTrace);
      }
    }).whenComplete(() {
      _isProcessingData = false;
      if (_buffer.isNotEmpty && !_isShuttingDown) {
        if (_hasNewData || _buffer.length < lengthBefore) {
          _scheduleProcessData();
          return;
        }
      }
      if (_socketDone && !_isShuttingDown) {
        _finishSocketDone();
      }
    });
  }

  Future<void> _processDataAsync() async {
    if (_remoteVersion == null) {
      _processVersionExchange();
    }
    if (_remoteVersion != null) {
      await _processPackets();
    }
  }

  /// The peer's version line, out of [_buffer], once it is there whole.
  String? _takeVersion() {
    while (true) {
      final data = _buffer.data;
      // LF alone ends a line as well (observed on Synology DS120j 2021).
      final end = data.indexOf(0x0a);
      final length = end == -1 ? data.length : end + 1;
      if (_beforeVersionLength + length > _maxVersionExchange) {
        throw SSHHandshakeError('Version exchange too long');
      }
      if (end == -1) return null;
      final cr = end > 0 && data[end - 1] == 0x0d;
      final line = latin1.decode(
        Uint8List.sublistView(data, 0, cr ? end - 1 : end),
      );
      _buffer.skip(length);

      // RFC 4253 section 4.2: a server may send other lines before its
      // version. A client may not.
      if (isServer || line.startsWith('SSH-')) return line;
      printTrace?.call('<- $socket: $line');
      _beforeVersionLength += length;
      if (_beforeVersion == null) {
        final sanitized = _sanitizeVersionText(line);
        if (sanitized.isNotEmpty) _beforeVersion = sanitized;
      }
    }
  }

  static bool _isUnsafeControlRune(int rune) {
    if (rune < 0x20 || rune == 0x7f || (rune >= 0x80 && rune <= 0x9f)) {
      return true;
    }
    // Unicode line/paragraph separators and BiDi override/isolate controls.
    return rune == 0x061c ||
        rune == 0x200e ||
        rune == 0x200f ||
        rune == 0x2028 ||
        rune == 0x2029 ||
        (rune >= 0x202a && rune <= 0x202e) ||
        (rune >= 0x2066 && rune <= 0x2069);
  }

  static String _sanitizeVersionText(String raw, {int maxLength = 256}) {
    final out = StringBuffer();
    var pendingSpace = false;
    for (final rune in raw.runes) {
      if (rune == 0x09 || rune == 0x0a || rune == 0x0d || rune == 0x20) {
        if (out.isNotEmpty) pendingSpace = true;
        continue;
      }
      if (_isUnsafeControlRune(rune)) {
        continue;
      }
      final units = (pendingSpace ? 1 : 0) + (rune > 0xffff ? 2 : 1);
      if (out.length + units > maxLength) {
        return '${out.toString()}...';
      }
      if (pendingSpace) {
        out.write(' ');
        pendingSpace = false;
      }
      out.writeCharCode(rune);
    }
    return out.toString();
  }

  void _processVersionExchange() {
    printDebug?.call('SSHTransport._processVersionExchange');

    final versionString = _takeVersion();
    if (versionString == null) return;

    if (!(versionString.startsWith('SSH-2.0-') ||
        versionString.startsWith('SSH-1.99-'))) {
      _write(latin1.encode('Protocol mismatch\r\n'));
      throw SSHHandshakeError(
        'Invalid version: ${_sanitizeVersionText(versionString)}',
      );
    }

    printTrace?.call('<- $socket: $versionString');
    printDebug?.call('SSHTransport._remoteVersion = "$versionString"');
    _remoteVersion = versionString;

    // Wait until the peer's version banner is received before sending KEXINIT
    // (matching OpenSSH handshake ordering and avoiding early-talker /
    // banner-pipelining disconnects on strict gateways and proxies).
    _sendKexInit();

    // There maybe more data in the buffer, so it will be consumed by the
    // asynchronous packet processing queue.
  }

  /// Describes where the transport was when the peer closed it before the
  /// initial handshake completed.
  @internal
  String handshakeClosedReason() {
    if (_initialNewKeysDone) {
      return 'Connection closed';
    }
    final remote = _remoteVersion;
    if (remote == null) {
      return 'Connection closed before version exchange';
    }
    final safeRemote = _sanitizeVersionText(remote);
    final kex = _kexType;
    if (kex == null) {
      return 'Connection closed before key exchange (remote: $safeRemote)';
    }
    return 'Connection closed during key exchange (remote: $safeRemote, kex: ${kex.name})';
  }

  /// Process one or more SSH packets queued in [_buffer].
  Future<void> _processPackets() async {
    printDebug?.call('SSHTransport._processPackets');

    while (_buffer.isNotEmpty && !_isShuttingDown) {
      final payload = _consumePacket();
      if (payload == null) {
        break;
      }

      /// For safety & performance reasons, we limit the maximum packet size.
      ///
      /// This payload is the decoded SSH message payload, not a channel data
      /// payload. A valid SSH_MSG_CHANNEL_DATA carrying a 32768-byte channel
      /// chunk has 1 + 4 + 4 + 32768 = 32777 bytes here.
      if (payload.length > SSHPacket.maxLength) {
        throw SSHPacketError('Packet too long: ${payload.length}');
      }

      await _handleMessage(payload);

      if (_resetRemotePacketSN) {
        _resetRemotePacketSN = false;
        _remotePacketSN.reset();
      } else {
        _remotePacketSN.increase();
      }
    }
  }

  /// Reads a single SSH packet from the buffer. Returns payload of the packet
  /// WITHOUT `packet length`, `padding length`, `padding` and `MAC`. Returns
  /// `null` if there is not enough data in the buffer to read the packet.
  Uint8List? _consumePacket() {
    final ct = _remoteCipherType;
    final usingAead = ct?.isAead ?? false;
    if (usingAead) {
      final isChaCha = ct?.name == 'chacha20-poly1305@openssh.com';
      final aeadReady = isChaCha
          ? (_remoteChaChaEncKey != null && _remoteChaChaLenKey != null)
          : (_remoteAeadKey != null && _remoteAeadFixedNonce != null);
      if (aeadReady) {
        return _consumeAeadPacket(ct!);
      }
    }
    return (_decryptCipher == null && _remoteCipherKey == null)
        ? _consumeClearTextPacket()
        : _consumeEncryptedPacket();
  }

  Uint8List? _consumeClearTextPacket() {
    printDebug?.call('SSHTransport._consumeClearTextPacket');

    if (_buffer.length < 4) {
      return null;
    }

    final packetLength = SSHPacket.readPacketLength(_buffer.data);
    _verifyPacketLength(packetLength);
    if ((4 + packetLength) % SSHPacket.minAlign != 0) {
      throw SSHPacketError(
        'Clear-text packet length ${4 + packetLength} is not a multiple of '
        '${SSHPacket.minAlign}',
      );
    }

    if (_buffer.length < packetLength + 4) {
      return null;
    }

    final packet = _buffer.consumeView(packetLength + 4);
    final paddingLength = SSHPacket.readPaddingLength(packet);
    final payloadLength = packetLength - paddingLength - 1;
    _verifyPacketPadding(payloadLength, paddingLength);

    return packet.sublist(5, packet.length - paddingLength);
  }

  Uint8List? _consumeEncryptedPacket() {
    printDebug?.call('SSHTransport._consumeEncryptedPacket');

    final remoteCipherType = _remoteCipherType;
    if (remoteCipherType != null &&
        remoteCipherType.isAead &&
        _remoteCipherKey != null &&
        _remoteIV != null) {
      return _consumeAeadPacket(remoteCipherType);
    }

    final blockSize = _decryptCipher!.blockSize;
    final macType = _remoteMacType!;
    final isEtm = macType.isEtm;
    final macLength = _remoteMac!.macSize;

    if (isEtm) {
      // For ETM (Encrypt-Then-MAC) algorithms, the packet length is in plaintext
      // followed by the encrypted payload and then the MAC.
      if (_buffer.length < 4) {
        return null;
      }

      // Read the packet length from the plaintext data
      final packetLength = SSHPacket.readPacketLength(_buffer.data);
      _verifyPacketLength(packetLength);

      // Make sure we have enough data for the entire packet and MAC
      if (_buffer.length < 4 + packetLength + macLength) {
        return null;
      }

      // Verify the MAC on the packet length and encrypted payload
      final packetForMac = _buffer.view(0, 4 + packetLength);
      final encryptedPayload = _buffer.view(4, packetLength);
      final mac = _buffer.view(4 + packetLength, macLength);
      _verifyPacketMac(packetForMac, mac, isEncrypted: true);

      // Ensure the encrypted payload length is a multiple of the block size
      if (encryptedPayload.length % blockSize != 0) {
        _buffer.skip(4 + packetLength + macLength);
        throw SSHPacketError(
          'Encrypted payload length ${encryptedPayload.length} is not a multiple of block size $blockSize',
        );
      }

      // Decrypt the payload before releasing the buffer slice
      final decryptedPayload = _decryptCipher!.processAll(encryptedPayload);
      _buffer.skip(4 + packetLength + macLength);

      // Process the decrypted payload
      final paddingLength = decryptedPayload[0];

      // Verify that the padding length is valid
      if (paddingLength < 4) {
        throw SSHPacketError(
          'Padding length too small: $paddingLength (minimum is 4)',
        );
      }

      if (paddingLength >= packetLength) {
        throw SSHPacketError(
          'Padding length too large: $paddingLength (packet length is $packetLength)',
        );
      }

      final payloadLength = packetLength - paddingLength - 1;
      if (payloadLength < 0) {
        throw SSHPacketError(
          'Invalid payload length: $payloadLength (packet length: $packetLength, padding length: $paddingLength)',
        );
      }

      // Skip the padding length byte and extract the payload
      return Uint8List.sublistView(decryptedPayload, 1, 1 + payloadLength);
    } else {
      // For standard MAC algorithms, decrypt the packet, verify the MAC before
      // inspecting padding (avoiding a padding oracle), then validate padding.

      if (_decryptBuffer.isEmpty) {
        if (_buffer.length < blockSize) {
          return null;
        }
        final firstBlock = _buffer.consumeView(blockSize);
        _decryptBuffer.add(_decryptCipher!.process(firstBlock));
      }

      final packetLength = SSHPacket.readPacketLength(_decryptBuffer.data);
      _verifyPacketLength(packetLength);

      // SSH requires the encrypted portion to be a whole number of blocks.
      if ((4 + packetLength) % blockSize != 0) {
        throw SSHPacketError(
          'Encrypted packet length ${4 + packetLength} is not a multiple of '
          'block size $blockSize',
        );
      }

      if (_buffer.length + _decryptBuffer.length <
          4 + packetLength + macLength) {
        return null;
      }

      final remaining = 4 + packetLength - _decryptBuffer.length;
      if (remaining > 0) {
        _decryptBuffer.add(
          _decryptCipher!.processAll(_buffer.consumeView(remaining)),
        );
      }

      final packet = _decryptBuffer.consumeView(packetLength + 4);
      final mac = _buffer.consumeView(macLength);
      _verifyPacketMac(packet, mac, isEncrypted: false);

      final paddingLength = SSHPacket.readPaddingLength(packet);
      final payloadLength = packetLength - paddingLength - 1;
      _verifyPacketPadding(payloadLength, paddingLength);

      return packet.sublist(5, packet.length - paddingLength);
    }
  }

  /// AEAD (GCM/ChaCha20-Poly1305) packet consumption.
  ///
  /// Layout:
  ///  - 4-byte packet length (plaintext, used as AAD)
  ///  - encrypted (padding_length + payload + padding)
  ///  - authentication tag (cipherType.aeadTagSize)
  Uint8List? _consumeAeadPacket(SSHCipherType cipherType) {
    printDebug?.call('SSHTransport._consumeAeadPacket');

    if (_buffer.length < 4) {
      return null;
    }

    if (cipherType.name == 'chacha20-poly1305@openssh.com') {
      return _consumeChaChaOpenSSHPacket();
    }

    final packetLength = SSHPacket.readPacketLength(_buffer.data);
    _verifyPacketLength(packetLength);
    if (packetLength % cipherType.blockSize != 0) {
      throw SSHPacketError(
        'Encrypted AEAD packet length $packetLength is not a multiple of '
        'block size ${cipherType.blockSize}',
      );
    }

    final tagLength = cipherType.aeadTagSize;
    if (_buffer.length < 4 + packetLength + tagLength) {
      return null;
    }

    final aad = _buffer.consumeView(4);
    final encryptedInput = _buffer.consumeView(packetLength + tagLength);

    late Uint8List plaintext;
    try {
      plaintext = _processAead(
        native: _remoteAead,
        key: _remoteAeadKey!,
        iv: _remoteAeadFixedNonce!,
        sequence: _remoteAeadPacketCount++,
        aad: aad,
        input: encryptedInput,
        forEncryption: false,
      );
    } on InvalidCipherTextException {
      throw SSHPacketError('AEAD authentication failed');
    }

    if (plaintext.length != packetLength) {
      throw SSHPacketError(
        'AEAD decrypted length mismatch: ${plaintext.length} != $packetLength',
      );
    }

    final paddingLength = plaintext[0];
    final payloadLength = packetLength - paddingLength - 1;
    _verifyPacketPadding(
      payloadLength,
      paddingLength,
      expectedPacketAlign: cipherType.blockSize,
      includePacketLength: false,
    );
    return Uint8List.sublistView(plaintext, 1, 1 + payloadLength);
  }

  void _verifyPacketLength(int packetLength) {
    // RFC 4253 §6: at least 1 byte padding_length + 4 bytes minimum padding.
    if (packetLength < 5 || packetLength > SSHPacket.maxLength) {
      throw SSHPacketError('Packet too long or invalid length: $packetLength');
    }
  }

  /// Verifies that the padding of the packet is correct. Throws [SSHPacketError]
  /// if the padding is incorrect.
  void _verifyPacketPadding(
    int payloadLength,
    int paddingLength, {
    int? expectedPacketAlign,
    bool includePacketLength = true,
  }) {
    if (payloadLength < 0) {
      throw SSHPacketError(
        'Invalid payload length: $payloadLength (padding length: $paddingLength)',
      );
    }

    expectedPacketAlign ??= _decryptCipher == null
        ? SSHPacket.minAlign
        : max(SSHPacket.minAlign, _decryptCipher!.blockSize);

    final alignedLength =
        (includePacketLength ? 4 : 0) + 1 + payloadLength + paddingLength;
    if (alignedLength % expectedPacketAlign != 0) {
      throw SSHPacketError(
        'Packet length $alignedLength is not a multiple of '
        '$expectedPacketAlign',
      );
    }

    final minPaddingLength = includePacketLength
        ? SSHPacket.paddingLength(payloadLength, align: expectedPacketAlign)
        : _alignedPaddingLength(payloadLength, expectedPacketAlign);

    if (paddingLength < minPaddingLength) {
      throw SSHPacketError(
        'Invalid padding length: $paddingLength, expected: $minPaddingLength',
      );
    }
  }

  /// Verifies that the MAC of the packet is correct. Throws [SSHPacketError]
  /// if the MAC is incorrect.
  ///
  /// For ETM (Encrypt-Then-MAC) algorithms, the MAC is calculated on the packet length and encrypted payload.
  /// For standard MAC algorithms, the MAC is calculated on the unencrypted packet.
  void _verifyPacketMac(Uint8List payload, Uint8List actualMac,
      {bool isEncrypted = false}) {
    final macSize = _remoteMac!.macSize;
    if (actualMac.length != macSize) {
      throw SSHPacketError(
          'Invalid MAC size: ${actualMac.length}, expected: $macSize');
    }

    final macType = _remoteMacType!;
    final isEtm = macType.isEtm;

    _remoteMac!.updateAll(_remotePacketSN.value.toUint32());

    assert(isEtm == isEncrypted,
        'MAC algorithm mismatch: isEtm=$isEtm, isEncrypted=$isEncrypted');
    _remoteMac!.updateAll(payload);

    final expectedMac = _remoteMac!.finish();

    // Use constant time comparison to prevent timing attacks
    if (!constantTimeEquals(expectedMac, actualMac)) {
      throw SSHPacketError('MAC mismatch');
    }
  }

  /// Compares two byte arrays in constant time.
  bool constantTimeEquals(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var result = 0;
    for (var i = 0; i < a.length; i++) {
      result |= a[i] ^ b[i];
    }
    return result == 0;
  }

  void _startHandshake() {
    _write(latin1.encode('$_localVersion\r\n'));
  }

  /// Builds `length(4) || padding_length(1) || payload || padding` for
  /// chacha20-poly1305, aligning only the part that the payload cipher covers.
  Uint8List _packChaChaPacket(Uint8List payload) {
    const align = SSHPacket.minAlign;
    final paddingLength = _alignedPaddingLength(payload.length, align);
    final packetLength = 1 + payload.length + paddingLength;

    final packet = Uint8List(4 + packetLength);
    ByteData.sublistView(packet, 0, 4).setUint32(0, packetLength);
    packet[4] = paddingLength;
    packet.setRange(5, 5 + payload.length, payload);
    for (var i = 0; i < paddingLength; i++) {
      packet[5 + payload.length + i] = _paddingRandom.nextInt(256);
    }
    return packet;
  }

  /// Encrypt packet using OpenSSH chacha20-poly1305 construction.
  /// Input [packet] is 4-byte length (plaintext) + body (padding_len|payload|padding).
  /// Output: enc_len(4) || enc_body || tag(16)
  Uint8List _encryptChaChaOpenSSH(
      Uint8List packet, Uint8List encKey, Uint8List lenKey, int seq) {
    final nonce = _composeChaChaNonce(seq);

    final sealed = Uint8List(packet.length + 16)
      ..setRange(0, packet.length, packet);
    // 1) Encrypt 4-byte length with K_1 (counter=0) and body with K_2 (counter=1).
    chacha20Xor(lenKey, nonce, 0, Uint8List.sublistView(sealed, 0, 4));
    chacha20Xor(
      encKey,
      nonce,
      1,
      Uint8List.sublistView(sealed, 4, packet.length),
    );

    // 2) Derive one-time Poly1305 key from the first 32 bytes of K_2 at counter=0.
    final polyBlock = Uint8List(64);
    chacha20Xor(encKey, nonce, 0, polyBlock);
    final polyKey = Uint8List.sublistView(polyBlock, 0, 32);

    // 3) Poly1305 over raw enc_len || enc_body per OpenSSH protocol.
    final tag =
        poly1305(polyKey, Uint8List.sublistView(sealed, 0, packet.length));
    polyBlock.fillRange(0, 64, 0);
    sealed.setRange(packet.length, sealed.length, tag);
    return sealed;
  }

  /// Consume one OpenSSH chacha20-poly1305 packet from buffer.
  Uint8List? _consumeChaChaOpenSSHPacket() {
    if (_buffer.length < 4) return null;

    final encKey = _remoteChaChaEncKey;
    final lenKey = _remoteChaChaLenKey;
    if (encKey == null || lenKey == null) {
      throw StateError('ChaCha20-Poly1305 keys not initialized');
    }
    final nonce = _composeChaChaNonce(_remotePacketSN.value);

    // Peek and decrypt 4-byte length with K_1 (counter=0).
    final decLen = Uint8List.fromList(_buffer.view(0, 4));
    chacha20Xor(lenKey, nonce, 0, decLen);

    final len = SSHPacket.readPacketLength(decLen);
    _verifyPacketLength(len);
    if (len % SSHPacket.minAlign != 0) {
      throw SSHPacketError(
        'Encrypted ChaCha20-Poly1305 packet length $len is not a multiple of '
        '${SSHPacket.minAlign}',
      );
    }

    final cipherType = _remoteCipherType!;
    final tagSize = cipherType.aeadTagSize;
    final totalNeeded = 4 + len + tagSize;
    if (_buffer.length < totalNeeded) {
      return null;
    }

    final ciphertext = _buffer.consumeView(4 + len);
    final tag = _buffer.consumeView(tagSize);

    // Derive one-time Poly1305 key from K_2 at counter=0 and verify tag before decrypting.
    final polyBlock = Uint8List(64);
    chacha20Xor(encKey, nonce, 0, polyBlock);
    final polyKey = Uint8List.sublistView(polyBlock, 0, 32);

    final expectedTag = poly1305(polyKey, ciphertext);
    polyBlock.fillRange(0, 64, 0);
    if (!constantTimeEquals(expectedTag, tag)) {
      throw SSHPacketError('AEAD decrypt/authentication failed: tag mismatch');
    }

    // Decrypt body with K_2 starting at counter=1.
    final out = Uint8List.fromList(Uint8List.sublistView(ciphertext, 4));
    chacha20Xor(encKey, nonce, 1, out);

    final paddingLength = out[0];
    final payloadLength = len - paddingLength - 1;
    // Same alignment rule as the send path: the separately-encrypted length
    // field is excluded, and OpenSSH aligns this cipher on 8 bytes.
    _verifyPacketPadding(
      payloadLength,
      paddingLength,
      expectedPacketAlign: SSHPacket.minAlign,
      includePacketLength: false,
    );
    return Uint8List.sublistView(out, 1, 1 + payloadLength);
  }

  /// OpenSSH chacha nonce: the packet sequence number as a big-endian uint64,
  /// matching `POKE_U64(seqbuf, seqnr)` in `cipher-chachapoly.c`. The original
  /// ChaCha20 takes an 8-byte IV, unlike the RFC 7539 variant's 12.
  Uint8List _composeChaChaNonce(int seq) {
    final nonce = Uint8List(8);
    var remaining = seq;
    for (var i = 7; i >= 0; i--) {
      nonce[i] = remaining & 0xff;
      remaining >>>= 8;
    }
    return nonce;
  }

  void _applyLocalKeys() {
    final cipherType = isClient ? _clientCipherType : _serverCipherType;
    if (cipherType == null) throw StateError('No cipher type selected');

    if (cipherType.isAead) {
      if (cipherType.name == 'chacha20-poly1305@openssh.com') {
        // OpenSSH Chacha20-Poly1305 derives 64 bytes per direction.
        final rawKey = _deriveKey(
          isClient ? SSHDeriveKeyType.clientKey : SSHDeriveKeyType.serverKey,
          64,
        );
        final (lenKey: lenKey, encKey: encKey) = splitOpenSSHChaChaKeys(rawKey);
        _localChaChaLenKey = lenKey;
        _localChaChaEncKey = encKey;
        _localAeadKey = null;
        _localAead = null;
        _localCipherKey = null;
        _localIV = null;
      } else {
        // AEAD: derive key and fixed nonce (12 bytes) for sender direction
        final key = _deriveKey(
          isClient ? SSHDeriveKeyType.clientKey : SSHDeriveKeyType.serverKey,
          cipherType.keySize,
        );
        final iv = _deriveKey(
          isClient ? SSHDeriveKeyType.clientIV : SSHDeriveKeyType.serverIV,
          cipherType.ivSize,
        );
        _localAeadKey = key;
        _localAead = sshCryptoBackend?.createAead(cipherType.name, key);
        _localCipherKey = key;
        _localIV = iv;
        _localChaChaEncKey = null;
        _localChaChaLenKey = null;
      }
      _encryptCipher = null;
      _localMac = null; // AEAD provides integrity
      _localCipherType = cipherType;
      _localMacType = null;
      _localAeadPacketCount = 0;
    } else {
      _encryptCipher = cipherType.createCipher(
        _deriveKey(
          isClient ? SSHDeriveKeyType.clientKey : SSHDeriveKeyType.serverKey,
          cipherType.keySize,
        ),
        _deriveKey(
          isClient ? SSHDeriveKeyType.clientIV : SSHDeriveKeyType.serverIV,
          cipherType.ivSize,
        ),
        forEncryption: true,
      );

      final macType = isClient ? _clientMacType : _serverMacType;
      if (macType == null) throw StateError('No MAC type selected');

      final macKey = _deriveKey(
        isClient
            ? SSHDeriveKeyType.clientMacKey
            : SSHDeriveKeyType.serverMacKey,
        macType.keySize,
      );

      _localMac = macType.createMac(macKey);
      _localCipherType = cipherType;
      _localMacType = macType;

      _localAeadKey = null;
      _localAead = null;
      _localCipherKey = null;
      _localIV = null;
      _localChaChaEncKey = null;
      _localChaChaLenKey = null;
    }
  }

  void _applyRemoteKeys() {
    final cipherType = isClient ? _serverCipherType : _clientCipherType;
    if (cipherType == null) throw StateError('No cipher type selected');
    _decryptBuffer.clear();

    if (cipherType.isAead) {
      if (cipherType.name == 'chacha20-poly1305@openssh.com') {
        // Derive 64 bytes per direction and split according to OpenSSH spec.
        final rawKey = _deriveKey(
          isClient ? SSHDeriveKeyType.serverKey : SSHDeriveKeyType.clientKey,
          64,
        );
        final (lenKey: lenKey, encKey: encKey) = splitOpenSSHChaChaKeys(rawKey);
        _remoteChaChaLenKey = lenKey;
        _remoteChaChaEncKey = encKey;
        _remoteAeadKey = null;
        _remoteAead = null;
        _remoteAeadFixedNonce = null;
        _remoteCipherKey = null;
        _remoteIV = null;
      } else {
        final key = _deriveKey(
          isClient ? SSHDeriveKeyType.serverKey : SSHDeriveKeyType.clientKey,
          cipherType.keySize,
        );
        final iv = _deriveKey(
          isClient ? SSHDeriveKeyType.serverIV : SSHDeriveKeyType.clientIV,
          cipherType.ivSize,
        );
        _remoteAeadKey = key;
        _remoteAead = sshCryptoBackend?.createAead(cipherType.name, key);
        _remoteAeadFixedNonce = Uint8List.sublistView(iv, 0, 12);
        _remoteCipherKey = key;
        _remoteIV = iv;
        _remoteChaChaEncKey = null;
        _remoteChaChaLenKey = null;
      }
      _decryptCipher = null;
      _remoteMac = null; // AEAD provides integrity
      _remoteCipherType = cipherType;
      _remoteMacType = null;
      _remoteAeadPacketCount = 0;
    } else {
      _decryptCipher = cipherType.createCipher(
        _deriveKey(
          isClient ? SSHDeriveKeyType.serverKey : SSHDeriveKeyType.clientKey,
          cipherType.keySize,
        ),
        _deriveKey(
          isClient ? SSHDeriveKeyType.serverIV : SSHDeriveKeyType.clientIV,
          cipherType.ivSize,
        ),
        forEncryption: false,
      );

      final macType = isClient ? _serverMacType : _clientMacType;
      if (macType == null) throw StateError('No MAC type selected');

      final macKey = _deriveKey(
        isClient
            ? SSHDeriveKeyType.serverMacKey
            : SSHDeriveKeyType.clientMacKey,
        macType.keySize,
      );
      _remoteMac = macType.createMac(macKey);
      _remoteCipherType = cipherType;
      _remoteMacType = macType;

      _remoteAeadKey = null;
      _remoteAead = null;
      _remoteAeadFixedNonce = null;
      _remoteCipherKey = null;
      _remoteIV = null;
      _remoteChaChaEncKey = null;
      _remoteChaChaLenKey = null;
    }
  }

  Uint8List _deriveKey(SSHDeriveKeyType keyType, int keySize) {
    return SSHKexUtils.deriveKey(
      digest: _kexType!.createDigest(),
      sharedSecret: _sharedSecret,
      sharedSecretBytes: _sharedSecretBytes,
      exchangeHash: _exchangeHash!,
      keyType: keyType,
      sessionId: _sessionId!,
      keySize: keySize,
    );
  }

  /// Composes the data blob to be signed by the client with its public key.
  Uint8List composeChallenge({
    required String username,
    required String service,
    required String publicKeyAlgorithm,
    required Uint8List publicKey,
  }) {
    if (_sessionId == null) {
      throw StateError('Session ID not available, key exchange not completed');
    }

    final writer = SSHMessageWriter();
    writer.writeString(_sessionId!);
    writer.writeUint8(SSH_Message_Userauth_Request.messageId);
    writer.writeUtf8(username);
    writer.writeUtf8(service);
    writer.writeUtf8('publickey');
    writer.writeBool(true);
    writer.writeUtf8(publicKeyAlgorithm);
    writer.writeString(publicKey);
    return writer.takeBytes();
  }

  /// Composes challenge data for host-based authentication according to RFC 4252
  ///
  /// The signature data MUST be constructed in the exact order specified by RFC 4252:
  /// - session identifier
  /// - SSH_MSG_USERAUTH_REQUEST byte
  /// - user name
  /// - service name
  /// - "hostbased" method name
  /// - public key algorithm for host key
  /// - public host key and certificates for client host
  /// - client host name (FQDN in US-ASCII)
  /// - user name on the client host (UTF-8 encoding)
  Uint8List composeHostbasedChallenge({
    required String username,
    required String service,
    required String publicKeyAlgorithm,
    required Uint8List publicKey,
    required String hostName,
    required String userNameOnClientHost,
  }) {
    if (_sessionId == null) {
      throw StateError('Session ID not available, key exchange not completed');
    }

    // RFC 4252: Validate inputs
    if (username.isEmpty) {
      throw ArgumentError('Username cannot be empty');
    }
    if (service.isEmpty) {
      throw ArgumentError('Service name cannot be empty');
    }
    if (publicKeyAlgorithm.isEmpty) {
      throw ArgumentError('Public key algorithm cannot be empty');
    }
    if (publicKey.isEmpty) {
      throw ArgumentError('Public key cannot be empty');
    }
    if (hostName.isEmpty) {
      throw ArgumentError('Host name cannot be empty');
    }
    if (userNameOnClientHost.isEmpty) {
      throw ArgumentError('User name on client host cannot be empty');
    }

    // Validate hostname is ASCII (RFC 4252 requirement)
    if (!_isAscii(hostName)) {
      throw ArgumentError('Host name must be in US-ASCII encoding');
    }

    // Validate username on client host can be encoded as UTF-8
    try {
      utf8.encode(userNameOnClientHost);
    } catch (e) {
      throw ArgumentError('User name on client host must be valid UTF-8: $e');
    }

    final writer = SSHMessageWriter();

    // RFC 4252: Signature data construction in exact order
    writer.writeString(_sessionId!); // session identifier
    writer.writeUint8(
        SSH_Message_Userauth_Request.messageId); // SSH_MSG_USERAUTH_REQUEST
    writer.writeUtf8(username); // user name
    writer.writeUtf8(service); // service name
    writer.writeUtf8('hostbased'); // method name
    writer.writeUtf8(publicKeyAlgorithm); // public key algorithm for host key
    writer.writeString(publicKey); // public host key and certificates
    writer.writeUtf8(hostName); // client host name (FQDN in US-ASCII)
    writer.writeUtf8(userNameOnClientHost); // user name on client host (UTF-8)

    return writer.takeBytes();
  }

  /// Check if string contains only ASCII characters
  bool _isAscii(String str) {
    for (int i = 0; i < str.length; i++) {
      if (str.codeUnitAt(i) > 127) {
        return false;
      }
    }
    return true;
  }

  bool _verifyHostkey({
    required SSHHostkeyType? type,
    required Uint8List keyBytes,
    required Uint8List signatureBytes,
    required Uint8List exchangeHash,
  }) {
    if (type == null) {
      throw StateError('No hostkey type negotiated');
    }
    try {
      switch (type) {
        case SSHHostkeyType.ed25519:
          final publicKey = SSHEd25519PublicKey.decode(keyBytes);
          final signature = SSHEd25519Signature.decode(signatureBytes);
          return publicKey.verifyWithBackend(
            exchangeHash,
            signature,
            _kexBackend,
          );
        case SSHHostkeyType.mldsa44Ed25519:
          final publicKey = SSHMldsa44Ed25519PublicKey.decode(keyBytes);
          final signature = SSHMldsa44Ed25519Signature.decode(signatureBytes);
          return publicKey.verifyWithBackend(
            exchangeHash,
            signature,
            _kexBackend,
          );
        case SSHHostkeyType.mldsa87P384:
          final publicKey = SSHMldsa87P384PublicKey.decode(keyBytes);
          final signature = SSHMldsa87P384Signature.decode(signatureBytes);
          return publicKey.verifyWithBackend(
            exchangeHash,
            signature,
            _kexBackend,
          );
        case SSHHostkeyType.rsaSha1:
        case SSHHostkeyType.rsaSha256:
        case SSHHostkeyType.rsaSha512:
          final publicKey = SSHRsaPublicKey.decode(keyBytes);
          final signature = SSHRsaSignature.decode(signatureBytes);
          // Require the server's signature algorithm to match the negotiated one.
          if (signature.type != type.name) {
            return false;
          }
          return publicKey.verify(exchangeHash, signature);
        case SSHHostkeyType.ecdsa256:
        case SSHHostkeyType.ecdsa384:
        case SSHHostkeyType.ecdsa521:
          final publicKey = SSHEcdsaPublicKey.decode(keyBytes);
          final signature = SSHEcdsaSignature.decode(signatureBytes);
          if (publicKey.type != type.name || signature.type != type.name) {
            return false;
          }
          return publicKey.verifyWithBackend(
            exchangeHash,
            signature,
            _kexBackend,
          );
        default:
          throw UnimplementedError('Unsupported hostkey type: $type');
      }
    } on Exception {
      return false;
    } on SSHError {
      return false;
    } on ArgumentError {
      return false;
    }
  }

  List<SSHKexType> get _supportedKexAlgorithms {
    final hasMlKem768 = _kexBackend?.supportsMlKem768 ?? false;
    final hasMlKem1024 = _kexBackend?.supportsMlKem1024 ?? false;
    final hasSntrup761 = _kexBackend?.supportsSntrup761 ?? false;
    return [
      for (final alg in algorithms.kex)
        if ((!alg.requiresMlKem768 || hasMlKem768) &&
            (!alg.requiresMlKem1024 || hasMlKem1024) &&
            (!alg.requiresSntrup761 || hasSntrup761))
          alg,
    ];
  }

  List<SSHHostkeyType> get _supportedHostkeyAlgorithms {
    final hasMlDsa44 = _kexBackend?.supportsMlDsa44 ?? false;
    final hasMlDsa87 = _kexBackend?.supportsMlDsa87 ?? false;
    return [
      for (final alg in algorithms.hostkey)
        if ((!alg.requiresMlDsa44 || hasMlDsa44) &&
            (!alg.requiresMlDsa87 || hasMlDsa87))
          alg,
    ];
  }

  void _sendKexInit() {
    printDebug?.call('SSHTransport._sendKexInit');

    // Don't start a new key exchange when one is already in progress
    if (_kexInProgress && _sentKexInit) {
      printDebug?.call('Key exchange already in progress, ignoring');
      return;
    }

    // Mark that a new key-exchange round has started from our side.
    _kexInProgress = true;
    _sentKexInit = true;

    final offeredKex = _offeredKex = _supportedKexAlgorithms;
    final offeredHostkey = _offeredHostkey = _supportedHostkeyAlgorithms;
    final kexAlgorithms = offeredKex.toNameList();
    // Advertise strict KEX (Terrapin mitigation) and RFC 8308 EXT_INFO only in
    // the initial KEXINIT.
    if (_isFirstKex) {
      final strictIndicator = isServer
          ? SSHKexPseudoAlgorithm.strictKexServer
          : SSHKexPseudoAlgorithm.strictKexClient;
      if (!kexAlgorithms.contains(strictIndicator)) {
        kexAlgorithms.add(strictIndicator);
      }
      final extInfoIndicator = isServer
          ? SSHKexPseudoAlgorithm.extInfoServer
          : SSHKexPseudoAlgorithm.extInfoClient;
      if (!kexAlgorithms.contains(extInfoIndicator)) {
        kexAlgorithms.add(extInfoIndicator);
      }
    }

    final message = SSH_Message_KexInit(
      kexAlgorithms: kexAlgorithms,
      // kexAlgorithms: ['curve25519-sha256'],
      serverHostKeyAlgorithms: offeredHostkey.toNameList(),
      encryptionClientToServer: algorithms.cipher.toNameList(),
      encryptionServerToClient: algorithms.cipher.toNameList(),
      macClientToServer: algorithms.mac.toNameList(),
      macServerToClient: algorithms.mac.toNameList(),
      compressionClientToServer: ['none'],
      compressionServerToClient: ['none'],
      firstKexPacketFollows: false,
    );

    final payload = message.encode();
    _localKexInit = payload;

    sendPacket(payload);
    printTrace?.call('-> $socket: $message');
  }

  /// Send diffie-hellman key exchange message. The exact message format depends
  /// on the negotiated key exchange algorithm.
  void _sendKexDHInit() {
    printDebug?.call('SSHTransport._sendKexDHInit');

    final kex = _kex;
    late final SSHMessage message;

    if (kex is SSHKexDH) {
      message = SSH_Message_KexDH_Init(e: kex.e);
    } else if (kex is SSHKexECDH) {
      message = SSH_Message_KexECDH_Init(kex.publicKey);
    } else if (kex is SSHKexHybrid) {
      message = SSH_Message_KexECDH_Init(kex.publicKey);
    } else {
      throw StateError('No key exchange algorithm negotiated');
    }

    sendPacket(message.encode());
    printTrace?.call('-> $socket: $message');
  }

  void _sendKexDHGexRequest() {
    printDebug?.call('SSHTransport._sendKexDHGexRequest');

    final message = SSH_Message_KexDH_GexRequest(
      minN: SSHKexDH.gexMin,
      preferredN: SSHKexDH.gexPref,
      maxN: SSHKexDH.gexMax,
    );

    sendPacket(message.encode());
    printTrace?.call('-> $socket: $message');
  }

  void _sendKexDHGexInit() {
    printDebug?.call('SSHTransport._sendKexDHGexInit');

    final kex = _kex;
    if (kex is! SSHKexDH) {
      throw StateError('kex is not SSHKexDH');
    }

    final message = SSH_Message_KexDH_GexInit(e: kex.e);
    sendPacket(message.encode());
    printTrace?.call('-> $socket: $message');
  }

  /// Sends [SSH_Message_NewKeys] message. After this message, all data sent
  /// to the server should be encrypted with the keys negotiated in key exchange.
  void _sendNewKeys() {
    printDebug?.call('SSHTransport._sendNewKeys');
    final message = SSH_Message_NewKeys();
    printTrace?.call('-> $socket: $message');
    sendPacket(message.encode());

    // [sendPacket] already advanced the sequence number past NEWKEYS. Under
    // strict key exchange (OpenSSH PROTOCOL §1.9), sequence numbers reset to
    // zero after every NEWKEYS (both initial KEX and rekeys).
    if (_strictKex) {
      _localPacketSN.reset();
    }
  }

  /// RFC 4251 Section 9.3.1
  void _sendIgnoreMessageIfNeeded() {
    if (_isShuttingDown) return;
    if (_encryptCipher == null) return;

    // Check if the cipher is a CBC mode cipher
    final cipherName = _localCipherType?.name;
    if (cipherName == null || !cipherName.endsWith('-cbc')) return;

    // Generate random data
    final length = 4 + _paddingRandom.nextInt(12);
    final data = randomBytes(length);

    final message = SSH_Message_Ignore(data);
    printTrace?.call('-> $socket: $message [CBC padding]');
    sendPacket(message.encode());
  }

  Future<void> _handleMessage(Uint8List message) async {
    if (_isShuttingDown) return;
    _bytesReceived += message.length;

    // Check if we need to rekey
    if (_bytesReceived >= _dataLimitForRekey) {
      _reKeyTimer?.cancel();
      _sendKexInit();
      _bytesReceived = 0;
    }

    final messageId = SSHMessage.readMessageId(message);

    // Under strict key exchange, optional transport messages are forbidden
    // during the initial key exchange.
    if (_strictKex &&
        _isFirstKex &&
        _kexInProgress &&
        _isForbiddenDuringStrictKex(messageId)) {
      throw SSHHandshakeError(
        'Strict key exchange violation: message $messageId received during '
        'key exchange',
      );
    }

    if (_extInfoExpected &&
        messageId != _msgExtInfo &&
        messageId != SSH_Message_Ignore.messageId &&
        messageId != SSH_Message_Debug.messageId) {
      _extInfoExpected = false;
    }

    switch (messageId) {
      case SSH_Message_Disconnect.messageId:
        return _handleMessageDisconnect(message);
      case SSH_Message_Ignore.messageId:
        final ignore = SSH_Message_Ignore.decode(message);
        printTrace?.call('<- $socket: $ignore');
        return;
      case SSH_Message_Unimplemented.messageId:
        final unimplemented = SSH_Message_Unimplemented.decode(message);
        printTrace?.call('<- $socket: $unimplemented');
        printDebug?.call(
          'Received SSH_MSG_UNIMPLEMENTED for packet '
          '${unimplemented.sequenceNumber}',
        );
        return;
      case SSH_Message_Debug.messageId:
        final debug = SSH_Message_Debug.decode(message);
        printTrace?.call('<- $socket: $debug');
        printDebug?.call(
          'Remote: ${_sanitizeVersionText(utf8.decode(debug.message, allowMalformed: true))}',
        );
        return;
      case SSH_Message_KexInit.messageId:
        _advanceKex(messageId);
        return _handleMessageKexInit(message);
      case SSH_Message_KexDH_Reply.messageId:
      case SSH_Message_KexDH_GexReply.messageId:
        _advanceKex(messageId);
        return _handleMessageKexReply(message);
      case SSH_Message_NewKeys.messageId:
        _advanceKex(messageId);
        return _handleMessageNewKeys(message);
      case _msgExtInfo:
        if (_onlyKexMessagesAllowed) {
          return _handleUnexpectedKexMessage(messageId);
        }
        // RFC 8308: only accept `server-sig-algs` in the initial post-NEWKEYS
        // window; consume any later EXT_INFO silently.
        if (isClient && _extInfoExpected) {
          _extInfoExpected = false;
          _handleMessageExtInfo(message);
        }
        return;
      default:
        if (_onlyKexMessagesAllowed) {
          return _handleUnexpectedKexMessage(messageId);
        }

        final messageHandler = onMessage;
        if (messageHandler != null) {
          if (messageHandler(message)) return;
        } else {
          final packetHandler = onPacket;
          if (packetHandler != null) {
            packetHandler(message);
            return;
          }
        }

        _sendUnimplemented(messageId);
    }
  }

  /// Whether the peer may only send key exchange messages right now.
  ///
  /// When this side starts a rekey, in-flight messages remain valid until the
  /// peer's `SSH_MSG_KEXINIT` arrives (RFC 4253 §7.1).
  bool get _onlyKexMessagesAllowed =>
      _kexInProgress && (_isFirstKex || _receivedKexInit);

  /// Enforces that each key exchange message arrives once and in order.
  void _advanceKex(int messageId) {
    if (messageId != _nextKexMessage) {
      throw SSHHandshakeError(
        'Unexpected key exchange message $messageId, expected $_nextKexMessage',
      );
    }
    _nextKexMessage = switch (messageId) {
      // Also matches SSH_Message_KexDH_GexGroup (31) for group exchanges.
      SSH_Message_KexInit.messageId => SSH_Message_KexDH_Reply.messageId,
      SSH_Message_KexDH_Reply.messageId
          when _kexType?.isGroupExchange == true =>
        SSH_Message_KexDH_GexReply.messageId,
      SSH_Message_NewKeys.messageId => SSH_Message_KexInit.messageId,
      _ => SSH_Message_NewKeys.messageId,
    };
  }

  void _handleUnexpectedKexMessage(int messageId) {
    if (_strictKex && _isFirstKex) {
      throw SSHHandshakeError(
        'Strict key exchange violation: unexpected message $messageId '
        'received during key exchange',
      );
    }
    if (messageId >= 20 && messageId <= 49) {
      throw SSHHandshakeError(
        'Unexpected key exchange message $messageId during key exchange',
      );
    }
    _sendUnimplemented(messageId);
  }

  void _sendUnimplemented(int messageId) {
    if (_isShuttingDown) return;
    final message = SSH_Message_Unimplemented(_remotePacketSN.value);
    printDebug?.call(
      'Unsupported SSH message $messageId at packet '
      '${_remotePacketSN.value}',
    );
    printTrace?.call('-> $socket: $message');
    sendPacket(message.encode());
  }

  void _negotiateStrictKex(SSH_Message_KexInit message) {
    final peerIndicator = isServer
        ? SSHKexPseudoAlgorithm.strictKexClient
        : SSHKexPseudoAlgorithm.strictKexServer;

    _strictKex = message.kexAlgorithms.contains(peerIndicator);
    printDebug?.call('SSHTransport._strictKex = $_strictKex');

    if (!_strictKex) return;

    if (_remotePacketSN.value != 0) {
      throw SSHHandshakeError(
        'Strict key exchange violation: KEXINIT was not the first packet '
        '(sequence number ${_remotePacketSN.value})',
      );
    }
  }

  static bool _isForbiddenDuringStrictKex(int messageId) {
    return messageId >= 2 && messageId <= 4;
  }

  void _handleMessageDisconnect(Uint8List payload) {
    final SSH_Message_Disconnect message;
    try {
      message = SSH_Message_Disconnect.decode(payload);
    } catch (e) {
      closeWithError(SSHPacketError('Malformed SSH_MSG_DISCONNECT: $e'));
      return;
    }
    printTrace?.call('<- $socket: $message');

    final reason = SSHDisconnectReason.fromCode(message.reasonCode);
    final desc = _sanitizeVersionText(message.description);
    final reasonLabel = reason?.description;
    final detail = switch ((reasonLabel, desc.isEmpty)) {
      (final label?, true) =>
        'Disconnected by peer ($label, code ${message.reasonCode})',
      (final label?, false) when label.toLowerCase() == desc.toLowerCase() =>
        'Disconnected by peer (code ${message.reasonCode}): $desc',
      (final label?, false) =>
        'Disconnected by peer ($label, code ${message.reasonCode}): $desc',
      (null, true) => 'Disconnected by peer (code ${message.reasonCode})',
      (null, false) =>
        'Disconnected by peer (code ${message.reasonCode}): $desc',
    };

    if (!_readyDispatched || !_initialNewKeysDone) {
      closeWithError(SSHHandshakeError(detail));
    } else {
      closeWithError(
        SSHDisconnectError(
          reasonCode: message.reasonCode,
          description: desc,
          message: detail,
        ),
      );
    }
  }

  void _handleMessageExtInfo(Uint8List payload) {
    printDebug?.call('SSHTransport._handleMessageExtInfo');
    try {
      final reader = SSHMessageReader(payload);
      reader.skip(1); // _msgExtInfo
      final count = reader.readUint32();
      // Each (string name, string value) entry takes at least 8 bytes for the
      // two uint32 length prefixes; reject impossible counts in O(1).
      if (count > (payload.length - reader.offset) ~/ 8) {
        printDebug?.call(
          'SSHTransport: ignoring EXT_INFO with truncated count $count',
        );
        return;
      }
      Set<String>? parsedServerSigAlgs;
      final seenNames = <String>{};
      for (var i = 0; i < count; i++) {
        final name = reader.readUtf8(allowMalformed: true);
        final value = reader.readString();
        // RFC 8308 §2.3: extension names must not be repeated.
        if (!seenNames.add(name)) {
          printDebug?.call(
            'SSHTransport: ignoring EXT_INFO with duplicate extension "$name"',
          );
          return;
        }
        if (name == 'server-sig-algs') {
          final parsed = utf8
              .decode(value, allowMalformed: true)
              .split(',')
              .where((s) => s.isNotEmpty)
              .toSet();
          if (parsed.isNotEmpty) {
            parsedServerSigAlgs = Set.unmodifiable(parsed);
          }
        }
      }
      if (!reader.isDone) {
        printDebug?.call('SSHTransport: ignoring EXT_INFO with trailing bytes');
        return;
      }
      if (parsedServerSigAlgs != null) {
        _serverSigAlgs = parsedServerSigAlgs;
      }
    } catch (e) {
      printDebug?.call('SSHTransport: ignoring malformed EXT_INFO: $e');
    }
  }

  /// Processes the KEXINIT message received from the remote peer and negotiates algorithms.
  Future<void> _handleMessageKexInit(Uint8List payload) async {
    printDebug?.call('SSHTransport._handleMessageKexInit');

    // If this message initiates a new key-exchange round from the remote
    // side, we MUST respond with our own KEXINIT (RFC 4253 §7.1).
    if (!_kexInProgress) {
      // Start a new exchange initiated by the peer.
      _kexInProgress = true;
    }

    if (!_sentKexInit) {
      // We have not sent our KEXINIT for this round yet, do it now.
      _sendKexInit();
    }

    final message = SSH_Message_KexInit.decode(payload);
    printTrace?.call('<- $socket: $message');
    _remoteKexInit = payload;
    _receivedKexInit = true;

    if (_isFirstKex) {
      _negotiateStrictKex(message);
    }

    final offeredKex = _offeredKex ?? _supportedKexAlgorithms;
    final offeredHostkey = _offeredHostkey ?? _supportedHostkeyAlgorithms;
    _kexType = SSHKexUtils.selectAlgorithm(
      localAlgorithms: offeredKex,
      remoteAlgorithms: message.kexAlgorithms,
      isServer: isServer,
    );
    _hostkeyType = SSHKexUtils.selectAlgorithm(
      localAlgorithms: offeredHostkey,
      remoteAlgorithms: message.serverHostKeyAlgorithms,
      isServer: isServer,
    );
    _clientCipherType = SSHKexUtils.selectAlgorithm(
      localAlgorithms: algorithms.cipher,
      remoteAlgorithms: message.encryptionClientToServer,
      isServer: isServer,
    );
    _serverCipherType = SSHKexUtils.selectAlgorithm(
      localAlgorithms: algorithms.cipher,
      remoteAlgorithms: message.encryptionServerToClient,
      isServer: isServer,
    );
    _clientMacType = SSHKexUtils.selectAlgorithm(
      localAlgorithms: algorithms.mac,
      remoteAlgorithms: message.macClientToServer,
      isServer: isServer,
    );
    _serverMacType = SSHKexUtils.selectAlgorithm(
      localAlgorithms: algorithms.mac,
      remoteAlgorithms: message.macServerToClient,
      isServer: isServer,
    );

    if (_kexType == null) {
      throw StateError('No matching key exchange algorithm');
    }
    if (_hostkeyType == null) {
      throw StateError('No matching host key algorithm');
    }
    if (_clientCipherType == null) {
      throw StateError('No matching client cipher algorithm');
    }
    if (_serverCipherType == null) {
      throw StateError('No matching server cipher algorithm');
    }
    if (_clientMacType == null && !_clientCipherType!.isAead) {
      throw StateError('No matching client MAC algorithm');
    }
    if (_serverMacType == null && !_serverCipherType!.isAead) {
      throw StateError('No matching server MAC algorithm');
    }

    printDebug?.call('SSHTransport._kexType: $_kexType');
    printDebug?.call('SSHTransport._hostkeyType: $_hostkeyType');
    printDebug?.call('SSHTransport._clientCipherType: $_clientCipherType');
    printDebug?.call('SSHTransport._serverCipherType: $_serverCipherType');
    printDebug?.call('SSHTransport._clientMacType: $_clientMacType');
    printDebug?.call('SSHTransport._serverMacType: $_serverMacType');

    switch (_kexType) {
      case SSHKexType.mlkem768x25519:
        _kex = await SSHKexMlKem768X25519.createAsync(_kexBackend);
        break;
      case SSHKexType.mlkem1024nistp384:
        _kex = await SSHKexMlKemNist.createMlKem1024NistP384Async(_kexBackend);
        break;
      case SSHKexType.mlkem768nistp256:
        _kex = await SSHKexMlKemNist.createMlKem768NistP256Async(_kexBackend);
        break;
      case SSHKexType.sntrup761x25519:
      case SSHKexType.sntrup761x25519Openssh:
        _kex = await SSHKexSntrup761X25519.createAsync(_kexBackend);
        break;
      case SSHKexType.x25519:
      case SSHKexType.x25519Rfc:
        _kex = await SSHKexX25519.createAsync(backend: _kexBackend);
        break;
      case SSHKexType.nistp256:
        _kex = await SSHKexNist.p256Async(backend: _kexBackend);
        break;
      case SSHKexType.nistp384:
        _kex = await SSHKexNist.p384Async(backend: _kexBackend);
        break;
      case SSHKexType.nistp521:
        _kex = await SSHKexNist.p521Async(backend: _kexBackend);
        break;
      case SSHKexType.dh14Sha1:
      case SSHKexType.dh14Sha256:
        _kex = await SSHKexDH.group14Async();
        break;
      case SSHKexType.dh16Sha512:
        _kex = await SSHKexDH.group16Async();
        break;
      case SSHKexType.dh18Sha512:
        _kex = await SSHKexDH.group18Async();
        break;
      case SSHKexType.dh1Sha1:
        _kex = await SSHKexDH.group1Async();
        break;
      case SSHKexType.dhGexSha1:
      case SSHKexType.dhGexSha256:
        if (isClient) _sendKexDHGexRequest();
        return;
      default:
        throw UnimplementedError('$_kexType');
    }

    if (_isShuttingDown) {
      _clearEphemeralKexSecrets();
      return;
    }

    if (isClient && !_socketDone) {
      _sendKexDHInit();
    }
  }

  /// When client receives [SSH_Message_KexECDH_Reply], it should verify the
  /// server's signature with the server's public key. Then send NEW_KEYS
  /// message back to the server.
  Future<void> _handleMessageKexReply(Uint8List payload) async {
    printDebug?.call('SSHTransport._handleMessageKexReply');
    if (isServer) throw SSHStateError('Unexpected KEX_REPLY');

    final kex = _kex;
    final kexType = _kexType;

    if (kexType == null) {
      throw SSHStateError('kexType has not been negotiated');
    }

    if (kex == null) {
      if (kexType.isGroupExchange == true) {
        return _handleMessageKexGexReply(payload);
      } else {
        throw SSHStateError('No key exchange algorithm');
      }
    }

    // Detach immediately so a duplicate KEX_REPLY before NEWKEYS cannot
    // reuse an already-consumed (and cleared) ephemeral exchange.
    _kex = null;

    late Uint8List hostkey;
    late Uint8List hostSignature;
    late Uint8List serverKexKey;
    late Uint8List clientKexKey;
    BigInt? sharedSecret;
    Uint8List? sharedSecretBytes;

    if (kex is SSHKexDH) {
      final message = kexType.isGroupExchange
          ? SSH_Message_KexDH_GexReply.decode(payload)
          : SSH_Message_KexDH_Reply.decode(payload);
      printTrace?.call('<- $socket: $message');
      hostkey = message.hostPublicKey;
      hostSignature = message.signature;
      serverKexKey = encodeBigInt(message.f);
      clientKexKey = encodeBigInt(kex.e);
      sharedSecret = await kex.computeSecretAsync(message.f);
    } else if (kex is SSHKexHybrid) {
      try {
        final message = SSH_Message_KexECDH_Reply.decode(payload);
        printTrace?.call('<- $socket: $message');
        hostkey = message.hostPublicKey;
        hostSignature = message.signature;
        serverKexKey = message.ecdhPublicKey;
        clientKexKey = kex.publicKey;
        final secret = await kex.computeSecretAsync(message.ecdhPublicKey);
        if (_isShuttingDown) {
          secret.fillRange(0, secret.length, 0);
          return;
        }
        sharedSecretBytes = secret;
      } finally {
        kex.clear();
      }
    } else if (kex is SSHKexECDH) {
      try {
        final message = SSH_Message_KexECDH_Reply.decode(payload);
        printTrace?.call('<- $socket: $message');
        hostkey = message.hostPublicKey;
        hostSignature = message.signature;
        serverKexKey = message.ecdhPublicKey;
        clientKexKey = kex.publicKey;
        if (kex is SSHKexX25519) {
          sharedSecret = await kex.computeSecretAsync(message.ecdhPublicKey);
        } else if (kex is SSHKexNist) {
          sharedSecret = await kex.computeSecretAsync(message.ecdhPublicKey);
        } else {
          sharedSecret = kex.computeSecret(message.ecdhPublicKey);
        }
      } finally {
        if (kex is SSHKexX25519) {
          kex.clear();
        } else if (kex is SSHKexNist) {
          kex.clear();
        }
      }
    } else {
      throw UnimplementedError('$kex');
    }

    if (_isShuttingDown) {
      sharedSecretBytes?.fillRange(0, sharedSecretBytes.length, 0);
      return;
    }

    final hostkeyType = _hostkeyType!;
    var hostPublicKey = hostkey;
    var certified = false;
    // The local secret is ours to wipe until the transport owns it; from then
    // on it lives until both directions have derived their keys, and a close
    // clears it.
    var secretOwned = false;
    try {
      final exchangeHash = SSHKexUtils.computeExchangeHash(
        digest: _kexType!.createDigest(),
        groupExchange: kexType.isGroupExchange ? kex as SSHKexDH : null,
        clientVersion: _localVersion,
        serverVersion: _remoteVersion!,
        clientKexInit: _localKexInit,
        serverKexInit: _remoteKexInit,
        hostKey: hostkey,
        clientPublicKey: clientKexKey,
        serverPublicKey: serverKexKey,
        sharedSecret: sharedSecret,
        sharedSecretBytes: sharedSecretBytes,
      );

      // A certificate is the host key the exchange hash covers; the key inside
      // it signs the exchange, and is the one the user is asked to trust — so a
      // pin taken on the plain key holds when the server starts offering a
      // certificate for it, and the fingerprint is the one OpenSSH prints.
      if (hostkeyType.isCertificate) {
        final SSHHostCertificate certificate;
        try {
          certificate = SSHHostCertificate.decode(hostkey);
        } on SSHHostkeyError {
          rethrow;
        } catch (e) {
          throw SSHHostkeyError('Malformed host certificate: $e');
        }
        hostPublicKey = certificate.publicKey;
        final keyType = SSHHostKey.getType(hostPublicKey);
        final expected = switch (hostkeyType.keyType) {
          SSHHostkeyType.rsaSha1 ||
          SSHHostkeyType.rsaSha256 ||
          SSHHostkeyType.rsaSha512 =>
            SSHRsaPublicKey.type,
          final plain => plain.name,
        };
        if (keyType != expected) {
          throw SSHHostkeyError(
            'Host certificate ${certificate.type} does not match $hostkeyType',
          );
        }
        // The first exchange only. A re-key has the key compared below, and a
        // certificate that expires during a session does not end it.
        final trust = hostCertificateTrust;
        if (!_hostkeyVerified && !disableHostkeyVerification && trust != null) {
          certified = _certifiedBy(certificate, trust);
        }
      }

      if (!disableHostkeyVerification) {
        final verified = _verifyHostkey(
          type: hostkeyType.keyType,
          keyBytes: hostPublicKey,
          signatureBytes: hostSignature,
          exchangeHash: exchangeHash,
        );

        if (!verified) {
          throw SSHHostkeyError('Signature verification failed');
        }
      } else {
        _hostkeyVerified = true;
      }

      _exchangeHash = exchangeHash;
      _binding ??= SSHSessionBinding(
        hostKey: hostkey,
        sessionId: exchangeHash,
        signature: hostSignature,
      );
      _sessionId ??= exchangeHash;
      _sharedSecret = sharedSecret;
      _sharedSecretBytes = sharedSecretBytes;
      secretOwned = true;
    } finally {
      if (!secretOwned) {
        sharedSecretBytes?.fillRange(0, sharedSecretBytes.length, 0);
      }
    }

    if (_hostkeyVerified && !disableHostkeyVerification) {
      // A re-key: the host is the one already verified, or nothing is.
      final verifiedKey = _verifiedHostPublicKey;
      if (verifiedKey == null || !_bytesEqual(verifiedKey, hostPublicKey)) {
        throw SSHHostkeyMismatch(
          hostkeyType.keyType,
          _hostkeyFingerprint(hostPublicKey),
        );
      }
    }

    // Yield one microtask so an EOF queued behind KEX_REPLY on the socket
    // stream (e.g. a server sending KEX_REPLY + DISCONNECT + FIN) sets
    // `_socketDone` before we prompt for host key verification or send NEWKEYS.
    await Future<void>.microtask(() {});
    if (_isShuttingDown) return;

    if (_socketDone) {
      // Peer already closed while computing KEX; do not complete readiness,
      // send NEWKEYS, or prompt for host key verification. Drain any
      // already-buffered DISCONNECT first, advancing _remotePacketSN for the
      // KEX reply and each skipped packet so encrypted rekeys verify MACs
      // with the right sequence number.
      while (_buffer.isNotEmpty && !_isShuttingDown) {
        _remotePacketSN.increase();
        final next = _consumePacket();
        if (next == null || next.isEmpty) break;
        final nextId = SSHMessage.readMessageId(next);
        if (nextId == SSH_Message_Disconnect.messageId) {
          _handleMessageDisconnect(next);
          return;
        }
        if (nextId != SSH_Message_Ignore.messageId &&
            nextId != SSH_Message_Debug.messageId) {
          break;
        }
      }
      _finishSocketDone();
      return;
    }

    if (_hostkeyVerified) {
      _sendNewKeys();
      _applyLocalKeys();
      if (!_readyDispatched) {
        _readyDispatched = true;
        onReady?.call();
      }
      return;
    }

    // Vouched for by an authority the caller trusts: nothing to ask.
    if (certified) {
      _hostkeyVerified = true;
      _verifiedHostPublicKey = hostPublicKey;
      _sendNewKeys();
      _applyLocalKeys();
      if (!_readyDispatched) {
        _readyDispatched = true;
        onReady?.call();
      }
      return;
    }

    final fingerprint = _hostkeyFingerprint(hostPublicKey);

    final keyType = hostkeyType.keyType;
    printDebug?.call('SSHTransport: verifying host key (${keyType.name})');
    _awaitingHostKeyCheck = true;
    final SSHHostkeyVerdict verdict;
    try {
      verdict = await _checkHostKey(keyType, fingerprint);
    } finally {
      _awaitingHostKeyCheck = false;
    }
    printDebug?.call('SSHTransport: host key verdict = $verdict');
    if (_isShuttingDown) return;
    switch (verdict) {
      case SSHHostkeyVerdict.accept:
        break;
      case SSHHostkeyVerdict.reject:
        closeWithError(
            SSHHostkeyRejected('Hostkey verification failed by user'));
        return;
      case SSHHostkeyVerdict.mismatch:
        closeWithError(SSHHostkeyMismatch(keyType, fingerprint));
        return;
    }

    _hostkeyVerified = true;
    _verifiedHostPublicKey = hostPublicKey;
    _sendNewKeys();
    _applyLocalKeys();
    if (!_readyDispatched) {
      _readyDispatched = true;
      onReady?.call();
    }
  }

  /// [onCheckHostKey]'s verdict, else [onVerifyHostKey]'s answer; with
  /// neither, the key is declined rather than trusted implicitly.
  Future<SSHHostkeyVerdict> _checkHostKey(
    SSHHostkeyType type,
    Uint8List fingerprint,
  ) async {
    final check = onCheckHostKey;
    if (check != null) return check(type, fingerprint);
    final verify = onVerifyHostKey;
    if (verify == null) {
      printDebug?.call(
          'Host key verification handler not provided: rejecting by default');
      return SSHHostkeyVerdict.reject;
    }
    return await verify(type.name, fingerprint)
        ? SSHHostkeyVerdict.accept
        : SSHHostkeyVerdict.reject;
  }

  /// Whether one of [trust]'s authorities vouches for this host with
  /// [certificate].
  ///
  /// One it does not vouch for — another authority's, out of date, issued for
  /// another name — refuses nothing: the key inside is asked about as a plain
  /// host key, as OpenSSH says "No matching CA found. Retry with plain key"
  /// whichever of those it was.
  bool _certifiedBy(
    SSHHostCertificate certificate,
    SSHHostCertificateTrust trust,
  ) {
    try {
      if (!trust.trusts(certificate.signatureKey)) return false;
      certificate.verifyWithBackend(
        principals: trust.principals,
        backend: _kexBackend,
      );
      return true;
    } catch (e) {
      printDebug?.call(
        'SSHTransport: host certificate not accepted ($e), '
        'retrying with the plain key',
      );
      return false;
    }
  }

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  /// Processes the Group Exchange Reply (GEX Group) message containing Diffie-Hellman params.
  Future<void> _handleMessageKexGexReply(Uint8List payload) async {
    printDebug?.call('SSHTransport._handleMessageKexGexReply');
    if (isServer) throw SSHStateError('Unexpected KEX_GEX_REPLY');

    final message = SSH_Message_KexDH_GexGroup.decode(payload);
    printTrace?.call('<- $socket: $message');

    _kex =
        await SSHKexDH.createAsync(p: message.p, g: message.g, secretBits: 256);
    if (_isShuttingDown) {
      _clearEphemeralKexSecrets();
      return;
    }
    if (!_socketDone) {
      _sendKexDHGexInit();
    }
  }

  /// Handles the NEWKEYS message, activating the remote decryption keys and flushing queued packets.
  Future<void> _handleMessageNewKeys(Uint8List message) async {
    if (_isShuttingDown) return;
    printDebug?.call('SSHTransport._handleMessageNewKeys');
    printTrace?.call('<- $socket: SSH_Message_NewKeys');

    _applyRemoteKeys();

    if (!_initialNewKeysDone) {
      _initialNewKeysDone = true;
      _extInfoExpected = isClient;
    }

    // Key exchange round finished.
    _kexInProgress = false;
    _sentKexInit = false;
    _receivedKexInit = false;
    _isFirstKex = false;
    // Strict KEX resets sequence numbers after every NEWKEYS (OpenSSH PROTOCOL §1.9).
    if (_strictKex) {
      _resetRemotePacketSN = true;
    }
    _clearEphemeralKexSecrets();

    // Flush any pending packets
    final pending = List<Uint8List>.from(_rekeyPendingPackets);
    _rekeyPendingPackets.clear();
    for (final packet in pending) {
      sendPacket(packet);
    }

    // Reset the rekey timer.
    _reKeyTimer?.cancel();
    _reKeyTimer = Timer(_reKeyInterval, () {
      if (!_isShuttingDown) {
        _sendKexInit();
      }
    });
  }

  /// Returns true if both encryption ciphers are initialized (confidentiality is provided).
  bool get hasConfidentiality {
    final localReady = _localAeadKey != null ||
        (_localChaChaEncKey != null && _localChaChaLenKey != null) ||
        _encryptCipher != null;
    final remoteReady = _remoteAeadKey != null ||
        (_remoteChaChaEncKey != null && _remoteChaChaLenKey != null) ||
        _decryptCipher != null;
    return localReady && remoteReady;
  }

  /// Returns true if both MACs are initialized (MAC protection is provided).
  ///
  /// This only checks if [_localMac] and [_remoteMac] are non-null.
  /// For AEAD ciphers, these will be null even though integrity is provided.
  @Deprecated('Use hasIntegrityProtection instead')
  bool get hasMacProtection {
    return _localMac != null && _remoteMac != null;
  }

  /// Returns true if integrity protection is provided.
  ///
  /// This is true when AEAD keys or traditional MAC algorithms are initialized
  /// in both directions (including asymmetric cipher suites).
  bool get hasIntegrityProtection {
    final localReady = _localAeadKey != null ||
        (_localChaChaEncKey != null && _localChaChaLenKey != null) ||
        _localMac != null;
    final remoteReady = _remoteAeadKey != null ||
        (_remoteChaChaEncKey != null && _remoteChaChaLenKey != null) ||
        _remoteMac != null;
    return localReady && remoteReady;
  }

  /// Initiates a client-side re-key operation. This can be called
  /// by client code to refresh session keys when needed.
  void rekey() {
    printDebug?.call('SSHTransport.rekey');
    if (_isShuttingDown || !_initialNewKeysDone || _kexInProgress) {
      printDebug
          ?.call('Key exchange already in progress, ignoring rekey request');
      return;
    }
    _sendKexInit();
  }

  /// Determines if a packet should bypass the rekey buffer.
  ///
  /// During key exchange, most packets should be buffered until the exchange
  /// is complete. However, key exchange packets themselves and transport layer
  /// control messages (like disconnect) need to be sent immediately.
  ///
  /// Per RFC 4253, the following message types bypass the buffer:
  ///
  /// Critical transport messages (1-4):
  /// - 1: [SSH_Message_Disconnect]
  /// - 2: [SSH_Message_Ignore]
  /// - 3: [SSH_Message_Unimplemented]
  /// - 4: [SSH_Message_Debug]
  ///
  /// Key exchange messages (20-49):
  /// - 20: [SSH_Message_KexInit]
  /// - 21: [SSH_Message_NewKeys]
  /// - 30: [SSH_Message_KexDH_Init]/[SSH_Message_KexECDH_Init]
  /// - 31: [SSH_Message_KexDH_Reply]/[SSH_Message_KexECDH_Reply]/[SSH_Message_KexDH_GexGroup]
  /// - 32: [SSH_Message_KexDH_GexInit]
  /// - 33: [SSH_Message_KexDH_GexReply]
  /// - 34: [SSH_Message_KexDH_GexRequest]
  bool _shouldBypassRekeyBuffer(Uint8List data) {
    if (data.isEmpty) return false;

    final messageId = data[0];
    return (messageId >= 20 && messageId <= 49) ||
        (messageId >= 1 && messageId <= 4);
  }
}

/// The first key exchange of a session, as `session-bind@openssh.com` carries
/// it: the host key as the server sent it, the session identifier, and the
/// host's signature over it.
class SSHSessionBinding {
  const SSHSessionBinding({
    required this.hostKey,
    required this.sessionId,
    required this.signature,
  });

  final Uint8List hostKey;
  final Uint8List sessionId;
  final Uint8List signature;
}
