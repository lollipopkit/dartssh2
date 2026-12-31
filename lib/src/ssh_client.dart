import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_crypto_backend.dart';
import 'package:dartssh2/src/algorithm/ssh_pubkey_type.dart';
import 'package:dartssh2/src/hostkey/hostkey_cert.dart';
import 'package:dartssh2/src/http/http_client.dart';
import 'package:dartssh2/src/sftp/sftp_client.dart';
import 'package:dartssh2/src/dynamic_forward.dart';
import 'package:dartssh2/src/ssh_algorithm.dart';
import 'package:dartssh2/src/ssh_agent.dart';
import 'package:dartssh2/src/ssh_agent_client.dart';
import 'package:dartssh2/src/ssh_channel.dart';
import 'package:dartssh2/src/message/base.dart';
import 'package:dartssh2/src/ssh_channel_id.dart';
import 'package:dartssh2/src/ssh_errors.dart';
import 'package:dartssh2/src/ssh_forward.dart';
import 'package:dartssh2/src/ssh_hostkey.dart';
import 'package:dartssh2/src/ssh_keepalive.dart';
import 'package:dartssh2/src/ssh_key_pair.dart';
import 'package:dartssh2/src/ssh_session.dart';
import 'package:dartssh2/src/ssh_signer.dart';
import 'package:dartssh2/src/ssh_transport.dart';
import 'package:dartssh2/src/ssh_userauth.dart';
import 'package:dartssh2/src/socket/ssh_socket.dart';
import 'package:dartssh2/src/utils/async_queue.dart';
import 'package:dartssh2/src/utils/list.dart';
import 'package:dartssh2/src/utils/pending_requests.dart';
import 'package:dartssh2/src/utils/terminal_state.dart';
import 'package:meta/meta.dart';

part 'ssh_client_testing.dart';

/// Type definition for the host keys handler.
typedef SSHHostKeysHandler = void Function(List<SSHHostKey> hostKeys);

/// https://datatracker.ietf.org/doc/html/rfc4252#section-8
typedef SSHPasswordRequestHandler = FutureOr<String?> Function();

typedef SSHChangePasswordRequestHandler = FutureOr<SSHChangePasswordResponse?>
    Function(String prompt);

/// https://datatracker.ietf.org/doc/html/rfc4256#section-3.3
typedef SSHUserInfoRequestHandler = FutureOr<List<String>?> Function(
  SSHUserInfoRequest request,
);

/// https://datatracker.ietf.org/doc/html/rfc4252#section-5.4
typedef SSHUserauthBannerHandler = void Function(String banner);

typedef SSHAuthenticatedHandler = void Function();

typedef SSHRemoteConnectionFilter = bool Function(String host, int port);

typedef SSHX11ForwardHandler = void Function(SSHX11Channel channel);

// /// Function called when the host has sent additional host keys after the initial
// /// key exchange.
// typedef SSHHostKeysHandler = void Function(List<Uint8List>);

const _initialWindowSize = 1024 * 1024 * 2;

const _maximumPacketSize = 32768;

class SSHPtyConfig {
  /// Type of terminal, for example 'xterm', 'xterm-256color'.
  final String type;

  /// Width of the terminal in number of columns.
  final int width;

  /// Height of the terminal in number of rows.
  final int height;

  /// Width of the terminal in pixels. 0 if unknown.
  final int pixelWidth;

  /// Height of the terminal in pixels. 0 if unknown.
  final int pixelHeight;

  const SSHPtyConfig({
    this.type = 'xterm-256color',
    this.width = 80,
    this.height = 24,
    this.pixelWidth = 0,
    this.pixelHeight = 0,
  });
}

class SSHX11Config {
  /// Whether only a single forwarded X11 connection should be accepted.
  final bool singleConnection;

  /// X11 authentication protocol name.
  final String authenticationProtocol;

  /// X11 authentication cookie value.
  final String authenticationCookie;

  /// X11 screen number.
  final int screenNumber;

  const SSHX11Config({
    required this.authenticationCookie,
    this.singleConnection = false,
    this.authenticationProtocol = 'MIT-MAGIC-COOKIE-1',
    this.screenNumber = 0,
  });
}

class SSHRunResult {
  /// Combined output stream based on [SSHClient.runWithResult] capture flags.
  final Uint8List output;

  /// Captured stdout bytes. Empty when stdout capture is disabled.
  final Uint8List stdout;

  /// Captured stderr bytes. Empty when stderr capture is disabled.
  final Uint8List stderr;

  /// Exit code reported by the remote process if available.
  final int? exitCode;

  /// Exit signal reported by the remote process if available.
  final SSHSessionExitSignal? exitSignal;

  const SSHRunResult({
    required this.output,
    required this.stdout,
    required this.stderr,
    required this.exitCode,
    required this.exitSignal,
  });
}

class SSHClient {
  /// Opt-in RFC 4252 authentication timeout preset. This is not applied
  /// automatically; pass it as [authTimeout] to enable it.
  static const Duration defaultAuthTimeout = Duration(minutes: 10);

  /// Opt-in handshake timeout preset. This is not applied automatically; pass
  /// it as [handshakeTimeout] to enable it.
  static const Duration defaultHandshakeTimeout = Duration(seconds: 30);

  /// RFC 4252 recommended maximum authentication attempts per session
  static const int defaultMaxAuthAttempts = 20;

  final SSHSocket socket;

  /// The username to authenticate as.
  final String username;

  /// Function invoked with debug messages.
  final SSHPrintHandler? printDebug;

  /// Function invoked with network traffic messages.
  final SSHPrintHandler? printTrace;

  /// Crypto algorithms available for the client.
  final SSHAlgorithms algorithms;

  /// Function called when the first host key is received. Return true to accept
  /// the host key, false to reject it and close the connection.
  ///
  /// Security note: This is required for safety. If not provided, the
  /// connection will be rejected by default at host key verification time.
  final SSHHostkeyVerifyHandler? onVerifyHostKey;

  /// Takes the place of [onVerifyHostKey] when given, telling a declined key
  /// ([SSHHostkeyRejected]) from one that differs from the recorded key
  /// ([SSHHostkeyMismatch]).
  final SSHHostkeyCheckHandler? onCheckHostKey;

  /// Stops once the host key is verified, sending nothing more until
  /// [authenticate] is called. For a caller dialling several addresses at once:
  /// each is verified, and only the one it keeps is given a credential.
  /// [authTimeout] runs from [authenticate]; until then nothing times the
  /// connection out, so the caller closes every client it does not keep.
  final bool deferAuthentication;

  /// List of key pairs to use for authentication. Set this field to enable
  /// authentication with public key.
  final List<SSHKeyPair>? identities;

  /// Keys held elsewhere, offered after [identities].
  final List<SSHSigner>? signers;

  /// An ssh-agent whose keys are offered after [signers]: once the first key
  /// exchange is over, the connection is bound to this session
  /// (`session-bind@openssh.com`) and only then asked for its keys, as
  /// OpenSSH asks — so a key added for other hosts only (`ssh-add -h`) is
  /// neither offered nor signed with here. The agent reads every session one
  /// connection is bound to as a hop on a path: a connection of its own for
  /// each client, as each `ssh` opens its own.
  final SSHAgentClient? identityAgent;

  /// Set this field to enable the 'password' authentication method. Return null
  /// to skip to the next available authentication method.
  final SSHPasswordRequestHandler? onPasswordRequest;

  /// Set this field to enable setting new passwords when the server requests
  /// changing password when using the 'password' authentication method. Return
  /// null to skip to the next available authentication method. Leaving it
  /// unset does the same: the password method is given up and authentication
  /// continues with the next available one.
  final SSHChangePasswordRequestHandler? onChangePasswordRequest;

  /// Set this field to enable the 'keyboard-interactive' authentication method.
  /// This may be called multiple times to request additional prompts. Return
  /// null to skip to the next available authentication method.
  final SSHUserInfoRequestHandler? onUserInfoRequest;

  /// The SSH server may send banner message at any time before authentication
  /// is successful. Set this field to receive the banner message.
  final SSHUserauthBannerHandler? onUserauthBanner;

  /// A [Future] that completes normally when the client is connected to the
  // Future<void> get handshake => _handshakeCompleter.future;

  /// Function called when authentication is complete.
  final SSHAuthenticatedHandler? onAuthenticated;

  /// Function called when the server opens an incoming forwarded X11 channel.
  final SSHX11ForwardHandler? onX11Forward;

  /// Optional handler for SSH agent forwarding requests.
  final SSHAgentHandler? agentHandler;

  /// Forwards an ssh-agent to the sessions opened with `forwardAgent: true`:
  /// called for each agent channel the server opens, the connection it
  /// returns bound to this session as forwarded (`session-bind@openssh.com`)
  /// and closed with the channel — one per channel, as OpenSSH's
  /// `ForwardAgent` opens them, so a request left waiting on one holds up no
  /// other. Takes precedence over [agentHandler].
  final Future<SSHAgentClient> Function()? forwardAgent;

  /// The interval at which to send a keep-alive message through the [ping]
  /// method. Set this to null to disable automatic keep-alive messages.
  final Duration? keepAliveInterval;

  /// Keep-alive messages left unanswered before the connection is closed with
  /// an [SSHKeepAliveError], like OpenSSH's `ServerAliveCountMax`. A
  /// connection the network dropped silently (a NAT entry that expired while
  /// the app was suspended, say) is otherwise never noticed.
  final int keepAliveMaxMissed;

  /// Key pairs to use for hostbased authentication.
  final List<SSHKeyPair>? hostbasedIdentities;

  /// Hostname used for hostbased authentication.
  final String? hostName;

  /// Username of clinet host used for hostbased authentication.
  final String? userNameOnClientHost;

  /// Maximum time to wait for the SSH transport handshake to complete. This is
  /// null unless explicitly provided; [defaultHandshakeTimeout] is an opt-in
  /// preset.
  final Duration? handshakeTimeout;

  /// Maximum time to wait for the server while authenticating, once the
  /// transport is ready. Paused while an answer is awaited ([onPasswordRequest],
  /// [onUserInfoRequest], [onChangePasswordRequest], a signer), which a person
  /// may have to give, and started again after it.
  /// This is null unless explicitly provided; [defaultAuthTimeout] is an
  /// opt-in preset.
  final Duration? authTimeout;

  /// Max auth attempts, 20 by default.
  final int maxAuthAttempts;

  /// Function called when additional host keys are received. This is an OpenSSH
  /// extension. May not be called if the server does not support the extension.
  final SSHHostKeysHandler? onHostKeys;

  /// Allow to disable hostkey verification, which can be slow in debug mode.
  final bool disableHostkeyVerification;

  /// Authorities trusted to sign this host's certificate, and the names it
  /// is reached by. A certificate one of them signed that verifies in full is
  /// trusted without asking; any other host key is asked about
  /// ([onCheckHostKey], else [onVerifyHostKey]), a certificate's as its plain
  /// key.
  final SSHHostCertificateTrust? hostCertificateTrust;

  /// Identification string advertised during the SSH version exchange (the part
  /// after `SSH-2.0-`). Defaults to `'DartSSH_2.0'`
  String get ident => _ident;

  /// A [Future] that completes when the transport is closed, or when an error
  /// occurs. After this [Future] completes, [isClosed] will be true and no more
  /// data can be sent or received.
  Future<void> get done => _transport.done;

  /// true if the connection is closed normally or due to an error.
  bool get isClosed => _transport.isClosed;

  SSHClient(
    this.socket, {
    required this.username,
    this.printDebug,
    this.printTrace,
    this.algorithms = const SSHAlgorithms(),
    this.onVerifyHostKey,
    this.onCheckHostKey,
    this.deferAuthentication = false,
    this.identities,
    this.signers,
    this.identityAgent,
    this.hostbasedIdentities,
    this.hostName,
    this.userNameOnClientHost,
    this.onPasswordRequest,
    this.onChangePasswordRequest,
    this.onUserInfoRequest,
    this.onUserauthBanner,
    this.onAuthenticated,
    this.keepAliveInterval = const Duration(seconds: 10),
    this.keepAliveMaxMissed = 3,
    this.handshakeTimeout,
    this.authTimeout,

    /// Maximum authentication attempts. RFC 4252 recommends 20 attempts.
    this.maxAuthAttempts = defaultMaxAuthAttempts,
    this.onHostKeys,
    this.disableHostkeyVerification = false,
    this.hostCertificateTrust,
    this.onX11Forward,
    this.agentHandler,
    this.forwardAgent,
    String ident = 'DartSSH_2.0',
  }) : _ident = _validateIdent(ident) {
    _transport = SSHTransport(
      socket,
      isServer: false,
      printDebug: printDebug,
      printTrace: printTrace,
      algorithms: algorithms,
      onCheckHostKey: _hostKeyCheck(),
      onReady: _handleTransportReady,
      onMessage: _handlePacket,
      disableHostkeyVerification: disableHostkeyVerification,
      hostCertificateTrust: hostCertificateTrust,
      version: _ident,
    );

    _transport.done.then(
      (_) => _handleTransportClosed(null),
      onError: (Object error, StackTrace stackTrace) => _handleTransportClosed(
        error is SSHError ? error : SSHSocketError(error),
        stackTrace,
      ),
    );

    _authenticated.future.catchError(
      (error, stackTrace) => _transport.closeWithError(error, stackTrace),
    );
    // Observed here: a caller that never asks is not handed an uncaught error.
    _hostVerified.future.ignore();

    _identitiesSnapshot = List<SSHKeyPair>.unmodifiable(
      identities ?? const <SSHKeyPair>[],
    );
    _signersSnapshot = List<SSHSigner>.unmodifiable(
      signers ?? const <SSHSigner>[],
    );

    if (hostbasedIdentities != null) {
      for (final key in hostbasedIdentities!) {
        if (isLocalKeyPairSupported(key, sshCryptoBackend)) {
          _hostbasedKeyPairsLeft.add(key);
        }
      }
    }

    _startHandshakeTimer();
  }

  void _startHandshakeTimer() {
    final handshakeTimeout = this.handshakeTimeout;
    if (handshakeTimeout == null ||
        _transportReady ||
        isClosed ||
        _disconnecting) {
      return;
    }
    _handshakeTimeoutTimer?.cancel();
    _handshakeTimeoutTimer = Timer(handshakeTimeout, _handleHandshakeTimeout);
  }

  /// [onCheckHostKey], else [onVerifyHostKey] as a verdict, with
  /// [handshakeTimeout] paused while it is awaited: the user may be asked, and
  /// the time they take is not the network's. Null with neither: the
  /// transport then rejects.
  SSHHostkeyCheckHandler? _hostKeyCheck() {
    final check = onCheckHostKey;
    final verify = onVerifyHostKey;
    if (check == null && verify == null) return null;
    return (type, fingerprint) async {
      _handshakeTimeoutTimer?.cancel();
      _handshakeTimeoutTimer = null;
      try {
        if (check != null) return await check(type, fingerprint);
        return await verify!(type.name, fingerprint)
            ? SSHHostkeyVerdict.accept
            : SSHHostkeyVerdict.reject;
      } finally {
        _startHandshakeTimer();
      }
    };
  }

  static String _validateIdent(String ident) {
    if (ident.isEmpty) {
      throw ArgumentError.value(
        ident,
        'ident',
        'must not be empty',
      );
    }

    if (ident.startsWith('SSH-')) {
      throw ArgumentError.value(
        ident,
        'ident',
        'must not include SSH- prefix',
      );
    }

    if (ident.contains('\r') || ident.contains('\n')) {
      throw ArgumentError.value(
        ident,
        'ident',
        'must not contain carriage return or newline characters',
      );
    }

    return ident;
  }

  final String _ident;

  late final List<SSHKeyPair> _identitiesSnapshot;
  late final List<SSHSigner> _signersSnapshot;

  final _hostbasedKeyPairsLeft = Queue<SSHKeyPair>();
  Timer? _authTimeoutTimer;

  /// The password the server has yet to answer, and the last it refused.
  String? _passwordSent;
  String? _passwordRefused;

  /// Whether [onPasswordRequest] may have another to give.
  var _passwordsLeft = true;

  Timer? _handshakeTimeoutTimer;
  int _authAttempts = 0;

  late final SSHTransport _transport;

  /// A [Completer] that completes when the client has authenticated, or
  /// completes with an error if the client could not authenticate.
  final _authenticated = Completer<void>();

  final _hostVerified = Completer<void>();

  /// [authenticate] was called.
  bool _authenticationAsked = false;

  /// The `ssh-userauth` service was requested: once per connection.
  bool _authPhaseStarted = false;

  /// The server accepted that request.
  bool _serviceAccepted = false;

  final _terminalState = TerminalState();

  late final _globalRequestReplyQueue = AsyncQueue<SSHMessage>(
    terminalState: _terminalState,
  );

  final _channelIdAllocator = SSHChannelIdAllocator();

  /// Channels for which `SSH_MSG_CHANNEL_OPEN` has been sent and a matching
  /// confirmation or failure has not yet been received.
  late final _pendingChannelOpens =
      PendingRequests<SSHChannelId, SSHChannelController>(
    terminalState: _terminalState,
  );

  final _channels = <int, SSHChannelController>{};

  final _authMethodsLeft = Queue<SSHAuthMethod>();

  final _triedAuthMethods = <SSHAuthMethod>{};

  /// Advances whenever authentication moves on, so a credential callback or
  /// signer completing after its attempt was superseded neither sends a stale
  /// request nor closes the connection.
  var _authGeneration = 0;

  bool _isAuthCurrent(int generation) =>
      !isClosed &&
      !_disconnecting &&
      !_authenticated.isCompleted &&
      generation == _authGeneration;

  final _signersLeft = Queue<SSHSigner>();

  /// The key last offered without a signature, until the server answers.
  SSHSigner? _offered;

  /// The public key blob of the signed `publickey` request in flight, so a
  /// `partialSuccess` can drop any remaining fallback signers for the same key.
  Uint8List? _lastSignedPublicKey;

  /// Why the last key the server would have taken was not signed with, for
  /// the error if nothing else works.
  Object? _signError;

  final _remoteForwards = <SSHRemoteForward>{};

  late final _keepAlive = keepAliveInterval != null
      ? SSHKeepAlive(
          ping: ping,
          interval: keepAliveInterval!,
          maxMissed: keepAliveMaxMissed,
          onDead: () => _transport.closeWithError(
            SSHKeepAliveError(
              'No reply to $keepAliveMaxMissed keep-alive messages',
            ),
          ),
        )
      : null;

  SSHAuthMethod? _currentAuthMethod;

  var _transportReady = false;

  var _disconnecting = false;

  Future<void>? _disconnectFuture;

  /// A [Future] that completes when the client has authenticated, or
  /// completes with an error if the client could not authenticate.
  Future<void> get authenticated => _authenticated.future;

  /// Completes once the key exchange is over and the host key verified, with
  /// what closed the connection otherwise ([SSHHostkeyMismatch],
  /// [SSHHostkeyRejected], [SSHHandshakeError], [SSHSocketError], …). With
  /// [disableHostkeyVerification] it completes with no check made.
  Future<void> get hostVerified => _hostVerified.future;

  /// Identification string sent by the other side. For example,
  /// "SSH-2.0-OpenSSH_7.4p1". May be null if the handshake has not yet
  /// completed.
  String? get remoteVersion => _transport.remoteVersion;

  /// Request connections to a port on the other side be forwarded to the local
  /// side.
  /// Set [host] to null to listen on all interfaces, `"0.0.0.0"` to
  /// listen on all IPv4 interfaces, `"::"` to listen on all IPv6 interfaces,
  /// and `"localhost"` to listen on the loopback interface on all protocols.
  /// Set [port] to null to listen on a random port.
  Future<SSHRemoteForward?> forwardRemote({
    String? host,
    int? port,
    SSHRemoteConnectionFilter? filter,
  }) async {
    await _authenticated.future;

    // Lisning on all interfaces if not specified.
    host ??= '';

    // Lisning on a random port if not specified.
    port ??= 0;

    final reply = await _sendGlobalRequest(
      SSH_Message_Global_Request.tcpipForward(host, port),
    );

    // The connection may have ended since the server replied.
    _terminalState.throwIfTerminated();

    if (reply is SSH_Message_Request_Failure) return null;

    if (reply is! SSH_Message_Request_Success) {
      throw SSHStateError('Unexpected reply to tcpip-forward request: $reply');
    }

    final reader = SSHMessageReader(reply.requestData);
    final assignedPort = port != 0 ? port : reader.readUint32();

    final remoteForward = SSHRemoteForward(this, host, assignedPort, filter);
    _remoteForwards.add(remoteForward);

    return remoteForward;
  }

  /// Cancel a previous request to forward connections to a port on the other
  /// side. Returns [true] if successful, [false] otherwise.
  /// See also: [forwardRemote].
  Future<bool> cancelForwardRemote(SSHRemoteForward forward) async {
    await _authenticated.future;

    if (!_remoteForwards.remove(forward)) return false;
    forward._connections.close();

    final reply = await _sendGlobalRequest(
      SSH_Message_Global_Request.cancelTcpipForward(
        bindAddress: forward.host,
        bindPort: forward.port,
      ),
    );

    if (reply is SSH_Message_Request_Failure) {
      return false;
    }

    return true;
  }

  /// Forward connections to a [localHost]:[localPort] to [remoteHost]:[remotePort]
  /// [localHost] and [localPort] are only required by the protocol and do not
  /// need to be specified in most cases.
  Future<SSHForwardChannel> forwardLocal(
    String remoteHost,
    int remotePort, {
    String localHost = 'localhost',
    int localPort = 0,
  }) async {
    await _authenticated.future;
    final channelController = await _openForwardLocalChannel(
      localHost,
      localPort,
      remoteHost,
      remotePort,
    );
    return SSHForwardChannel(channelController.channel);
  }

  /// Start a local SOCKS5 server that forwards outbound `CONNECT` requests
  /// through this SSH connection.
  ///
  /// This is similar to `ssh -D`. Only SOCKS5 with `NO AUTH` and `CONNECT`
  /// is supported. Use [filter] to optionally deny specific target
  /// destinations. Use [options] to tune timeouts and connection limits.
  ///
  /// The server closes automatically when the SSH connection ends.
  ///
  /// Not supported on platforms without `dart:io`.
  Future<SSHDynamicForward> forwardDynamic({
    String bindHost = '127.0.0.1',
    int? bindPort,
    SSHDynamicForwardOptions options = const SSHDynamicForwardOptions(),
    SSHDynamicConnectionFilter? filter,
  }) async {
    await _authenticated.future;
    _terminalState.throwIfTerminated();
    final forward = await startDynamicForward(
      bindHost: bindHost,
      bindPort: bindPort,
      options: options,
      filter: filter,
      dial: forwardLocal,
    );
    // Closes immediately if the connection ended while binding.
    _transport.done.whenComplete(forward.close).ignore();
    return forward;
  }

  /// Forward local connections to a remote Unix domain socket at
  /// [remoteSocketPath] on the remote side via a
  /// `direct-streamlocal@openssh.com` channel.
  ///
  /// This is the equivalent of `ssh -L localPort:remoteSocketPath`.
  Future<SSHForwardChannel> forwardLocalUnix(
    String remoteSocketPath,
  ) async {
    await _authenticated.future;
    final channelController = await _openForwardLocalUnixChannel(
      remoteSocketPath,
    );
    return SSHForwardChannel(channelController.channel);
  }

  /// Sessions that asked for the agent and are still open: an agent channel
  /// the server opens with none of them is one nothing asked for, and is
  /// refused rather than handed the agent.
  var _agentSessions = 0;

  void _requestAgentForwarding(SSHChannelController channel) {
    if (agentHandler == null && forwardAgent == null) return;
    _agentSessions++;
    channel.channel.done.whenComplete(() => _agentSessions--).ignore();
    channel.sendAgentForwardingRequest();
  }

  /// Execute [command] on the remote side. Returns a [SSHChannel] that can be
  /// used to read and write to the remote side.
  ///
  /// [forwardAgent] gives the session [agentHandler]'s or [this.forwardAgent]'s
  /// agent: whoever runs as the user there can sign with it while it is open,
  /// so only a session that needs it should ask.
  Future<SSHSession> execute(
    String command, {
    SSHPtyConfig? pty,
    SSHX11Config? x11,
    Map<String, String>? environment,
    bool forwardAgent = false,
  }) async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();

    if (environment != null) {
      for (var pair in environment.entries) {
        final envOk = await channelController.sendEnv(pair.key, pair.value);
        if (!envOk) {
          channelController.close();
          throw SSHChannelRequestError(
            'Failed to set environment variable: ${pair.key}',
          );
        }
      }
    }

    if (forwardAgent) _requestAgentForwarding(channelController);

    if (pty != null) {
      final ptyOk = await channelController.sendPtyReq(
        terminalType: pty.type,
        terminalWidth: pty.width,
        terminalHeight: pty.height,
        terminalPixelWidth: pty.pixelWidth,
        terminalPixelHeight: pty.pixelHeight,
      );
      if (!ptyOk) {
        channelController.close();
        throw SSHChannelRequestError('Failed to start pty');
      }
    }

    if (x11 != null) {
      final x11Ok = await channelController.sendX11Req(
        singleConnection: x11.singleConnection,
        authenticationProtocol: x11.authenticationProtocol,
        authenticationCookie: x11.authenticationCookie,
        screenNumber: x11.screenNumber,
      );
      if (!x11Ok) {
        channelController.close();
        throw SSHChannelRequestError('Failed to request x11 forwarding');
      }
    }

    final success = await channelController.sendExec(command);
    if (!success) {
      channelController.close();
      throw SSHChannelRequestError('Failed to execute');
    }

    return SSHSession(channelController.channel);
  }

  /// Start a shell on the remote side. Returns a [SSHSession] that can be
  /// used to read, write and control the pty on the remote side.
  ///
  /// [forwardAgent] as for [execute].
  Future<SSHSession> shell({
    SSHPtyConfig? pty = const SSHPtyConfig(),
    SSHX11Config? x11,
    Map<String, String>? environment,
    bool forwardAgent = false,
  }) async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();

    if (environment != null) {
      for (var pair in environment.entries) {
        final envOk = await channelController.sendEnv(pair.key, pair.value);
        if (!envOk) {
          channelController.close();
          throw SSHChannelRequestError(
            'Failed to set environment variable: ${pair.key}',
          );
        }
      }
    }

    if (forwardAgent) _requestAgentForwarding(channelController);

    if (pty != null) {
      final ok = await channelController.sendPtyReq(
        terminalType: pty.type,
        terminalWidth: pty.width,
        terminalHeight: pty.height,
        terminalPixelWidth: pty.pixelWidth,
        terminalPixelHeight: pty.pixelHeight,
      );
      if (!ok) {
        channelController.close();
        throw SSHChannelRequestError('Failed to start pty');
      }
    }

    if (x11 != null) {
      final x11Ok = await channelController.sendX11Req(
        singleConnection: x11.singleConnection,
        authenticationProtocol: x11.authenticationProtocol,
        authenticationCookie: x11.authenticationCookie,
        screenNumber: x11.screenNumber,
      );
      if (!x11Ok) {
        channelController.close();
        throw SSHChannelRequestError('Failed to request x11 forwarding');
      }
    }

    if (!await channelController.sendShell()) {
      channelController.close();
      throw SSHChannelRequestError('Failed to start shell');
    }

    return SSHSession(channelController.channel);
  }

  Future<void> subsystem(String subsystem) async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();
    channelController.sendSubsystem(subsystem);
  }

  /// Open a new SFTP session. Returns a [SftpClient] that can be used to
  /// interact with the remote side.
  Future<SftpClient> sftp() async {
    await _authenticated.future;

    final channelController = await _openSessionChannel();
    final success = await channelController.sendSubsystem('sftp');
    if (!success) {
      channelController.close();
      _channels.remove(channelController.localId);
      _channelIdAllocator.release(channelController.localId);
      throw SSHChannelRequestError('sftp subsystem request failed');
    }

    return SftpClient(
      channelController.channel,
      printDebug: printDebug,
      printTrace: printTrace,
    );
  }

  /// Create a new [SSHHttpClient] that can be used to make HTTP requests
  /// that are tunneled over the SSH connection. The returned [SSHHttpClient]
  /// is a very basic implementation, only intended for making simple requests.
  SSHHttpClient httpClient({Duration? idleTimeout}) {
    return SSHHttpClient(this, idleTimeout: idleTimeout);
  }

  /// Execute [command] on the remote side non-interactively. Returns a
  /// [Future<Uint8List>] that completes with the combined command output.
  /// This is a convenience method over [execute]. If [stdout] is false,
  /// the standard output of the command will be ignored. If [stderr] is
  /// false, the standard error of the command will be ignored.
  ///
  /// Use [runWithResult] when you need separate stdout/stderr bytes or exit
  /// metadata (`exitCode`/`exitSignal`).
  Future<Uint8List> run(
    String command, {
    bool runInPty = false,
    bool stdout = true,
    bool stderr = true,
    Map<String, String>? environment,
    bool forwardAgent = false,
  }) async {
    final result = await runWithResult(
      command,
      runInPty: runInPty,
      stdout: stdout,
      stderr: stderr,
      environment: environment,
      forwardAgent: forwardAgent,
    );

    return result.output;
  }

  /// Execute [command] on the remote side non-interactively and return
  /// output together with exit metadata.
  Future<SSHRunResult> runWithResult(
    String command, {
    bool runInPty = false,
    bool stdout = true,
    bool stderr = true,
    Map<String, String>? environment,
    bool forwardAgent = false,
  }) async {
    final session = await execute(
      command,
      pty: runInPty ? const SSHPtyConfig() : null,
      environment: environment,
      forwardAgent: forwardAgent,
    );

    final outputBuilder = BytesBuilder(copy: false);
    final stdoutBuilder = BytesBuilder(copy: false);
    final stderrBuilder = BytesBuilder(copy: false);
    final stdoutDone = Completer<void>();
    final stderrDone = Completer<void>();

    final stdoutSub = session.stdout.listen(
      stdout
          ? (data) {
              outputBuilder.add(data);
              stdoutBuilder.add(data);
            }
          : (_) {},
      onDone: () {
        if (!stdoutDone.isCompleted) stdoutDone.complete();
      },
      onError: (Object error, StackTrace stackTrace) {
        if (!stdoutDone.isCompleted) {
          stdoutDone.completeError(error, stackTrace);
        }
      },
      cancelOnError: true,
    );

    final stderrSub = session.stderr.listen(
      stderr
          ? (data) {
              outputBuilder.add(data);
              stderrBuilder.add(data);
            }
          : (_) {},
      onDone: () {
        if (!stderrDone.isCompleted) stderrDone.complete();
      },
      onError: (Object error, StackTrace stackTrace) {
        if (!stderrDone.isCompleted) {
          stderrDone.completeError(error, stackTrace);
        }
      },
      cancelOnError: true,
    );

    try {
      await Future.wait(
        [stdoutDone.future, stderrDone.future],
        eagerError: true,
      );
      await session.done;
    } catch (_) {
      stdoutDone.future.ignore();
      stderrDone.future.ignore();
      await stdoutSub.cancel();
      await stderrSub.cancel();
      session.close();
      rethrow;
    }

    return SSHRunResult(
      output: outputBuilder.takeBytes(),
      stdout: stdoutBuilder.takeBytes(),
      stderr: stderrBuilder.takeBytes(),
      exitCode: session.exitCode,
      exitSignal: session.exitSignal,
    );
  }

  /// Send a empty message to the server to keep the connection alive.
  Future<void> ping() async {
    await _authenticated.future;
    await _sendGlobalRequest(SSH_Message_Global_Request.keepAlive());
  }

  /// Shutdown the entire SSH connection. Sessions and channels will also be
  /// closed immediately.
  void close() {
    _handshakeTimeoutTimer?.cancel();
    _handshakeTimeoutTimer = null;
    _authTimeoutTimer?.cancel();
    _authTimeoutTimer = null;
    _keepAlive?.stop();
    _passwordSent = null;
    _passwordRefused = null;
    final error = SSHStateError('SSH client closed');
    _terminatePendingOperations(error);
    _closeRemoteForwards();
    _closeChannels(error);
    _transport.close();
  }

  /// Sends `SSH_MSG_DISCONNECT` (`BY_APPLICATION`) and then closes, so the
  /// peer sees a clean protocol-level teardown instead of inferring it from
  /// TCP closure (RFC 4253 §11.1).
  ///
  /// Safe to call even if the transport has already died or called
  /// concurrently: any send or flush failure falls through to [close], and no
  /// further packets are sent or processed after `SSH_MSG_DISCONNECT`.
  Future<void> disconnect() => _disconnectFuture ??= _disconnect();

  Future<void> _disconnect() async {
    if (_transport.isClosed) {
      close();
      return;
    }
    _disconnecting = true;
    _handshakeTimeoutTimer?.cancel();
    _handshakeTimeoutTimer = null;
    _authTimeoutTimer?.cancel();
    _authTimeoutTimer = null;
    _keepAlive?.stop();
    _passwordSent = null;
    _passwordRefused = null;

    try {
      final disconnectMessage = SSH_Message_Disconnect.fromReason(
        SSHDisconnectReason.byApplication,
      );
      try {
        printTrace?.call('-> $socket: $disconnectMessage');
      } catch (_) {
        // Logging failures must not prevent protocol teardown.
      }
      final disconnectFuture = _transport.disconnect(
        disconnectMessage.encode(),
      );

      // Tear down client-side state synchronously once DISCONNECT has been
      // handed to the transport so active channels, pending waiters, and
      // forwards fail immediately without sending post-DISCONNECT packets or
      // waiting on a slow socket flush.
      final error = SSHStateError('SSH client closed');
      _terminatePendingOperations(error);
      _closeRemoteForwards();
      _closeChannels(error);

      await disconnectFuture;
    } catch (_) {
      // Fall through to close() below so teardown always completes cleanly.
    } finally {
      try {
        close();
      } catch (_) {}
    }
  }

  /// Force flush any buffered outgoing data to the socket.
  Future<void> flush() async {
    await _transport.flush();
  }

  /// Close all channels that are currently open.
  void _closeChannels([Object? error, StackTrace? stackTrace]) {
    for (final channel in _channels.values) {
      channel.destroy(error, stackTrace);
      _channelIdAllocator.release(channel.localId);
    }

    _channels.clear();
  }

  void _closeRemoteForwards() {
    for (final forward in _remoteForwards) {
      if (!forward._connections.isClosed) {
        forward._connections.close();
      }
    }
    _remoteForwards.clear();
  }

  void _terminatePendingOperations(Object error, [StackTrace? stackTrace]) {
    _globalRequestReplyQueue.closeWithError(error, stackTrace);

    for (final id in _pendingChannelOpens.keys) {
      _channelIdAllocator.release(id);
    }
    _pendingChannelOpens.closeWithError(error, stackTrace);
  }

  Future<SSHMessage> _sendGlobalRequest(SSHMessage request) async {
    final reply = _globalRequestReplyQueue.next;
    try {
      _sendMessage(request);
    } catch (error, stackTrace) {
      if (reply is Future<SSHMessage>) reply.ignore();
      _terminatePendingOperations(error, stackTrace);
      rethrow;
    }
    return await reply;
  }

  void _handleTransportReady() {
    printDebug?.call('SSHClient._onTransportReady');
    if (_disconnecting) return;
    _transportReady = true;
    _handshakeTimeoutTimer?.cancel();
    _handshakeTimeoutTimer = null;
    if (!_hostVerified.isCompleted) _hostVerified.complete();
    if (!deferAuthentication || _authenticationAsked) _beginAuthPhase();
  }

  /// Starts authentication on a client made with [deferAuthentication], now
  /// or once the host key is verified. Calling it again does nothing.
  void authenticate() {
    if (!deferAuthentication) {
      throw StateError('authenticate() needs deferAuthentication: true');
    }
    if (_authenticationAsked) return;
    _authenticationAsked = true;
    if (_transportReady && !_transport.isClosed && !_disconnecting) {
      _beginAuthPhase();
    }
  }

  void _beginAuthPhase() {
    if (_authPhaseStarted || _disconnecting) return;
    _authPhaseStarted = true;
    _startAuthTimer();
    _requestAuthentication();
  }

  void _startAuthTimer() {
    final authTimeout = this.authTimeout;
    if (authTimeout == null ||
        _authenticated.isCompleted ||
        isClosed ||
        _disconnecting) {
      return;
    }
    _authTimeoutTimer?.cancel();
    _authTimeoutTimer = Timer(authTimeout, _handleAuthTimeout);
  }

  /// What [ask] answers, with [authTimeout] paused: the user may be asked, and
  /// the time they take is not the network's.
  ///
  /// Scoped to the current [_authGeneration] so a superseded callback settling
  /// later never restarts [authTimeout] during a newer interactive prompt.
  Future<T> _asked<T>(FutureOr<T> Function() ask) async {
    final generation = _authGeneration;
    _authTimeoutTimer?.cancel();
    _authTimeoutTimer = null;
    try {
      return await ask();
    } finally {
      if (_isAuthCurrent(generation)) {
        _startAuthTimer();
      }
    }
  }

  void _handleTransportClosed(SSHError? error, [StackTrace? stackTrace]) {
    printDebug?.call('SSHClient._onTransportClosed');
    if (!_hostVerified.isCompleted) {
      _hostVerified.completeError(
        error ?? SSHHandshakeError(_transport.handshakeClosedReason()),
      );
    }
    _handshakeTimeoutTimer?.cancel();
    _handshakeTimeoutTimer = null;
    _authTimeoutTimer?.cancel();
    _authTimeoutTimer = null;
    _passwordSent = null;
    _passwordRefused = null;
    if (!_authenticated.isCompleted) {
      final currentMethod = _currentAuthMethod != null
          ? "Current method: ${_currentAuthMethod!.name}"
          : "No auth method tried";
      final attempts = _authAttempts > 0
          ? "After $_authAttempts attempts"
          : "No attempts made";

      _authenticated.completeError(
        SSHAuthAbortError(
            'Connection closed before authentication. $currentMethod. $attempts',
            error),
      );
    }
    _keepAlive?.stop();

    final terminalError = error ?? SSHStateError('SSH connection closed');
    _terminatePendingOperations(terminalError, stackTrace);
    _closeRemoteForwards();

    try {
      _closeChannels(terminalError, stackTrace);
    } catch (e) {
      printDebug?.call("SSHClient::_handleTransportClosed - error: $e");
    }
  }

  /// Whether strict key exchange (Terrapin mitigation) was negotiated.
  bool get strictKex => _transport.strictKex;

  bool _handlePacket(Uint8List payload) {
    if (_disconnecting) return true;
    return _dispatchMessage(payload);
  }

  /// Handles a raw SSH packet. This method is only exposed for testing purposes.
  @visibleForTesting
  void handlePacket(Uint8List packet) => _handlePacket(packet);

  @visibleForTesting
  SSHChannelController acceptChannelForTesting({
    required SSHChannelId localChannelId,
    required SSHChannelId remoteChannelId,
    required int remoteInitialWindowSize,
    required int remoteMaximumPacketSize,
  }) {
    return _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: remoteChannelId,
      remoteInitialWindowSize: remoteInitialWindowSize,
      remoteMaximumPacketSize: remoteMaximumPacketSize,
    );
  }

  void _sendMessage(SSHMessage message) {
    if (_disconnecting) {
      throw SSHStateError('SSH client is disconnecting');
    }
    printTrace?.call('-> $socket: $message');
    _transport.sendPacket(message.encode());
  }

  /// What a channel sends through: [_sendMessage], except that once the
  /// transport has closed (or disconnect has been sent) the message is dropped
  /// instead of throwing.
  ///
  /// A channel outlives its transport by a moment — its upload loop can wake
  /// with data before the close reaches it, and destroying it sends EOF —
  /// and in neither is there a caller to take the error: the upload loop runs
  /// unawaited, so it went to the zone (SERVERBOX-M), and in `destroy()` it
  /// left that channel undone and the rest of [_closeChannels] skipped. With
  /// the transport gone nothing can reach the far end anyway, and the channel
  /// reports its end through `done`.
  void _sendChannelMessage(SSHMessage message) {
    if (_disconnecting || _transport.isClosed) return;
    _sendMessage(message);
  }

  void _catch(FutureOr<dynamic> Function() fn) {
    Future.sync(fn).catchError((e, st) {
      if (!_disconnecting) {
        _transport.closeWithError(SSHInternalError(e), st);
      }
    });
  }

  /// Like [_catch], but scoped to the current authentication attempt so a
  /// late failure from a superseded callback never tears down a connection
  /// that has since moved on, authenticated, or closed.
  void _catchAuth(FutureOr<dynamic> Function() fn) {
    final generation = _authGeneration;
    Future.sync(fn).catchError((e, st) {
      if (_isAuthCurrent(generation)) {
        _transport.closeWithError(SSHInternalError(e), st);
      }
    });
  }

  bool _dispatchMessage(Uint8List message) {
    final messageId = SSHMessage.readMessageId(message);
    switch (messageId) {
      case SSH_Message_Service_Accept.messageId:
        _handleServiceAccept(message);
        return true;
      case SSH_Message_Userauth_Success.messageId:
        _handleUserauthSuccess();
        return true;
      case SSH_Message_Userauth_Failure.messageId:
        _handleUserauthFailure(message);
        return true;
      case SSH_Message_Userauth_Passwd_ChangeReq.messageId:
        _handleUserauthIntermidiate(message);
        return true;
      case SSH_Message_Userauth_Banner.messageId:
        _handleUserauthBanner(message);
        return true;
      case SSH_Message_Global_Request.messageId:
        _handleGlobalRequest(message);
        return true;
      case SSH_Message_Request_Success.messageId:
        _handleGlobalRequestSuccess(message);
        return true;
      case SSH_Message_Request_Failure.messageId:
        _handleGlobalRequestFailure(message);
        return true;
      case SSH_Message_Channel_Open.messageId:
        _handleChannelOpen(message);
        return true;
      case SSH_Message_Channel_Confirmation.messageId:
        _handleChannelConfirmation(message);
        return true;
      case SSH_Message_Channel_Open_Failure.messageId:
        _handleChannelOpenFailure(message);
        return true;
      case SSH_Message_Channel_Window_Adjust.messageId:
        _handleChannelWindowAdjust(message);
        return true;
      case SSH_Message_Channel_Success.messageId:
        _handleChannelSuccess(message);
        return true;
      case SSH_Message_Channel_Failure.messageId:
        _handleChannelFailure(message);
        return true;
      case SSH_Message_Channel_Data.messageId:
        _handleChannelData(message);
        return true;
      case SSH_Message_Channel_Extended_Data.messageId:
        _handleChannelExtendedData(message);
        return true;
      case SSH_Message_Channel_EOF.messageId:
        _handleChannelEOF(message);
        return true;
      case SSH_Message_Channel_Close.messageId:
        _handleChannelClose(message);
        return true;
      case SSH_Message_Channel_Request.messageId:
        _handleChannelRequest(message);
        return true;
      default:
        printDebug?.call('unknown messageId: $messageId');
        return false;
    }
  }

  void _handleServiceAccept(Uint8List payload) {
    final message = SSH_Message_Service_Accept.decode(payload);
    printTrace?.call('<- $socket: $message');

    switch (message.serviceName) {
      case 'ssh-userauth':
        // Only the answer to this client's one request: an unasked accept
        // would start authentication on a client told to wait
        // ([deferAuthentication]), or start it over.
        if (!_authPhaseStarted || _serviceAccepted) {
          _transport.closeWithError(
              SSHStateError('Server accepted a service never requested'));
          return;
        }
        _serviceAccepted = true;
        return _startAuthentication();
      default:
        printDebug?.call('Unknown serviceName: ${message.serviceName}');
        _transport.closeWithError(SSHStateError(
            'Server accepted unknown service: ${message.serviceName}'));
    }
  }

  void _handleUserauthSuccess() {
    if (isClosed || _disconnecting || _authenticated.isCompleted) return;
    printTrace?.call('<- $socket: SSH_Message_Userauth_Success');
    printDebug?.call('SSHClient._handleUserauthSuccess');
    _authTimeoutTimer?.cancel();
    _authTimeoutTimer = null;
    _passwordSent = null;
    _passwordRefused = null;
    _authenticated.complete();
    onAuthenticated?.call();
    if (!isClosed && !_disconnecting) {
      _keepAlive?.start();
    }
  }

  void _handleHandshakeTimeout() {
    if (_authenticated.isCompleted || _transportReady) return;

    _handshakeTimeoutTimer = null;
    final error = SSHHandshakeError('Handshake timed out');
    final stackTrace = StackTrace.current;
    _authenticated.completeError(error, stackTrace);
    _transport.closeWithError(error, stackTrace);
  }

  void _handleAuthTimeout() {
    if (_authenticated.isCompleted) return;

    _authTimeoutTimer = null;
    _passwordSent = null;
    _passwordRefused = null;
    final error = SSHAuthAbortError('Authentication timed out');
    final stackTrace = StackTrace.current;
    _authenticated.completeError(error, stackTrace);
    _transport.closeWithError(error, stackTrace);
  }

  void _handleUserauthFailure(Uint8List payload) {
    if (isClosed || _authenticated.isCompleted) return;
    _authGeneration++;
    final message = SSH_Message_Userauth_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    printDebug?.call('SSHClient._handleUserauthFailure');
    _offered = null;
    final signedKey = _lastSignedPublicKey;
    _lastSignedPublicKey = null;
    if (message.partialSuccess && signedKey != null) {
      _signersLeft.removeWhere((s) => _samePublicKey(s.publicKey, signedKey));
    }
    if (message.partialSuccess) {
      _passwordRefused = null;
      _passwordsLeft = true;
    } else if (_currentAuthMethod == SSHAuthMethod.password) {
      _passwordRefused = _passwordSent;
    }
    _passwordSent = null;

    // RFC 4252: Process the list of methods that can continue
    final availableMethods = message.methodsLeft;
    printDebug?.call('Server supports methods: ${availableMethods.join(', ')}');

    // Update our authentication strategy based on server's response
    _updateAuthMethodsBasedOnServerResponse(
        availableMethods, message.partialSuccess);

    if (_currentAuthMethod != null &&
        !_authMethodsLeft.contains(_currentAuthMethod)) {
      _currentAuthMethod = null;
    }

    _tryNextAuthMethod();
  }

  void _handleUserauthIntermidiate(Uint8List payload) {
    if (isClosed || _authenticated.isCompleted) return;
    _authGeneration++;
    printDebug?.call('SSHClient._handleUserauthIntermidiate');

    switch (_currentAuthMethod) {
      case SSHAuthMethod.password:
        return _catchAuth(() => _handleUserauthPasswordChangeRequest(payload));
      case SSHAuthMethod.keyboardInteractive:
        return _catchAuth(() => _handleUserauthInfoRequest(payload));
      case SSHAuthMethod.publicKey:
        return _catchAuth(() => _handleUserauthPkOk(payload));
      default:
        printDebug?.call('unknown auth method: $_currentAuthMethod');
    }
  }

  Future<void> _handleUserauthPasswordChangeRequest(Uint8List payload) async {
    final generation = _authGeneration;
    printDebug?.call('SSHClient._handleUserauthPasswordChangeRequest');

    // RFC 4252: Password change should be disabled if no confidentiality or MAC
    if (!_hasConfidentiality || !_hasMacProtection) {
      printDebug
          ?.call('Refusing password change - insufficient transport security');
      _passwordsLeft = false;
      _passwordSent = null;
      _tryNextAuthMethod();
      return;
    }

    final message = SSH_Message_Userauth_Passwd_ChangeReq.decode(payload);
    printTrace?.call('<- $socket: $message');

    // A server may ask for a new password whether or not the application can
    // supply one, so a missing handler declines the change like a null reply.
    final handler = onChangePasswordRequest;
    final response =
        handler == null ? null : await _asked(() => handler(message.prompt));
    if (!_isAuthCurrent(generation)) return;
    if (response == null) {
      printDebug?.call('Password change declined, trying next method');
      _passwordsLeft = false;
      _passwordSent = null;
      return _tryNextAuthMethod();
    }

    _passwordSent = response.newPassword;
    _sendMessage(SSH_Message_Userauth_Request.newPassword(
      user: username,
      oldPassword: response.oldPassword,
      newPassword: response.newPassword,
    ));
  }

  Future<void> _handleUserauthInfoRequest(Uint8List payload) async {
    final generation = _authGeneration;
    printDebug?.call('SSHClient._handleUserauthInfoRequest');
    final message = SSH_Message_Userauth_InfoRequest.decode(payload);
    printTrace?.call('<- $socket: $message');

    final responses = await _asked(
      () => onUserInfoRequest!(
        SSHUserInfoRequest(message.name, message.instruction, message.prompts),
      ),
    );
    if (!_isAuthCurrent(generation)) return;

    if (responses == null) return _tryNextAuthMethod();

    if (responses.length != message.prompts.length) {
      throw ArgumentError(
        'responses.length (${responses.length}) != message.prompts.length (${message.prompts.length})',
      );
    }

    _sendMessage(SSH_Message_Userauth_InfoResponse(responses: responses));
  }

  void _handleUserauthBanner(Uint8List payload) {
    final message = SSH_Message_Userauth_Banner.decode(payload);
    printTrace?.call('<- $socket: $message');

    // RFC 4252: Apply control character filtering to prevent terminal attacks
    final sanitizedMessage = _sanitizeBannerMessage(message.message);
    printDebug?.call(
        'Received authentication banner (${message.message.length} chars, ${sanitizedMessage.length} after sanitization)');

    onUserauthBanner?.call(sanitizedMessage);
  }

  void _handleGlobalRequest(Uint8List payload) {
    final message = SSH_Message_Global_Request.decode(payload);
    printTrace?.call('<- $socket: $message');

    bool handled = false;
    switch (message.requestName) {
      case 'hostkeys-00@openssh.com':
        // This request type typically has wantReply = false.
        _handleGlobalRequestHostkey(message);
        handled = true;
        break;
      default:
        printDebug?.call(
            'Received unhandled global request "${message.requestName}".');
        break;
    }

    if (!handled && message.wantReply) {
      _sendMessage(SSH_Message_Request_Failure());
    }
  }

  void _handleGlobalRequestHostkey(SSH_Message_Global_Request request) {
    printDebug?.call('SSHClient._handleGlobalRequestHostkey');
    if (onHostKeys != null) {
      // This assumes that SSH_Message_Global_Request.decode correctly populates
      // request.hostKeys and that the hostKeys field (List<SSHHostKey>?)
      // is available in the SSH_Message_Global_Request class from msg_request.dart.
      if (request.hostKeys != null && request.hostKeys!.isNotEmpty) {
        onHostKeys!(request.hostKeys!);
      } else {
        printDebug?.call(
            'Received hostkeys-00@openssh.com request with no host keys or hostKeys field not populated.');
      }
    } else {
      printDebug?.call(
          'Received hostkeys-00@openssh.com but no onHostKeys handler is set.');
    }
    // hostkeys-00@openssh.com global request has wantReply=false,
    // so no SSH_Message_Request_Success or Failure is sent.
  }

  void _handleGlobalRequestSuccess(Uint8List payload) {
    final message = SSH_Message_Request_Success.decode(payload);
    printTrace?.call('<- $socket: $message');
    _globalRequestReplyQueue.add(message);
  }

  void _handleGlobalRequestFailure(Uint8List payload) {
    final message = SSH_Message_Request_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    _globalRequestReplyQueue.add(message);
  }

  void _handleChannelOpen(Uint8List payload) {
    final message = SSH_Message_Channel_Open.decode(payload);
    printTrace?.call('<- $socket: $message');

    switch (message.channelType) {
      case 'forwarded-tcpip':
        return _handleForwardedTcpipChannelOpen(message);
      case 'x11':
        return _handleX11ChannelOpen(message);
      case 'auth-agent@openssh.com':
        return _handleAgentChannelOpen(message);
    }

    printDebug?.call('unknown channelType: ${message.channelType}');
    final reply = SSH_Message_Channel_Open_Failure(
      recipientChannel: message.senderChannel,
      reasonCode: SSH_Message_Channel_Open_Failure.codeUnknownChannelType,
      description: 'unknown channel type: ${message.channelType}',
    );
    _sendMessage(reply);
  }

  void _handleForwardedTcpipChannelOpen(SSH_Message_Channel_Open message) {
    printDebug?.call('SSHClient._handleTcpipForwardChannelOpen');

    final remoteForward = _findRemoteForward(message.host!, message.port!);

    if (remoteForward == null) {
      printDebug?.call('unknown remote forward: $message');
      final reply = SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode: SSH_Message_Channel_Open_Failure.codeUnknownChannelType,
        description: 'unknown remote forward: $message',
      );
      _sendMessage(reply);
      return;
    }

    if (remoteForward.filter != null) {
      if (!remoteForward.filter!(message.host!, message.port!)) {
        printDebug?.call('remote forward rejected by filter: $message');
        final reply = SSH_Message_Channel_Open_Failure(
          recipientChannel: message.senderChannel,
          reasonCode: 1, // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
          description: 'rejected by filter',
        );
        _sendMessage(reply);
        return;
      }
    }

    final localChannelId = _channelIdAllocator.allocate();

    final confirmation = SSH_Message_Channel_Confirmation(
      recipientChannel: message.senderChannel,
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      data: Uint8List(0),
    );

    final channelController = _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );

    _sendMessage(confirmation);

    remoteForward._connections.add(
      SSHForwardChannel(channelController.channel),
    );
  }

  void _handleX11ChannelOpen(SSH_Message_Channel_Open message) {
    printDebug?.call('SSHClient._handleX11ChannelOpen');

    if (onX11Forward == null) {
      final reply = SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode: 1, // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED
        description: 'x11 forwarding not enabled',
      );
      _sendMessage(reply);
      return;
    }

    final localChannelId = _channelIdAllocator.allocate();

    final confirmation = SSH_Message_Channel_Confirmation(
      recipientChannel: message.senderChannel,
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      data: Uint8List(0),
    );

    final channelController = _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );

    _sendMessage(confirmation);

    onX11Forward!(
      SSHX11Channel(
        channelController.channel,
        originatorIP: message.originatorIP ?? '',
        originatorPort: message.originatorPort ?? 0,
      ),
    );
  }

  void _handleAgentChannelOpen(SSH_Message_Channel_Open message) {
    final handler = agentHandler;
    final forward = forwardAgent;
    if ((handler == null && forward == null) || _agentSessions == 0) {
      final reply = SSH_Message_Channel_Open_Failure(
        recipientChannel: message.senderChannel,
        reasonCode:
            SSH_Message_Channel_Open_Failure.codeAdministrativelyProhibited,
        description: 'agent forwarding not requested',
      );
      _sendMessage(reply);
      return;
    }

    final localChannelId = _channelIdAllocator.allocate();
    final confirmation = SSH_Message_Channel_Confirmation(
      recipientChannel: message.senderChannel,
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      data: Uint8List(0),
    );

    final channelController = _acceptChannel(
      localChannelId: localChannelId,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );

    _sendMessage(confirmation);

    if (forward == null) {
      SSHAgentChannel(
        channelController.channel,
        handler!,
        printDebug: printDebug,
      );
      return;
    }
    _catch(() async {
      final SSHAgentClient agent;
      try {
        agent = await forward();
      } catch (e) {
        printDebug?.call('SSHClient: no agent to forward: $e');
        channelController.close();
        return;
      }
      final binding = _transport.sessionBinding;
      try {
        if (binding != null) await agent.bind(binding, forwarding: true);
      } catch (e) {
        printDebug?.call('SSHClient: the agent did not bind: $e');
      }
      var finished = false;
      SSHAgentChannel(
        channelController.channel,
        agent,
        printDebug: printDebug,
        onDone: () {
          finished = true;
          agent.close();
        },
      );
      // An agent gone (restarted, timed out) answers nothing more: the
      // channel goes with it, as OpenSSH closes it with its socket. Not once
      // the channel has finished, whose last answers may still be on their way.
      unawaited(
        agent.done.then((_) {
          if (!finished) channelController.destroy();
        }),
      );
    });
  }

  /// Finds a remote forward that matches the given host and port.
  SSHRemoteForward? _findRemoteForward(String host, int port) {
    final result = _remoteForwards.where(
      (forward) =>
          forward.host == host &&
          forward.port == port &&
          // Until the server is told to stop, it goes on sending them.
          !forward._connections.isClosed,
    );
    return result.isEmpty ? null : result.first;
  }

  void _handleChannelConfirmation(Uint8List payload) {
    final message = SSH_Message_Channel_Confirmation.decode(payload);
    printTrace?.call('<- $socket: $message');

    _requirePendingChannelOpen(message.recipientChannel, 'confirmation');

    // Register synchronously before completing the future. CHANNEL_DATA may
    // immediately follow the confirmation in the same transport input.
    final channelController = _acceptChannel(
      localChannelId: message.recipientChannel,
      remoteChannelId: message.senderChannel,
      remoteInitialWindowSize: message.initialWindowSize,
      remoteMaximumPacketSize: message.maximumPacketSize,
    );
    _pendingChannelOpens.complete(message.recipientChannel, channelController);
  }

  void _handleChannelOpenFailure(Uint8List payload) {
    final message = SSH_Message_Channel_Open_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');

    _requirePendingChannelOpen(message.recipientChannel, 'failure');

    _channelIdAllocator.release(message.recipientChannel);
    _pendingChannelOpens.fail(
      message.recipientChannel,
      SSHChannelOpenError(message.reasonCode, message.description),
    );
  }

  void _handleChannelWindowAdjust(Uint8List payload) {
    final message = SSH_Message_Channel_Window_Adjust.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelRequest(Uint8List payload) {
    final message = SSH_Message_Channel_Request.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelSuccess(Uint8List payload) {
    final message = SSH_Message_Channel_Success.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelFailure(Uint8List payload) {
    final message = SSH_Message_Channel_Failure.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelData(Uint8List payload) {
    final message = SSH_Message_Channel_Data.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelExtendedData(Uint8List payload) {
    final message = SSH_Message_Channel_Extended_Data.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelEOF(Uint8List payload) {
    final message = SSH_Message_Channel_EOF.decode(payload);
    printTrace?.call('<- $socket: $message');
    _channels[message.recipientChannel]?.handleMessage(message);
  }

  void _handleChannelClose(Uint8List payload) {
    final message = SSH_Message_Channel_Close.decode(payload);
    printTrace?.call('<- $socket: $message');
    final channel = _channels[message.recipientChannel];
    if (channel != null) {
      channel.handleMessage(message);
      _channels.remove(message.recipientChannel);
      _channelIdAllocator.release(message.recipientChannel);
    }
  }

  void _requestAuthentication() {
    printDebug?.call('SSHClient._requestAuthentication');
    _sendMessage(SSH_Message_Service_Request('ssh-userauth'));
  }

  void _startAuthentication() => _catchAuth(() async {
        final generation = _authGeneration;
        final agentIdentities = await _fetchAgentKeys();
        if (_isAuthCurrent(generation)) {
          _beginAuthentication(agentIdentities);
        }
      });

  /// [identityAgent]'s keys, asked for once its connection is bound here.
  Future<List<SSHAgentIdentity>> _fetchAgentKeys() async {
    final agent = identityAgent;
    if (agent == null) return const [];
    try {
      final binding = _transport.sessionBinding;
      if (binding != null) await agent.bind(binding, forwarding: false);
      if (isClosed || _disconnecting || _authenticated.isCompleted) {
        return const [];
      }
      return await _asked(agent.identities);
    } catch (e) {
      printDebug?.call('SSHClient: the agent offers no keys: $e');
      _signError = e;
      return const [];
    }
  }

  static bool _isLegacySha1Algorithm(String algorithm) =>
      algorithm == SSHPubkeyType.rsaSha1.name ||
      algorithm == SSHPubkeyType.rsaSha1Cert.name;

  static ({BigInt e, BigInt n})? _tryExtractRsaKey(Uint8List blob) {
    try {
      final reader = SSHMessageReader(blob);
      final type = reader.readUtf8();
      if (type == 'ssh-rsa') {
        final e = reader.readMpint();
        final n = reader.readMpint();
        return (e: e, n: n);
      }
      if (type == 'ssh-rsa-cert-v01@openssh.com') {
        reader.readString(); // nonce
        final e = reader.readMpint();
        final n = reader.readMpint();
        return (e: e, n: n);
      }
    } catch (_) {
      // Malformed or non-standard blob: fall back to raw byte equality.
    }
    return null;
  }

  /// Matches two wire public-key blobs as OpenSSH's `sshkey_equal_public` does
  /// for RSA: plain `ssh-rsa` keys and `ssh-rsa-cert-v01@openssh.com`
  /// certificates sharing the same `(e, n)` represent the same underlying key.
  static bool _samePublicKey(Uint8List a, Uint8List b) {
    if (a.equals(b)) return true;
    final rsaA = _tryExtractRsaKey(a);
    final rsaB = _tryExtractRsaKey(b);
    return rsaA != null && rsaB != null && rsaA.e == rsaB.e && rsaA.n == rsaB.n;
  }

  List<SSHPubkeyType> _orderedPubkeyAlgorithms() {
    final modern = <SSHPubkeyType>[];
    final legacy = <SSHPubkeyType>[];
    final seen = <String>{};
    for (final algo in algorithms.pubkey) {
      if (!seen.add(algo.name)) continue;
      if (_isLegacySha1Algorithm(algo.name)) {
        legacy.add(algo);
      } else {
        modern.add(algo);
      }
    }
    return [...modern, ...legacy];
  }

  /// Checks whether [algo] is accepted by the server's RFC 8308
  /// `server-sig-algs`. Per RFC 8308 §3.1, servers advertise plain signature
  /// algorithm names (e.g. `rsa-sha2-256`) that also cover their certificate
  /// variants (`rsa-sha2-256-cert-v01@openssh.com`).
  static bool _serverAcceptsPubkey(
    Set<String> serverSigAlgs,
    SSHPubkeyType algo,
  ) =>
      serverSigAlgs.contains(algo.name) ||
      serverSigAlgs.contains(algo.keyType.name);

  /// Populates [_signersLeft] once `NEWKEYS`, any RFC 8308 `SSH_MSG_EXT_INFO`,
  /// and agent key discovery have finished.
  ///
  /// Every `identities`, `signers`, and `identityAgent` entry is filtered
  /// against `algorithms.pubkey` (callers with non-standard algorithm names
  /// can opt them in via `SSHPubkeyType.custom`).
  ///
  /// - When the server sent `server-sig-algs`, each key's best mutually
  ///   supported algorithm is queued first, with any remaining mutually
  ///   supported alternatives preserved behind all primary candidates (modern
  ///   alternatives before SHA-1) so signing failures or per-user `Match`
  ///   restrictions can still fall back while modern servers never see SHA-1
  ///   probes on success. Per RFC 8308 §3.1, if a key has no advertised match
  ///   at all, its client-enabled non-SHA-1 algorithms are queued as a deferred
  ///   fallback after advertised modern candidates (and before SHA-1) so a
  ///   server omitting e.g. `ssh-ed25519` from `server-sig-algs` still works.
  /// - When the server sent no `EXT_INFO` (pre-RFC-8308 legacy daemons), each
  ///   key tries its modern algorithms before its SHA-1 fallback so an early
  ///   authorized RSA key reaches `ssh-rsa` before `MaxAuthTries` is exhausted.
  void _enqueueSignersForAuth(List<SSHAgentIdentity> agentIdentities) {
    final orderedAlgos = _orderedPubkeyAlgorithms();
    final serverSigAlgs = _transport.serverSigAlgs;
    final deferredModernFallbacks = <SSHSigner>[];
    final deferredUnlistedModernFallbacks = <SSHSigner>[];
    final deferredSha1Fallbacks = <SSHSigner>[];

    void enqueueGroup(
      List<SSHSigner> advertised,
      List<SSHSigner> unlistedModern,
    ) {
      if (advertised.isNotEmpty) {
        final hasModern =
            advertised.any((s) => !_isLegacySha1Algorithm(s.type));
        if (!hasModern) {
          // Defer SHA-1-only keys behind all modern candidates (including
          // unlisted modern fallbacks) even without server-sig-algs.
          deferredSha1Fallbacks.addAll(advertised);
          return;
        }
        if (serverSigAlgs == null) {
          _signersLeft.addAll(advertised);
          return;
        }
        final orderedModernFirst = [
          for (final s in advertised)
            if (!_isLegacySha1Algorithm(s.type)) s,
          for (final s in advertised)
            if (_isLegacySha1Algorithm(s.type)) s,
        ];
        _signersLeft.add(orderedModernFirst.first);
        for (final fallback in orderedModernFirst.skip(1)) {
          if (_isLegacySha1Algorithm(fallback.type)) {
            deferredSha1Fallbacks.add(fallback);
          } else {
            deferredModernFallbacks.add(fallback);
          }
        }
      } else if (unlistedModern.isNotEmpty) {
        // Keep only the preferred modern algorithm per unlisted key so a
        // key with multiple variants does not multiply MaxAuthTries probes.
        deferredUnlistedModernFallbacks.add(unlistedModern.first);
      }
    }

    void enqueueKeyPair(SSHKeyPair key) {
      if (!isLocalKeyPairSupported(key, sshCryptoBackend)) {
        return;
      }
      final candidates = <SSHSigner>[];
      final unlistedModern = <SSHSigner>[];
      for (final algo in orderedAlgos) {
        if (algo.isCertificate) continue;
        final signer = key.signerFor(algo.name);
        if (signer == null) continue;
        if (serverSigAlgs != null &&
            !_serverAcceptsPubkey(serverSigAlgs, algo)) {
          if (!_isLegacySha1Algorithm(algo.name)) {
            unlistedModern.add(signer);
          }
          continue;
        }
        candidates.add(signer);
      }
      enqueueGroup(candidates, unlistedModern);
    }

    void enqueueAgentIdentity(SSHAgentIdentity identity) {
      final candidates = <SSHSigner>[];
      final unlistedModern = <SSHSigner>[];
      for (final algo in orderedAlgos) {
        final signer = identity.signerFor(algo.name);
        if (signer == null) continue;
        if (serverSigAlgs != null &&
            !_serverAcceptsPubkey(serverSigAlgs, algo)) {
          if (!_isLegacySha1Algorithm(algo.name)) {
            unlistedModern.add(signer);
          }
          continue;
        }
        candidates.add(signer);
      }
      enqueueGroup(candidates, unlistedModern);
    }

    for (final key in _identitiesSnapshot) {
      enqueueKeyPair(key);
    }

    // Group non-agent custom signers only by exact wire blob so a plain RSA
    // key and its certificate remain distinct credentials (unlike post-
    // `partialSuccess` pruning, which uses `_samePublicKey`).
    final customGroups = <({
      Uint8List keyBlob,
      List<({SSHSigner signer, int rank, bool advertised})> entries,
    })>[];

    void flushCustomGroups() {
      for (final group in customGroups) {
        group.entries.sort((a, b) => a.rank.compareTo(b.rank));
        enqueueGroup(
          [
            for (final entry in group.entries)
              if (entry.advertised) entry.signer,
          ],
          [
            for (final entry in group.entries)
              if (!entry.advertised &&
                  !_isLegacySha1Algorithm(entry.signer.type))
                entry.signer,
          ],
        );
      }
      customGroups.clear();
    }

    for (final signer in _signersSnapshot) {
      if (signer is SSHAgentIdentity) {
        flushCustomGroups();
        enqueueAgentIdentity(signer);
        continue;
      }
      if (!isLocalSignerSupported(signer, sshCryptoBackend)) {
        continue;
      }
      var matchedIndex = -1;
      for (var i = 0; i < orderedAlgos.length; i++) {
        if (orderedAlgos[i].name == signer.type) {
          matchedIndex = i;
          break;
        }
      }
      if (matchedIndex < 0) continue;
      final advertised = serverSigAlgs == null ||
          _serverAcceptsPubkey(serverSigAlgs, orderedAlgos[matchedIndex]);
      final keyBlob = Uint8List.fromList(signer.publicKey);
      ({
        Uint8List keyBlob,
        List<({SSHSigner signer, int rank, bool advertised})> entries,
      })? existing;
      for (final group in customGroups) {
        if (group.keyBlob.equals(keyBlob)) {
          existing = group;
          break;
        }
      }
      if (existing != null) {
        existing.entries.add(
          (signer: signer, rank: matchedIndex, advertised: advertised),
        );
      } else {
        customGroups.add((
          keyBlob: keyBlob,
          entries: [
            (signer: signer, rank: matchedIndex, advertised: advertised),
          ],
        ));
      }
    }
    flushCustomGroups();

    for (final identity in agentIdentities) {
      enqueueAgentIdentity(identity);
    }

    _signersLeft
      ..addAll(deferredModernFallbacks)
      ..addAll(deferredUnlistedModernFallbacks)
      ..addAll(deferredSha1Fallbacks);
  }

  void _beginAuthentication(List<SSHAgentIdentity> agentIdentities) {
    printDebug?.call('SSHClient._startAuthentication');

    _enqueueSignersForAuth(agentIdentities);

    // RFC 4252: Check transport layer security before enabling password auth
    final hasConfidentiality = _hasConfidentiality;
    final hasMac = _hasMacProtection;

    printDebug
        ?.call('Transport confidentiality: $hasConfidentiality, MAC: $hasMac');

    // RFC 4252: First try "none" method to get list of supported methods
    _authMethodsLeft.add(SSHAuthMethod.none);

    if (_signersLeft.isNotEmpty) {
      _authMethodsLeft.add(SSHAuthMethod.publicKey);
    }

    // RFC 4252: Password authentication should be disabled if no confidentiality
    if (onPasswordRequest != null) {
      if (!hasConfidentiality) {
        printDebug?.call(
            'WARNING: Password authentication disabled - no transport confidentiality (RFC 4252)');
      } else {
        _authMethodsLeft.add(SSHAuthMethod.password);
      }
    }

    if (onUserInfoRequest != null) {
      _authMethodsLeft.add(SSHAuthMethod.keyboardInteractive);
    }

    if (_hostbasedKeyPairsLeft.isNotEmpty &&
        hostName != null &&
        userNameOnClientHost != null) {
      _authMethodsLeft.add(SSHAuthMethod.hostbased);
    }

    _tryNextAuthMethod();
  }

  void _tryNextAuthMethod() {
    if (isClosed || _disconnecting || _authenticated.isCompleted) return;
    printDebug?.call('SSHClient._tryNextAuthenticationMethod');

    if (_authAttempts >= maxAuthAttempts) {
      _authTimeoutTimer?.cancel();
      _authTimeoutTimer = null;
      if (!_authenticated.isCompleted) {
        _authenticated.completeError(
          SSHAuthAbortError('Reached max attempts($maxAuthAttempts)'),
        );
      }
      close();
      return;
    }

    if (_currentAuthMethod == SSHAuthMethod.publicKey &&
        _signersLeft.isNotEmpty) {
      _authGeneration++;
      if (_authTimeoutTimer == null) _startAuthTimer();
      return _catchAuth(_authWithNextPublicKey);
    }

    if (_authMethodsLeft.isEmpty) {
      _authTimeoutTimer?.cancel();
      _authTimeoutTimer = null;
      _passwordSent = null;
      _passwordRefused = null;
      final triedMethods = _triedAuthMethods.isEmpty
          ? '(none)'
          : _triedAuthMethods.map((m) => m.name).join(', ');

      final signError = _signError;
      if (!_authenticated.isCompleted) {
        _authenticated.completeError(
          SSHAuthFailError(
            'All authentication methods failed. Tried: $triedMethods'
            '${signError == null ? '' : '; the last key could not be used: $signError'}',
          ),
          StackTrace.current,
        );
      }
      return;
    }

    _currentAuthMethod = _authMethodsLeft.removeFirst();
    printDebug?.call('_currentAuthMethod = $_currentAuthMethod');

    // Advance only here, after all synchronous guards above, and wrap every
    // method in _catchAuth so failures are reported under the new generation.
    _authGeneration++;
    // Ensure authTimeout is running if an earlier superseded _asked() paused
    // it; a new method that immediately calls _asked() will pause it again.
    if (_authTimeoutTimer == null) _startAuthTimer();
    switch (_currentAuthMethod!) {
      case SSHAuthMethod.none:
        return _catchAuth(_authWithNone);
      case SSHAuthMethod.password:
        return _catchAuth(_authWithPassword);
      case SSHAuthMethod.publicKey:
        return _catchAuth(_authWithNextPublicKey);
      case SSHAuthMethod.keyboardInteractive:
        return _catchAuth(_authWithKeyboardInteractive);
      case SSHAuthMethod.hostbased:
        return _catchAuth(_authWithNextHostbased);
    }
  }

  void _authWithNone() {
    printDebug?.call('SSHClient._authWithNone');
    _authAttempts++;
    _triedAuthMethods.add(SSHAuthMethod.none);

    // RFC 4252: The main purpose of sending "none" is to get the list
    // of supported methods from the server
    printDebug
        ?.call('Sending "none" authentication to discover supported methods');
    _sendMessage(SSH_Message_Userauth_Request.none(user: username));
  }

  Future<void> _authWithPassword() async {
    final generation = _authGeneration;
    printDebug?.call('SSHClient._authWithPassword');

    // RFC 4252: Check confidentiality before sending password
    if (!_hasConfidentiality) {
      printDebug?.call(
          'Refusing password authentication - no transport confidentiality');
      _tryNextAuthMethod();
      return;
    }

    final password = await _asked(() => onPasswordRequest!());
    if (!_isAuthCurrent(generation)) return;
    // The one just refused is a stored one, given each time it is asked for.
    // Sent again until the server hangs up, it locks the account or gets this
    // address banned, and no other method has its turn.
    if (password == null || password == _passwordRefused) {
      _passwordsLeft = false;
      _tryNextAuthMethod();
      return;
    }

    _authAttempts++;
    _passwordSent = password;
    _triedAuthMethods.add(SSHAuthMethod.password);
    _sendMessage(
      SSH_Message_Userauth_Request.password(user: username, password: password),
    );
  }

  /// Offers the next key without a signature (RFC 4252 §7); it is signed in
  /// [_handleUserauthPkOk], once the server says it would take it. A signer
  /// that prompts the user then prompts once, for the key that works, rather
  /// than for each key the server turns down.
  void _authWithNextPublicKey() {
    printDebug?.call('SSHClient._authWithPublicKey');

    if (_signersLeft.isEmpty) {
      _tryNextAuthMethod();
      return;
    }

    _authAttempts++;
    _triedAuthMethods.add(SSHAuthMethod.publicKey);

    _lastSignedPublicKey = null;
    final signer = _offered = _signersLeft.removeFirst();
    _sendMessage(
      SSH_Message_Userauth_Request.publicKey(
        username: username,
        publicKeyAlgorithm: signer.type,
        publicKey: signer.publicKey,
        signature: null,
      ),
    );
  }

  Future<void> _handleUserauthPkOk(Uint8List payload) async {
    final generation = _authGeneration;
    final message = SSH_Message_Userauth_Pk_Ok.decode(payload);
    printTrace?.call('<- $socket: $message');

    final signer = _offered;
    _offered = null;
    final publicKey =
        signer == null ? null : Uint8List.fromList(signer.publicKey);
    // The algorithm is not compared: a server may echo the blob's own name
    // (`ssh-rsa`) for the `rsa-sha2-256` offered.
    if (signer == null ||
        publicKey == null ||
        !message.publicKey.equals(publicKey)) {
      printDebug?.call('SSHClient: PK_OK for a key not offered');
      return _tryNextAuthMethod();
    }

    final challenge = _transport.composeChallenge(
      username: username,
      service: 'ssh-connection',
      publicKeyAlgorithm: signer.type,
      publicKey: publicKey,
    );

    final Uint8List signature;
    try {
      signature = await _asked(() => signer.sign(challenge));
    } catch (e) {
      if (!_isAuthCurrent(generation)) return;
      printDebug?.call('SSHClient: signing with ${signer.type} failed: $e');
      _signError = e;
      _tryNextAuthMethod();
      return;
    }
    if (!_isAuthCurrent(generation)) return;

    _lastSignedPublicKey = publicKey;
    _sendMessage(
      SSH_Message_Userauth_Request.publicKey(
        username: username,
        publicKeyAlgorithm: signer.type,
        publicKey: publicKey,
        signature: signature,
      ),
    );
  }

  void _authWithKeyboardInteractive() {
    printDebug?.call('SSHClient._authWithKeyboardInteractive');
    _authAttempts++;
    _triedAuthMethods.add(SSHAuthMethod.keyboardInteractive);
    _sendMessage(
      SSH_Message_Userauth_Request.keyboardInteractive(user: username),
    );
  }

  void _authWithNextHostbased() {
    printDebug?.call('SSHClient._authWithHostbased');
    _authAttempts++;

    if (_hostbasedKeyPairsLeft.isEmpty) {
      _tryNextAuthMethod();
      return;
    }

    final keyPair = _hostbasedKeyPairsLeft.removeFirst();

    if (hostName == null || userNameOnClientHost == null) {
      printDebug
          ?.call('SSHClient._authWithHostbased: missing hostname or username');
      _tryNextAuthMethod();
      return;
    }

    try {
      final publicKeyBytes = keyPair.toPublicKey().encode();
      final challenge = _transport.composeHostbasedChallenge(
        username: username,
        service: 'ssh-connection',
        publicKeyAlgorithm: keyPair.type,
        publicKey: publicKeyBytes,
        hostName: hostName!,
        userNameOnClientHost: userNameOnClientHost!,
      );

      final signatureBytes = keyPair.sign(challenge).encode();

      printDebug?.call('Attempting hostbased auth with ${keyPair.type}');
      _triedAuthMethods.add(SSHAuthMethod.hostbased);

      _sendMessage(
        SSH_Message_Userauth_Request.hostbased(
          username: username,
          publicKeyAlgorithm: keyPair.type,
          publicKey: publicKeyBytes,
          hostName: hostName!,
          userNameOnClientHost: userNameOnClientHost!,
          signature: signatureBytes,
        ),
      );
    } catch (e, stack) {
      printDebug?.call('SSHClient._authWithHostbased: error: $e\n$stack');
      if (_hostbasedKeyPairsLeft.isEmpty) {
        _tryNextAuthMethod();
      } else {
        _authWithNextHostbased();
      }
    }
  }

  /// Updates the authentication method queue based on server's response
  void _updateAuthMethodsBasedOnServerResponse(
      List<String> serverMethods, bool partialSuccess) {
    // RFC 4252: Server tells us which methods may productively continue
    final supportedMethods = continuableAuthMethods(
      serverMethods: serverMethods,
      hasUntriedKeys: _signersLeft.isNotEmpty,
      hasUntriedHostbasedKeys: _hostbasedKeyPairsLeft.isNotEmpty,
      canSupplyPassword: onPasswordRequest != null && _passwordsLeft,
      canAnswerUserInfo: onUserInfoRequest != null,
      hasHostbasedIdentity: hostName != null && userNameOnClientHost != null,
      onNote: printDebug,
    );

    // Update our method queue to only include server-supported methods
    _authMethodsLeft.clear();
    _authMethodsLeft.addAll(supportedMethods);

    if (partialSuccess) {
      printDebug?.call(
          'Partial authentication success - continuing with additional methods');
    }

    if (_authMethodsLeft.isEmpty) {
      printDebug
          ?.call('No mutually supported authentication methods available');
    }
  }

  Future<SSHChannelController> _openSessionChannel() {
    final localChannelId = _channelIdAllocator.allocate();

    final request = SSH_Message_Channel_Open.session(
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
    );
    return _openChannel(localChannelId, request);
  }

  Future<SSHChannelController> _openForwardLocalChannel(
    String bindAddress,
    int bindPort,
    String remoteAddress,
    int remotePort,
  ) {
    final localChannelId = _channelIdAllocator.allocate();

    final request = SSH_Message_Channel_Open.directTcpip(
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      host: remoteAddress,
      port: remotePort,
      originatorIP: bindAddress,
      originatorPort: bindPort,
    );
    return _openChannel(localChannelId, request);
  }

  Future<SSHChannelController> _openForwardLocalUnixChannel(
    String socketPath,
  ) {
    final localChannelId = _channelIdAllocator.allocate();

    final request = SSH_Message_Channel_Open.directStreamLocal(
      senderChannel: localChannelId,
      initialWindowSize: _initialWindowSize,
      maximumPacketSize: _maximumPacketSize,
      socketPath: socketPath,
    );
    return _openChannel(localChannelId, request);
  }

  Future<SSHChannelController> _openChannel(
    SSHChannelId localChannelId,
    SSH_Message_Channel_Open request,
  ) async {
    if (_pendingChannelOpens.isWaiting(localChannelId) ||
        _channels.containsKey(localChannelId)) {
      throw SSHStateError('Channel $localChannelId is already in use');
    }

    // Register before sending so a reply delivered synchronously by the
    // transport still finds its waiter.
    final Future<SSHChannelController> reply;
    try {
      reply = _pendingChannelOpens.wait(localChannelId);
    } catch (_) {
      _channelIdAllocator.release(localChannelId);
      rethrow;
    }

    try {
      _sendMessage(request);
    } catch (error, stackTrace) {
      reply.ignore();
      if (_pendingChannelOpens.fail(localChannelId, error, stackTrace)) {
        _channelIdAllocator.release(localChannelId);
      }
      rethrow;
    }

    return await reply;
  }

  SSHChannelController _acceptChannel({
    required SSHChannelId localChannelId,
    required SSHChannelId remoteChannelId,
    required int remoteInitialWindowSize,
    required int remoteMaximumPacketSize,
  }) {
    if (_channels.containsKey(localChannelId)) {
      throw SSHStateError('Channel $localChannelId is already open');
    }

    final channelController = SSHChannelController(
      localId: localChannelId,
      localInitialWindowSize: _initialWindowSize,
      localMaximumPacketSize: _maximumPacketSize,
      remoteId: remoteChannelId,
      remoteInitialWindowSize: remoteInitialWindowSize,
      remoteMaximumPacketSize: remoteMaximumPacketSize,
      sendMessage: _sendChannelMessage,
      onFlush: flush,
      printDebug: printDebug,
    );

    _channels[localChannelId] = channelController;
    return channelController;
  }

  void _requirePendingChannelOpen(SSHChannelId id, String replyType) {
    if (_pendingChannelOpens.isWaiting(id)) return;
    throw SSHStateError(
      'Received channel open $replyType for non-opening channel $id',
    );
  }
}

extension on SSHClient {
  /// Check if the transport layer provides confidentiality (encryption)
  bool get _hasConfidentiality {
    // Check if current cipher provides confidentiality
    // This would need to be implemented in SSHTransport to expose current cipher info
    return _transport.hasConfidentiality;
  }

  /// Check if the transport layer provides MAC protection
  bool get _hasMacProtection {
    return _transport.hasIntegrityProtection;
  }
}

extension on SSHClient {
  /// Sanitize banner message according to RFC 4252 recommendations
  ///
  /// This method filters control characters to prevent terminal control
  /// character attacks as recommended by RFC 4252.
  String _sanitizeBannerMessage(String message) {
    final buffer = StringBuffer();
    var lineLength = 0;
    const maxLineLength = 1024; // Reasonable limit to prevent DoS
    var totalLength = 0;
    const maxTotalLength = 8192; // Total message size limit

    for (int i = 0; i < message.length && totalLength < maxTotalLength; i++) {
      final code = message.codeUnitAt(i);

      // RFC 4252: Allow specific control characters
      if (code == 9) {
        // TAB
        buffer.writeCharCode(code);
        lineLength += 4; // Count as 4 chars for line length
        totalLength++;
      } else if (code == 10) {
        // LF (Line Feed)
        buffer.writeCharCode(code);
        lineLength = 0; // Reset line length
        totalLength++;
      } else if (code == 13) {
        // CR (Carriage Return)
        buffer.writeCharCode(code);
        // Don't reset line length for CR, might be part of CRLF
        totalLength++;
      } else if (code >= 32 && code <= 126) {
        // Printable ASCII
        if (lineLength < maxLineLength) {
          buffer.writeCharCode(code);
          lineLength++;
        }
        totalLength++;
      } else if (code > 127) {
        // Non-ASCII (UTF-8)
        // Allow valid UTF-8 characters but be careful with length
        if (lineLength < maxLineLength) {
          buffer.writeCharCode(code);
          lineLength++;
        }
        totalLength++;
      } else {
        // RFC 4252: Filter out other control characters
        // Replace with escaped representation for debugging
        final escaped = '\\x${code.toRadixString(16).padLeft(2, '0')}';
        if (lineLength + escaped.length < maxLineLength) {
          buffer.write(escaped);
          lineLength += escaped.length;
        }
        totalLength += escaped.length;
      }

      // Prevent excessively long lines
      if (lineLength >= maxLineLength) {
        buffer.writeln(''); // Force line break
        lineLength = 0;
      }
    }

    final result = buffer.toString();

    // Log if message was truncated
    if (totalLength >= maxTotalLength) {
      printDebug?.call(
          'Banner message truncated at $maxTotalLength characters for security');
    }

    return result;
  }
}

class SSHRemoteForward {
  final String host;

  final int port;

  final SSHRemoteConnectionFilter? filter;

  SSHRemoteForward(this._client, this.host, this.port, this.filter);

  final SSHClient _client;

  final _connections = StreamController<SSHForwardChannel>();

  /// Connections accepted by the server, each delivered as a channel.
  ///
  /// Ends when this forward is closed or cancelled, or when the SSH connection
  /// closes.
  Stream<SSHForwardChannel> get connections => _connections.stream;

  void close() {
    _connections.close();
    unawaited(_client.cancelForwardRemote(this).catchError((_) => false));
  }

  @override
  String toString() => '$runtimeType($host:$port)';
}
