import 'dart:typed_data';

import 'package:dartssh2/src/algorithm/ssh_hostkey_type.dart';
import 'package:dartssh2/src/message/base.dart' show SSHDisconnectReason;

/// Interface for all the exceptions thrown by the library.
abstract class SSHError {}

/// Errors with a message.
mixin SSHMessageError {
  String get message;

  @override
  String toString() {
    return '$runtimeType($message)';
  }
}

/// Errors that are not expected to occur. Most of the time, these are caused
/// by bugs in the library.
class SSHInternalError implements SSHError {
  final Object error;

  SSHInternalError(this.error);

  @override
  String toString() {
    return '$runtimeType($error)';
  }
}

/// Errors that happen when the library fails to connect to handshake.
class SSHHandshakeError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHHandshakeError(this.message);
}

/// The remote peer sent an `SSH_MSG_DISCONNECT` message (RFC 4253 §11.1).
class SSHDisconnectError with SSHMessageError implements SSHError {
  final int reasonCode;

  final String description;

  @override
  final String message;

  /// Known RFC 4253 §11.1 disconnect reason for [reasonCode], or `null` for
  /// unrecognized/private codes.
  SSHDisconnectReason? get reason => SSHDisconnectReason.fromCode(reasonCode);

  SSHDisconnectError({
    required this.reasonCode,
    required this.description,
    required this.message,
  });
}

/// Errors that happen when the library fails to authenticate.
abstract class SSHAuthError with SSHMessageError implements SSHError {}

/// Errors that happen when the library tried all the authentication methods
/// and failed to authenticate.
class SSHAuthFailError with SSHMessageError implements SSHAuthError {
  @override
  final String message;

  SSHAuthFailError(this.message);
}

/// Errors that happen when the authentication failed due to other reasons.
/// For example network errors.
class SSHAuthAbortError with SSHMessageError implements SSHAuthError {
  @override
  final String message;

  final SSHError? reason;

  SSHAuthAbortError(this.message, [this.reason]);

  @override
  String toString() {
    if (reason != null) {
      return 'SSHAuthAbortError($message, reason: $reason)';
    }
    return 'SSHAuthAbortError($message)';
  }
}

/// Errors that happen when the library receives an malformed packet.
class SSHPacketError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHPacketError(this.message);
}

/// Errors that happen when the library receives an unexpected packet.
class SSHStateError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHStateError(this.message);
}

/// The server stopped answering keep-alive messages: the connection is
/// assumed dead and closed.
class SSHKeepAliveError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHKeepAliveError(this.message);
}

/// Errors that happen when the library fails to decode a key.
class SSHKeyDecodeError with SSHMessageError implements SSHError {
  @override
  final String message;

  final Object? error;

  SSHKeyDecodeError(this.message, [this.error]);

  @override
  String toString() {
    return '$runtimeType($message, $error)';
  }
}

/// Errors that happen when the library fails to decrypt the host key.
class SSHKeyDecryptError extends SSHKeyDecodeError {
  SSHKeyDecryptError(super.message, [super.error]);
}

/// Errors that happen when the library fails to open a channel.
class SSHChannelOpenError implements SSHError {
  final int code;

  final String description;

  SSHChannelOpenError(this.code, this.description);

  @override
  String toString() {
    return '$runtimeType($code: $description)';
  }
}

/// Errors that happen when the library fails to send a channel request.
class SSHChannelRequestError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHChannelRequestError(this.message);
}

/// Errors that happen when the library fails to verify the host key.
class SSHHostkeyError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHHostkeyError(this.message);
}

/// The host presented a key other than the one recorded for it
/// ([SSHHostkeyVerdict.mismatch]), or another key on a re-key.
///
/// From the first key exchange, it is raised before anything past that
/// exchange is sent, so a caller may try another address without having
/// leaked a credential. From a re-key the session was already in use: nothing
/// is to be inferred about what was sent.
class SSHHostkeyMismatch extends SSHHostkeyError {
  /// The presented key's type (a certificate's as the key inside) and
  /// fingerprint, as given to the check.
  final SSHHostkeyType type;
  final Uint8List fingerprint;

  SSHHostkeyMismatch(this.type, this.fingerprint)
      : super('Host key does not match the recorded one');
}

/// The host key was declined ([SSHHostkeyVerdict.reject]), or nothing was
/// given to accept it.
class SSHHostkeyRejected extends SSHHostkeyError {
  SSHHostkeyRejected(super.message);
}

/// Errors related to the underlying socket.
class SSHSocketError implements SSHError {
  final Object error;

  SSHSocketError(this.error);

  @override
  String toString() {
    return 'SSHSocketError($error)';
  }
}

/// An ssh-agent that could not be reached, refused a request or answered
/// something that is not the protocol.
class SSHAgentError with SSHMessageError implements SSHError {
  @override
  final String message;

  SSHAgentError(this.message);
}
