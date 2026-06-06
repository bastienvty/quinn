//! State machine for the connection lifecycle defined in RFC 9000 §10.
//!
//! Tracks the connection from the start of the handshake through to its
//! drained terminal state. Each variant of [`StateType`] represents a distinct
//! phase of the connection lifecycle, and the [`State`] struct enforces legal
//! transitions between these phases.

use bytes::Bytes;

use crate::{ApplicationClose, ConnectionClose, ConnectionError, TransportError, frame::Close};

/// The state a [`Connection`] can be in.
///
/// [`Connection`]: super::Connection
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum StateType {
    /// Before the handshake is *confirmed*.
    Handshake,
    /// Once the handshake is *confirmed*.
    Established,
    /// The connection is closed, waiting for remote to confirm close.
    ///
    /// Specifically <https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.1>.
    ///
    /// So the side that initiates an immediate close will stay in this state while it is
    /// waiting for the remote to also send a CONNECTION_CLOSE. The side that receives a
    /// connection close will skip straight to [`StateType::Draining`].
    Closed,
    /// The connection is draining, giving time to gracefully discard any in-flight packets.
    ///
    /// Specifically <https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2.2>.
    ///
    /// See [`StateType::Closed`] above for more details.
    Draining,
    /// The connection is drained, waiting for the application to drop us.
    ///
    /// This is a terminal state in which the connection does nothing and can never do
    /// anything again. Waiting for the application to drop the [`Connection`] struct.
    ///
    /// [`Connection`]: super::Connection
    Drained,
}

/// Single source of truth for which state transitions are legal.
fn is_legal_transition(from: StateType, to: StateType) -> bool {
    use StateType::*;
    matches!(
        (from, to),
        (Handshake, Established | Closed | Draining | Drained)
            | (Established, Closed | Draining | Drained)
            | (Closed, Draining | Drained)
            | (Draining, Drained)
    )
}

#[allow(unreachable_pub)] // fuzzing only
#[derive(Debug, Clone)]
pub(crate) struct Handshake {
    /// Whether the remote CID has been set by the peer yet
    ///
    /// Always set for servers
    pub(crate) rem_cid_set: bool,
    /// Stateless retry token received in the first Initial by a server.
    ///
    /// Must be present in every Initial. Always empty for clients.
    pub(crate) expected_token: Bytes,
    /// First cryptographic message
    ///
    /// Only set for clients
    pub(crate) client_hello: Option<Bytes>,
}

#[allow(unreachable_pub)] // fuzzing only
#[derive(Debug, Clone)]
enum InnerState {
    Handshake(Handshake),
    Established,
    Closed {
        reason: CloseReason,
        is_local: bool,
        error_read: bool,
    },
    Draining {
        error: Option<ConnectionError>,
        is_local: bool,
    },
    Drained {
        error: Option<ConnectionError>,
        is_local: bool,
    },
}

/// State machine of a [`Connection`].
///
/// [`Connection`]: super::Connection
#[allow(unreachable_pub)] // fuzzing only
#[derive(Debug, Clone)]
pub struct State {
    inner: InnerState,
    /// True once the connection has reached `Established`.
    handshake_complete: bool,
}

impl State {
    pub(crate) fn handshake(hs: Handshake) -> Self {
        Self {
            inner: InnerState::Handshake(hs),
            handshake_complete: false,
        }
    }

    /// Test/fuzzing constructor.
    #[allow(unreachable_pub)] // fuzzing only
    #[cfg(any(test, fuzzing))]
    pub fn established() -> Self {
        Self {
            inner: InnerState::Established,
            handshake_complete: true,
        }
    }

    pub(crate) fn as_type(&self) -> StateType {
        match self.inner {
            InnerState::Handshake(_) => StateType::Handshake,
            InnerState::Established => StateType::Established,
            InnerState::Closed { .. } => StateType::Closed,
            InnerState::Draining { .. } => StateType::Draining,
            InnerState::Drained { .. } => StateType::Drained,
        }
    }

    pub(crate) fn is_handshake(&self) -> bool {
        matches!(self.inner, InnerState::Handshake(_))
    }

    pub(crate) fn is_established(&self) -> bool {
        matches!(self.inner, InnerState::Established)
    }

    /// Returns true for Closed, Draining, and Drained.
    pub(crate) fn is_closed(&self) -> bool {
        matches!(
            self.inner,
            InnerState::Closed { .. } | InnerState::Draining { .. } | InnerState::Drained { .. }
        )
    }

    pub(crate) fn is_drained(&self) -> bool {
        matches!(self.inner, InnerState::Drained { .. })
    }

    pub(crate) fn handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    pub(crate) fn as_handshake(&self) -> Option<&Handshake> {
        if let InnerState::Handshake(ref hs) = self.inner {
            Some(hs)
        } else {
            None
        }
    }

    pub(crate) fn as_handshake_mut(&mut self) -> Option<&mut Handshake> {
        if let InnerState::Handshake(ref mut hs) = self.inner {
            Some(hs)
        } else {
            None
        }
    }

    pub(crate) fn as_closed(&self) -> Option<&CloseReason> {
        if let InnerState::Closed { ref reason, .. } = self.inner {
            Some(reason)
        } else {
            None
        }
    }

    pub(crate) fn move_to_established(&mut self) {
        self.debug_assert_legal_transition(StateType::Established);
        self.inner = InnerState::Established;
        self.handshake_complete = true;
    }

    /// Locally-initiated immediate close. Will NOT surface as `ConnectionLost`.
    pub(crate) fn close_locally<R: Into<CloseReason>>(&mut self, reason: R) {
        self.debug_assert_legal_transition(StateType::Closed);
        self.inner = InnerState::Closed {
            reason: reason.into(),
            is_local: true,
            error_read: false,
        };
    }

    /// Close triggered by peer behaviour or a transport error. Will surface
    /// as `ConnectionLost` via `take_error`.
    pub(crate) fn close_by_peer<R: Into<CloseReason>>(&mut self, reason: R) {
        self.debug_assert_legal_transition(StateType::Closed);
        self.inner = InnerState::Closed {
            reason: reason.into(),
            is_local: false,
            error_read: false,
        };
    }

    pub(crate) fn move_to_draining(&mut self, error: Option<ConnectionError>) {
        self.debug_assert_legal_transition(StateType::Draining);
        debug_assert!(
            !matches!(error, Some(ConnectionError::LocallyClosed)),
            "LocallyClosed should not be passed as an explicit error to move_to_draining; \
             use close_locally followed by move_to_draining(None) instead",
        );
        // If the caller supplied an explicit error, the transition is
        // peer-driven (e.g. received CLOSE, stateless reset) and must
        // surface as `ConnectionLost` even if the prior close was local.
        let had_explicit_error = error.is_some();
        let error = error.or_else(|| self.inherited_error());
        let is_local = if had_explicit_error {
            false
        } else {
            self.is_local_close()
        };
        self.inner = InnerState::Draining { error, is_local };
    }

    pub(crate) fn move_to_drained(&mut self, error: Option<ConnectionError>) {
        self.debug_assert_legal_transition(StateType::Drained);
        debug_assert!(
            !matches!(error, Some(ConnectionError::LocallyClosed)),
            "LocallyClosed should not be passed as an explicit error to move_to_drained; \
             use close_locally followed by move_to_draining(None) instead",
        );
        let had_explicit_error = error.is_some();
        let error = error.or_else(|| self.inherited_error());
        let is_local = if had_explicit_error {
            false
        } else {
            self.is_local_close()
        };
        self.inner = InnerState::Drained { error, is_local };
    }

    /// Extract any unread error that should survive a transition to
    /// `Draining` or `Drained` so that `take_error` still yields it.
    fn inherited_error(&mut self) -> Option<ConnectionError> {
        match &mut self.inner {
            InnerState::Closed {
                reason,
                is_local,
                error_read,
            } => {
                if *error_read || *is_local {
                    None
                } else {
                    *error_read = true;
                    Some(reason.clone().into())
                }
            }
            InnerState::Draining { error, .. } => error.take(),
            InnerState::Drained { .. } => {
                // unreachable: Drained -> Drained is illegal and would have
                // tripped assert_legal_transition before reaching this point.
                None
            }
            InnerState::Handshake(_) | InnerState::Established => None,
        }
    }

    /// Silently terminate the connection on idle timeout (RFC 9000 §10.1: straight to Drained with a
    /// `TimedOut` error, no CONNECTION_CLOSE). Used by the `conn` rewrite's idle-timer firing; the
    /// error surfaces through [`Self::take_error`] as `Event::ConnectionLost`.
    pub(crate) fn kill_timed_out(&mut self) {
        self.move_to_drained(Some(ConnectionError::TimedOut));
    }

    /// The CONNECTION_CLOSE frame to send while closing or draining, or `None` if not closing. Used
    /// by the `conn` rewrite's closing-transmit path.
    pub(crate) fn close_frame(&self) -> Option<Close> {
        match self.as_type() {
            StateType::Closed => Some(self.as_closed()?.clone().into()),
            // Draining sends a single generic close in response to the peer's.
            StateType::Draining => Some(Close::Connection(ConnectionClose {
                error_code: crate::TransportErrorCode::NO_ERROR,
                frame_type: crate::frame::MaybeFrame::None,
                reason: Bytes::new(),
            })),
            _ => None,
        }
    }

    /// Move to the terminal Drained state (the close timer expired); preserves the close reason.
    /// Used by the `conn` rewrite's close-timer firing.
    pub(crate) fn drain(&mut self) {
        self.move_to_drained(None);
    }

    /// Consumes the error once. Returns `None` for locally-initiated closes
    /// and for subsequent calls after the first.
    pub(crate) fn take_error(&mut self) -> Option<ConnectionError> {
        match &mut self.inner {
            InnerState::Closed {
                reason,
                is_local,
                error_read,
            } => {
                if *error_read || *is_local {
                    None
                } else {
                    *error_read = true;
                    Some(reason.clone().into())
                }
            }
            InnerState::Draining { error, is_local } | InnerState::Drained { error, is_local } => {
                if *is_local {
                    None
                } else {
                    error.take()
                }
            }
            InnerState::Handshake(_) | InnerState::Established => None,
        }
    }

    /// Test-only non-consuming variant of [`Self::take_error`].
    #[cfg(test)]
    fn peek_error(&self) -> Option<ConnectionError> {
        match &self.inner {
            InnerState::Closed {
                reason,
                is_local,
                error_read,
            } => {
                if *error_read || *is_local {
                    None
                } else {
                    Some(reason.clone().into())
                }
            }
            InnerState::Draining { error, is_local } | InnerState::Drained { error, is_local } => {
                if *is_local {
                    None
                } else {
                    error.clone()
                }
            }
            InnerState::Handshake(_) | InnerState::Established => None,
        }
    }

    fn is_local_close(&self) -> bool {
        match self.inner {
            InnerState::Closed { is_local, .. }
            | InnerState::Draining { is_local, .. }
            | InnerState::Drained { is_local, .. } => is_local,
            InnerState::Handshake(_) | InnerState::Established => false,
        }
    }

    fn debug_assert_legal_transition(&self, target: StateType) {
        debug_assert!(
            is_legal_transition(self.as_type(), target),
            "illegal state transition: {:?} -> {:?}",
            self.as_type(),
            target,
        );
    }
}

/// Reason a connection is being closed.
///
/// Preserves the precise cause of the close until the application reads
/// it. Without this, some closes would lose their original detail before
/// reaching the application.
#[derive(Debug, Clone)]
pub(crate) enum CloseReason {
    TransportError(TransportError),
    Connection(ConnectionClose),
    Application(ApplicationClose),
}

impl From<TransportError> for CloseReason {
    fn from(x: TransportError) -> Self {
        Self::TransportError(x)
    }
}
impl From<ConnectionClose> for CloseReason {
    fn from(x: ConnectionClose) -> Self {
        Self::Connection(x)
    }
}
impl From<ApplicationClose> for CloseReason {
    fn from(x: ApplicationClose) -> Self {
        Self::Application(x)
    }
}

impl From<Close> for CloseReason {
    fn from(value: Close) -> Self {
        match value {
            Close::Application(reason) => Self::Application(reason),
            Close::Connection(reason) => Self::Connection(reason),
        }
    }
}

impl From<CloseReason> for ConnectionError {
    fn from(value: CloseReason) -> Self {
        match value {
            CloseReason::TransportError(err) => Self::TransportError(err),
            CloseReason::Connection(reason) => Self::ConnectionClosed(reason),
            CloseReason::Application(reason) => Self::ApplicationClosed(reason),
        }
    }
}

impl From<CloseReason> for Close {
    fn from(value: CloseReason) -> Self {
        match value {
            CloseReason::TransportError(err) => Self::Connection(err.into()),
            CloseReason::Connection(reason) => Self::Connection(reason),
            CloseReason::Application(reason) => Self::Application(reason),
        }
    }
}
