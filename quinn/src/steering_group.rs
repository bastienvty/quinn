use bytes::Bytes;
use proto::{GroupError, GroupId, IntoPathId, PathId, PathStats};
use std::fmt;

use crate::connection::{ConnectionRef, SendDatagram, SendDatagramError};

/// A steering group of a connection
///
/// Pins its member streams to the group's candidate paths, failing over among them by
/// their priority within the group. Created with [`Connection::create_group`], or named
/// by identifier with [`Connection::group`]. Streams join the group by passing
/// [`Self::id`] to [`SendStream::set_group`].
///
/// Like a stream handle, holding a `SteeringGroup` keeps the connection open. The group
/// itself lives for the connection's lifetime, so an application that only needs the
/// group's name can store the [`GroupId`] and mint a handle on demand.
///
/// [`Connection::create_group`]: crate::Connection::create_group
/// [`Connection::group`]: crate::Connection::group
/// [`SendStream::set_group`]: crate::SendStream::set_group
#[derive(Debug, Clone)]
pub struct SteeringGroup {
    id: GroupId,
    conn: ConnectionRef,
}

impl PartialEq for SteeringGroup {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for SteeringGroup {}

impl fmt::Display for SteeringGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "group {}", self.id)
    }
}

impl SteeringGroup {
    pub(crate) fn new(id: GroupId, conn: ConnectionRef) -> Self {
        Self { id, conn }
    }

    /// The group's identifier, used to pin streams via [`SendStream::set_group`]
    ///
    /// [`SendStream::set_group`]: crate::SendStream::set_group
    pub fn id(&self) -> GroupId {
        self.id
    }

    /// Is this group the DEFAULT group?
    pub fn is_default(&self) -> bool {
        matches!(self.id, GroupId::DEFAULT)
    }

    /// Add a candidate path to the group, or re-rank an existing one
    ///
    /// The path joins the group's failover ranking at the given priority, lower values
    /// are more preferred. A path may be added before it exists: it starts out unusable
    /// and activates once the path is created and validated. Adding a path that is
    /// already a candidate just moves it to the new priority.
    ///
    /// Member streams are unaffected. Fails with [`GroupError::DefaultGroup`] on the
    /// default group, which is immutable.
    pub fn add_path(&self, path: impl IntoPathId, priority: u8) -> Result<(), GroupError> {
        let mut state = self.conn.state.lock("group_add_path");
        state.inner.groups().add_path(self.id, path, priority)?;
        // The new candidate may make queued data sendable on a path that was idle until now
        state.wake();
        Ok(())
    }

    /// Remove a candidate path from the group
    ///
    /// Member streams are unaffected and fail over to the remaining candidates. Removing
    /// the last candidate is rejected with [`GroupError::LastCandidate`]: a group can
    /// never be emptied by an edit. Fails with [`GroupError::DefaultGroup`] on the
    /// default group, which is immutable.
    pub fn remove_path(&self, path: impl IntoPathId) -> Result<(), GroupError> {
        let mut state = self.conn.state.lock("group_remove_path");
        state.inner.groups().remove_path(self.id, path)?;
        // Removal can shift the carrying set onto paths that were idle until now
        state.wake();
        Ok(())
    }

    /// Change the priority of a candidate path within the group
    ///
    /// Lower values are more preferred. The group's carrying set is re-derived from the
    /// new ranking at the next transmission. Fails with [`GroupError::DefaultGroup`] on
    /// the default group, which is immutable.
    pub fn set_priority(&self, path: impl IntoPathId, priority: u8) -> Result<(), GroupError> {
        let mut state = self.conn.state.lock("group_set_priority");
        state.inner.groups().set_priority(self.id, path, priority)?;
        // The new ranking may move queued data onto a path that was idle until now
        state.wake();
        Ok(())
    }

    /// The largest datagram payload [`send_datagram`] will currently accept
    ///
    /// A failover group is bounded to the smallest MTU among its whole candidate set, backups
    /// included, so an accepted datagram still fits after the group fails over to a smaller path. A
    /// single-tier group is bounded to the largest of its carrying paths instead. A group with no
    /// relevant path falls back to the connection's most generous MTU. Returns `None` when the peer
    /// does not support datagrams.
    ///
    /// [`send_datagram`]: Self::send_datagram
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn
            .state
            .lock("group_max_datagram_size")
            .inner
            .datagrams()
            .max_size_on_group(self.id)
    }

    /// The group's carrying paths: the candidates currently transmitting its data
    ///
    /// These are the group's usable candidates at the most preferred priority. The list is
    /// empty while the group is suspended, for example after a [`GroupEvent::Suspended`].
    ///
    /// [`GroupEvent::Suspended`]: proto::GroupEvent::Suspended
    pub fn paths(&self) -> Result<Vec<PathId>, GroupError> {
        let mut state = self.conn.state.lock("group_get_paths");
        state.inner.groups().paths(self.id)
    }

    /// Run `f` over the group's carrying paths without allocating
    ///
    /// The borrowing counterpart to [`Self::paths`]. The connection state mutex is held for
    /// the duration of `f`, so `f` should be short and must not call back into the
    /// connection. The iterator is empty while the group is suspended.
    pub fn paths_with<R>(
        &self,
        f: impl FnOnce(&mut dyn Iterator<Item = PathId>) -> R,
    ) -> Result<R, GroupError> {
        let mut state = self.conn.state.lock("group_paths_with");
        state.inner.groups().paths_with(self.id, f)
    }

    /// Transmit `data` as an unreliable, unordered datagram via this group
    ///
    /// The datagram is sent on whichever of the group's carrying paths can carry it.
    /// Previously queued datagrams which are still unsent may be discarded to make space for
    /// this one, in order of oldest to newest. See [`Connection::send_datagram`] for details.
    ///
    /// [`Connection::send_datagram`]: crate::Connection::send_datagram
    pub fn send_datagram(&self, data: Bytes) -> Result<(), SendDatagramError> {
        let mut state = self.conn.state.lock("group_send_datagram");
        if let Some(ref e) = state.error {
            return Err(SendDatagramError::ConnectionLost(e.clone()));
        }
        use proto::SendDatagramError::*;
        match state.inner.datagrams().send_on_group(self.id, data, true) {
            Ok(()) => {
                state.wake();
                Ok(())
            }
            Err(e) => Err(match e {
                Blocked(..) => unreachable!(),
                UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                Disabled => SendDatagramError::Disabled,
                TooLarge => SendDatagramError::TooLarge,
                UnknownGroup => SendDatagramError::UnknownGroup,
            }),
        }
    }

    /// Transmit `data` as an unreliable, unordered datagram via this group
    ///
    /// Unlike [`send_datagram`], this waits for buffer space during congestion,
    /// which effectively prioritizes old datagrams over new datagrams.
    ///
    /// [`send_datagram`]: Self::send_datagram
    pub fn send_datagram_wait(&self, data: Bytes) -> SendDatagram<'_> {
        SendDatagram::new(&self.conn, self.id, data)
    }

    /// Statistics for the group's carrying paths
    ///
    /// One entry per path in [`Self::paths`], in the same order. The list is empty while the
    /// group is suspended.
    pub fn stats(&self) -> Result<Vec<PathStats>, GroupError> {
        let state = self.conn.state.lock("group_get_stats");
        state.inner.group_path_stats(self.id)
    }

    /// Run `f` over the statistics of the group's carrying paths without allocating
    ///
    /// The borrowing counterpart to [`Self::stats`], yielding one item per path in
    /// [`Self::paths`] in the same order. The connection state mutex is held for the duration
    /// of `f`, so `f` should be short and must not call back into the connection.
    pub fn stats_with<R>(
        &self,
        f: impl FnOnce(&mut dyn Iterator<Item = PathStats>) -> R,
    ) -> Result<R, GroupError> {
        let state = self.conn.state.lock("group_stats_with");
        let mut iter = state.inner.group_path_stats_iter(self.id)?;
        Ok(f(&mut iter))
    }
}
