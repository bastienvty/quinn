//! Steering groups, the unit by which traffic is pinned to network paths
//!
//! A steering group restricts its member traffic to a set of candidate paths, ranked by
//! a per-group priority. This module holds the payload-agnostic core shared by every
//! kind of steered traffic: the public group identifiers, errors, and events, and the
//! candidate topology that liveness and selection act on. What a group schedules, and
//! the queues it schedules it from, live with the payload (stream queues with the
//! streams state, datagram queues with the datagram state).

use std::{
    collections::{BTreeMap, VecDeque, btree_map},
    mem,
};

use rustc_hash::FxHashMap;
use thiserror::Error;

use crate::connection::PathId;

/// Identifier of a steering group within a connection
///
/// A steering group restricts its member streams to a set of candidate paths, ranked by a
/// per-group priority. Obtained from [`crate::Streams::create_group`] and applied to
/// streams with [`crate::SendStream::set_group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub(crate) u32);

impl GroupId {
    /// The connection's default group
    ///
    /// Its candidate set is every path of the connection, so member streams are not
    /// restricted. Every stream starts out in this group.
    pub const DEFAULT: Self = Self(0);
}

impl Default for GroupId {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors when operating on a steering group
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GroupError {
    /// The stream has not been opened or has already been finished or reset
    #[error("closed stream")]
    ClosedStream,
    /// The group was never created on this connection
    #[error("unknown group")]
    UnknownGroup,
    /// The path is not a candidate of the group
    #[error("path is not a candidate of the group")]
    UnknownPath,
    /// The path is the group's last candidate, removing it would empty the group
    #[error("removing the group's last candidate")]
    LastCandidate,
    /// The default group's candidate set tracks the connection's paths and cannot be edited
    #[error("the default group's candidate set cannot be edited")]
    DefaultGroup,
}

/// Application events about steering groups
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupEvent {
    /// A steering group was left without any usable candidate path
    ///
    /// Member streams stay queued but none of their data is transmitted until a candidate
    /// recovers or a usable one is added. A group created without any usable candidate
    /// announces itself with this event, so for any group suspension and resumption always
    /// alternate. The application decides how to react, for example by opening a
    /// replacement path and adding it to the group.
    Suspended {
        /// The group that can no longer transmit
        group: GroupId,
    },
    /// A suspended steering group regained a usable candidate path
    ///
    /// Transmission of the member streams' queued data resumes on its own, no recovery
    /// work is needed.
    Resumed {
        /// The group that can transmit again
        group: GroupId,
    },
}

/// A candidate path's scheduling state within a [`SteeringState`]
///
/// Lower priority values are more preferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Candidate {
    pub(crate) priority: u8,
    pub(crate) usable: bool,
}

/// A steering group's candidate paths and their ranking
///
/// Tracks each candidate's priority and liveness and derives the carrying set from them.
/// Payload-agnostic: the queues a group schedules are kept by the payload that owns them.
pub(crate) struct SteeringState {
    /// The candidate paths and their per-group scheduling state
    candidates: FxHashMap<PathId, Candidate>,
    /// The usable subset of `candidates`, grouped by priority
    ///
    /// Lower keys are more preferred, and the first entry's paths are
    /// the carrying set. A priority with no usable path holds no entry at all, so tiers are
    /// never empty.
    tiers: BTreeMap<u8, Vec<PathId>>,
}

impl SteeringState {
    pub(crate) fn new() -> Self {
        Self {
            candidates: FxHashMap::default(),
            tiers: BTreeMap::new(),
        }
    }

    /// The carrying set: usable candidates at the most preferred priority
    ///
    /// Empty when no candidate is usable, in which case the group must not transmit.
    pub(crate) fn carrying(&self) -> &[PathId] {
        self.tiers
            .first_key_value()
            .map(|(_, paths)| paths.as_slice())
            .unwrap_or(&[])
    }

    /// Whether `path_id` may currently transmit the group's data
    pub(crate) fn carries_on(&self, path_id: PathId) -> bool {
        self.carrying().contains(&path_id)
    }

    /// Whether the group has no usable candidate and therefore must not transmit
    pub(crate) fn is_suspended(&self) -> bool {
        self.tiers.is_empty()
    }

    /// Whether `path_id` is a candidate of the group, usable or not
    pub(crate) fn is_candidate(&self, path_id: PathId) -> bool {
        self.candidates.contains_key(&path_id)
    }

    /// Whether `path_id` is a usable candidate of the group
    pub(crate) fn is_usable(&self, path_id: PathId) -> bool {
        self.candidates.get(&path_id).is_some_and(|c| c.usable)
    }

    /// Number of candidate paths, usable or not
    pub(crate) fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// Add or replace a candidate path
    ///
    /// Idempotent: any previous entry for the path is dropped first, so the tiers never
    /// hold a duplicate.
    pub(crate) fn insert_path(&mut self, path_id: PathId, candidate: Candidate) {
        self.remove_path(path_id);
        if candidate.usable {
            self.tiers
                .entry(candidate.priority)
                .or_default()
                .push(path_id);
        }
        self.candidates.insert(path_id, candidate);
    }

    /// Update a candidate's liveness, moving it in or out of its priority tier
    ///
    /// Does nothing for paths that are not candidates of this group.
    pub(crate) fn set_usable(&mut self, path_id: PathId, usable: bool) {
        let Some(candidate) = self.candidates.get_mut(&path_id) else {
            return;
        };
        if mem::replace(&mut candidate.usable, usable) == usable {
            return;
        }

        let tier = self.tiers.entry(candidate.priority).or_default();
        match usable {
            true => tier.push(path_id),
            false => {
                tier.retain(|p| *p != path_id);
                if tier.is_empty() {
                    self.tiers.remove(&candidate.priority);
                }
            }
        }
    }

    /// Move a candidate to a new priority tier
    ///
    /// Lower values are more preferred. Does nothing for paths that are not candidates of
    /// this group. For an unusable candidate only the recorded priority changes, taking
    /// effect when the path becomes usable.
    pub(crate) fn set_priority(&mut self, path_id: PathId, priority: u8) {
        let Some(candidate) = self.candidates.get_mut(&path_id) else {
            return;
        };
        let prev = mem::replace(&mut candidate.priority, priority);
        if prev == priority || !candidate.usable {
            return;
        }

        if let btree_map::Entry::Occupied(mut e) = self.tiers.entry(prev) {
            e.get_mut().retain(|p| *p != path_id);
            if e.get().is_empty() {
                e.remove();
            }
        }
        self.tiers.entry(priority).or_default().push(path_id);
    }

    /// Drop a candidate path, returning its last recorded state
    ///
    /// Member streams are untouched. A group left without candidates stops transmitting
    /// but keeps its queue, the caller decides whether its streams are stopped.
    pub(crate) fn remove_path(&mut self, path_id: PathId) -> Option<Candidate> {
        let candidate = self.candidates.remove(&path_id)?;
        if candidate.usable {
            if let btree_map::Entry::Occupied(mut e) = self.tiers.entry(candidate.priority) {
                e.get_mut().retain(|p| *p != path_id);
                if e.get().is_empty() {
                    e.remove();
                }
            }
        }
        Some(candidate)
    }
}

/// Queue a group event if a group's suspension state flipped across a mutation
pub(crate) fn note_transition(
    events: &mut VecDeque<GroupEvent>,
    group: GroupId,
    was_suspended: bool,
    is_suspended: bool,
) {
    if was_suspended == is_suspended {
        return;
    }
    events.push_back(match is_suspended {
        true => GroupEvent::Suspended { group },
        false => GroupEvent::Resumed { group },
    });
}
