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
    fmt, mem,
};

use rustc_hash::FxHashMap;
use thiserror::Error;

use crate::{
    IntoPathId,
    connection::{DatagramState, PathId, StreamsState},
};

/// Access to Steering Groups
pub struct Groups<'a> {
    pub(super) steering: &'a mut Steering,
    pub(super) streams: &'a mut StreamsState,
    pub(super) datagrams: &'a mut DatagramState,
}

impl<'a> Groups<'a> {
    /// Create a steering group pinned to the given candidate paths
    ///
    /// Each entry pairs a path with its priority within the group. Lower values are more
    /// preferred. Only the live candidates at the group's most preferred priority carry its
    /// data, the remaining entries are failover targets in priority order. A path may be
    /// named before it exists: that candidate starts out unusable and activates once the
    /// path is created and validated.
    ///
    /// Streams join the group with [`crate::SendStream::set_group`]. The returned id stays valid
    /// for the lifetime of the connection. Passing no paths returns [`GroupId::DEFAULT`],
    /// whose candidate set is every path of the connection.
    pub fn create<P: IntoPathId>(&mut self, paths: &[(P, u8)]) -> GroupId {
        let id = self
            .steering
            .create_group(paths.iter().map(|(p, prio)| (PathId(p.as_raw()), *prio)));

        if id != GroupId::DEFAULT {
            self.register(id);
        }
        id
    }

    /// Add a candidate path to a steering group
    ///
    /// The path joins the group's failover ranking at the given priority. Lower values are
    /// more preferred. Like at group creation, a path may be added before it exists: that
    /// candidate starts out unusable and activates once the path is created and validated.
    /// Adding a path that is already a candidate just moves it to the new priority.
    ///
    /// Member streams are unaffected. The group's carrying set is re-derived from the new
    /// candidate set at the next transmission. Fails with [`GroupError::DefaultGroup`] for
    /// [`GroupId::DEFAULT`], whose candidate set tracks the connection's paths and cannot
    /// be edited.
    pub fn add_path(
        &mut self,
        group_id: GroupId,
        path: impl IntoPathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        self.steering
            .add_group_path(group_id, PathId(path.as_raw()), priority)
    }

    /// Remove a candidate path from a steering group
    ///
    /// Member streams are unaffected and fail over to the remaining candidates at the next
    /// transmission. Removing the last candidate fails with [`GroupError::LastCandidate`]:
    /// a group can never be emptied by an edit, move its streams out instead. Fails with
    /// [`GroupError::DefaultGroup`] for [`GroupId::DEFAULT`], whose candidate set tracks
    /// the connection's paths and cannot be edited.
    pub fn remove_path(&mut self, group: GroupId, path: impl IntoPathId) -> Result<(), GroupError> {
        self.steering
            .remove_group_path(group, PathId(path.as_raw()))
    }

    /// The group's carrying paths: the candidates currently transmitting its data
    ///
    /// These are the group's usable candidates at the most preferred priority. The list is
    /// empty while the group is suspended. Fails with [`GroupError::UnknownGroup`] for a
    /// group that was never created on this connection.
    pub fn paths(&self, group_id: GroupId) -> Result<Vec<PathId>, GroupError> {
        self.steering.get_paths(group_id).map(|v| v.to_vec())
    }

    /// Run `f` over the group's carrying paths without allocating
    ///
    /// The carrying paths are the group's usable candidates at the most preferred priority,
    /// as returned by [`Self::paths`]. The iterator is empty while the group is suspended.
    /// `f` is invoked only when the group exists. Fails with [`GroupError::UnknownGroup`] for
    /// a group that was never created on this connection.
    pub fn paths_with<R>(
        &self,
        group_id: GroupId,
        f: impl FnOnce(&mut dyn Iterator<Item = PathId>) -> R,
    ) -> Result<R, GroupError> {
        let paths = self.steering.get_paths(group_id)?;
        Ok(f(&mut paths.iter().copied()))
    }

    /// Change the priority of a candidate path within a steering group
    ///
    /// Lower values are more preferred. The group's carrying set is re-derived from the new
    /// ranking at the next transmission, no streams are requeued. Fails with
    /// [`GroupError::DefaultGroup`] for [`GroupId::DEFAULT`], which is immutable.
    pub fn set_priority(
        &mut self,
        group_id: GroupId,
        path_id: impl IntoPathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        self.steering
            .set_group_priority(group_id, PathId(path_id.as_raw()), priority)
    }

    /// Grow every payload column for the new group and release its [`GroupId`]
    ///
    /// The single place that extends the columns, so they cannot drift out of lockstep with
    /// the steering registry. The columns each gain exactly one slot, at the new group's
    /// index.
    fn register(&mut self, group_id: GroupId) {
        self.streams.push_group_queue(group_id);
        self.datagrams.push_group_queue(group_id);
    }
}

/// Identifier of a steering group within a connection
///
/// A steering group restricts its member streams to a set of candidate paths, ranked by a
/// per-group priority. Obtained from [`Groups::create`] and applied to streams with
/// [`crate::SendStream::set_group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub(crate) u32);

impl GroupId {
    /// The connection's default group
    ///
    /// Its candidate set is every path of the connection, all at one shared priority, so
    /// member streams are not restricted. Every stream starts out in this group. The
    /// default group is immutable: paths join and leave it with the connection's path
    /// set, and no edit applies to it.
    pub const DEFAULT: Self = Self(0);
}

impl Default for GroupId {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DEFAULT => write!(f, "default"),
            Self(n) => write!(f, "{n}"),
        }
    }
}

/// The steering groups of a connection
///
/// Owns every group's candidate topology and the suspension events they emit. Group
/// slots are allocated only here, append-only and never reclaimed, so a [`GroupId`]
/// indexes its group for the connection's lifetime. The queues a group schedules live
/// with their payloads, as columns keyed by the same indices.
///
/// The group at index 0 is the default group ([`GroupId::DEFAULT`]). Its candidate set
/// tracks every path of the connection at one shared priority, which yields
/// connection-level failover for traffic that was never restricted. It is immutable:
/// no membership or priority edit applies to it.
pub(super) struct Steering {
    groups: Vec<SteeringState>,
    events: VecDeque<GroupEvent>,
}

impl Steering {
    pub(super) fn new() -> Self {
        let mut default_group = SteeringState::default();
        default_group.insert_path(
            PathId::INITIAL,
            Candidate {
                priority: 0,
                usable: true,
            },
        );

        Self {
            groups: vec![default_group],
            events: VecDeque::new(),
        }
    }

    /// Number of groups ever created, bounding the valid group indices
    #[allow(dead_code)]
    pub(super) fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// The indices of the groups whose carrying set contains `path_id`
    pub(super) fn carrying_groups(&self, path_id: PathId) -> impl Iterator<Item = usize> + '_ {
        self.groups
            .iter()
            .enumerate()
            .filter(move |(_, g)| g.carries_on(path_id))
            .map(|(i, _)| i)
    }

    /// The carrying set of the group at `index`
    ///
    /// Empty when the group is suspended or `index` names no group.
    pub(super) fn carrying_set(&self, index: usize) -> &[PathId] {
        self.groups.get(index).map(|g| g.carrying()).unwrap_or(&[])
    }

    /// Yield queued steering-group suspension and resumption transitions
    pub(super) fn poll(&mut self) -> Option<GroupEvent> {
        self.events.pop_front()
    }

    /// Create a steering group pinned to `paths`, ranked by the given per-group priorities
    ///
    /// Returns [`GroupCreated::Default`] when `paths` is empty, reusing [`GroupId::DEFAULT`].
    /// Otherwise appends a new slot and returns a [`NewGroup`] token the caller must register
    /// with the payload columns. Group slots are never reclaimed, so the new id stays valid
    /// for the connection's lifetime.
    pub(super) fn create_group(
        &mut self,
        paths: impl IntoIterator<Item = (PathId, u8)>,
    ) -> GroupId {
        let mut group = SteeringState::default();
        for (path_id, priority) in paths {
            // Liveness is path state, mirrored from the default group, which tracks every
            // known path. An unknown path may be pinned ahead of its creation: it starts out
            // unusable and is activated by the usual path events once the path appears.
            let usable = self.groups[0].is_usable(path_id);
            group.insert_path(path_id, Candidate { priority, usable });
        }

        if group.candidate_count() == 0 {
            return GroupId::DEFAULT;
        }
        let id = GroupId(self.groups.len() as u32);

        // A group created without any usable candidate announces itself as suspended, so
        // suspension and resumption always alternate over a group's lifetime
        self.note_transition(id, false, group.is_suspended());
        self.groups.push(group);
        id
    }

    /// Add a candidate path to a steering group, or re-rank an existing one
    ///
    /// Liveness is mirrored from the default group, like at group creation, so a path may
    /// be added ahead of its existence: it starts out unusable and is activated by the
    /// usual path events once the path appears.
    pub(super) fn add_group_path(
        &mut self,
        group_id: GroupId,
        path_id: PathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        if group_id == GroupId::DEFAULT {
            return Err(GroupError::DefaultGroup);
        }
        let usable = self.groups[0].is_usable(path_id);
        let group = self
            .groups
            .get_mut(group_id.0 as usize)
            .ok_or(GroupError::UnknownGroup)?;

        let was_suspended = group.is_suspended();
        group.insert_path(path_id, Candidate { priority, usable });
        let is_suspended = group.is_suspended();

        self.note_transition(group_id, was_suspended, is_suspended);
        Ok(())
    }

    /// Remove a candidate path from a steering group
    ///
    /// Member streams are untouched, the carrying set is re-derived from the remaining
    /// candidates at the next transmission. Removing the last candidate is rejected so a
    /// group can never be emptied by an edit, only by path abandonment.
    pub(super) fn remove_group_path(
        &mut self,
        group_id: GroupId,
        path_id: PathId,
    ) -> Result<(), GroupError> {
        if group_id == GroupId::DEFAULT {
            return Err(GroupError::DefaultGroup);
        }

        let group = self
            .groups
            .get_mut(group_id.0 as usize)
            .ok_or(GroupError::UnknownGroup)?;

        if !group.is_candidate(path_id) {
            return Err(GroupError::UnknownPath);
        }
        if group.candidate_count() == 1 {
            return Err(GroupError::LastCandidate);
        }

        let was_suspended = group.is_suspended();
        group.remove_path(path_id);
        let is_suspended = group.is_suspended();

        self.note_transition(group_id, was_suspended, is_suspended);
        Ok(())
    }

    /// The group's carrying set: its usable candidates at the most preferred priority
    ///
    /// Empty when the group is suspended. Unlike the edit operations, this also answers for
    /// [`GroupId::DEFAULT`], whose carrying set is the connection's usable paths.
    pub(super) fn get_paths(&self, group_id: GroupId) -> Result<&[PathId], GroupError> {
        let group = self
            .groups
            .get(group_id.0 as usize)
            .ok_or(GroupError::UnknownGroup)?;
        Ok(group.carrying())
    }

    /// Every candidate path of the group, usable or not, carrying or not
    ///
    /// Unlike [`Self::get_paths`] (the carrying set), this includes lower-priority failover
    /// targets that are not currently carrying. Used to bound a group's datagram size to the
    /// smallest path it could ever fail over to. Order is unspecified. Fails with
    /// [`GroupError::UnknownGroup`] for a group that was never created.
    pub(super) fn get_all_paths(
        &self,
        group_id: GroupId,
    ) -> Result<impl Iterator<Item = PathId> + '_, GroupError> {
        let group = self
            .groups
            .get(group_id.0 as usize)
            .ok_or(GroupError::UnknownGroup)?;
        Ok(group.candidates.keys().copied())
    }

    /// Whether the group fails over between priority tiers rather than carrying all paths at once
    ///
    /// Decides the basis a group's datagram size is bounded against: a failover group must fit the
    /// smallest tier it could switch to, a single-tier group can use the largest of its carrying
    /// paths. [`GroupId::DEFAULT`], whose paths are all one tier, is never a failover group. Fails
    /// with [`GroupError::UnknownGroup`] for a group that was never created.
    pub(super) fn is_failover_group(&self, group_id: GroupId) -> Result<bool, GroupError> {
        let group = self
            .groups
            .get(group_id.0 as usize)
            .ok_or(GroupError::UnknownGroup)?;
        Ok(group.is_failover())
    }

    /// Change the priority of a candidate path within a steering group
    ///
    /// The default group is immutable and rejected like any other edit.
    pub(super) fn set_group_priority(
        &mut self,
        group_id: GroupId,
        path_id: PathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        if group_id == GroupId::DEFAULT {
            return Err(GroupError::DefaultGroup);
        }

        let group = self
            .groups
            .get_mut(group_id.0 as usize)
            .ok_or(GroupError::UnknownGroup)?;

        if !group.is_candidate(path_id) {
            return Err(GroupError::UnknownPath);
        }
        group.set_priority(path_id, priority);
        Ok(())
    }

    /// React to a path gaining or losing the ability to carry stream data
    ///
    /// Driven by validation, failure, and recovery. Updates the path's liveness in every group
    /// it is a candidate of. A group whose carrying set empties simply stops transmitting, and
    /// one whose better tier recovers resumes there, with no stream requeueing in either case.
    /// A group losing its last usable candidate or regaining its first queues a path event.
    pub(super) fn on_path_usable_changed(&mut self, path_id: PathId, usable: bool) {
        for index in 0..self.groups.len() {
            let group = &mut self.groups[index];
            let was_suspended = group.is_suspended();

            group.set_usable(path_id, usable);
            let is_suspended = group.is_suspended();

            self.note_transition(GroupId(index as u32), was_suspended, is_suspended);
        }
    }

    pub(super) fn new_path(&mut self, path_id: PathId) {
        // Pinned groups are not joined: their candidate sets only change by explicit edits
        self.groups[0].insert_path(
            path_id,
            Candidate {
                priority: 0,
                usable: false,
            },
        );
    }

    /// Drop an abandoned path from every group's candidate set
    ///
    /// Returns the pinned groups left without any candidate at all. Their members can
    /// never make progress again, and what happens to them is the caller's decision per
    /// payload. The default group is exempt: it regains candidates as paths are created.
    pub(super) fn remove_path(&mut self, path_id: PathId) -> Vec<GroupId> {
        let mut emptied = Vec::new();
        for gi in 0..self.groups.len() {
            let group = &mut self.groups[gi];
            let was_suspended = group.is_suspended();

            if group.remove_path(path_id).is_none() {
                continue;
            }

            let is_suspended = group.is_suspended();
            if gi != 0 && group.candidate_count() == 0 {
                emptied.push(GroupId(gi as u32));
            }

            self.note_transition(GroupId(gi as u32), was_suspended, is_suspended);
        }
        emptied
    }

    /// Queue a group event if a group's suspension state flipped across a mutation
    fn note_transition(&mut self, group_id: GroupId, was_suspended: bool, is_suspended: bool) {
        if was_suspended == is_suspended {
            return;
        }
        self.events.push_back(match is_suspended {
            true => GroupEvent::Suspended { id: group_id },
            false => GroupEvent::Resumed { id: group_id },
        });
    }
}

/// A candidate path's scheduling state within a [`SteeringState`]
///
/// Lower priority values are more preferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Candidate {
    priority: u8,
    usable: bool,
}

/// A steering group's candidate paths and their ranking
///
/// Tracks each candidate's priority and liveness and derives the carrying set from them.
/// Eligibility is strict: only the carrying set ([`Self::carrying`]) may transmit the
/// group's data, every other path is ignored even when idle. Candidate priorities belong
/// to the group and are set by the application; liveness is path state, mirrored into
/// every group containing the path by the connection's path events.
///
/// Payload-agnostic: the queues a group schedules are kept by the payload that owns
/// them. Liveness changes never touch those queues, so a group whose carrying set dies
/// simply stops transmitting and resumes unchanged once a candidate recovers.
#[derive(Debug, Default)]
struct SteeringState {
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
    /// The carrying set: usable candidates at the most preferred priority
    ///
    /// Empty when no candidate is usable, in which case the group must not transmit.
    fn carrying(&self) -> &[PathId] {
        self.tiers
            .first_key_value()
            .map(|(_, paths)| paths.as_slice())
            .unwrap_or(&[])
    }

    /// Whether `path_id` may currently transmit the group's data
    fn carries_on(&self, path_id: PathId) -> bool {
        self.carrying().contains(&path_id)
    }

    /// Whether the group has no usable candidate and therefore must not transmit
    fn is_suspended(&self) -> bool {
        self.tiers.is_empty()
    }

    /// Whether `path_id` is a candidate of the group, usable or not
    fn is_candidate(&self, path_id: PathId) -> bool {
        self.candidates.contains_key(&path_id)
    }

    /// Whether `path_id` is a usable candidate of the group
    fn is_usable(&self, path_id: PathId) -> bool {
        self.candidates.get(&path_id).is_some_and(|c| c.usable)
    }

    /// Number of candidate paths, usable or not
    fn candidate_count(&self) -> usize {
        self.candidates.len()
    }

    /// Whether the group's candidates span more than one priority tier
    ///
    /// A multi-tier group fails over: only its most preferred tier carries, and a lower tier takes
    /// over once that one dies. A single-tier group instead carries all of its usable candidates at
    /// once and never switches onto a not-yet-carrying path. Priority is read from every candidate,
    /// usable or not, so a backup that is currently down still marks the group as failing over.
    fn is_failover(&self) -> bool {
        let mut priorities = self.candidates.values().map(|c| c.priority);
        let Some(first) = priorities.next() else {
            return false;
        };
        priorities.any(|p| p != first)
    }

    /// Add or replace a candidate path
    ///
    /// Idempotent: any previous entry for the path is dropped first, so the tiers never
    /// hold a duplicate.
    fn insert_path(&mut self, path_id: PathId, candidate: Candidate) {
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
    fn set_usable(&mut self, path_id: PathId, usable: bool) {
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
    fn set_priority(&mut self, path_id: PathId, priority: u8) {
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
    fn remove_path(&mut self, path_id: PathId) -> Option<Candidate> {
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
    /// The default group is immutable and cannot be edited
    #[error("the default group cannot be edited")]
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
        id: GroupId,
    },
    /// A suspended steering group regained a usable candidate path
    ///
    /// Transmission of the member streams' queued data resumes on its own, no recovery
    /// work is needed.
    Resumed {
        /// The group that can transmit again
        id: GroupId,
    },
}
