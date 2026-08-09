use identity_hash::IntMap;
use rand::Rng;
use std::mem;
use tracing::{debug, trace};

use crate::ConnectionId;
use crate::connection::PathId;
use crate::connection::assembler::Assembler;
use crate::crypto::{HeaderKey, KeyPair, Keys, PacketKey, Session};
use crate::packet::{EncryptionLevel, Packet, PartialDecode, Space};
use crate::token::ResetToken;
use crate::{Instant, Side};
use crate::{RESET_TOKEN_SIZE, TransportError};

pub(super) struct UnprotectHeaderResult {
    /// The packet with the now unprotected header (`None` in the case of stateless reset packets
    /// that fail to be decoded)
    pub(super) packet: Option<Packet>,
    /// Whether the packet was a stateless reset packet
    pub(super) stateless_reset: bool,
}

pub(super) struct DecryptPacketResult {
    /// The packet number
    pub(super) number: u64,
    /// Whether the packet was a 1-RTT packet in the current key phase while previous
    /// keys are still retained, making it a phase-boundary candidate for its path
    pub(super) new_phase: bool,
    /// Whether the peer has initiated a key update
    pub(super) incoming_key_update: bool,
}

pub(super) struct PrevCrypto {
    /// The keys used for the previous key phase, temporarily retained to decrypt packets sent by
    /// the peer prior to its own key update.
    keys: KeyPair<Box<dyn PacketKey>>,
    /// Per path, the first packet number received in the new key phase
    ///
    /// Old-phase packets on a path should be decrypted with these (previous) keys iff the
    /// path has no entry or their number is lower.
    end_packet: IntMap<PathId, u64>,
    /// When the first new-phase packet was received, on any path
    ///
    /// `None` means we have not yet received a packet using newer keys, which implies
    /// that the update was locally initiated and not yet acknowledged.
    pub(super) end_time: Option<Instant>,
    /// Whether the following key phase is from a remotely initiated update that we haven't acked
    pub(super) update_unacked: bool,
}

struct ZeroRttCrypto {
    header: Box<dyn HeaderKey>,
    packet: Box<dyn PacketKey>,
}

impl ZeroRttCrypto {
    fn keys(&self) -> (&dyn HeaderKey, &dyn PacketKey) {
        (self.header.as_ref(), self.packet.as_ref())
    }
}

struct ZeroRtt {
    /// 0-RTT crypto state, cleared when no longer needed.
    keys: Option<ZeroRttCrypto>,
    /// Whether 0-RTT was accepted.
    accepted_0rtt: bool,
    /// Whether or not 0-RTT was enabled during the handshake. Does not imply acceptance.
    enabled: bool,
    /// Number of packets encrypted with the 0-RTT keys
    ///
    /// Counted here rather than against the `Data` space so early data does not consume the
    /// first 1-RTT key phase.
    sent_with_keys: u64,
}

pub(super) struct CryptoState {
    /// Per encryption level crypto data (Initial, Handshake, Data)
    pub(super) spaces: [CryptoSpace; 3],
    /// The TLS session
    pub(super) session: Box<dyn Session>,

    //
    // State to manage 1-RTT key updates
    //
    /// Current key phase, toggled on each 1-RTT key update.
    key_phase: bool,
    /// How many packets are in the current key phase. Used only for `Data` space.
    key_phase_size: u64,
    /// 1-RTT keys used prior to a key update
    pub(super) prev_crypto: Option<PrevCrypto>,
    /// 1-RTT keys to be used for the next key update
    ///
    /// These are generated in advance to prevent timing attacks and/or DoS by third-party attackers
    /// spoofing key updates.
    next_crypto: Option<KeyPair<Box<dyn PacketKey>>>,
    /// 0-RTT state, populated on both sides once early keys are available
    zero_rtt: ZeroRtt,
}

impl CryptoState {
    pub(super) fn new(
        session: Box<dyn Session>,
        init_cid: ConnectionId,
        side: Side,
        rng: &mut (impl Rng + ?Sized),
    ) -> Self {
        let initial_keys = session.initial_keys(&init_cid, side);
        let initial_space = CryptoSpace {
            keys: Some(initial_keys),
            ..Default::default()
        };
        Self {
            spaces: [initial_space, Default::default(), Default::default()],
            session,
            zero_rtt: ZeroRtt {
                keys: None,
                accepted_0rtt: false,
                enabled: false,
                sent_with_keys: 0,
            },
            key_phase: false,
            // A small initial key phase size ensures peers that don't handle key updates correctly
            // fail sooner rather than later. It's okay for both peers to do this, as the first one
            // to perform an update will reset the other's key phase size in `update_keys`, and a
            // simultaneous key update by both is just like a regular key update with a really fast
            // response. Inspired by quic-go's similar behavior of performing the first key update
            // at the 100th short-header packet.
            key_phase_size: rng.random_range(10..1000),
            prev_crypto: None,
            next_crypto: None,
        }
    }

    /// Removes header protection of a packet, or returns `None` if the packet was dropped
    pub(super) fn unprotect_header(
        &self,
        partial_decode: PartialDecode,
        stateless_reset_token: Option<ResetToken>,
    ) -> Option<UnprotectHeaderResult> {
        let header_crypto = match EncryptionLevel::try_from(&partial_decode) {
            Ok(level) => match self.remote_crypto(level) {
                Some(crypto) => Some(crypto.0),
                None => {
                    debug!(
                        "discarding unexpected {:?} packet ({} bytes)",
                        level,
                        partial_decode.len(),
                    );
                    return None;
                }
            },
            // Unprotected packet
            Err(_) => None,
        };

        let packet = partial_decode.data();
        let stateless_reset = packet.len() >= RESET_TOKEN_SIZE + 5
            && stateless_reset_token.as_deref() == Some(&packet[packet.len() - RESET_TOKEN_SIZE..]);

        match partial_decode.finish(header_crypto) {
            Ok(packet) => Some(UnprotectHeaderResult {
                packet: Some(packet),
                stateless_reset,
            }),
            Err(_) if stateless_reset => Some(UnprotectHeaderResult {
                packet: None,
                stateless_reset: true,
            }),
            Err(e) => {
                trace!("unable to complete packet decoding: {}", e);
                None
            }
        }
    }

    /// Decrypts a packet's body in-place
    ///
    /// Use `None` for `path_id` if MPQUIC is not enabled.
    pub(super) fn decrypt_packet_body(
        &self,
        packet: &mut Packet,
        path_id: Option<PathId>,
        rx_packet: Option<u64>,
    ) -> Result<Option<DecryptPacketResult>, Option<TransportError>> {
        if !packet.header.is_protected() {
            // Unprotected packets also don't have packet numbers
            return Ok(None);
        }

        // If multipath is disabled, we only support the initial path
        let id = path_id.unwrap_or(PathId::INITIAL);
        let level = packet.header.level();
        if id != PathId::INITIAL && level != EncryptionLevel::OneRtt {
            return Err(Some(TransportError::PROTOCOL_VIOLATION(
                "Non-data packets must be sent on the initial path",
            )));
        }

        let number = packet
            .header
            .number()
            .ok_or(None)?
            .expand(rx_packet.map(|rx| rx + 1).unwrap_or_default());
        let packet_key_phase = packet.header.key_phase();

        let mut crypto_update = false;
        let crypto = if packet_key_phase == self.key_phase || level != EncryptionLevel::OneRtt {
            // safe: `unprotect_header` verified keys for this level just before
            self.remote_crypto(level).unwrap().1
        } else if let Some(prev) = self.prev_crypto.as_ref().filter(|crypto| {
            // If this packet comes prior to this path's first new-phase packet, use the
            // previous keys. Otherwise, this must be a remotely-initiated key update, so
            // fall through to the final case. The boundary is per path: packet numbers
            // from different paths are not comparable.
            crypto.end_packet.get(&id).is_none_or(|pn| number < *pn)
        }) {
            &*prev.keys.remote
        } else {
            // We're in the Data space with a key phase mismatch and either there is no locally
            // initiated key update or the locally initiated key update was acknowledged by a
            // lower-numbered packet. The key phase mismatch must therefore represent a new
            // remotely-initiated key update.
            crypto_update = true;
            &*self.next_crypto.as_ref().unwrap().remote
        };

        crypto
            .decrypt(
                path_id.map(|id| id.into()),
                number,
                &packet.header_data,
                &mut packet.payload,
            )
            .map_err(|_| {
                trace!("decryption failed with packet number {}", number);
                None
            })?;

        if !packet.reserved_bits_valid() {
            return Err(Some(TransportError::PROTOCOL_VIOLATION(
                "reserved bits set",
            )));
        }

        let new_phase = level == EncryptionLevel::OneRtt
            && packet_key_phase == self.key_phase
            && self.prev_crypto.is_some();

        if crypto_update {
            // Validate incoming key update.
            // If `rx_packet` is `None`, then either the path is entirely new, or we haven't
            // received any packets on this path yet. In that case, having the first
            // packet be a crypto update is fine.
            if rx_packet.is_some_and(|rx| number <= rx)
                || self.prev_crypto.as_ref().is_some_and(|x| x.update_unacked)
            {
                return Err(Some(TransportError::KEY_UPDATE_ERROR("")));
            }
        }

        Ok(Some(DecryptPacketResult {
            number,
            new_phase,
            incoming_key_update: crypto_update,
        }))
    }

    /// Discard temporary key state (0-RTT and previous keys)
    pub(super) fn discard_temporary_keys(&mut self) {
        self.zero_rtt.keys = None;
        self.prev_crypto = None;
    }

    /// Discard 0-RTT crypto keys
    pub(super) fn discard_zero_rtt(&mut self) {
        self.zero_rtt.keys = None;
    }

    /// Discard crypto keys
    pub(super) fn discard_keys(&mut self, space: Space) {
        self.spaces[space].keys = None;
    }

    /// Whether the peer accepted 0-RTT data
    ///
    /// Only meaningful on the client, and only once the handshake has completed.
    pub(super) fn accepted_0rtt(&self) -> bool {
        self.zero_rtt.accepted_0rtt
    }

    /// Record whether the peer accepted 0-RTT data
    pub(super) fn set_accepted_0rtt(&mut self, accepted: bool) {
        self.zero_rtt.accepted_0rtt = accepted;
    }

    /// Enable 0-RTT crypto with the given keys
    pub(super) fn enable_zero_rtt(
        &mut self,
        header: Box<dyn HeaderKey>,
        packet: Box<dyn PacketKey>,
    ) {
        self.zero_rtt.enabled = true;
        self.zero_rtt.keys = Some(ZeroRttCrypto { header, packet });
    }

    /// Whether 0-RTT was enabled during the handshake
    ///
    /// This says nothing about whether the peer accepted it, see [`Self::accepted_0rtt`].
    pub(super) fn zero_rtt_enabled(&self) -> bool {
        self.zero_rtt.enabled
    }

    /// The Key Phase bit to set on outgoing 1-RTT packets
    ///
    /// Starts at `false` and toggles on every [`Self::update_keys`], telling the peer which of
    /// the two live 1-RTT key generations protects the packet.
    pub(super) fn key_phase(&self) -> bool {
        self.key_phase
    }

    /// Replace the Initial crypto state after a Retry
    pub(super) fn reset_initial(&mut self, rem_cid: &ConnectionId, side: Side, offset: u64) {
        self.spaces[Space::Initial] = CryptoSpace {
            keys: Some(self.session.initial_keys(rem_cid, side)),
            offset,
            ..Default::default()
        };
    }

    /// Get the integrity limit for the given space's local packet keys
    pub(super) fn integrity_limit(&self, space: Space) -> Option<u64> {
        let keys = self.spaces[space].keys.as_ref()?;
        Some(keys.packet.local.integrity_limit())
    }

    /// Get local (sending) crypto keys for the given encryption level
    ///
    /// Use this only when sure the keys are allowed to be used. [`Self::encryption_keys`] should
    /// be preferred otherwise.
    pub(super) fn local_crypto(
        &self,
        level: EncryptionLevel,
    ) -> Option<(&dyn HeaderKey, &dyn PacketKey)> {
        match level {
            EncryptionLevel::Initial => self.spaces[0].keys.as_ref().map(Keys::local),
            EncryptionLevel::Handshake => self.spaces[1].keys.as_ref().map(Keys::local),
            EncryptionLevel::OneRtt => self.spaces[2].keys.as_ref().map(Keys::local),
            // 0-RTT uses the same keys for both directions
            EncryptionLevel::ZeroRtt => self.zero_rtt.keys.as_ref().map(ZeroRttCrypto::keys),
        }
    }

    /// Get remote (receiving) crypto keys for the given encryption level
    ///
    /// Returns header and packet keys used for decrypting incoming packets.
    fn remote_crypto(&self, level: EncryptionLevel) -> Option<(&dyn HeaderKey, &dyn PacketKey)> {
        match level {
            EncryptionLevel::Initial => self.spaces[0].keys.as_ref().map(Keys::remote),
            EncryptionLevel::Handshake => self.spaces[1].keys.as_ref().map(Keys::remote),
            EncryptionLevel::OneRtt => self.spaces[2].keys.as_ref().map(Keys::remote),
            // 0-RTT uses the same keys for both directions
            EncryptionLevel::ZeroRtt => self.zero_rtt.keys.as_ref().map(ZeroRttCrypto::keys),
        }
    }

    /// Get local (sending) crypto keys and the actual encryption level for a given space
    ///
    /// This method takes a [`Space`] and resolves the encryption level automatically: for the
    /// [`Space::Data`] space on the client side, it falls back to 0-RTT keys when 1-RTT keys
    /// are not yet available. Resolving the appropriate encryption keys makes this method
    /// preferable to [`Self::local_crypto`] in general.
    ///
    /// Returns `None` if no keys are available.
    pub(super) fn encryption_keys(
        &self,
        space: Space,
        side: Side,
    ) -> Option<(&dyn HeaderKey, &dyn PacketKey, EncryptionLevel)> {
        let mut keys = self.spaces[space].keys.as_ref().map(Keys::local);
        let mut level: EncryptionLevel = space.into();

        // Clients use 0-RTT keys if 1-RTT keys are not available. Servers never encrypt 0-RTT
        if keys.is_none() && space == Space::Data && side.is_client() {
            keys = self.zero_rtt.keys.as_ref().map(ZeroRttCrypto::keys);
            level = EncryptionLevel::ZeroRtt;
        }

        keys.map(|(header_keys, packet_keys)| (header_keys, packet_keys, level))
    }

    /// Perform a 1-RTT key update
    ///
    /// Generates the next set of keys, rotates current keys into previous, and installs the new
    /// keys. Updates `key_phase` and `key_phase_size` accordingly.
    ///
    /// # Panics
    ///
    /// Panics If 1-RTT keys are missing.
    pub(super) fn update_keys(&mut self, end: Option<(PathId, u64, Instant)>, remote: bool) {
        trace!("executing key update");
        // Generate keys for the key phase after the one we're switching to, store them in
        // `next_crypto`, make the contents of `next_crypto` current, and move the current keys into
        // `prev_crypto`.
        let new = self
            .session
            .next_1rtt_keys()
            .expect("only called for `Data` packets");
        let confidentiality_limit = new.local.confidentiality_limit();
        let old = mem::replace(
            &mut self.spaces[Space::Data]
                .keys
                .as_mut()
                .unwrap() // safe because update_keys() can only be triggered by short packets
                .packet,
            mem::replace(self.next_crypto.as_mut().unwrap(), new),
        );
        self.spaces[Space::Data].sent_with_keys = 0;
        let mut end_packet = IntMap::default();
        let mut end_time = None;
        if let Some((path_id, number, at)) = end {
            end_packet.insert(path_id, number);
            end_time = Some(at);
        }
        self.prev_crypto = Some(PrevCrypto {
            keys: old,
            end_packet,
            end_time,
            update_unacked: remote,
        });
        self.key_phase_size = confidentiality_limit.saturating_sub(KEY_UPDATE_MARGIN);
        self.key_phase = !self.key_phase;
    }

    /// Record a path's first packet received in the new key phase after an update
    ///
    /// Returns whether this was the first new-phase packet on any path, i.e. the moment
    /// a locally initiated key update is acknowledged and the previous-keys discard
    /// countdown may start.
    pub(super) fn record_phase_boundary(
        &mut self,
        path_id: PathId,
        number: u64,
        now: Instant,
    ) -> bool {
        let Some(prev) = self.prev_crypto.as_mut() else {
            return false;
        };
        prev.end_packet.entry(path_id).or_insert(number);
        if prev.end_time.is_none() {
            prev.end_time = Some(now);
            return true;
        }
        false
    }

    /// Switch to stronger cryptography during handshake
    pub(super) fn upgrade_keys(&mut self, space: Space, crypto: Keys) {
        debug_assert!(
            !self.has_keys(space.into()),
            "already reached space {space:?}"
        );
        trace!("{:?} keys ready", space);
        if space == Space::Data {
            // Precompute the first key update
            self.next_crypto = Some(
                self.session
                    .next_1rtt_keys()
                    .expect("handshake should be complete"),
            );
        }
        self.spaces[space].keys = Some(crypto);
    }

    /// Number of packets that may still be sent before the AEAD confidentiality limit is reached
    /// at the given encryption level
    ///
    /// For [`EncryptionLevel::OneRtt`] the effective limit is the minimum of the AEAD
    /// confidentiality limit and the current key-phase size. For all other levels the raw AEAD
    /// confidentiality limit is used.
    ///
    /// Returns `None` when no keys are available for `level`.
    pub(crate) fn remaining_packet_budget(&self, level: EncryptionLevel) -> Option<u64> {
        let sent_with_keys = self.sent_with_keys(level);
        let (_, packet_keys) = self.local_crypto(level)?;
        let limit = match level {
            EncryptionLevel::OneRtt => self.key_phase_size.min(packet_keys.confidentiality_limit()),
            _ => packet_keys.confidentiality_limit(),
        };

        Some(limit.saturating_sub(sent_with_keys))
    }

    /// Check if keys are available for the given encryption level
    pub(super) fn has_keys(&self, level: EncryptionLevel) -> bool {
        match level {
            EncryptionLevel::Initial => self.spaces[0].keys.is_some(),
            EncryptionLevel::ZeroRtt => self.zero_rtt.keys.is_some(),
            EncryptionLevel::Handshake => self.spaces[1].keys.is_some(),
            EncryptionLevel::OneRtt => self.spaces[2].keys.is_some(),
        }
    }

    /// Number of packets encrypted with the current set of keys at `level`
    ///
    /// For [`EncryptionLevel::OneRtt`], this counter resets to zero on every key update (see
    /// [`Self::update_keys`]).
    pub(crate) fn sent_with_keys(&self, level: EncryptionLevel) -> u64 {
        match level {
            EncryptionLevel::Initial => self.spaces[0].sent_with_keys,
            EncryptionLevel::ZeroRtt => self.zero_rtt.sent_with_keys,
            EncryptionLevel::Handshake => self.spaces[1].sent_with_keys,
            EncryptionLevel::OneRtt => self.spaces[2].sent_with_keys,
        }
    }

    /// Record that a packet has been encrypted at the given level
    pub(crate) fn inc_sent_with_keys(&mut self, level: EncryptionLevel) {
        let count = match level {
            EncryptionLevel::Initial => &mut self.spaces[0].sent_with_keys,
            EncryptionLevel::ZeroRtt => &mut self.zero_rtt.sent_with_keys,
            EncryptionLevel::Handshake => &mut self.spaces[1].sent_with_keys,
            EncryptionLevel::OneRtt => &mut self.spaces[2].sent_with_keys,
        };
        *count = count.saturating_add(1u64);
    }
}

/// Per space cryptographic state
#[derive(Default)]
pub(super) struct CryptoSpace {
    /// Packet protection keys for this space
    keys: Option<Keys>,
    /// Incoming cryptographic handshake stream
    pub(super) stream: Assembler,
    /// Current offset of outgoing cryptographic handshake stream
    pub(super) offset: u64,
    /// Number of packets sent in the current key phase
    sent_with_keys: u64,
}

/// Perform key updates this many packets before the AEAD confidentiality limit.
///
/// Chosen arbitrarily, intended to be large enough to prevent spurious connection loss.
const KEY_UPDATE_MARGIN: u64 = 10_000;
