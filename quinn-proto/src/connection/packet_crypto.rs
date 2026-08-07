use rand::Rng;
use std::ops::{Index, IndexMut};
use tracing::{debug, trace};

use crate::ConnectionId;
use crate::connection::PathId;
use crate::connection::assembler::Assembler;
use crate::crypto::{HeaderKey, KeyPair, Keys, PacketKey, Session};
use crate::packet::{EncryptionLevel, Epoch, Packet, PartialDecode};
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
    /// Whether a locally initiated key update has been acknowledged by the peer
    pub(super) outgoing_key_update_acked: bool,
    /// Whether the peer has initiated a key update
    pub(super) incoming_key_update: bool,
}

pub(super) struct PrevCrypto {
    /// The keys used for the previous key phase, temporarily retained to decrypt packets sent by
    /// the peer prior to its own key update.
    pub(super) crypto: KeyPair<Box<dyn PacketKey>>,
    /// The incoming packet that ends the interval for which these keys are applicable, and the time
    /// of its receipt.
    ///
    /// Incoming packets should be decrypted using these keys iff this is `None` or their packet
    /// number is lower. `None` indicates that we have not yet received a packet using newer keys,
    /// which implies that the update was locally initiated.
    pub(super) end_packet: Option<(u64, Instant)>,
    /// Whether the following key phase is from a remotely initiated update that we haven't acked
    pub(super) update_unacked: bool,
}

pub(super) struct ZeroRttCrypto {
    pub(super) header: Box<dyn HeaderKey>,
    pub(super) packet: Box<dyn PacketKey>,
}

impl ZeroRttCrypto {
    fn keys(&self) -> (&dyn HeaderKey, &dyn PacketKey) {
        (self.header.as_ref(), self.packet.as_ref())
    }
}

pub(super) struct CryptoState {
    /// Per encryption level crypto data (Initial, Handshake, Data)
    pub(super) spaces: [CryptoSpace; 3],
    /// The TLS session
    pub(super) session: Box<dyn Session>,

    //
    // 0-RTT related fields
    //
    /// Whether 0-RTT was accepted.
    pub(super) accepted_0rtt: bool,
    /// Whether or not 0-RTT was enabled during the handshake. Does not imply acceptance.
    pub(super) zero_rtt_enabled: bool,
    /// 0-RTT crypto state, cleared when no longer needed.
    pub(super) zero_rtt_crypto: Option<ZeroRttCrypto>,

    //
    // State to manage 1-RTT key updates
    //
    /// Current key phase, toggled on each 1-RTT key update.
    pub(super) key_phase: bool,
    /// How many packets are in the current key phase. Used only for `Data` space.
    pub(super) key_phase_size: u64,
    /// 1-RTT keys used prior to a key update
    pub(super) prev_crypto: Option<PrevCrypto>,
    /// 1-RTT keys to be used for the next key update
    ///
    /// These are generated in advance to prevent timing attacks and/or DoS by third-party attackers
    /// spoofing key updates.
    pub(super) next_crypto: Option<KeyPair<Box<dyn PacketKey>>>,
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
            accepted_0rtt: false,
            zero_rtt_enabled: false,
            zero_rtt_crypto: None,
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
        rx_packet: u64,
    ) -> Result<Option<DecryptPacketResult>, Option<TransportError>> {
        if !packet.header.is_protected() {
            // Unprotected packets also don't have packet numbers
            return Ok(None);
        }
        let epoch = packet.header.epoch();
        // If multipath is disabled, we only support the initial path
        let id = path_id.unwrap_or(PathId::INITIAL);
        if id != PathId::INITIAL && epoch != Epoch::Data {
            return Err(Some(TransportError::PROTOCOL_VIOLATION(
                "Non-data packets must be sent on the initial path",
            )));
        }
        let number = packet.header.number().ok_or(None)?.expand(rx_packet + 1);
        let packet_key_phase = packet.header.key_phase();

        let mut crypto_update = false;
        let crypto = if packet.header.is_0rtt() {
            &self.zero_rtt_crypto.as_ref().unwrap().packet
        } else if packet_key_phase == self.key_phase || epoch != Epoch::Data {
            &self.spaces[epoch].keys.as_ref().unwrap().packet.remote
        } else if let Some(prev) = self.prev_crypto.as_ref().filter(|crypto| {
            // If this packet comes prior to acknowledgment of the key update by the peer,
            // use the previous keys. Otherwise, this must be a remotely-initiated key update,
            // so fall through to the final case.
            crypto.end_packet.is_none_or(|(pn, _)| number < pn)
        }) {
            &prev.crypto.remote
        } else {
            // We're in the Data space with a key phase mismatch and either there is no locally
            // initiated key update or the locally initiated key update was acknowledged by a
            // lower-numbered packet. The key phase mismatch must therefore represent a new
            // remotely-initiated key update.
            crypto_update = true;
            &self.next_crypto.as_ref().unwrap().remote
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

        let mut outgoing_key_update_acked = false;
        if let Some(prev) = &self.prev_crypto {
            if prev.end_packet.is_none() && packet_key_phase == self.key_phase {
                outgoing_key_update_acked = true;
            }
        }

        if crypto_update {
            // Validate incoming key update
            if number <= rx_packet || self.prev_crypto.as_ref().is_some_and(|x| x.update_unacked) {
                return Err(Some(TransportError::KEY_UPDATE_ERROR("")));
            }
        }

        Ok(Some(DecryptPacketResult {
            number,
            outgoing_key_update_acked,
            incoming_key_update: crypto_update,
        }))
    }

    /// Discard temporary key state (0-RTT and previous keys)
    pub(super) fn discard_temporary_keys(&mut self) {
        self.zero_rtt_crypto = None;
        self.prev_crypto = None;
    }

    /// Discard 0-RTT crypto keys
    pub(super) fn discard_zero_rtt(&mut self) {
        self.zero_rtt_crypto = None;
    }

    /// Enable 0-RTT crypto with the given keys
    pub(super) fn enable_zero_rtt(
        &mut self,
        header: Box<dyn HeaderKey>,
        packet: Box<dyn PacketKey>,
    ) {
        self.zero_rtt_enabled = true;
        self.zero_rtt_crypto = Some(ZeroRttCrypto { header, packet });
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
            EncryptionLevel::ZeroRtt => self.zero_rtt_crypto.as_ref().map(ZeroRttCrypto::keys),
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
            EncryptionLevel::ZeroRtt => self.zero_rtt_crypto.as_ref().map(ZeroRttCrypto::keys),
        }
    }
}

/// Per space cryptographic state
#[derive(Default)]
pub(super) struct CryptoSpace {
    /// Packet protection keys for this space
    pub(super) keys: Option<Keys>,
    /// Incoming cryptographic handshake stream
    pub(super) crypto_stream: Assembler,
    /// Current offset of outgoing cryptographic handshake stream
    pub(super) crypto_offset: u64,
    /// Number of packets sent in the current key phase
    pub(super) sent_with_keys: u64,
}

impl Index<Epoch> for [CryptoSpace; 3] {
    type Output = CryptoSpace;
    fn index(&self, epoch: Epoch) -> &CryptoSpace {
        &self.as_ref()[epoch as usize]
    }
}

impl IndexMut<Epoch> for [CryptoSpace; 3] {
    fn index_mut(&mut self, epoch: Epoch) -> &mut CryptoSpace {
        &mut self.as_mut()[epoch as usize]
    }
}
