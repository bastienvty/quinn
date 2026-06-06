//! Shared test scaffolding for the `conn` module.
//!
//! Identity AEAD/header keys that leave the payload in the clear, so a test can encode a packet and
//! read the frames straight back. This lets the send/recv cores be exercised end-to-end without a
//! real crypto handshake.

use bytes::BytesMut;

use crate::crypto::{CryptoError, HeaderKey, KeyPair, Keys, PacketKey};

/// AEAD that copies plaintext through unchanged (reserving a 16-byte tag) so decode tests can read
/// the frames a matching encode wrote.
#[derive(Debug)]
pub(super) struct IdentityPacketKey;

impl PacketKey for IdentityPacketKey {
    fn encrypt(&self, _: Option<u32>, _: u64, _: &mut [u8], _: usize) {}
    fn decrypt(&self, _: Option<u32>, _: u64, _: &[u8], _: &mut BytesMut) -> Result<(), CryptoError> {
        Ok(())
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }
    fn integrity_limit(&self) -> u64 {
        u64::MAX
    }
}

/// Header protection that leaves the header bytes in the clear.
#[derive(Debug)]
pub(super) struct IdentityHeaderKey;

impl HeaderKey for IdentityHeaderKey {
    fn decrypt(&self, _: usize, _: &mut [u8]) {}
    fn encrypt(&self, _: usize, _: &mut [u8]) {}
    fn sample_size(&self) -> usize {
        16
    }
}

/// A [`Keys`] pair whose AEAD and header protection are both the identity transform.
pub(super) fn identity_keys() -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(IdentityHeaderKey),
            remote: Box::new(IdentityHeaderKey),
        },
        packet: KeyPair {
            local: Box::new(IdentityPacketKey),
            remote: Box::new(IdentityPacketKey),
        },
    }
}
