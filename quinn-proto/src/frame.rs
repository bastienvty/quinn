use std::{
    fmt::{self, Display},
    mem,
    ops::{Range, RangeInclusive},
};

use bytes::{Buf, BufMut, Bytes};
use tinyvec::TinyVec;

use crate::{
    Dir, MAX_CID_SIZE, RESET_TOKEN_SIZE, ResetToken, StreamId, TransportError, TransportErrorCode,
    VarInt,
    coding::{self, BufExt, BufMutExt, Decodable, Encodable, UnexpectedEnd},
    connection::{PathId, PathStatusType},
    range_set::ArrayRangeSet,
    shared::{ConnectionId, EcnCodepoint},
};

#[cfg(feature = "recv-ts")]
use crate::connection::ack_recv_timestamp::AckTimestampValues;

#[cfg(feature = "arbitrary")]
use arbitrary::Arbitrary;

/// A QUIC frame type
#[derive(
    Copy, Clone, Eq, PartialEq, derive_more::Display, derive_more::Debug, enum_assoc::Assoc,
)]
#[display(rename_all = "SCREAMING_SNAKE_CASE")]
#[allow(missing_docs)]
#[func(
    pub(crate) const fn to_u64(self) -> u64,
    const fn from_u64(rev: u64) -> Option<Self>,
)]
pub enum FrameType {
    #[assoc(to_u64 = 0x00)]
    Padding,
    #[assoc(to_u64 = 0x01)]
    Ping,
    #[assoc(to_u64 = 0x02)]
    Ack,
    #[assoc(to_u64 = 0x03)]
    AckEcn,
    #[assoc(to_u64 = 0x04)]
    ResetStream,
    #[assoc(to_u64 = 0x05)]
    StopSending,
    #[assoc(to_u64 = 0x06)]
    Crypto,
    #[assoc(to_u64 = 0x07)]
    NewToken,
    // STREAM
    #[assoc(to_u64 = _0.to_u64())]
    Stream(StreamInfo),
    #[assoc(to_u64 = 0x10)]
    MaxData,
    #[assoc(to_u64 = 0x11)]
    MaxStreamData,
    #[assoc(to_u64 = 0x12)]
    MaxStreamsBidi,
    #[assoc(to_u64 = 0x13)]
    MaxStreamsUni,
    #[assoc(to_u64 = 0x14)]
    DataBlocked,
    #[assoc(to_u64 = 0x15)]
    StreamDataBlocked,
    #[assoc(to_u64 = 0x16)]
    StreamsBlockedBidi,
    #[assoc(to_u64 = 0x17)]
    StreamsBlockedUni,
    #[assoc(to_u64 = 0x18)]
    NewConnectionId,
    #[assoc(to_u64 = 0x19)]
    RetireConnectionId,
    #[assoc(to_u64 = 0x1a)]
    PathChallenge,
    #[assoc(to_u64 = 0x1b)]
    PathResponse,
    #[assoc(to_u64 = 0x1c)]
    ConnectionClose,
    #[assoc(to_u64 = 0x1d)]
    ApplicationClose,
    #[assoc(to_u64 = 0x1e)]
    HandshakeDone,
    // DATAGRAM
    #[assoc(to_u64 = _0.to_u64())]
    Datagram(DatagramInfo),
    // ACK Frequency
    #[assoc(to_u64 = 0xaf)]
    AckFrequency,
    #[assoc(to_u64 = 0x1f)]
    ImmediateAck,
    // MPQUIC
    #[assoc(to_u64 = 0x3e)]
    PathAck,
    #[assoc(to_u64 = 0x3f)]
    PathAckEcn,
    #[assoc(to_u64 = 0x3e75)]
    PathAbandon,
    #[assoc(to_u64 = 0x3e76)]
    PathStatusBackup,
    #[assoc(to_u64 = 0x3e77)]
    PathStatusAvailable,
    #[assoc(to_u64 = 0x3e78)]
    PathNewConnectionId,
    #[assoc(to_u64 = 0x3e79)]
    PathRetireConnectionId,
    #[assoc(to_u64 = 0x3e7a)]
    MaxPathId,
    #[assoc(to_u64 = 0x3e7b)]
    PathsBlocked,
    #[assoc(to_u64 = 0x3e7c)]
    PathCidsBlocked,
}

impl FrameType {
    /// The encoded size of this [`FrameType`].
    const fn size(&self) -> usize {
        VarInt(self.to_u64()).size()
    }
}

/// Encounter a frame ID that was not valid.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("Invalid frame identifier {_0:02x}")]
pub struct InvalidFrameId(u64);

impl TryFrom<u64> for FrameType {
    type Error = InvalidFrameId;
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match Self::from_u64(value) {
            Some(t) => Ok(t),
            None => {
                if DatagramInfo::VALUES.contains(&value) {
                    return Ok(Self::Datagram(DatagramInfo(value as u8)));
                }
                if StreamInfo::VALUES.contains(&value) {
                    return Ok(Self::Stream(StreamInfo(value as u8)));
                }
                Err(InvalidFrameId(value))
            }
        }
    }
}

impl Encodable for FrameType {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.to_u64());
    }
}

impl Decodable for FrameType {
    fn decode<B: Buf>(buf: &mut B) -> coding::Result<Self> {
        Self::try_from(buf.get_var()?).map_err(|_| coding::UnexpectedEnd)
    }
}

/// Wrapper type for the encodable frames.
///
/// This includes some "encoder" types instead of the actual read frame, when writing directly to
/// a buffer is more efficient than building the Frame itself.
#[derive(derive_more::From, enum_assoc::Assoc, derive_more::Display)]
#[func(fn encode_inner<B: BufMut>(&self, buf: &mut B) {_0.encode(buf)})]
#[func(pub(crate) const fn get_type(&self) -> FrameType {_0.get_type()})]
pub(super) enum EncodableFrame<'a> {
    Ping(Ping),
    Ack(AckEncoder<'a>),
    ResetStream(ResetStream),
    StopSending(StopSending),
    Crypto(Crypto),
    NewToken(NewToken),
    StreamMeta(StreamMetaEncoder),
    MaxData(MaxData),
    MaxStreamData(MaxStreamData),
    MaxStreams(MaxStreams),
    NewConnectionId(NewConnectionId),
    RetireConnectionId(RetireConnectionId),
    PathChallenge(PathChallenge),
    PathResponse(PathResponse),
    Close(CloseEncoder<'a>),
    HandshakeDone(HandshakeDone),
    Datagram(Datagram),
    AckFrequency(AckFrequency),
    ImmediateAck(ImmediateAck),
    PathAbandon(PathAbandon),
    PathStatus(PathStatus),
    MaxPathId(MaxPathId),
    PathsBlocked(PathsBlocked),
    PathCidsBlocked(PathCidsBlocked),
}

impl<'a> Encodable for EncodableFrame<'a> {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        self.encode_inner(buf)
    }
}

/// The type used to refer to [`FrameType`]s in closing and transport errors.
#[derive(Copy, Clone, Eq, PartialEq, derive_more::Debug, derive_more::Display)]
pub enum MaybeFrame {
    /// Not attributed to any particular [`FrameType`].
    None,
    /// Attributed to some frame type this implementation does not recognize.
    #[display("UNKNOWN({:02x})", _0)]
    #[debug("Unknown({:02x})", _0)]
    Unknown(u64),
    /// Attributed to a specific [`FrameType`], never [`FrameType::Padding`].
    Known(FrameType),
}

impl MaybeFrame {
    /// Encoded size of this [`MaybeFrame`].
    const fn size(&self) -> usize {
        match self {
            Self::None => VarInt(0).size(),
            Self::Unknown(other) => VarInt(*other).size(),
            Self::Known(frame_type) => frame_type.size(),
        }
    }
}

impl Decodable for MaybeFrame {
    fn decode<B: Buf>(buf: &mut B) -> coding::Result<Self> {
        match FrameType::try_from(buf.get_var()?) {
            Ok(FrameType::Padding) => Ok(Self::None),
            Ok(other_frame) => Ok(Self::Known(other_frame)),
            Err(InvalidFrameId(other)) => Ok(Self::Unknown(other)),
        }
    }
}

impl Encodable for MaybeFrame {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        match self {
            Self::None => buf.write_var(0u64),
            Self::Unknown(frame_id) => {
                unreachable!("trying to encode unknown frameid {frame_id:#x}")
            }
            Self::Known(frame_type) => buf.write(*frame_type),
        }
    }
}

pub(crate) trait FrameStruct {
    /// Smallest number of bytes this type of frame is guaranteed to fit within.
    const SIZE_BOUND: usize;
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, derive_more::Display)]
pub struct StreamInfo(u8);

impl StreamInfo {
    const VALUES: RangeInclusive<u64> = RangeInclusive::new(0x08, 0x0f);

    fn fin(self) -> bool {
        self.0 & 0x01 != 0
    }
    fn len(self) -> bool {
        self.0 & 0x02 != 0
    }
    fn off(self) -> bool {
        self.0 & 0x04 != 0
    }

    const fn to_u64(self) -> u64 {
        self.0 as u64
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, derive_more::Display)]
pub struct DatagramInfo(u8);

impl DatagramInfo {
    const VALUES: RangeInclusive<u64> = RangeInclusive::new(0x30, 0x31);

    fn len(self) -> bool {
        self.0 & 0x01 != 0
    }

    const fn to_u64(self) -> u64 {
        self.0 as u64
    }
}

#[derive(Debug, derive_more::Display, enum_assoc::Assoc)]
#[func(pub(crate) fn ty(&self) -> FrameType { _0.get_type() })]
pub(crate) enum Frame {
    #[display("PADDING")]
    #[assoc(ty = FrameType::Padding)]
    Padding,
    #[display("PING")]
    #[assoc(ty = FrameType::Ping)]
    Ping,
    Ack(Ack),
    ResetStream(ResetStream),
    StopSending(StopSending),
    Crypto(Crypto),
    NewToken(NewToken),
    Stream(Stream),
    MaxData(MaxData),
    MaxStreamData(MaxStreamData),
    MaxStreams(MaxStreams),
    DataBlocked(DataBlocked),
    StreamDataBlocked(StreamDataBlocked),
    StreamsBlocked(StreamsBlocked),
    NewConnectionId(NewConnectionId),
    RetireConnectionId(RetireConnectionId),
    PathChallenge(PathChallenge),
    PathResponse(PathResponse),
    Close(Close),
    #[assoc(ty = FrameType::HandshakeDone)]
    HandshakeDone,
    Datagram(Datagram),
    AckFrequency(AckFrequency),
    #[assoc(ty = FrameType::ImmediateAck)]
    ImmediateAck,
    PathAbandon(PathAbandon),
    PathStatus(PathStatus),
    MaxPathId(MaxPathId),
    PathsBlocked(PathsBlocked),
    PathCidsBlocked(PathCidsBlocked),
}

impl Frame {
    pub(crate) fn is_ack_eliciting(&self) -> bool {
        !matches!(*self, Self::Ack(_) | Self::Padding | Self::Close(_))
    }

    pub(crate) fn is_probing(&self) -> bool {
        matches!(
            *self,
            Self::Padding
                | Self::PathChallenge(_)
                | Self::PathResponse(_)
                | Self::NewConnectionId(_)
        )
    }

    pub(crate) fn is_multipath(&self) -> bool {
        matches!(
            *self,
            Self::Ack(Ack {
                path_id: Some(_),
                ..
            }) | Self::NewConnectionId(NewConnectionId {
                path_id: Some(_),
                ..
            }) | Self::RetireConnectionId(RetireConnectionId {
                path_id: Some(_),
                ..
            }) | Self::PathAbandon { .. }
                | Self::PathStatus { .. }
                | Self::MaxPathId { .. }
                | Self::PathsBlocked { .. }
                | Self::PathCidsBlocked { .. }
        )
    }
}

#[derive(derive_more::Display)]
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[display("PING")]
pub(crate) struct Ping;

impl Ping {
    const fn get_type(&self) -> FrameType {
        FrameType::Ping
    }
}

impl Encodable for Ping {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        FrameType::Ping.encode(buf);
    }
}

#[derive(Debug, Clone, Eq, PartialEq, derive_more::Display)]
#[display("{} {} range: {ranges:?} largest: {largest} delay: {delay}µs", self.get_type(), DisplayOption::new("path_id", path_id.as_ref()))]
pub(crate) struct Ack {
    pub path_id: Option<PathId>,
    pub largest: u64,
    pub delay: u64,
    pub ranges: ArrayRangeSet,
    pub ecn: Option<EcnCounts>,
    #[cfg(feature = "recv-ts")]
    pub timestamps: Vec<(u64, u64)>,
}

impl Ack {
    const fn get_type(&self) -> FrameType {
        if self.path_id.is_some() {
            if self.ecn.is_some() {
                FrameType::PathAckEcn
            } else {
                FrameType::PathAck
            }
        } else {
            if self.ecn.is_some() {
                FrameType::AckEcn
            } else {
                FrameType::Ack
            }
        }
    }

    pub(crate) fn encoder<'a>(
        path_id: Option<PathId>,
        delay: u64,
        ranges: &'a ArrayRangeSet,
        ecn: Option<&'a EcnCounts>,
        #[cfg(feature = "recv-ts")] timestamps: Option<AckTimestampValues>,
    ) -> AckEncoder<'a> {
        AckEncoder {
            path_id,
            delay,
            ranges,
            ecn,
            #[cfg(feature = "recv-ts")]
            timestamps,
        }
    }

    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + '_ {
        self.ranges.iter()
    }

    #[cfg(feature = "recv-ts")]
    pub(crate) fn timestamps(&self) -> &[(u64, u64)] {
        &self.timestamps
    }
}

#[derive(derive_more::Display)]
#[display("{} {} ranges: {ranges:?} delay: {delay}µs", self.get_type(), DisplayOption::new("path_id", path_id.as_ref()))]
pub(crate) struct AckEncoder<'a> {
    pub(crate) path_id: Option<PathId>,
    pub(crate) delay: u64,
    pub(crate) ranges: &'a ArrayRangeSet,
    pub(crate) ecn: Option<&'a EcnCounts>,
    #[cfg(feature = "recv-ts")]
    pub timestamps: Option<AckTimestampValues>,
}

impl<'a> AckEncoder<'a> {
    const fn get_type(&self) -> FrameType {
        if self.path_id.is_some() {
            if self.ecn.is_some() {
                FrameType::PathAckEcn
            } else {
                FrameType::PathAck
            }
        } else {
            if self.ecn.is_some() {
                FrameType::AckEcn
            } else {
                FrameType::Ack
            }
        }
    }
}

impl<'a> Encodable for AckEncoder<'a> {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        let mut rest = self.ranges.iter().rev();
        let first = rest.next().unwrap();
        let largest = first.end - 1;
        let first_size = first.end - first.start;
        let ty = if self.path_id.is_some() {
            if self.ecn.is_some() {
                FrameType::PathAckEcn
            } else {
                FrameType::PathAck
            }
        } else {
            if self.ecn.is_some() {
                FrameType::AckEcn
            } else {
                FrameType::Ack
            }
        };
        buf.write(ty);
        if let Some(path_id) = self.path_id {
            buf.write(path_id);
        }
        buf.write_var(largest);
        buf.write_var(self.delay);
        buf.write_var(self.ranges.len() as u64 - 1);
        buf.write_var(first_size - 1);
        let mut prev = first.start;
        for block in rest {
            let size = block.end - block.start;
            buf.write_var(prev - block.end - 1);
            buf.write_var(size - 1);
            prev = block.start;
        }
        if let Some(x) = self.ecn {
            x.encode(buf)
        }

        #[cfg(feature = "recv-ts")]
        if let Some(timestamps_ranges) = &self.timestamps {
            buf.write_var(timestamps_ranges.len() as u64);

            for (packet_number, timestamps) in timestamps_ranges {
                assert!(
                    largest >= *packet_number,
                    "largest {largest} >= packet_number {packet_number}"
                );
                buf.write_var(largest - packet_number);
                buf.write_var(timestamps.len() as u64);
                for ts in timestamps {
                    buf.write_var(*ts);
                }
            }
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct EcnCounts {
    pub ect0: u64,
    pub ect1: u64,
    pub ce: u64,
}

impl std::ops::AddAssign<EcnCodepoint> for EcnCounts {
    fn add_assign(&mut self, rhs: EcnCodepoint) {
        match rhs {
            EcnCodepoint::Ect0 => {
                self.ect0 += 1;
            }
            EcnCodepoint::Ect1 => {
                self.ect1 += 1;
            }
            EcnCodepoint::Ce => {
                self.ce += 1;
            }
        }
    }
}

impl EcnCounts {
    pub(crate) const ZERO: Self = Self {
        ect0: 0,
        ect1: 0,
        ce: 0,
    };
}

impl Encodable for EcnCounts {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.ect0);
        buf.write_var(self.ect1);
        buf.write_var(self.ce);
    }
}

#[allow(unreachable_pub)] // fuzzing only
#[cfg_attr(feature = "arbitrary", derive(Arbitrary))]
#[derive(Debug, Copy, Clone, derive_more::Display)]
#[display("RESET_STREAM id: {id}")]
pub struct ResetStream {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
    pub(crate) final_offset: VarInt,
}

impl ResetStream {
    const fn get_type(&self) -> FrameType {
        FrameType::ResetStream
    }
}

impl FrameStruct for ResetStream {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

impl Encodable for ResetStream {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::ResetStream); // 1 byte
        buf.write(self.id); // <= 8 bytes
        buf.write(self.error_code); // <= 8 bytes
        buf.write(self.final_offset); // <= 8 bytes
    }
}

#[derive(Debug, Copy, Clone, derive_more::Display)]
#[display("STOP_SENDING id: {id}")]
pub(crate) struct StopSending {
    pub(crate) id: StreamId,
    pub(crate) error_code: VarInt,
}

impl StopSending {
    const fn get_type(&self) -> FrameType {
        FrameType::StopSending
    }
}

impl FrameStruct for StopSending {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

impl Encodable for StopSending {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::StopSending); // 1 byte
        buf.write(self.id); // <= 8 bytes
        buf.write(self.error_code) // <= 8 bytes
    }
}

#[derive(Debug, Clone, derive_more::Display)]
#[display("CRYPTO off: {offset} len = {}", data.len())]
pub(crate) struct Crypto {
    pub(crate) offset: u64,
    pub(crate) data: Bytes,
}

impl Crypto {
    const fn get_type(&self) -> FrameType {
        FrameType::Crypto
    }
}

impl FrameStruct for Crypto {
    const SIZE_BOUND: usize = 17;
}

impl Encodable for Crypto {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::Crypto);
        buf.write_var(self.offset);
        buf.write_var(self.data.len() as u64);
        buf.put_slice(&self.data);
    }
}

#[derive(Debug, Clone, derive_more::Display)]
#[display("NEW_TOKEN")]
pub(crate) struct NewToken {
    pub(crate) token: Bytes,
}

impl NewToken {
    const fn get_type(&self) -> FrameType {
        FrameType::NewToken
    }

    pub(crate) fn size(&self) -> usize {
        1 + VarInt::from_u64(self.token.len() as u64).unwrap().size() + self.token.len()
    }
}

impl Encodable for NewToken {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::NewToken);
        buf.write_var(self.token.len() as u64);
        buf.put_slice(&self.token);
    }
}

#[derive(Debug, Clone, derive_more::Display)]
#[display("STREAM id: {id} off: {offset} len: {} fin: {fin}", data.len())]
pub(crate) struct Stream {
    pub(crate) id: StreamId,
    pub(crate) offset: u64,
    pub(crate) fin: bool,
    pub(crate) data: Bytes,
}

impl Stream {
    const fn get_type(&self) -> FrameType {
        let mut ty = *StreamInfo::VALUES.start() as u8;
        if self.fin {
            ty |= 0x01;
        }
        if self.offset != 0 {
            ty |= 0x04;
        }
        FrameType::Stream(StreamInfo(ty))
    }
}

impl FrameStruct for Stream {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

/// Metadata from a stream frame
#[derive(Debug, Clone, derive_more::Display)]
#[display("STREAM id: {id} off: {} len: {} fin: {fin}", offsets.start, offsets.end - offsets.start)]
pub(crate) struct StreamMeta {
    pub(crate) id: StreamId,
    pub(crate) offsets: Range<u64>,
    pub(crate) fin: bool,
}

impl StreamMeta {
    const fn get_type(&self, encode_length: bool) -> StreamInfo {
        let mut ty = *StreamInfo::VALUES.start();
        if self.offsets.start != 0 {
            ty |= 0x04;
        }
        if encode_length {
            ty |= 0x02;
        }
        if self.fin {
            ty |= 0x01;
        }
        StreamInfo(ty as u8)
    }
}

// This manual implementation exists because `Default` is not implemented for `StreamId`
impl Default for StreamMeta {
    fn default() -> Self {
        Self {
            id: StreamId(0),
            offsets: 0..0,
            fin: false,
        }
    }
}

impl StreamMeta {
    pub(crate) fn encoder(self, encode_length: bool) -> StreamMetaEncoder {
        StreamMetaEncoder {
            meta: self,
            encode_length,
        }
    }
}

#[derive(derive_more::Display)]
#[display("{meta}")]
pub(crate) struct StreamMetaEncoder {
    pub(crate) meta: StreamMeta,
    encode_length: bool,
}

impl StreamMetaEncoder {
    const fn get_type(&self) -> FrameType {
        FrameType::Stream(self.meta.get_type(self.encode_length))
    }
}

impl Encodable for StreamMetaEncoder {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write_var(self.meta.get_type(self.encode_length).0 as u64); // 1 byte
        buf.write(self.meta.id); // <=8 bytes
        if self.meta.offsets.start != 0 {
            buf.write_var(self.meta.offsets.start); // <=8 bytes
        }
        if self.encode_length {
            buf.write_var(self.meta.offsets.end - self.meta.offsets.start); // <=8 bytes
        }
    }
}

/// A vector of [`StreamMeta`] with optimization for the single element case
pub(crate) type StreamMetaVec = TinyVec<[StreamMeta; 1]>;

#[derive(Debug, Clone, Copy, derive_more::Display)]
#[display("MAX_DATA value: {_0}")]
pub(crate) struct MaxData(pub(crate) VarInt);

impl MaxData {
    const fn get_type(&self) -> FrameType {
        FrameType::MaxData
    }
}

impl FrameStruct for MaxData {
    const SIZE_BOUND: usize = 1 + 8;
}

impl Encodable for MaxData {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::MaxData);
        buf.write(self.0);
    }
}

#[derive(Debug, Clone, Copy, derive_more::Display)]
#[display("MAX_STREAM_DATA id: {id} max: {offset}")]
pub(crate) struct MaxStreamData {
    pub(crate) id: StreamId,
    pub(crate) offset: u64,
}

impl MaxStreamData {
    const fn get_type(&self) -> FrameType {
        FrameType::MaxStreamData
    }
}

impl FrameStruct for MaxStreamData {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

impl Encodable for MaxStreamData {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::MaxStreamData);
        buf.write(self.id);
        buf.write_var(self.offset);
    }
}

#[derive(Debug, Clone, Copy, derive_more::Display)]
#[display("{} count: {count}", self.get_type())]
pub(crate) struct MaxStreams {
    pub(crate) dir: Dir,
    pub(crate) count: u64,
}

impl MaxStreams {
    const fn get_type(&self) -> FrameType {
        match self.dir {
            Dir::Bi => FrameType::MaxStreamsBidi,
            Dir::Uni => FrameType::MaxStreamsUni,
        }
    }
}

impl FrameStruct for MaxStreams {
    const SIZE_BOUND: usize = 1 + 8;
}

impl Encodable for MaxStreams {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(self.get_type());
        buf.write_var(self.count);
    }
}

#[derive(Debug, Clone, Copy, derive_more::Display)]
#[display("DATA_BLOCKED offset: {_0}")]
pub(crate) struct DataBlocked(pub(crate) u64);

impl DataBlocked {
    const fn get_type(&self) -> FrameType {
        FrameType::DataBlocked
    }
}

impl Encodable for DataBlocked {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::DataBlocked);
        buf.write_var(self.0);
    }
}

#[derive(Debug, Clone, Copy, derive_more::Display)]
#[display("STREAM_DATA_BLOCKED id: {id} offset: {offset}")]
pub(crate) struct StreamDataBlocked {
    pub(crate) id: StreamId,
    pub(crate) offset: u64,
}

impl StreamDataBlocked {
    const fn get_type(&self) -> FrameType {
        FrameType::StreamDataBlocked
    }
}

impl Encodable for StreamDataBlocked {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::StreamDataBlocked);
        buf.write(self.id);
        buf.write_var(self.offset);
    }
}

#[derive(Debug, Clone, Copy, derive_more::Display)]
#[display("STREAMS_BLOCKED dir: {:?} limit: {limit}", dir)]
pub(crate) struct StreamsBlocked {
    pub(crate) dir: Dir,
    pub(crate) limit: u64,
}

impl StreamsBlocked {
    const fn get_type(&self) -> FrameType {
        match self.dir {
            Dir::Bi => FrameType::StreamsBlockedBidi,
            Dir::Uni => FrameType::StreamsBlockedUni,
        }
    }
}

impl Encodable for StreamsBlocked {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(self.get_type());
        buf.write_var(self.limit);
    }
}

#[derive(Debug, Copy, Clone, derive_more::Display)]
#[display("{} {} seq: {sequence} id: {id}", self.get_type(), DisplayOption::new("path_id", path_id.as_ref()))]
pub(crate) struct NewConnectionId {
    pub(crate) path_id: Option<PathId>,
    pub(crate) sequence: u64,
    pub(crate) retire_prior_to: u64,
    pub(crate) id: ConnectionId,
    pub(crate) reset_token: ResetToken,
}

impl NewConnectionId {
    const fn get_type(&self) -> FrameType {
        if self.path_id.is_some() {
            FrameType::PathNewConnectionId
        } else {
            FrameType::NewConnectionId
        }
    }
}

impl FrameStruct for NewConnectionId {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 1 + MAX_CID_SIZE + RESET_TOKEN_SIZE;
}

impl Encodable for NewConnectionId {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(self.get_type());
        if let Some(path_id) = self.path_id {
            buf.write(path_id);
        }
        buf.write_var(self.sequence);
        buf.write_var(self.retire_prior_to);
        buf.write(self.id.len() as u8);
        buf.put_slice(&self.id);
        buf.put_slice(&self.reset_token);
    }
}

#[derive(Debug, Copy, Clone, derive_more::Display)]
#[display("{} {} seq: {sequence}", self.get_type(), DisplayOption::new("path_id", path_id.as_ref()))]
pub(crate) struct RetireConnectionId {
    pub(crate) path_id: Option<PathId>,
    pub(crate) sequence: u64,
}

impl RetireConnectionId {
    const fn get_type(&self) -> FrameType {
        if self.path_id.is_some() {
            FrameType::PathRetireConnectionId
        } else {
            FrameType::RetireConnectionId
        }
    }
}

impl FrameStruct for RetireConnectionId {
    const SIZE_BOUND: usize = 1 + 8;
}

impl Encodable for RetireConnectionId {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(self.get_type());
        if let Some(path_id) = self.path_id {
            buf.write(path_id);
        }
        buf.write_var(self.sequence);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, derive_more::Display)]
#[display("PATH_CHALLENGE({_0:08x})")]
pub(crate) struct PathChallenge(pub(crate) u64);

impl PathChallenge {
    pub(crate) const SIZE_BOUND: usize = 9;

    const fn get_type(&self) -> FrameType {
        FrameType::PathChallenge
    }
}

impl Encodable for PathChallenge {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::PathChallenge);
        buf.write(self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display)]
#[display("PATH_RESPONSE({_0:08x})")]
pub(crate) struct PathResponse(pub(crate) u64);

impl PathResponse {
    pub(crate) const SIZE_BOUND: usize = 9;

    const fn get_type(&self) -> FrameType {
        FrameType::PathResponse
    }
}

impl Encodable for PathResponse {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::PathResponse);
        buf.write(self.0);
    }
}

#[derive(Clone, Debug, derive_more::Display)]
pub(crate) enum Close {
    Connection(ConnectionClose),
    Application(ApplicationClose),
}

impl Close {
    const fn get_type(&self) -> FrameType {
        match *self {
            Self::Connection(_) => FrameType::ConnectionClose,
            Self::Application(_) => FrameType::ApplicationClose,
        }
    }

    pub(crate) fn encoder(&self, max_len: usize) -> CloseEncoder<'_> {
        CloseEncoder {
            close: self,
            max_len,
        }
    }

    pub(crate) fn is_transport_layer(&self) -> bool {
        matches!(*self, Self::Connection(_))
    }
}

impl From<TransportError> for Close {
    fn from(x: TransportError) -> Self {
        Self::Connection(x.into())
    }
}
impl From<ConnectionClose> for Close {
    fn from(x: ConnectionClose) -> Self {
        Self::Connection(x)
    }
}
impl From<ApplicationClose> for Close {
    fn from(x: ApplicationClose) -> Self {
        Self::Application(x)
    }
}

#[derive(derive_more::Display)]
#[display("{close}")]
pub(crate) struct CloseEncoder<'a> {
    pub(crate) close: &'a Close,
    max_len: usize,
}

impl CloseEncoder<'_> {
    const fn get_type(&self) -> FrameType {
        self.close.get_type()
    }
}

impl Encodable for CloseEncoder<'_> {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        match self.close {
            Close::Connection(x) => x.encode(buf, self.max_len),
            Close::Application(x) => x.encode(buf, self.max_len),
        }
    }
}

/// Reason given by the transport for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionClose {
    /// Class of error as encoded in the specification
    pub error_code: TransportErrorCode,
    /// Type of frame that caused the close
    pub frame_type: MaybeFrame,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl ConnectionClose {
    pub(crate) fn encode<B: BufMut>(&self, buf: &mut B, max_len: usize) {
        buf.write(FrameType::ConnectionClose); // 1 byte
        buf.write(self.error_code); // <= 8 bytes
        buf.write(self.frame_type); // <= 8 bytes
        let max_len = max_len
            - 3
            - self.frame_type.size()
            - VarInt::from_u64(self.reason.len() as u64).unwrap().size();
        let actual_len = self.reason.len().min(max_len);
        buf.write_var(actual_len as u64); // <= 8 bytes
        buf.put_slice(&self.reason[0..actual_len]); // whatever's left
    }
}

impl Display for ConnectionClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error_code.fmt(f)?;
        if !self.reason.as_ref().is_empty() {
            f.write_str(": ")?;
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
        }
        Ok(())
    }
}

impl From<TransportError> for ConnectionClose {
    fn from(x: TransportError) -> Self {
        Self {
            error_code: x.code,
            frame_type: x.frame,
            reason: x.reason.into(),
        }
    }
}

impl FrameStruct for ConnectionClose {
    const SIZE_BOUND: usize = 1 + 8 + 8 + 8;
}

/// Reason given by an application for closing the connection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClose {
    /// Application-specific reason code
    pub error_code: VarInt,
    /// Human-readable reason for the close
    pub reason: Bytes,
}

impl ApplicationClose {
    fn encode<B: BufMut>(&self, buf: &mut B, max_len: usize) {
        buf.write(FrameType::ApplicationClose); // 1 byte
        buf.write(self.error_code); // <= 8 bytes
        let max_len = max_len - 3 - VarInt::from_u64(self.reason.len() as u64).unwrap().size();
        let actual_len = self.reason.len().min(max_len);
        buf.write_var(actual_len as u64); // <= 8 bytes
        buf.put_slice(&self.reason[0..actual_len]); // whatever's left
    }
}

impl Display for ApplicationClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.reason.as_ref().is_empty() {
            f.write_str(&String::from_utf8_lossy(&self.reason))?;
            f.write_str(" (code ")?;
            self.error_code.fmt(f)?;
            f.write_str(")")?;
        } else {
            self.error_code.fmt(f)?;
        }
        Ok(())
    }
}

impl FrameStruct for ApplicationClose {
    const SIZE_BOUND: usize = 1 + 8 + 8;
}

#[derive(derive_more::Display)]
#[display("HANDSHAKE_DONE")]
pub(crate) struct HandshakeDone;

impl HandshakeDone {
    const fn get_type(&self) -> FrameType {
        FrameType::HandshakeDone
    }
}

impl Encodable for HandshakeDone {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        FrameType::HandshakeDone.encode(buf);
    }
}

/// An unreliable datagram
#[derive(Debug, Clone, derive_more::Display)]
#[display("DATAGRAM len: {}", data.len())]
pub struct Datagram {
    /// Payload
    pub data: Bytes,
}

impl Datagram {
    const fn get_type(&self) -> FrameType {
        FrameType::Datagram(DatagramInfo(*DatagramInfo::VALUES.start() as u8))
    }

    pub(crate) fn size(&self, length: bool) -> usize {
        1 + if length {
            VarInt::from_u64(self.data.len() as u64).unwrap().size()
        } else {
            0
        } + self.data.len()
    }
}

impl FrameStruct for Datagram {
    const SIZE_BOUND: usize = 1 + 8;
}

impl Encodable for Datagram {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        // A datagram is encoded only after this is verified.
        const ENCODE_LEN: bool = true;
        buf.write(FrameType::Datagram(DatagramInfo(
            *DatagramInfo::VALUES.start() as u8 | u8::from(ENCODE_LEN),
        ))); // 1 byte
        // Safe to unwrap because we check length sanity before queueing datagrams
        buf.write(VarInt::from_u64(self.data.len() as u64).unwrap()); // <= 8 bytes
        buf.put_slice(&self.data);
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, derive_more::Display)]
#[display("ACK_FREQUENCY max_ack_delay: {}µs", request_max_ack_delay.0)]
pub(crate) struct AckFrequency {
    pub(crate) sequence: VarInt,
    pub(crate) ack_eliciting_threshold: VarInt,
    pub(crate) request_max_ack_delay: VarInt,
    pub(crate) reordering_threshold: VarInt,
}

impl AckFrequency {
    const fn get_type(&self) -> FrameType {
        FrameType::AckFrequency
    }
}

impl Encodable for AckFrequency {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::AckFrequency);
        buf.write(self.sequence);
        buf.write(self.ack_eliciting_threshold);
        buf.write(self.request_max_ack_delay);
        buf.write(self.reordering_threshold);
    }
}

#[derive(derive_more::Display)]
#[display("IMMEDIATE_ACK")]
pub(crate) struct ImmediateAck;

impl ImmediateAck {
    const fn get_type(&self) -> FrameType {
        FrameType::ImmediateAck
    }
}

impl Encodable for ImmediateAck {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        FrameType::ImmediateAck.encode(buf);
    }
}

// VarInt as 0x3e75-0x3e7c (2) + 8 bytes for PathId
pub(crate) const MP_SIZE_BOUND: usize = 2 + 8;

#[derive(Debug, Copy, Clone, PartialEq, Eq, derive_more::Display)]
#[display("PATH_ABANDON path_id: {} with error code: {:?}", path_id, error_code)]
pub(crate) struct PathAbandon {
    pub(crate) path_id: PathId,
    /// Class of error as encoded in the specification
    pub(crate) error_code: TransportErrorCode,
}

impl PathAbandon {
    const fn get_type(&self) -> FrameType {
        FrameType::PathAbandon
    }
}

impl FrameStruct for PathAbandon {
    const SIZE_BOUND: usize = MP_SIZE_BOUND + 8;
}

impl Encodable for PathAbandon {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::PathAbandon);
        buf.write(self.path_id);
        buf.write(self.error_code);
    }
}

#[derive(Clone, Debug, derive_more::Display)]
#[display("{} path_id: {}", self.get_type(), self.status().path_id)]
pub(crate) enum PathStatus {
    Available(Status),
    Backup(Status),
}

impl PathStatus {
    const fn get_type(&self) -> FrameType {
        match self {
            Self::Available(_) => FrameType::PathStatusAvailable,
            Self::Backup(_) => FrameType::PathStatusBackup,
        }
    }

    pub(crate) const fn status(&self) -> &Status {
        match self {
            Self::Available(s) | Self::Backup(s) => s,
        }
    }

    pub(crate) const fn to_type(&self) -> PathStatusType {
        match self {
            Self::Available(_) => PathStatusType::Available,
            Self::Backup(_) => PathStatusType::Backup,
        }
    }
}

impl FrameStruct for PathStatus {
    const SIZE_BOUND: usize = MP_SIZE_BOUND + 8;
}

impl Encodable for PathStatus {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        match self {
            Self::Available(status) => status.encode(buf, true),
            Self::Backup(status) => status.encode(buf, false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) path_id: PathId,
    pub(crate) path_status_sequence: u64,
}

impl Status {
    fn encode<B: BufMut>(&self, buf: &mut B, available: bool) {
        let ty = if available {
            FrameType::PathStatusAvailable
        } else {
            FrameType::PathStatusBackup
        };
        buf.write(ty);
        buf.write(self.path_id);
        buf.write_var(self.path_status_sequence);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[display("MAX_PATH_ID path_id: {}", _0)]
pub(crate) struct MaxPathId(pub(crate) PathId);

impl MaxPathId {
    const fn get_type(&self) -> FrameType {
        FrameType::MaxPathId
    }
}

impl Encodable for MaxPathId {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::MaxPathId);
        buf.write(self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[display("PATHS_BLOCKED path_id: {}", _0)]
pub(crate) struct PathsBlocked(pub(crate) PathId);

impl PathsBlocked {
    const fn get_type(&self) -> FrameType {
        FrameType::PathsBlocked
    }
}

impl Encodable for PathsBlocked {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::PathsBlocked);
        buf.write(self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[display("PATH_CIDS_BLOCKED path_id: {path_id} next_sequence: {next_sequence}")]
pub(crate) struct PathCidsBlocked {
    pub(crate) path_id: PathId,
    pub(crate) next_sequence: u64,
}

impl PathCidsBlocked {
    const fn get_type(&self) -> FrameType {
        FrameType::PathCidsBlocked
    }
}

impl Encodable for PathCidsBlocked {
    fn encode<B: BufMut>(&self, buf: &mut B) {
        buf.write(FrameType::PathCidsBlocked);
        buf.write(self.path_id);
        buf.write_var(self.next_sequence);
    }
}

impl FrameStruct for PathCidsBlocked {
    const SIZE_BOUND: usize = MP_SIZE_BOUND + 8;
}

pub(crate) struct Iter {
    bytes: Bytes,
    last_ty: MaybeFrame,
    #[cfg(feature = "recv-ts")]
    ack_has_timestamps: bool,
}

impl Iter {
    pub(crate) fn new(
        payload: Bytes,
        #[cfg(feature = "recv-ts")] ack_has_timestamps: bool,
    ) -> Result<Self, TransportError> {
        if payload.is_empty() {
            // "An endpoint MUST treat receipt of a packet containing no frames as a
            // connection error of type PROTOCOL_VIOLATION."
            // https://www.rfc-editor.org/rfc/rfc9000.html#name-frames-and-frame-types
            return Err(TransportError::PROTOCOL_VIOLATION(
                "packet payload is empty",
            ));
        }

        Ok(Self {
            bytes: payload,
            last_ty: MaybeFrame::None,
            #[cfg(feature = "recv-ts")]
            ack_has_timestamps,
        })
    }

    fn take_len(&mut self) -> Result<Bytes, UnexpectedEnd> {
        let len = self.bytes.get_var()?;
        if len > self.bytes.remaining() as u64 {
            return Err(UnexpectedEnd);
        }
        Ok(self.bytes.split_to(len as usize))
    }

    fn try_next(&mut self) -> Result<Frame, IterErr> {
        self.last_ty = self.bytes.get::<MaybeFrame>()?;

        let ty = match self.last_ty {
            MaybeFrame::None => FrameType::Padding,
            MaybeFrame::Unknown(_other) => return Err(IterErr::InvalidFrameId),
            MaybeFrame::Known(ty) => ty,
        };
        Ok(match ty {
            FrameType::Padding => Frame::Padding,
            FrameType::Ping => Frame::Ping,
            FrameType::Ack | FrameType::AckEcn | FrameType::PathAck | FrameType::PathAckEcn => {
                let path_id = if matches!(ty, FrameType::PathAck | FrameType::PathAckEcn) {
                    Some(self.bytes.get()?)
                } else {
                    None
                };
                let largest = self.bytes.get_var()?;
                let delay = self.bytes.get_var()?;

                // let extra_blocks = self.bytes.get_var()? as usize;
                // let n = scan_ack_blocks(&self.bytes, largest, extra_blocks)?;
                // let additional = self.bytes.split_to(n);

                let ranges = read_ack_blocks(&mut self.bytes, largest)?;

                let ecn = if !matches!(ty, FrameType::AckEcn | FrameType::PathAckEcn) {
                    None
                } else {
                    Some(EcnCounts {
                        ect0: self.bytes.get_var()?,
                        ect1: self.bytes.get_var()?,
                        ce: self.bytes.get_var()?,
                    })
                };

                #[cfg(feature = "recv-ts")]
                let timestamps = if self.ack_has_timestamps {
                    read_ack_timestamps(&mut self.bytes, largest)?
                } else {
                    Vec::new()
                };

                Frame::Ack(Ack {
                    path_id,
                    largest,
                    delay,
                    ranges,
                    ecn,
                    #[cfg(feature = "recv-ts")]
                    timestamps,
                })
            }
            FrameType::ResetStream => Frame::ResetStream(ResetStream {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
                final_offset: self.bytes.get()?,
            }),
            FrameType::StopSending => Frame::StopSending(StopSending {
                id: self.bytes.get()?,
                error_code: self.bytes.get()?,
            }),
            FrameType::Crypto => Frame::Crypto(Crypto {
                offset: self.bytes.get_var()?,
                data: self.take_len()?,
            }),
            FrameType::NewToken => Frame::NewToken(NewToken {
                token: self.take_len()?,
            }),
            FrameType::Stream(s) => Frame::Stream(Stream {
                id: self.bytes.get()?,
                offset: if s.off() { self.bytes.get_var()? } else { 0 },
                fin: s.fin(),
                data: if s.len() {
                    self.take_len()?
                } else {
                    self.take_remaining()
                },
            }),
            FrameType::MaxData => Frame::MaxData(MaxData(self.bytes.get()?)),
            FrameType::MaxStreamData => Frame::MaxStreamData(MaxStreamData {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            }),
            FrameType::MaxStreamsBidi => Frame::MaxStreams(MaxStreams {
                dir: Dir::Bi,
                count: self.bytes.get_var()?,
            }),
            FrameType::MaxStreamsUni => Frame::MaxStreams(MaxStreams {
                dir: Dir::Uni,
                count: self.bytes.get_var()?,
            }),
            FrameType::DataBlocked => Frame::DataBlocked(DataBlocked(self.bytes.get_var()?)),
            FrameType::StreamDataBlocked => Frame::StreamDataBlocked(StreamDataBlocked {
                id: self.bytes.get()?,
                offset: self.bytes.get_var()?,
            }),
            FrameType::StreamsBlockedBidi => Frame::StreamsBlocked(StreamsBlocked {
                dir: Dir::Bi,
                limit: self.bytes.get_var()?,
            }),
            FrameType::StreamsBlockedUni => Frame::StreamsBlocked(StreamsBlocked {
                dir: Dir::Uni,
                limit: self.bytes.get_var()?,
            }),
            FrameType::NewConnectionId | FrameType::PathNewConnectionId => {
                let path_id = if ty == FrameType::PathNewConnectionId {
                    Some(self.bytes.get()?)
                } else {
                    None
                };
                let sequence = self.bytes.get_var()?;
                let retire_prior_to = self.bytes.get_var()?;
                if retire_prior_to > sequence {
                    return Err(IterErr::Malformed);
                }
                let length = self.bytes.get::<u8>()? as usize;
                if length > MAX_CID_SIZE || length == 0 {
                    return Err(IterErr::Malformed);
                }
                if length > self.bytes.remaining() {
                    return Err(IterErr::UnexpectedEnd);
                }
                let mut stage = [0; MAX_CID_SIZE];
                self.bytes.copy_to_slice(&mut stage[0..length]);
                let id = ConnectionId::new(&stage[..length]);
                if self.bytes.remaining() < 16 {
                    return Err(IterErr::UnexpectedEnd);
                }
                let mut reset_token = [0; RESET_TOKEN_SIZE];
                self.bytes.copy_to_slice(&mut reset_token);
                Frame::NewConnectionId(NewConnectionId {
                    path_id,
                    sequence,
                    retire_prior_to,
                    id,
                    reset_token: reset_token.into(),
                })
            }
            FrameType::RetireConnectionId | FrameType::PathRetireConnectionId => {
                let read_path = ty == FrameType::PathRetireConnectionId;
                Frame::RetireConnectionId(RetireConnectionId {
                    path_id: read_path.then(|| self.bytes.get()).transpose()?,
                    sequence: self.bytes.get_var()?,
                })
            }
            FrameType::PathChallenge => Frame::PathChallenge(PathChallenge(self.bytes.get()?)),
            FrameType::PathResponse => Frame::PathResponse(PathResponse(self.bytes.get()?)),
            FrameType::ConnectionClose => Frame::Close(Close::Connection(ConnectionClose {
                error_code: self.bytes.get()?,
                frame_type: self.bytes.get()?,
                reason: self.take_len()?,
            })),
            FrameType::ApplicationClose => Frame::Close(Close::Application(ApplicationClose {
                error_code: self.bytes.get()?,
                reason: self.take_len()?,
            })),

            FrameType::HandshakeDone => Frame::HandshakeDone,
            FrameType::Datagram(d) => Frame::Datagram(Datagram {
                data: if d.len() {
                    self.take_len()?
                } else {
                    self.take_remaining()
                },
            }),
            FrameType::AckFrequency => Frame::AckFrequency(AckFrequency {
                sequence: self.bytes.get()?,
                ack_eliciting_threshold: self.bytes.get()?,
                request_max_ack_delay: self.bytes.get()?,
                reordering_threshold: self.bytes.get()?,
            }),
            FrameType::ImmediateAck => Frame::ImmediateAck,
            FrameType::PathAbandon => Frame::PathAbandon(PathAbandon {
                path_id: self.bytes.get()?,
                error_code: self.bytes.get()?,
            }),
            FrameType::PathStatusAvailable => Frame::PathStatus(PathStatus::Available(Status {
                path_id: self.bytes.get()?,
                path_status_sequence: self.bytes.get_var()?,
            })),
            FrameType::PathStatusBackup => Frame::PathStatus(PathStatus::Backup(Status {
                path_id: self.bytes.get()?,
                path_status_sequence: self.bytes.get_var()?,
            })),
            FrameType::MaxPathId => Frame::MaxPathId(MaxPathId(self.bytes.get()?)),
            FrameType::PathsBlocked => Frame::PathsBlocked(PathsBlocked(self.bytes.get()?)),
            FrameType::PathCidsBlocked => Frame::PathCidsBlocked(PathCidsBlocked {
                path_id: self.bytes.get()?,
                next_sequence: self.bytes.get_var()?,
            }),
        })
    }

    fn take_remaining(&mut self) -> Bytes {
        mem::take(&mut self.bytes)
    }
}

impl Iterator for Iter {
    type Item = Result<Frame, InvalidFrame>;
    fn next(&mut self) -> Option<Self::Item> {
        if !self.bytes.has_remaining() {
            return None;
        }
        match self.try_next() {
            Ok(x) => Some(Ok(x)),
            Err(e) => {
                // Corrupt frame, skip it and everything that follows
                self.bytes.clear();
                Some(Err(InvalidFrame {
                    ty: self.last_ty,
                    reason: e.reason(),
                }))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct InvalidFrame {
    pub(crate) ty: MaybeFrame,
    pub(crate) reason: &'static str,
}

impl From<InvalidFrame> for TransportError {
    fn from(err: InvalidFrame) -> Self {
        let mut te = Self::FRAME_ENCODING_ERROR(err.reason);
        te.frame = err.ty;
        te
    }
}

/// Decodes the ACK Ranges from the given buffer.
///  This means, reading these three values
///
/// - ACK Range Count
/// - First ACK Range
/// - ACK Ranges
///
/// Ref <https://www.rfc-editor.org/rfc/rfc9000.html#name-ack-ranges>
fn read_ack_blocks(buf: &mut Bytes, mut largest: u64) -> Result<ArrayRangeSet, IterErr> {
    // Ack Range Count
    let num_blocks = buf.get_var()?;

    let mut out = ArrayRangeSet::new();
    let mut block_to_block;
    let mut range;

    for num_block in 0..num_blocks + 1 {
        range = buf.get_var()?;
        range += 1;

        let start = (largest + 1).checked_sub(range).ok_or(IterErr::Malformed)?;

        if range > 0 {
            out.insert(start..largest + 1);
        }

        // no gap on the last "block"
        if num_block < num_blocks {
            // skip the gap
            block_to_block = buf.get_var()?;
            block_to_block += 1;
            block_to_block += range;

            largest = largest
                .checked_sub(block_to_block)
                .ok_or(IterErr::Malformed)?;
        }
    }

    Ok(out)
}

#[cfg(feature = "recv-ts")]
fn read_ack_timestamps(buf: &mut Bytes, largest: u64) -> Result<Vec<(u64, u64)>, IterErr> {
    let mut out = Vec::new();
    let range_count = buf.get_var()? as usize;
    let mut last_timestamp = None;

    for _ in 0..range_count {
        let delta_largest = buf.get_var()?;
        let mut packet_number = largest
            .checked_sub(delta_largest)
            .ok_or(IterErr::Malformed)?;

        let count = buf.get_var()? as usize;
        for i in 0..count {
            let mut ts = buf.get_var()?;
            if let Some(prev) = last_timestamp {
                ts = prev - ts;
            }
            // First timestamp corresponds to packet_number,
            // subsequent to consecutive lower packets
            if i > 0 {
                packet_number = packet_number.checked_sub(1).ok_or(IterErr::Malformed)?;
            }
            out.push((packet_number, ts));
            last_timestamp = Some(ts);
        }
    }

    Ok(out)
}

enum IterErr {
    UnexpectedEnd,
    InvalidFrameId,
    Malformed,
}

impl IterErr {
    fn reason(&self) -> &'static str {
        use IterErr::*;
        match *self {
            UnexpectedEnd => "unexpected end",
            InvalidFrameId => "invalid frame ID",
            Malformed => "malformed",
        }
    }
}

impl From<UnexpectedEnd> for IterErr {
    fn from(_: UnexpectedEnd) -> Self {
        Self::UnexpectedEnd
    }
}

/// Helper struct for display implementations.
// NOTE: Due to lifetimes in fmt::Arguments it's not possible to make this a simple function that
// avoids allocations.
struct DisplayOption<T: Display> {
    field_name: &'static str,
    op: Option<T>,
}

impl<T: Display> DisplayOption<T> {
    fn new(field_name: &'static str, op: Option<T>) -> Self {
        Self { field_name, op }
    }
}

impl<T: Display> Display for DisplayOption<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(x) = self.op.as_ref() {
            write!(f, "{}: {x}", self.field_name)
        } else {
            fmt::Result::Ok(())
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use assert_matches::assert_matches;

    fn frames(buf: Vec<u8>) -> Vec<Frame> {
        Iter::new(
            Bytes::from(buf),
            #[cfg(feature = "recv-ts")]
            true,
        )
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
    }

    #[test]
    fn ack_coding() {
        const PACKETS: &[u64] = &[1, 2, 3, 5, 10, 11, 14];
        let mut ranges = ArrayRangeSet::new();
        for &packet in PACKETS {
            ranges.insert(packet..packet + 1);
        }
        let mut buf = Vec::new();
        const ECN: EcnCounts = EcnCounts {
            ect0: 42,
            ect1: 24,
            ce: 12,
        };

        #[cfg(feature = "recv-ts")]
        let timestamps = {
            use tinyvec::TinyVec;
            let mut ts = TinyVec::new();
            let mut inner = TinyVec::new();
            inner.push(1000); // absolute timestamp for packet 14
            inner.push(50); // delta for packet 13 (not in range, but valid for encoding)
            ts.push((14u64, inner));
            Some(ts)
        };

        Ack::encoder(
            None,
            42,
            &ranges,
            Some(&ECN),
            #[cfg(feature = "recv-ts")]
            timestamps,
        )
        .encode(&mut buf);

        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match frames[0] {
            Frame::Ack(ref ack) => {
                let mut packets = ack.iter().flatten().collect::<Vec<_>>();
                packets.sort_unstable();
                assert_eq!(&packets[..], PACKETS);
                assert_eq!(ack.path_id, None);
                assert_eq!(ack.ecn, Some(ECN));

                #[cfg(feature = "recv-ts")]
                {
                    let ts = ack.timestamps();
                    assert_eq!(ts.len(), 2);
                    assert_eq!(ts[0], (14, 1000));
                    assert_eq!(ts[1], (13, 950));
                }
            }
            ref x => panic!("incorrect frame {x:?}"),
        }
    }

    #[test]
    fn ack_frequency_coding() {
        let mut buf = Vec::new();
        let original = AckFrequency {
            sequence: VarInt(42),
            ack_eliciting_threshold: VarInt(20),
            request_max_ack_delay: VarInt(50_000),
            reordering_threshold: VarInt(1),
        };
        original.encode(&mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            Frame::AckFrequency(decoded) => assert_eq!(decoded, &original),
            x => panic!("incorrect frame {x:?}"),
        }
    }

    #[test]
    fn immediate_ack_coding() {
        let mut buf = Vec::new();
        ImmediateAck.encode(&mut buf);
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        assert_matches!(&frames[0], Frame::ImmediateAck);
    }

    #[test]
    fn multipath_ack_coding() {
        const PACKETS: &[u64] = &[1, 2, 3, 5, 10, 11, 14];
        const PATH: PathId = PathId(1);
        let mut ranges = ArrayRangeSet::new();
        for &packet in PACKETS {
            ranges.insert(packet..packet + 1);
        }
        let mut buf = Vec::new();
        const ECN: EcnCounts = EcnCounts {
            ect0: 42,
            ect1: 24,
            ce: 12,
        };
        #[cfg(feature = "recv-ts")]
        let timestamps = {
            use tinyvec::TinyVec;
            let mut ts = TinyVec::new();
            let mut inner = TinyVec::new();
            inner.push(1000);
            inner.push(50);
            ts.push((14u64, inner));
            Some(ts)
        };

        Ack::encoder(
            Some(PATH),
            42,
            &ranges,
            Some(&ECN),
            #[cfg(feature = "recv-ts")]
            timestamps,
        )
        .encode(&mut buf);

        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match frames[0] {
            Frame::Ack(ref ack) => {
                let mut packets = ack.iter().flatten().collect::<Vec<_>>();
                packets.sort_unstable();
                assert_eq!(&packets[..], PACKETS);
                assert_eq!(ack.path_id, Some(PATH));
                assert_eq!(ack.ecn, Some(ECN));

                #[cfg(feature = "recv-ts")]
                {
                    let ts = ack.timestamps();
                    assert_eq!(ts.len(), 2);
                    assert_eq!(ts[0], (14, 1000));
                    assert_eq!(ts[1], (13, 950));
                }
            }
            ref x => panic!("incorrect frame {x:?}"),
        }
    }

    #[test]
    fn multipath_coding() {
        const PATH: PathId = PathId(1);
        let mut buf = Vec::new();
        let path_new_cid = NewConnectionId {
            path_id: Some(PATH),
            sequence: 42,
            retire_prior_to: 0,
            id: ConnectionId::new(&[0; 20]),
            reset_token: ResetToken::from([0xCD; crate::RESET_TOKEN_SIZE]),
        };
        path_new_cid.encode(&mut buf);

        let retire_cid = RetireConnectionId {
            path_id: Some(PATH),
            sequence: 42,
        };
        retire_cid.encode(&mut buf);

        let path_abandon = PathAbandon {
            path_id: PATH,
            error_code: TransportErrorCode::PROTOCOL_VIOLATION,
        };
        path_abandon.encode(&mut buf);
        let path_status_available = PathStatus::Available(Status {
            path_id: PATH,
            path_status_sequence: 1,
        });
        path_status_available.encode(&mut buf);
        let path_status_backup = PathStatus::Backup(Status {
            path_id: PATH,
            path_status_sequence: 2,
        });
        path_status_backup.encode(&mut buf);

        MaxPathId(PATH).encode(&mut buf);

        PathsBlocked(PATH).encode(&mut buf);

        PathCidsBlocked {
            path_id: PATH,
            next_sequence: 42,
        }
        .encode(&mut buf);

        let frames = frames(buf);
        assert_eq!(frames.len(), 8);
        assert_matches!(&frames[0], Frame::NewConnectionId(frame) if frame.path_id.is_some());
        assert_matches!(&frames[1], Frame::RetireConnectionId(frame) if frame.path_id.is_some());
        assert_matches!(&frames[2], Frame::PathAbandon { .. });
        assert_matches!(
            &frames[3],
            Frame::PathStatus(self::PathStatus::Available(_))
        );
        assert_matches!(&frames[4], Frame::PathStatus(self::PathStatus::Backup(_)));
        assert_matches!(&frames[5], Frame::MaxPathId { .. });
        assert_matches!(&frames[6], Frame::PathsBlocked { .. });
        assert_matches!(&frames[7], Frame::PathCidsBlocked { .. });
    }

    // Test based on the example from
    // https://www.ietf.org/archive/id/draft-smith-quic-receive-ts-03.html#section-7
    #[cfg(feature = "recv-ts")]
    #[test]
    fn ack_timestamp_coding() {
        use tinyvec::TinyVec;

        // Packets in two contiguous ranges: 96-100 and 87-91
        let mut ranges = ArrayRangeSet::new();
        for pkt in 87..=91 {
            ranges.insert(pkt..pkt + 1);
        }
        for pkt in 96..=100 {
            ranges.insert(pkt..pkt + 1);
        }

        // Build timestamp values matching the spec example.
        // First delta of first range: absolute from basis.
        // All other deltas: difference from previous resolved timestamp.
        let mut ts_ranges: AckTimestampValues = TinyVec::new();

        // Range 1: packets 100,99,98,97,96
        let mut r1 = TinyVec::new();
        r1.push(380); // pkt 100: absolute = 380
        r1.push(10); // pkt 99: 380 - 10 = 370
        r1.push(10); // pkt 98: 370 - 10 = 360
        r1.push(5); // pkt 97: 360 - 5  = 355
        r1.push(5); // pkt 96: 355 - 5  = 350
        ts_ranges.push((100, r1));

        // Range 2: packets 91,90,89,88,87
        let mut r2 = TinyVec::new();
        r2.push(20); // pkt 91: 350 - 20 = 330 (chains from previous range)
        r2.push(10); // pkt 90: 330 - 10 = 320
        r2.push(10); // pkt 89: 320 - 10 = 310
        r2.push(5); // pkt 88: 310 - 5  = 305
        r2.push(5); // pkt 87: 305 - 5  = 300
        ts_ranges.push((91, r2));

        // Encode
        let mut buf = Vec::new();
        Ack::encoder(None, 42, &ranges, None, Some(ts_ranges)).encode(&mut buf);

        // Decode
        let frames = frames(buf);
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            Frame::Ack(ack) => {
                let ts = ack.timestamps();
                assert_eq!(ts.len(), 10);

                // Range 1: packets 100..=96 descending
                assert_eq!(ts[0], (100, 380));
                assert_eq!(ts[1], (99, 370));
                assert_eq!(ts[2], (98, 360));
                assert_eq!(ts[3], (97, 355));
                assert_eq!(ts[4], (96, 350));

                // Range 2: packets 91..=87 descending (chains from range 1)
                assert_eq!(ts[5], (91, 330));
                assert_eq!(ts[6], (90, 320));
                assert_eq!(ts[7], (89, 310));
                assert_eq!(ts[8], (88, 305));
                assert_eq!(ts[9], (87, 300));
            }
            x => panic!("incorrect frame {x:?}"),
        }
    }
}
