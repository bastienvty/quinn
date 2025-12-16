use std::collections::VecDeque;
use std::time::Instant;
use tinyvec::TinyVec;

#[derive(Debug, Clone)]
struct ReceivedPacketsInfo {
    /// Packet Number
    number: u64,

    /// Received time
    received_time: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct AckTimestampBuilder {
    /// Start reference time
    start: Option<Instant>,
    /// Time delta sent have a power of 2 factor
    shift: u64,
    /// Maximum number of timestamp in ack
    max_timestamps: usize,

    /// Received Packet Information
    received_packets: VecDeque<ReceivedPacketsInfo>,
}

/// Timestamps to add in an ack frame, the format is an array of
/// (last pkt number for range): timestamp
///
/// with the first timestamp being the actual timestamp and all the following the delta with
/// the previous one
pub(crate) type AckTimestampValues = TinyVec<[(u64, TinyVec<[u64; 5]>); 1]>;
impl AckTimestampBuilder {
    pub(super) fn new(shift: u64, max_timestamps: u64) -> Self {
        Self {
            start: None,
            shift,
            max_timestamps: max_timestamps as usize,
            received_packets: Default::default(),
        }
    }

    pub(super) fn on_recv(&mut self, packet: u64, now: Instant) {
        self.start.get_or_insert(now);

        self.received_packets.push_back(ReceivedPacketsInfo {
            number: packet,
            received_time: now,
        });

        // remove excess packet
        if self.received_packets.len() > self.max_timestamps {
            self.received_packets.pop_front();
        }
    }

    /// Prepare data tu be put in the ack with the largest_acked_packet
    pub(crate) fn prepare(&mut self) -> AckTimestampValues {
        // dbg!(&self.received_packets);
        let mut results = TinyVec::default();

        let Some(mut prev) = self.received_packets.pop_back() else {
            return results;
        };
        let Some(start) = self.start else {
            return results;
        };

        let mut packet_counts = 1usize;

        let mut current_range_max_packet = prev.number;
        let mut current_range = TinyVec::new();

        current_range
            .push(prev.received_time.duration_since(start).as_micros() as u64 >> self.shift);

        while let Some(packet) = self.received_packets.pop_back() {
            assert!(packet.received_time <= prev.received_time);
            // Is a new range (gap ?)
            if packet.number
                != current_range_max_packet
                    .checked_sub(current_range.len() as u64)
                    .expect("invalid packet number")
            {
                results.push((current_range_max_packet, std::mem::take(&mut current_range)));
                current_range_max_packet = packet.number;
            }

            current_range.push(
                prev.received_time
                    .duration_since(packet.received_time)
                    .as_micros() as u64
                    >> self.shift,
            );

            prev = packet;
            packet_counts += 1;
        }

        assert!(packet_counts <= self.max_timestamps);

        results.push((current_range_max_packet, current_range));

        results
    }
}
