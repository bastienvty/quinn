use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};
use tinyvec::TinyVec;

/// Information regarding the last ACK
#[derive(Debug, Clone, Default)]
pub struct AckTimestampInfo {
    /// The largest packet id taken into account with this Ack Timestamp Info
    pub largest_packet: u64,
    /// Time elapsed for all stats in this batch in micro sec
    pub elapsed: u64,
    /// Sum of all the inflight time delta
    pub delta_sum: i64,
    /// Number of inflight time delta in `self.delta_sum`
    pub delta_count: usize,
}

impl AckTimestampInfo {
    /// Get the average delta for all packets acked by this ack
    pub fn average(&self) -> f64 {
        self.delta_sum as f64 / self.delta_count as f64
    }

    /// Get the delta over micro sec
    pub fn delta_over_us(&self) -> f64 {
        self.delta_sum as f64 / self.elapsed.max(1) as f64
    }
}

/// Implementation of the RFC draft [QUIC Extended Acknowledgement for Reporting Packet Receive Timestamps](https://www.ietf.org/archive/id/draft-smith-quic-receive-ts-03.html#ts-ranges)
#[derive(Debug, Clone)]
pub struct AckReceiverTimestamp {
    /// First packet in the VecDeque
    first_packet: u64,

    /// Timestamp information regarding all sent packet without gap
    /// for a packet number N the index in the array is N - self.first_packet
    sent_times: VecDeque<Instant>,

    /// received timestamp, using a btree map here because if larges ACKs are received, there are
    /// huge gaps in the packet number
    recv_times: BTreeMap<u64, u64>,

    /// Packet number of when an ack is received for largest packet
    ack_times: VecDeque<(Instant, u64)>,

    /// Minimal number of samples to keep
    nb_samples: usize,

    /// Keep all samples that are received within the last rtt * rtt_factor sec
    rtt_factor: f64,

    /// Max value of recv time for the stats in current_ack
    previous_ack_recv_timestamp: Option<u64>,

    /// Stats computed between call to on_ack_end
    next_ack: AckTimestampInfo,

    /// Last computed stats
    current_ack: Option<AckTimestampInfo>,
}

impl Default for AckReceiverTimestamp {
    fn default() -> Self {
        Self {
            first_packet: 0,
            sent_times: Default::default(),
            recv_times: Default::default(),
            ack_times: Default::default(),
            nb_samples: 100, // can we use 1?
            rtt_factor: 1.5,
            previous_ack_recv_timestamp: None,
            next_ack: AckTimestampInfo::default(),
            current_ack: None,
        }
    }
}

impl AckReceiverTimestamp {
    /// Set the rtt factor of sample to keep
    /// The algorithm will keep the maximum number of samples based on `Self::set_nb_samples` and
    /// samples newer than now - rtt * `factor`
    pub fn set_rtt_factor(&mut self, factor: f64) {
        assert!(self.rtt_factor > 0.0);
        self.rtt_factor = factor;
    }

    /// Set the minimal number of samples to keep
    pub fn set_nb_samples(&mut self, nb_samples: usize) {
        assert!(self.nb_samples > 0);
        self.nb_samples = nb_samples;
    }

    /// To call when a packet is sent with the packet number
    pub(super) fn on_sent(&mut self, packet: u64, now: Instant) {
        debug_assert!(packet >= self.first_packet);
        if self.sent_times.is_empty() {
            self.first_packet = packet;
        }
        let index = (packet - self.first_packet) as usize;

        assert!(index >= self.sent_times.len(), "no now packet sent");
        self.sent_times.resize(index + 1, now);
    }

    /// Called when a packet with a timestamp is received
    /// must be called in order of recv_time
    pub(super) fn on_recv(&mut self, packet: u64, recv_time: u64) {
        let Some(sent_time) = self.get_send_time(packet) else {
            return;
        };

        self.recv_times.insert(packet, recv_time);

        let Some((prev_packet, prev_recv_ts)) = self.recv_times.range(..packet).next_back() else {
            return;
        };

        let prev_packet = *prev_packet;
        let prev_recv_time = *prev_recv_ts;

        let Some(prev_sent_time) = self.get_send_time(prev_packet) else {
            return;
        };

        let delta_send = sent_time.duration_since(prev_sent_time).as_micros() as i64;
        let delta_recv = recv_time as i64 - prev_recv_time as i64;

        assert!(delta_recv >= 0);
        assert!(delta_send >= 0);

        let delta = delta_recv - delta_send;

        self.next_ack.delta_sum += delta;
        self.next_ack.delta_count += 1;
    }

    /// Remove all packet up to packet and keep at least self.nb_samples
    fn remove_up_to(&mut self, packet: u64) {
        if self.sent_times.is_empty() {
            self.first_packet = packet + 1;
            return;
        }

        if packet < self.first_packet {
            // should we panic in this case ?
            return;
        }

        if self.sent_times.len() <= self.nb_samples {
            return;
        }

        let mut index = (packet - self.first_packet) as usize;
        index = index.min(self.sent_times.len() - 1);

        let remaining = self.sent_times.len().saturating_sub(index);
        if remaining < self.nb_samples {
            index = self.sent_times.len() - self.nb_samples - 1;
        }

        self.sent_times.drain(..=index);
        self.first_packet += 1 + index as u64;

        self.recv_times = self.recv_times.split_off(&self.first_packet);
    }

    /// To call after all on_recv has been called for an ack frame
    /// The method will clean up the saved packet timestamps information and keep at least
    /// self.nb_samples or for a duration of rtt * self.rtt_factor (keep the most of both conditions)
    pub(super) fn on_ack_end(&mut self, now: Instant, rtt: Duration, packet: u64) {
        // self.previous_largest_acked = self.largest_acked;
        // self.largest_acked = packet;

        let Some(recv_time) = self.recv_times.get(&packet).cloned() else {
            // no samples
            return;
        };

        let mut current_ack = std::mem::take(&mut self.next_ack);
        current_ack.largest_packet = packet;
        current_ack.elapsed = recv_time
            - self.previous_ack_recv_timestamp.clone().unwrap_or_else(|| {
                // if previous ack timestamp is not known take the first known value
                self.recv_times
                    .values()
                    .next()
                    .cloned()
                    .unwrap_or_default()
                    .max(1)
            });

        self.ack_times.push_back((now, packet));

        self.previous_ack_recv_timestamp = Some(recv_time);

        self.current_ack = Some(current_ack);

        let mut remove_max = None;
        while self.sent_times.len() > self.nb_samples {
            let Some((time, packet)) = self.ack_times.front() else {
                break;
            };

            if now.duration_since(*time) > rtt.mul_f64(self.rtt_factor) {
                remove_max = Some(*packet);
                // self.remove_up_to(*packet);
                self.ack_times.pop_front();
            } else {
                break;
            }
        }

        if let Some(packet) = remove_max {
            self.remove_up_to(packet);
        }
    }

    fn get_send_time(&self, packet: u64) -> Option<Instant> {
        if packet < self.first_packet {
            return None;
        }

        let index = (packet - self.first_packet) as usize;

        self.sent_times.get(index).cloned()
    }

    /// Return the sum
    /// Δ recv intervals - Δ send intervals / count samples
    /// and the duration taken into account
    pub fn stats_last_ack(&self) -> Option<&AckTimestampInfo> {
        self.current_ack.as_ref().filter(|v| v.delta_count != 0)
    }
}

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
pub type AckTimestampValues = TinyVec<[(u64, TinyVec<[u64; 5]>); 1]>;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn populate(
        ack_times: &mut AckReceiverTimestamp,
        start: u64,
        n: u64,
        interval: Duration,
        now: Instant,
    ) {
        for i in start..start + n {
            ack_times.on_sent(i, now + interval * i as u32);
        }
    }

    #[test]
    fn test_retain() {
        let now = Instant::now(); //- (SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap());
        let rtt = Duration::from_millis(500);
        // println!("{now:?}");
        let mut ack_times = &mut AckReceiverTimestamp::default();

        ack_times.first_packet = 100;
        ack_times.nb_samples = 5;
        ack_times.rtt_factor = 1.5;
        populate(&mut ack_times, 100, 10, Duration::from_secs(1), now);

        ack_times.on_ack_end(now, rtt, 100);
        ack_times.on_ack_end(now + Duration::from_secs_f64(2.), rtt, 102);
        assert_eq!(ack_times.first_packet, 101);
        assert_eq!(ack_times.sent_times.len(), 9);
        ack_times.on_ack_end(now + Duration::from_secs_f64(2.5), rtt, 103);
        assert_eq!(ack_times.first_packet, 101);
        assert_eq!(ack_times.sent_times.len(), 9);
        ack_times.on_ack_end(now + Duration::from_secs_f64(3.0), rtt, 109);
        ack_times.on_ack_end(now + Duration::from_secs_f64(100.), rtt, 110);
        assert_eq!(ack_times.first_packet, 105);
        assert_eq!(ack_times.sent_times.len(), 5);
        ack_times.on_ack_end(now + Duration::from_secs_f64(200.), rtt, 110);
        assert_eq!(ack_times.first_packet, 105);
        assert_eq!(ack_times.sent_times.len(), 5);
    }
}
