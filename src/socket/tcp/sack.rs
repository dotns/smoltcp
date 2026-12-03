//! Selective acknowledgment scoreboard and loss recovery (RFC 6675), with the
//! sending rate in recovery set by proportional rate reduction (RFC 9937).

use core::ops::Range;

use heapless::Vec;

use crate::wire::TcpSeqNumber as Seq;

// Space is bounded even when a peer reports many tiny disjoint ranges.
const MAX_BLOCKS: usize = 32;
type Block = (Seq, Seq);

#[derive(Debug, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Scoreboard {
    blocks: Vec<Block, MAX_BLOCKS>,
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Recovery {
    /// Exclusive end of the highest regular retransmission.
    high_rxt: Option<Seq>,
    rescue_rxt: Seq,
    rescue: Option<Block>,
    /// The data outstanding and not selectively acknowledged before the ACK that
    /// started recovery (RecoverFS).
    recover_fs: usize,
    /// The data the remote reported as delivered since recovery started.
    prr_delivered: usize,
    /// The data sent since recovery started.
    prr_out: usize,
    /// The congestion window for the sends that the last ACK of delivered data allows.
    cwnd: usize,
}

impl Recovery {
    /// `outstanding` is the data sent and neither cumulatively nor selectively
    /// acknowledged once the ACK that starts recovery is processed, and `delivered`
    /// the data that ACK reported as delivered.
    pub(super) fn new(una: Seq, outstanding: usize, delivered: usize) -> Self {
        Self {
            high_rxt: None,
            rescue_rxt: una,
            rescue: None,
            recover_fs: outstanding + delivered,
            prr_delivered: 0,
            prr_out: 0,
            cwnd: 0,
        }
    }

    /// The congestion window that bounds `pipe` until the next ACK of delivered data.
    pub(super) fn cwnd(&self) -> usize {
        self.cwnd
    }

    /// Proportional rate reduction (RFC 9937 section 6.2) for an ACK that reported
    /// `delivered` octets as delivered, cumulatively or selectively. `safe` means that
    /// the ACK advanced SND.UNA and reported no further loss. The window shrinks
    /// toward `ssthresh` in proportion to the data delivered while `pipe` exceeds it,
    /// and otherwise grows back by at most the data delivered plus one segment per ACK,
    /// so a burst loss does not release the whole reduced window at once.
    pub(super) fn on_delivered(
        &mut self,
        delivered: usize,
        safe: bool,
        pipe: usize,
        ssthresh: usize,
        mss: usize,
    ) {
        if ssthresh == usize::MAX {
            // Without congestion control there is no reduction to spread out.
            self.cwnd = usize::MAX;
            return;
        }
        if delivered == 0 && self.prr_out > 0 {
            return;
        }
        self.prr_delivered = self.prr_delivered.saturating_add(delivered);
        let mut send = if pipe > ssthresh {
            let target = (self.prr_delivered as u128 * ssthresh as u128)
                .div_ceil(self.recover_fs.max(1) as u128);
            usize::try_from(target)
                .unwrap_or(usize::MAX)
                .saturating_sub(self.prr_out)
        } else {
            let mut send = self
                .prr_delivered
                .saturating_sub(self.prr_out)
                .max(delivered);
            if safe {
                send = send.saturating_add(mss);
            }
            send.min(ssthresh - pipe)
        };
        if self.prr_out == 0 && send == 0 {
            // The first retransmission of an episode always goes out.
            send = mss;
        }
        self.cwnd = pipe.saturating_add(send);
    }

    pub(super) fn needs_first_segment(&self) -> bool {
        self.high_rxt.is_none()
    }

    /// Every segment sent in recovery, new data included, counts toward `prr_out`.
    pub(super) fn on_sent(&mut self, len: usize) {
        self.prr_out = self.prr_out.saturating_add(len);
    }

    pub(super) fn sent(&mut self, start: Seq, end: Seq, rescue_point: Option<Seq>) {
        if let Some(point) = rescue_point {
            self.rescue_rxt = point;
            self.rescue = Some((start, end));
        } else {
            if self.high_rxt.is_none() {
                self.rescue_rxt = end;
            }
            self.high_rxt = Some(end);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Segment {
    New,
    Retransmit { start: Seq, end: Seq, rescue: bool },
}

#[derive(Default)]
struct Flight {
    pipe: usize,
    lost: Option<Block>,
    speculative: Option<Block>,
    tail: Option<Block>,
}

impl Scoreboard {
    pub(super) fn clear(&mut self) {
        self.blocks.clear();
    }

    pub(super) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// A block reaching the cumulative ACK's left edge is no longer reliable.
    pub(super) fn advance(&mut self, ack: Seq) {
        self.blocks.retain(|&(left, _)| left > ack);
    }

    /// Accept only blocks inside outstanding data, using distances from the ACK
    /// so that untrusted endpoints cannot violate serial number ordering.
    pub(super) fn record(&mut self, ack: Seq, high: Seq, (left, right): (u32, u32)) -> bool {
        let left = Seq(left as i32);
        let right = Seq(right as i32);
        let l = left.0.wrapping_sub(ack.0);
        let r = right.0.wrapping_sub(ack.0);
        if l <= 0 || r <= l || r > high.0.wrapping_sub(ack.0) {
            return false;
        }

        let index = self.blocks.partition_point(|&(_, end)| end < left);
        if self
            .blocks
            .get(index)
            .is_some_and(|&(start, end)| start <= left && right <= end)
        {
            return false;
        }

        let mut merged = (left, right);
        while let Some(&(start, end)) = self.blocks.get(index) {
            if start > merged.1 {
                break;
            }
            merged = (merged.0.min(start), merged.1.max(end));
            self.blocks.remove(index);
        }
        if self.blocks.is_full() {
            // Forget only SACK evidence. Keep the ranges closest to SND.UNA.
            if index == MAX_BLOCKS {
                return false;
            }
            self.blocks.pop();
        }
        self.blocks.insert(index, merged).is_ok()
    }

    pub(super) fn first_hole_end(&self, high: Seq) -> Seq {
        self.blocks.first().map_or(high, |&(left, _)| left)
    }

    pub(super) fn first_is_lost(&self, mss: usize) -> bool {
        Self::is_lost(self.blocks.len(), self.sacked_bytes(), mss)
    }

    pub(super) fn sacked_bytes(&self) -> usize {
        self.blocks.iter().map(|&(left, right)| right - left).sum()
    }

    fn is_lost(blocks_above: usize, bytes_above: usize, mss: usize) -> bool {
        blocks_above >= 3 || bytes_above > 2 * mss
    }

    /// The data believed to be in the network (RFC 6675 SetPipe).
    pub(super) fn pipe(&self, outstanding: Range<Seq>, mss: usize, recovery: &Recovery) -> usize {
        self.flight(outstanding.start, outstanding.end, mss, recovery)
            .pipe
    }

    fn flight(&self, una: Seq, high: Seq, mss: usize, recovery: &Recovery) -> Flight {
        let mut flight = Flight::default();
        let mut bytes_above = self.sacked_bytes();
        let high_rxt = recovery.high_rxt.unwrap_or(una).max(una);
        let mut start = una;

        for (index, (end, next)) in self
            .blocks
            .iter()
            .copied()
            .chain(core::iter::once((high, high)))
            .enumerate()
        {
            if start < end {
                // Count original transmissions believed to be in flight, plus
                // outstanding retransmissions at or below HighRxt.
                let lost = Self::is_lost(self.blocks.len() - index, bytes_above, mss);
                if !lost {
                    flight.pipe += end - start;
                }
                let retransmitted_end = end.min(high_rxt);
                if start < retransmitted_end {
                    flight.pipe += retransmitted_end - start;
                }
                // RFC 6675 counts retransmissions at or below HighRxt only. The rescue
                // retransmission lies above it and is counted too, which is more
                // conservative: it is in the network as much as any other.
                if let Some((left, right)) = recovery.rescue {
                    let left = start.max(left);
                    let right = end.min(right);
                    if left < right {
                        flight.pipe += right - left;
                    }
                }

                let candidate = start.max(high_rxt);
                if candidate < end && index < self.blocks.len() {
                    flight.speculative.get_or_insert((candidate, end));
                    if lost {
                        flight.lost.get_or_insert((candidate, end));
                    }
                }
                flight.tail = Some((start, end));
            }
            bytes_above -= next - end;
            start = next;
        }

        flight
    }

    pub(super) fn next_segment(
        &self,
        outstanding: Range<Seq>,
        recovery: &Recovery,
        mss: usize,
        cwnd: usize,
        window_end: Seq,
        new_data: bool,
    ) -> Option<Segment> {
        let flight = self.flight(outstanding.start, outstanding.end, mss, recovery);
        if mss == 0 || cwnd.saturating_sub(flight.pipe) < mss {
            return None;
        }

        let retransmit = |(start, end): Block| {
            let end = end.min(window_end);
            (start < end).then_some(Segment::Retransmit {
                start,
                end: (start + mss).min(end),
                rescue: false,
            })
        };
        if let Some(segment) = flight.lost.and_then(retransmit) {
            return Some(segment);
        }
        if new_data {
            return Some(Segment::New);
        }
        if let Some(segment) = flight.speculative.and_then(retransmit) {
            return Some(segment);
        }
        if outstanding.start > recovery.rescue_rxt
            && let Some((start, end)) = flight.tail
            && end <= window_end
        {
            return Some(Segment::Retransmit {
                start: end - mss.min(end - start),
                end,
                rescue: true,
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(board: &mut Scoreboard, una: Seq, high: Seq, left: Seq, right: Seq) -> bool {
        board.record(una, high, (left.0 as u32, right.0 as u32))
    }

    #[test]
    fn merges_ranges_across_wrap_and_forgets_cumulative_acks() {
        let mut board = Scoreboard::default();
        let una = Seq(-8);
        let high = una + 30;
        assert!(record(&mut board, una, high, una + 3, una + 6));
        assert!(record(&mut board, una, high, una + 10, una + 17));
        assert!(record(&mut board, una, high, una + 6, una + 10));
        assert!(!record(&mut board, una, high, una + 7, una + 15));
        assert!(!record(&mut board, una, high, una + 6, high + 1));
        assert!(!record(&mut board, una, high, una - 1, una + 6));
        assert!(!record(&mut board, una, high, una + 6, una + 5));
        assert!(!record(&mut board, una, high, una + 6, una + 6));
        assert!(!record(&mut board, una, high, una, una + 3));
        assert_eq!(board.blocks.as_slice(), &[(una + 3, una + 17)]);

        assert!(record(&mut board, una, high, una + 20, una + 24));
        board.advance(una + 17);
        assert_eq!(board.blocks.as_slice(), &[(una + 20, una + 24)]);
        board.advance(una + 20);
        assert!(board.is_empty());
    }

    #[test]
    fn capacity_pressure_keeps_early_evidence() {
        let mut board = Scoreboard::default();
        let una = Seq(0);
        let high = Seq(1000);
        for i in 1..=MAX_BLOCKS {
            assert!(record(&mut board, una, high, una + 2 * i, una + 2 * i + 1));
        }
        assert!(!record(&mut board, una, high, Seq(900), Seq(901)));
        assert!(record(&mut board, una, high, Seq(1), Seq(2)));
        assert_eq!(board.blocks[0], (Seq(1), Seq(3)));
        assert_eq!(board.blocks.len(), MAX_BLOCKS);
    }

    #[test]
    fn next_segment_obeys_pipe_and_prioritizes_lost_then_new_data() {
        let mut board = Scoreboard::default();
        let una = Seq(0);
        let high = Seq(80);
        for (left, right) in [(10, 20), (30, 40), (50, 70)] {
            assert!(record(&mut board, una, high, Seq(left), Seq(right)));
        }
        let mut recovery = Recovery::new(una, 0, 0);
        recovery.sent(una, Seq(10), None);
        // The first retransmission and the last two original holes are in flight.
        assert_eq!(board.flight(una, high, 10, &recovery).pipe, 30);
        assert!(
            board
                .next_segment(una..high, &recovery, 10, 39, high, true)
                .is_none()
        );
        assert!(matches!(
            board.next_segment(una..high, &recovery, 10, 40, high, true),
            Some(Segment::Retransmit {
                start: Seq(20),
                end: Seq(30),
                rescue: false
            })
        ));
        recovery.sent(Seq(20), Seq(30), None);
        assert!(matches!(
            board.next_segment(una..high, &recovery, 10, 50, high + 10, true),
            Some(Segment::New)
        ));
        assert!(matches!(
            board.next_segment(una..high, &recovery, 10, 50, high, false),
            Some(Segment::Retransmit {
                start: Seq(40),
                end: Seq(50),
                rescue: false
            })
        ));
    }

    #[test]
    fn proportional_rate_reduction_spreads_the_reduced_window() {
        // 200 octets outstanding at entry, reduced to 100 in segments of 10.
        let mut recovery = Recovery::new(Seq(0), 190, 10);
        // While pipe exceeds ssthresh, half of what is delivered may be sent.
        recovery.on_delivered(10, false, 190, 100, 10);
        assert_eq!(recovery.cwnd(), 195);
        recovery.on_sent(10);
        recovery.on_delivered(10, false, 180, 100, 10);
        assert_eq!(recovery.cwnd(), 180);
        recovery.on_delivered(10, false, 170, 100, 10);
        assert_eq!(recovery.cwnd(), 175);
        // An ACK that delivers nothing changes nothing.
        recovery.on_delivered(0, false, 10, 100, 10);
        assert_eq!(recovery.cwnd(), 175);
        // Below ssthresh, the window grows back by what is delivered, plus a segment
        // for an ACK that advances SND.UNA, not to ssthresh at once.
        recovery.on_sent(5);
        recovery.on_delivered(10, false, 20, 100, 10);
        assert_eq!(recovery.cwnd(), 45);
        recovery.on_sent(25);
        recovery.on_delivered(10, true, 40, 100, 10);
        assert_eq!(recovery.cwnd(), 60);
        recovery.on_delivered(100, true, 40, 100, 10);
        assert_eq!(recovery.cwnd(), 100);

        // Without congestion control there is nothing to spread.
        let mut recovery = Recovery::new(Seq(0), 100, 0);
        recovery.on_delivered(0, false, 100, usize::MAX, 10);
        assert_eq!(recovery.cwnd(), usize::MAX);
    }

    #[test]
    fn rescue_includes_tail_once_after_cumulative_progress() {
        let mut board = Scoreboard::default();
        let una = Seq(0);
        let high = Seq(60);
        assert!(record(&mut board, una, high, Seq(10), Seq(40)));
        let mut recovery = Recovery::new(una, 0, 0);
        recovery.sent(una, Seq(10), None);
        assert!(
            board
                .next_segment(una..high, &recovery, 10, 60, high, false)
                .is_none()
        );
        board.advance(Seq(40));
        assert!(matches!(
            board.next_segment(Seq(40)..high, &recovery, 10, 60, high, false),
            Some(Segment::Retransmit {
                start: Seq(50),
                end: Seq(60),
                rescue: true
            })
        ));
        recovery.sent(Seq(50), Seq(60), Some(high));
        assert_eq!(recovery.high_rxt, Some(Seq(10)));
        assert_eq!(board.flight(Seq(40), high, 10, &recovery).pipe, 30);
        assert!(
            board
                .next_segment(Seq(40)..high, &recovery, 10, 60, high, false)
                .is_none()
        );
    }
}
