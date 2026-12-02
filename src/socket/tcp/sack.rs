//! Selective acknowledgment scoreboard and loss recovery (RFC 6675).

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
}

impl Recovery {
    pub(super) fn new(una: Seq) -> Self {
        Self {
            high_rxt: None,
            rescue_rxt: una,
            rescue: None,
        }
    }

    pub(super) fn needs_first_segment(&self) -> bool {
        self.high_rxt.is_none()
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
        let mut recovery = Recovery::new(una);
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
    fn rescue_includes_tail_once_after_cumulative_progress() {
        let mut board = Scoreboard::default();
        let una = Seq(0);
        let high = Seq(60);
        assert!(record(&mut board, una, high, Seq(10), Seq(40)));
        let mut recovery = Recovery::new(una);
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
