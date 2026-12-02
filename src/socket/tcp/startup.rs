//! RTT sampling and conservative slow start for paced connections.

use crate::time::Instant;
use crate::wire::TcpSeqNumber;

/// Enough probes for two sets of the eight RTT samples recommended by RFC 9406.
const PROBES: usize = 16;
const MIN_SAMPLES: u8 = 8;
const CSS_ROUNDS: u8 = 5;

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct Probe {
    end: TcpSeqNumber,
    sent: Instant,
}

#[derive(Debug, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) struct Startup {
    probes: [Option<Probe>; PROBES],
    take_at: usize,
    put_at: usize,
    round_end: Option<TcpSeqNumber>,
    previous_min: Option<u64>,
    round_min: Option<u64>,
    samples: u8,
    css: Option<(u64, u8)>,
    delivery_start: Option<(Instant, TcpSeqNumber)>,
}

#[derive(Debug, Default)]
pub(super) struct Outcome {
    pub(super) finished: bool,
    pub(super) cap: Option<usize>,
}

impl Startup {
    pub(super) fn sent(&mut self, end: TcpSeqNumber, now: Instant) {
        if self.probes[self.put_at].is_none() {
            self.probes[self.put_at] = Some(Probe { end, sent: now });
            self.put_at = (self.put_at + 1) % PROBES;
        }
    }

    /// Discard measurements for ranges whose ACK can now refer to a retransmit.
    pub(super) fn retransmit(&mut self) {
        self.probes.fill(None);
        self.take_at = 0;
        self.put_at = 0;
    }

    pub(super) fn conservative(&self) -> bool {
        self.css.is_some()
    }

    /// Observe delivery and advance the conservative startup phase.
    pub(super) fn ack(
        &mut self,
        ack: TcpSeqNumber,
        sent_end: TcpSeqNumber,
        now: Instant,
    ) -> Outcome {
        let mut matched = None;
        while let Some(probe) = self.probes[self.take_at] {
            if probe.end > ack {
                break;
            }
            // An ACK that covers several probes supplies at most one sample.
            if probe.end == ack {
                matched = Some((now - probe.sent).total_millis().max(1));
            }
            self.probes[self.take_at] = None;
            self.take_at = (self.take_at + 1) % PROBES;
        }
        if let Some(rtt) = matched {
            self.delivery_start.get_or_insert((now, ack));
            self.round_min = Some(self.round_min.map_or(rtt, |min| min.min(rtt)));
            self.samples = self.samples.saturating_add(1);
        }

        let mut outcome = Outcome::default();
        if self.samples >= MIN_SAMPLES
            && let (Some(min), Some(previous)) = (self.round_min, self.previous_min)
        {
            match self.css {
                Some((baseline, _)) if min < baseline => self.css = None,
                None if min >= previous + (previous / 8).clamp(4, 16) => {
                    self.css = Some((min, 0));
                    if let Some((at, start)) = self.delivery_start {
                        let elapsed = (now - at).total_micros();
                        if elapsed >= previous * 1000 / u64::from(PROBES as u8) && ack > start {
                            // Estimate bandwidth from the ACK train while a queue
                            // is present, then subtract that queue from the window.
                            outcome.cap = usize::try_from(
                                ((ack - start) as u64).saturating_mul(previous * 1000) / elapsed,
                            )
                            .ok();
                        }
                    }
                }
                _ => {}
            }
        }

        if self.round_end.is_none_or(|end| ack >= end) {
            self.round_end = Some(sent_end);
            self.previous_min = self
                .round_min
                .take()
                .filter(|_| self.samples >= MIN_SAMPLES);
            self.samples = 0;
            self.delivery_start = None;
            if let Some((_, rounds)) = &mut self.css {
                *rounds += 1;
                outcome.finished = *rounds >= CSS_ROUNDS;
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_delayed_ack_does_not_enter_conservative_startup() {
        let mut startup = Startup {
            previous_min: Some(80),
            round_end: Some(TcpSeqNumber(9000)),
            ..Startup::default()
        };
        for n in 1..=8 {
            let seq = TcpSeqNumber(n * 1000);
            let now = Instant::from_millis(i64::from(n) * 150);
            startup.sent(seq, now);
            let delay = if n == 1 { 120 } else { 80 };
            let result = startup.ack(
                seq,
                TcpSeqNumber(9000),
                now + crate::time::Duration::from_millis(delay),
            );
            assert!(!result.finished);
        }
        assert!(!startup.conservative());
    }

    #[test]
    fn sustained_delay_enters_conservative_startup_and_shorter_samples_exit_it() {
        let mut startup = Startup {
            previous_min: Some(80),
            round_end: Some(TcpSeqNumber(8000)),
            ..Startup::default()
        };
        for (base, delay) in [(0, 96), (8, 82)] {
            for n in 1..=8 {
                let seq = TcpSeqNumber((base + n) * 1000);
                let now = Instant::from_millis(i64::from(base + n) * 150);
                startup.sent(seq, now);
                let result = startup.ack(
                    seq,
                    TcpSeqNumber(16_000),
                    now + crate::time::Duration::from_millis(delay),
                );
                assert!(!result.finished);
            }
            assert_eq!(startup.conservative(), base == 0);
        }
    }
}
