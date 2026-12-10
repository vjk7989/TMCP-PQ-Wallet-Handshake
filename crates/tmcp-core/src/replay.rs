//! Replay protection for one session: a timestamp window and a bounded nonce set.

use crate::error::{Error, Result};
use std::collections::HashMap;

/// Accepted clock skew in seconds: a message is fresh if `|now - ts| <= WINDOW_SECS`.
pub const WINDOW_SECS: u64 = 30;
/// Most nonces held at once.
pub const MAX_NONCES: usize = 1000;

/// The replay state of one session (one window per session, not per peer).
#[derive(Debug, Default)]
pub struct ReplayWindow {
    /// Accepted nonce -> its timestamp, for every nonce still inside the window.
    seen: HashMap<String, u64>,
    /// Highest clock reading seen: time never runs backwards for this window.
    high: u64,
}

impl ReplayWindow {
    /// An empty window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept a message with a nonce not seen in this session and `|eff - ts| <= 30`, where
    /// `eff = max(now, highest now seen)`. Using `eff` makes the window fail closed after a
    /// clock step back: a nonce is evicted only once `ts + 30 < eff`, and `eff` never
    /// decreases, so an evicted nonce can never again carry a fresh timestamp.
    ///
    /// # Errors
    /// [`Error::StaleTimestamp`], [`Error::DuplicateNonce`], or [`Error::WindowFull`] when
    /// 1000 nonces are still live (nothing replayable is ever evicted to make room).
    pub fn check_and_insert(&mut self, nonce: &str, ts: u64, now: u64) -> Result<()> {
        let eff = now.max(self.high);
        self.high = eff;
        if eff.abs_diff(ts) > WINDOW_SECS {
            return Err(Error::StaleTimestamp);
        }
        self.seen
            .retain(|_, t| t.saturating_add(WINDOW_SECS) >= eff);
        if self.seen.contains_key(nonce) {
            return Err(Error::DuplicateNonce);
        }
        if self.seen.len() >= MAX_NONCES {
            return Err(Error::WindowFull);
        }
        self.seen.insert(nonce.to_string(), ts);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_nonce_rejected() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_insert("n1", 100, 100).is_ok());
        assert_eq!(
            w.check_and_insert("n1", 100, 100),
            Err(Error::DuplicateNonce)
        );
        assert!(w.check_and_insert("", 100, 100).is_ok());
    }

    #[test]
    fn timestamp_boundaries() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_insert("1", 70, 100).is_ok());
        assert!(w.check_and_insert("2", 130, 100).is_ok());
        assert_eq!(w.check_and_insert("3", 69, 100), Err(Error::StaleTimestamp));
        assert_eq!(
            w.check_and_insert("4", 131, 100),
            Err(Error::StaleTimestamp)
        );
        // a rejected message does not consume its nonce
        assert!(w.check_and_insert("3", 100, 100).is_ok());
        // small now (fresh window: `now` is judged against the high-water mark), no underflow
        let mut w = ReplayWindow::new();
        assert!(w.check_and_insert("5", 30, 0).is_ok());
        assert_eq!(w.check_and_insert("6", 31, 0), Err(Error::StaleTimestamp));
    }

    #[test]
    fn full_window_rejects_1001st_then_expires() {
        let mut w = ReplayWindow::new();
        for i in 0..1000 {
            w.check_and_insert(&i.to_string(), 5, 5).unwrap();
        }
        assert_eq!(w.check_and_insert("999", 5, 5), Err(Error::DuplicateNonce));
        assert_eq!(w.check_and_insert("1000", 5, 5), Err(Error::WindowFull));
        // the rejection consumed no slot and evicted nothing: "0" is still a duplicate
        assert_eq!(w.check_and_insert("0", 5, 5), Err(Error::DuplicateNonce));
        // 31 s later the old nonces have expired
        w.check_and_insert("1000", 36, 36).unwrap();
        assert!(w.check_and_insert("0", 36, 36).is_ok());
    }

    #[test]
    fn first_nonce_cannot_be_replayed_after_1001_messages() {
        let mut w = ReplayWindow::new();
        for i in 0..1000u64 {
            w.check_and_insert(&i.to_string(), 100 + i % 30, 130)
                .unwrap();
        }
        assert_eq!(w.check_and_insert("1000", 130, 130), Err(Error::WindowFull));
        assert_eq!(
            w.check_and_insert("0", 100, 130),
            Err(Error::DuplicateNonce)
        );
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    fn fill(w: &mut ReplayWindow, n: usize) {
        for i in 0..n {
            w.check_and_insert(&i.to_string(), 5, 5).unwrap();
        }
    }

    #[test]
    fn constants_match_spec() {
        assert_eq!(WINDOW_SECS, 30);
        assert_eq!(MAX_NONCES, 1000);
    }

    #[test]
    fn window_boundaries_both_sides() {
        let mut w = ReplayWindow::new();
        let now = 1_700_000_000;
        assert!(w.check_and_insert("a", now - 30, now).is_ok());
        assert!(w.check_and_insert("b", now + 30, now).is_ok());
        assert!(w.check_and_insert("c", now, now).is_ok());
        assert_eq!(
            w.check_and_insert("d", now - 31, now),
            Err(Error::StaleTimestamp)
        );
        assert_eq!(
            w.check_and_insert("e", now + 31, now),
            Err(Error::StaleTimestamp)
        );
    }

    #[test]
    fn extreme_times_no_overflow() {
        let mut w = ReplayWindow::new();
        let m = u64::MAX;
        assert!(w.check_and_insert("1", 0, 0).is_ok());
        assert!(w.check_and_insert("2", m, m).is_ok());
        assert!(w.check_and_insert("3", m - 30, m).is_ok());
        assert_eq!(
            w.check_and_insert("4", m - 31, m),
            Err(Error::StaleTimestamp)
        );
        assert_eq!(w.check_and_insert("7", 0, m), Err(Error::StaleTimestamp));
        // `now` far behind `ts` (fresh windows: `now` below the high-water mark is lifted)
        assert!(ReplayWindow::new().check_and_insert("5", m, m - 30).is_ok());
        assert_eq!(
            ReplayWindow::new().check_and_insert("6", m, m - 31),
            Err(Error::StaleTimestamp)
        );
        assert_eq!(
            ReplayWindow::new().check_and_insert("8", m, 0),
            Err(Error::StaleTimestamp)
        );
    }

    #[test]
    fn duplicate_rejected_even_with_new_valid_timestamp() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_insert("n", 100, 100).is_ok());
        assert_eq!(
            w.check_and_insert("n", 110, 110),
            Err(Error::DuplicateNonce)
        );
    }

    #[test]
    fn stale_message_does_not_consume_nonce() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.check_and_insert("n", 0, 100), Err(Error::StaleTimestamp));
        assert!(w.check_and_insert("n", 100, 100).is_ok());
    }

    #[test]
    fn empty_nonce_is_a_nonce_and_nonces_are_case_sensitive() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_insert("", 1, 1).is_ok());
        assert_eq!(w.check_and_insert("", 1, 1), Err(Error::DuplicateNonce));
        assert!(w.check_and_insert("N", 1, 1).is_ok());
        assert!(w.check_and_insert("n", 1, 1).is_ok());
    }

    #[test]
    fn capacity_boundary_999_1000_1001() {
        let mut w = ReplayWindow::new();
        fill(&mut w, 999);
        assert_eq!(w.check_and_insert("0", 5, 5), Err(Error::DuplicateNonce));
        w.check_and_insert("999", 5, 5).unwrap(); // 1000th accepted
        assert_eq!(w.check_and_insert("0", 5, 5), Err(Error::DuplicateNonce));
        // 1001st in-window message is rejected and consumes no slot
        assert_eq!(w.check_and_insert("1000", 5, 5), Err(Error::WindowFull));
        assert_eq!(w.check_and_insert("1", 5, 5), Err(Error::DuplicateNonce));
        assert_eq!(w.check_and_insert("1000", 5, 5), Err(Error::WindowFull));
        // after the window passes, old nonces expire and new ones are accepted
        assert!(w.check_and_insert("1000", 36, 36).is_ok());
    }

    #[test]
    fn expiry_is_per_nonce_timestamp() {
        let mut w = ReplayWindow::new();
        // 500 nonces at ts 5, 500 at ts 20, all at now = 20
        for i in 0..500 {
            w.check_and_insert(&i.to_string(), 5, 20).unwrap();
        }
        for i in 500..1000 {
            w.check_and_insert(&i.to_string(), 20, 20).unwrap();
        }
        assert_eq!(w.check_and_insert("x", 20, 20), Err(Error::WindowFull));
        // at now = 36 the ts-5 nonces expired (31 s), the ts-20 ones are still held
        for i in 0..500 {
            assert!(w.check_and_insert(&i.to_string(), 36, 36).is_ok(), "{i}");
        }
        assert_eq!(
            w.check_and_insert("500", 36, 36),
            Err(Error::DuplicateNonce)
        );
        assert_eq!(w.check_and_insert("y", 36, 36), Err(Error::WindowFull));
    }

    #[test]
    fn rejections_on_full_window_do_not_evict() {
        let mut w = ReplayWindow::new();
        fill(&mut w, 1000);
        // duplicates, stale and full rejections must not change the held set
        for _ in 0..5 {
            assert_eq!(w.check_and_insert("0", 5, 5), Err(Error::DuplicateNonce));
            assert_eq!(
                w.check_and_insert("fresh", 500, 5),
                Err(Error::StaleTimestamp)
            );
            assert_eq!(w.check_and_insert("fresh", 5, 5), Err(Error::WindowFull));
        }
        for i in 0..1000 {
            assert_eq!(
                w.check_and_insert(&i.to_string(), 5, 5),
                Err(Error::DuplicateNonce),
                "{i}"
            );
        }
    }
}

#[cfg(test)]
mod edge_tests_adr023 {
    use super::*;

    fn fill_at(w: &mut ReplayWindow, prefix: &str, n: usize, ts: u64, now: u64) {
        for i in 0..n {
            w.check_and_insert(&format!("{prefix}{i}"), ts, now)
                .unwrap();
        }
    }

    #[test]
    fn future_dated_nonce_held_until_its_ts_plus_30() {
        let mut w = ReplayWindow::new();
        w.check_and_insert("f", 130, 100).unwrap(); // now + 30
                                                    // still replayable at ts + 30
        assert_eq!(
            w.check_and_insert("f", 130, 160),
            Err(Error::DuplicateNonce)
        );
        assert_eq!(
            w.check_and_insert("f", 160, 160),
            Err(Error::DuplicateNonce)
        );
        // at ts + 31 the original is stale and the nonce has expired
        assert_eq!(
            w.check_and_insert("f", 130, 161),
            Err(Error::StaleTimestamp)
        );
        assert!(w.check_and_insert("f", 161, 161).is_ok());
    }

    #[test]
    fn expiry_boundary_is_exactly_30_seconds() {
        let mut w = ReplayWindow::new();
        fill_at(&mut w, "n", MAX_NONCES, 5, 5);
        // |35 - 5| = 30: still held
        assert_eq!(w.check_and_insert("x", 35, 35), Err(Error::WindowFull));
        assert_eq!(w.check_and_insert("n0", 35, 35), Err(Error::DuplicateNonce));
        // |36 - 5| = 31: expired
        assert!(w.check_and_insert("x", 36, 36).is_ok());
        assert!(w.check_and_insert("n0", 36, 36).is_ok());
    }

    #[test]
    fn exactly_one_expired_slot_admits_exactly_one() {
        let mut w = ReplayWindow::new();
        w.check_and_insert("old", 5, 6).unwrap();
        fill_at(&mut w, "n", MAX_NONCES - 1, 6, 6);
        assert_eq!(w.check_and_insert("a", 6, 6), Err(Error::WindowFull));
        // at 36 only "old" (ts 5) expired
        assert!(w.check_and_insert("a", 36, 36).is_ok());
        assert_eq!(w.check_and_insert("b", 36, 36), Err(Error::WindowFull));
        assert_eq!(w.check_and_insert("n0", 36, 36), Err(Error::DuplicateNonce));
    }

    #[test]
    fn window_full_does_not_consume_nonce() {
        let mut w = ReplayWindow::new();
        fill_at(&mut w, "n", MAX_NONCES, 5, 5);
        for _ in 0..3 {
            assert_eq!(w.check_and_insert("x", 5, 5), Err(Error::WindowFull));
        }
        // "x" was never recorded: accepted once room appears, then a duplicate
        assert!(w.check_and_insert("x", 36, 36).is_ok());
        assert_eq!(w.check_and_insert("x", 36, 36), Err(Error::DuplicateNonce));
    }

    #[test]
    fn capacity_exactly_1000_mixed_timestamps() {
        let mut w = ReplayWindow::new();
        // spread over the whole window: ts in [70, 130] at now = 100
        for i in 0..MAX_NONCES as u64 {
            w.check_and_insert(&i.to_string(), 70 + i % 61, 100)
                .unwrap();
        }
        assert_eq!(w.check_and_insert("x", 100, 100), Err(Error::WindowFull));
        assert_eq!(w.check_and_insert("0", 70, 100), Err(Error::DuplicateNonce));
    }

    /// core-M1: after the clock steps back, an evicted nonce must not be accepted again.
    #[test]
    fn clock_step_back_does_not_reopen_replay() {
        let mut w = ReplayWindow::new();
        w.check_and_insert("n", 1000, 1000).unwrap();
        w.check_and_insert("m", 1040, 1040).unwrap(); // evicts "n" (1000 + 30 < 1040)
                                                      // the clock steps back to 1000: the old message must not be accepted again
        assert_eq!(
            w.check_and_insert("n", 1000, 1000),
            Err(Error::StaleTimestamp)
        );
    }

    #[test]
    fn now_below_high_uses_high() {
        let mut w = ReplayWindow::new();
        w.check_and_insert("a", 200, 200).unwrap();
        // now = 100 is behind the high-water mark 200: freshness is judged at 200
        assert_eq!(
            w.check_and_insert("b", 100, 100),
            Err(Error::StaleTimestamp)
        );
        assert!(w.check_and_insert("c", 170, 100).is_ok());
        assert_eq!(
            w.check_and_insert("d", 169, 100),
            Err(Error::StaleTimestamp)
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_03 {
    use super::*;
    use proptest::prelude::*;

    /// One step: (nonce index, `now` delta from the previous `now`, `ts` offset from `now`).
    fn step() -> impl Strategy<Value = (u8, i64, i64)> {
        (
            0u8..6,
            prop_oneof![
                4 => -45i64..=45,       // small steps both ways, including equal times
                1 => Just(0i64),        // repeated clock reading
                1 => -100_000i64..=-31, // clock steps far back
                1 => 31i64..=100_000,   // clock jumps far forward
            ],
            -40i64..=40,
        )
    }

    fn apply(base: u64, d: i64) -> u64 {
        if d < 0 {
            base.saturating_sub(d.unsigned_abs())
        } else {
            base.saturating_add(d.unsigned_abs())
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// core-M1 security property: once (nonce, ts) is accepted, that message is never
        /// accepted again, and the nonce is reusable only by a message accepted after the
        /// first one left the window (ts1 + 30 < eff at the second acceptance), whatever
        /// the sequence of `now` values. `high` is always the max `now` seen.
        #[test]
        fn prop_no_nonce_accepted_twice_within_a_window(
            start in prop_oneof![Just(0u64), Just(u64::MAX - 50), 1_000u64..2_000_000_000],
            steps in prop::collection::vec(step(), 1..200),
        ) {
            let mut w = ReplayWindow::new();
            let mut accepted: Vec<(String, u64)> = Vec::new();
            let mut max_now = 0u64;
            let mut now = start;
            for (n, dnow, dts) in steps {
                now = apply(now, dnow);
                let ts = apply(now, dts);
                let nonce = format!("n{n}");
                max_now = max_now.max(now);
                let eff = max_now;
                let r = w.check_and_insert(&nonce, ts, now);
                prop_assert_eq!(w.high, max_now);
                if r.is_ok() {
                    prop_assert!(eff.abs_diff(ts) <= WINDOW_SECS);
                    for (pn, pts) in &accepted {
                        if *pn == nonce {
                            prop_assert!(*pts != ts, "message ({}, {}) accepted twice", nonce, ts);
                            prop_assert!(
                                pts.saturating_add(WINDOW_SECS) < eff,
                                "nonce {} reused at eff {} while ts {} live", nonce, eff, pts
                            );
                        }
                    }
                    accepted.push((nonce, ts));
                }
                prop_assert!(w.seen.len() <= MAX_NONCES);
            }
        }
    }

    /// Deterministic companion: after one acceptance, replaying the same message is refused
    /// at every clock reading on a grid, and over one long back-and-forth sequence.
    #[test]
    fn accepted_message_never_accepted_again_for_any_now() {
        for first_now in [100u64, 130, 160] {
            for now in 0u64..=400 {
                let mut w = ReplayWindow::new();
                w.check_and_insert("n", 130, first_now).unwrap();
                assert!(
                    w.check_and_insert("n", 130, now).is_err(),
                    "replay accepted: first_now {first_now}, now {now}"
                );
            }
        }
        let mut w = ReplayWindow::new();
        w.check_and_insert("n", 130, 130).unwrap();
        for now in (0u64..=400)
            .chain((0u64..=400).rev())
            .chain([130, 160, 161, 0])
        {
            assert!(w.check_and_insert("n", 130, now).is_err(), "now {now}");
        }
    }

    // --- AC: ts cannot move `high`; only `now` does ---

    #[test]
    fn attacker_ts_does_not_move_high() {
        let mut w = ReplayWindow::new();
        // ts = now + 30 accepted, high stays at now
        w.check_and_insert("a", 130, 100).unwrap();
        assert_eq!(w.high, 100);
        // far-future ts rejected, high unchanged
        assert_eq!(
            w.check_and_insert("b", u64::MAX, 100),
            Err(Error::StaleTimestamp)
        );
        assert_eq!(w.high, 100);
        assert_eq!(
            w.check_and_insert("c", 131, 100),
            Err(Error::StaleTimestamp)
        );
        assert_eq!(w.high, 100);
        // high is still 100: ts = now - 30 is fresh (it would be stale at 130)
        assert!(w.check_and_insert("d", 70, 100).is_ok());
        assert_eq!(w.high, 100);
    }

    #[test]
    fn high_follows_now_even_on_rejection_and_never_decreases() {
        let mut w = ReplayWindow::new();
        assert_eq!(w.high, 0);
        // a stale rejection still records the clock reading (now is local, not peer data)
        assert_eq!(w.check_and_insert("a", 0, 200), Err(Error::StaleTimestamp));
        assert_eq!(w.high, 200);
        // a step back does not lower it, accepted or rejected
        assert!(w.check_and_insert("b", 180, 50).is_ok());
        assert_eq!(w.high, 200);
        assert_eq!(w.check_and_insert("b", 180, 10), Err(Error::DuplicateNonce));
        assert_eq!(w.high, 200);
        // a forward step raises it
        assert!(w.check_and_insert("c", 205, 205).is_ok());
        assert_eq!(w.high, 205);
        // u64::MAX clock reading: no overflow, high pinned at MAX, later now = 0 lifted
        assert_eq!(
            w.check_and_insert("d", 0, u64::MAX),
            Err(Error::StaleTimestamp)
        );
        assert_eq!(w.high, u64::MAX);
        assert!(w.check_and_insert("d", u64::MAX, 0).is_ok());
        assert_eq!(w.high, u64::MAX);
    }

    // --- AC: eviction ts + 30 < eff; an evicted nonce replay is stale ---

    #[test]
    fn eviction_boundary_ts_plus_30_vs_eff() {
        let mut w = ReplayWindow::new();
        w.check_and_insert("n", 100, 100).unwrap();
        // eff 130: 100 + 30 == 130 is not < 130, kept
        w.check_and_insert("m", 130, 130).unwrap();
        assert!(w.seen.contains_key("n"));
        // eff 131: 100 + 30 < 131, evicted
        w.check_and_insert("k", 131, 131).unwrap();
        assert!(!w.seen.contains_key("n"));
        assert!(w.seen.contains_key("m") && w.seen.contains_key("k"));
    }

    #[test]
    fn evicted_nonce_replay_is_refused_as_stale_for_every_now() {
        let mut w = ReplayWindow::new();
        w.check_and_insert("n", 100, 100).unwrap();
        w.check_and_insert("m", 131, 131).unwrap();
        assert!(!w.seen.contains_key("n"));
        for now in [0u64, 50, 99, 100, 101, 130, 131, 132, 1_000, u64::MAX] {
            assert_eq!(
                w.check_and_insert("n", 100, now),
                Err(Error::StaleTimestamp),
                "now {now}"
            );
            assert!(!w.seen.contains_key("n"));
        }
    }

    #[test]
    fn stale_rejection_does_not_evict() {
        // eviction runs only after the freshness check passes
        let mut w = ReplayWindow::new();
        w.check_and_insert("n", 100, 100).unwrap();
        assert_eq!(w.check_and_insert("x", 0, 200), Err(Error::StaleTimestamp));
        assert!(w.seen.contains_key("n"));
        assert_eq!(w.high, 200);
        // "n" is out of the window anyway: its replay is stale
        assert_eq!(
            w.check_and_insert("n", 100, 100),
            Err(Error::StaleTimestamp)
        );
    }

    // --- AC: WindowFull ---

    #[test]
    fn window_full_rejects_1001st_without_inserting_then_reopens() {
        let mut w = ReplayWindow::new();
        for i in 0..MAX_NONCES {
            w.check_and_insert(&format!("n{i}"), 5, 5).unwrap();
        }
        let before = w.seen.clone();
        assert_eq!(w.check_and_insert("x", 20, 5), Err(Error::WindowFull));
        assert_eq!(w.seen, before);
        assert!(!w.seen.contains_key("x"));
        assert_eq!(w.high, 5);
        // 35: ts-5 entries still live (5 + 30 == 35)
        assert_eq!(w.check_and_insert("x", 20, 35), Err(Error::WindowFull));
        assert_eq!(w.seen.len(), MAX_NONCES);
        assert_eq!(w.high, 35);
        // 36: every ts-5 entry evicted; the same message is accepted once
        assert!(w.check_and_insert("x", 20, 36).is_ok());
        assert_eq!(w.seen.len(), 1);
        assert_eq!(w.check_and_insert("x", 20, 36), Err(Error::DuplicateNonce));
    }

    #[test]
    fn every_rejection_kind_inserts_nothing_and_only_raises_high() {
        let mut w = ReplayWindow::new();
        for i in 0..MAX_NONCES {
            w.check_and_insert(&format!("n{i}"), 100, 100).unwrap();
        }
        let before = w.seen.clone();
        let cases = [
            ("x", 69, 100, Error::StaleTimestamp),
            ("x", 131, 100, Error::StaleTimestamp),
            ("n0", 100, 100, Error::DuplicateNonce),
            ("x", 100, 100, Error::WindowFull),
        ];
        for (n, ts, now, e) in cases {
            assert_eq!(w.check_and_insert(n, ts, now), Err(e));
            assert_eq!(w.seen, before, "{n} {ts} {now}");
            assert_eq!(w.high, 100);
        }
        // a stale rejection at a later clock raises high and still inserts nothing
        assert_eq!(w.check_and_insert("x", 0, 120), Err(Error::StaleTimestamp));
        assert_eq!(w.seen, before);
        assert_eq!(w.high, 120);
        // the raised high governs a later step back to 100: ts 89 is stale at eff 120
        assert_eq!(w.check_and_insert("y", 89, 100), Err(Error::StaleTimestamp));
    }

    #[test]
    fn duplicate_call_at_later_clock_evicts_only_expired() {
        // eviction runs before the duplicate/full checks; it drops only entries already out
        // of the window, so no replayable message becomes acceptable
        let mut w = ReplayWindow::new();
        w.check_and_insert("old", 100, 100).unwrap();
        w.check_and_insert("new", 120, 120).unwrap();
        assert_eq!(
            w.check_and_insert("new", 120, 131),
            Err(Error::DuplicateNonce)
        );
        assert!(!w.seen.contains_key("old"));
        assert!(w.seen.contains_key("new"));
        assert_eq!(
            w.check_and_insert("old", 100, 131),
            Err(Error::StaleTimestamp)
        );
    }

    // --- one window per session: two windows never share state ---

    #[test]
    fn separate_windows_are_independent() {
        let (mut a, mut b) = (ReplayWindow::new(), ReplayWindow::new());
        for i in 0..MAX_NONCES {
            a.check_and_insert(&format!("n{i}"), 5, 5).unwrap();
        }
        assert_eq!(a.check_and_insert("x", 5, 5), Err(Error::WindowFull));
        assert!(b.check_and_insert("n0", 5, 5).is_ok());
        assert!(b.check_and_insert("x", 5, 5).is_ok());
        a.check_and_insert("y", 1000, 1000).unwrap();
        assert_eq!(b.high, 5);
        assert!(b.check_and_insert("z", 0, 5).is_ok());
    }
}
