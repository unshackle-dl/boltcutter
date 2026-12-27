//! The adaptive worker count of a segment batch, or of the ranged parts of one file.

use crate::job::{emit, Tuning};

/// A change of the adaptive worker count, with the speed of the tick that made it and the reason.
#[derive(Debug, PartialEq)]
pub struct Move {
    pub old: usize,
    pub new: usize,
    pub speed: f64,
    pub reason: &'static str,
}

impl Move {
    pub fn report(&self) {
        emit(serde_json::json!({
            "ev": "workers", "old": self.old, "new": self.new, "speed_bps": self.speed.round(), "reason": self.reason,
        }));
    }
}

/// A count on trial: the count it came from, the speed there, the ticks it has run and the sum of their speeds.
#[derive(Clone, Copy)]
struct Probe {
    from: usize,
    base: f64,
    ticks: u32,
    sum: f64,
}

/// The adaptive worker count, a pure function of the time, the received bytes and the failures, decided once per tick.
///
/// From the start count it doubles while a step gains enough, then holds and probes one step up or down after a wait
/// that doubles with each probe that does not pay. A step up that loses half the speed goes back at once, and the
/// first climb that does so is tried again when the link runs, since a dip of the link looks the same. Fewer workers
/// replace more only when they are as fast, and never below the start. A failure burst undoes the step that led to
/// it or halves the count, down to the start at most, since the start is what a fixed count would hold; one at the start
/// puts off the next step. A 429 may go below the start, and locks the ceiling below the count that drew it for the
/// rest of the batch.
pub struct Controller {
    start: usize,
    cap: usize,
    /// The fewest connections, which only a 429 reaches.
    pub min: usize,
    tick: f64,
    gain: f64,
    burst: u32,
    first_wait: f64,
    pub target: usize,
    last: Option<(f64, u64)>,
    errors: u32,
    limited: u32,
    /// Ticks to leave out after a lower count, while the requests above it end.
    skip: u32,
    /// A kept file came in this tick, whose speed then says nothing about the count. With no byte in it, the next tick
    /// is left out too: it holds the connection setup.
    pub kept: bool,
    /// The speed from which the batch ends too soon for a step to pay.
    pub enough: f64,
    /// Too little work is left to try fewer workers: the requests above the lower count would run through its trial.
    pub ending: bool,
    probe: Option<Probe>,
    climbing: bool,
    /// The moving average of the speed at the count, the relative variance from one tick to the next, the speed of the
    /// last tick and the ticks behind them.
    speed: f64,
    var: f64,
    prev: f64,
    held: u32,
    /// The speed at the count when it settled, to notice a link that changes.
    settled: f64,
    wait: f64,
    next: f64,
    up: bool,
    /// The room of the last tick: more room than the count held at reopens the climb.
    room: usize,
    /// No byte came since a failure burst.
    down: bool,
    /// Set from a climb that collapsed to the next probe that pays: the speed before that step until its one retry or a
    /// lower count, then 0.
    retry: Option<f64>,
}

impl Controller {
    pub fn new(t: &Tuning, start: usize, cap: usize) -> Self {
        let cap = cap.max(t.adaptive_min);
        let start = start.clamp(t.adaptive_min, cap);
        Controller {
            start,
            cap,
            min: t.adaptive_min,
            tick: t.adaptive_tick,
            gain: t.adaptive_gain,
            burst: t.adaptive_error_burst,
            first_wait: t.adaptive_wait,
            target: start,
            last: None,
            errors: 0,
            limited: 0,
            // the first tick holds the connection setup
            skip: 1,
            kept: false,
            enough: f64::INFINITY,
            ending: false,
            probe: None,
            climbing: true,
            speed: 0.0,
            var: 0.0,
            prev: 0.0,
            held: 0,
            settled: 0.0,
            wait: t.adaptive_wait,
            next: 0.0,
            up: true,
            room: cap,
            down: false,
            retry: None,
        }
    }

    /// The count after the bytes received by now, with the failures and 429s since the last call; room is the most
    /// connections the batch may hold now. A frozen batch (its tail, a fan-out over HTTP/1, or a queue at the hooks)
    /// starts no step, and a step on trial still gets its verdict, which may raise the count again.
    pub fn update(
        &mut self,
        now: f64,
        bytes: u64,
        errors: u32,
        limited: u32,
        room: usize,
        frozen: bool,
    ) -> Option<Move> {
        self.errors += errors;
        self.limited += limited;
        let Some((at, before)) = self.last else {
            self.last = Some((now, bytes));
            return None;
        };
        if now - at < self.tick {
            return None;
        }
        self.last = Some((now, bytes));
        let speed = bytes.saturating_sub(before) as f64 / (now - at);
        let (errors, limited) = (std::mem::take(&mut self.errors), std::mem::take(&mut self.limited));
        let old = self.target;
        let reason = self.decide(now, speed, errors, limited, room.clamp(self.min, self.cap), frozen)?;
        (self.target != old).then_some(Move { old, new: self.target, speed, reason })
    }

    fn decide(
        &mut self,
        now: f64,
        v: f64,
        errors: u32,
        limited: u32,
        room: usize,
        frozen: bool,
    ) -> Option<&'static str> {
        let t = self.target;
        let kept = self.kept;
        self.kept &= v == 0.0;
        self.down &= v == 0.0;
        if room > self.room && t >= self.room {
            (self.climbing, self.next, self.wait) = (true, now, self.first_wait);
        }
        self.room = room;
        if t > room {
            return self.lower(room, now, 1, "budget");
        }
        if self.skip > 0 {
            self.skip -= 1;
            return None;
        }
        // the step that led to the failures, else half the count
        let stepped = self.probe.map(|p| p.from).filter(|&from| from < t);
        let back = stepped.unwrap_or((t / 2).max(self.min));
        if limited > 0 {
            self.cap = back.min(self.cap);
            return self.lower(back, now, 2, "rate_limited");
        }
        if errors >= self.burst {
            self.down = true;
            self.lower(back.max(self.start.min(t)), now, 2, "errors");
            if stepped.is_some() || (v > 0.0 && t <= self.start) {
                // the server takes no more than the count before the step, or not even the start
                (self.up, self.wait) = (true, self.wait * 2.0);
            } else {
                // a burst far above the start, or an outage, says little about the count: climb again after the wait
                self.climbing = true;
            }
            return Some("errors");
        }
        if kept {
            return None;
        }
        let frozen = frozen || v >= self.enough;
        match self.probe {
            Some(p) => self.judge(p, v, now, room, frozen),
            None if frozen => {
                self.held = 0;
                None
            }
            None => self.hold(v, now, room),
        }
    }

    /// The gain a step must show: the gain of the tuning, or more on a link whose speed varies more from tick to tick.
    fn needed(&self) -> f64 {
        self.gain.max(2.5 * self.var.sqrt())
    }

    fn lower(&mut self, to: usize, now: f64, skip: u32, reason: &'static str) -> Option<&'static str> {
        (self.target, self.skip, self.probe, self.climbing, self.held) = (to, skip, None, false, 0);
        self.next = now + self.wait;
        // the speed before the failed step belongs to the count this one replaces
        self.retry = self.retry.map(|_| 0.0);
        Some(reason)
    }

    fn try_count(&mut self, to: usize, reason: &'static str) -> Option<&'static str> {
        // the speed right after a dip can be too low or hold the bytes the link kept back, so the retry must beat the
        // speed before the failed step, unless the link stays under half of it
        let before = self.retry.as_mut().map(std::mem::take);
        let base = before.filter(|&v| v > 0.0 && self.prev >= v / 2.0).unwrap_or(self.speed);
        self.probe = Some(Probe { from: self.target, base, ticks: 0, sum: 0.0 });
        self.target = to;
        Some(reason)
    }

    /// A probe that did not pay: back to the count it came from, the other way next, after twice the wait. The first
    /// climb that collapsed is tried again with no wait.
    fn back(&mut self, p: Probe, now: f64, reason: &'static str) -> Option<&'static str> {
        let (went_up, climbed) = (self.target > p.from, self.climbing);
        self.lower(p.from, now, u32::from(went_up), reason);
        self.up = !went_up;
        if climbed && reason == "collapse" && self.retry.is_none() {
            (self.retry, self.climbing, self.next) = (Some(p.base), true, now);
        } else {
            self.wait *= 2.0;
        }
        Some(reason)
    }

    /// Double the count while there is room, else end the climb.
    fn climb(&mut self, room: usize) -> Option<&'static str> {
        self.climbing = self.target < room;
        if self.climbing {
            return self.try_count((self.target * 2).min(room), "climb");
        }
        None
    }

    /// A probe that paid: the count stays, and the next step goes the same way once the speed settles, or after the
    /// wait when that way is closed.
    fn keep(&mut self, v: f64, now: f64, room: usize) {
        self.up = self.probe.is_some_and(|p| self.target > p.from);
        let open = if self.up { self.target < room } else { self.target > self.start };
        (self.probe, self.speed, self.prev, self.held, self.settled, self.wait) = (None, v, v, 1, v, self.first_wait);
        self.next = if open { now } else { now + self.wait };
        self.retry = None;
    }

    fn judge(&mut self, mut p: Probe, v: f64, now: f64, room: usize, frozen: bool) -> Option<&'static str> {
        p.ticks += 1;
        if v < p.base / 2.0 {
            return self.back(p, now, if self.target > p.from { "collapse" } else { "slower" });
        }
        if self.target > p.from {
            if v >= p.base * (1.0 + self.needed()) {
                self.keep(v, now, room);
                // a step that pays doubles the next one
                return if frozen { None } else { self.climb(room) };
            }
            if p.ticks >= 2 {
                return self.back(p, now, "plateau");
            }
        } else if p.ticks >= 2 {
            // the first tick still runs the requests above the lower count
            p.sum += v;
            if p.ticks >= 3 {
                let mean = p.sum / 2.0;
                if mean >= p.base * (1.0 - self.gain) {
                    self.keep(mean, now, room);
                    return None;
                }
                return self.back(p, now, "slower");
            }
        }
        self.probe = Some(p);
        None
    }

    fn hold(&mut self, v: f64, now: f64, room: usize) -> Option<&'static str> {
        // in an outage more workers would pay on no evidence; a server that is only slow to answer, or that leaves
        // some requests without an answer, serves more of them
        if v == 0.0 && self.down {
            return None;
        }
        if self.held == 0 {
            (self.speed, self.settled) = (v, 0.0);
        } else {
            // half the square of a step from one tick to the next: a level shift counts once, not until the mean
            // catches up; relative to the faster tick, or a nearly empty tick would hide every gain for a minute
            let step = (v - self.prev) / self.prev.max(v).max(1.0);
            self.var = 0.8 * self.var + 0.1 * step * step;
            self.speed = 0.7 * self.speed + 0.3 * v;
        }
        (self.prev, self.held) = (v, self.held + 1);
        // a speed under half of the one before the failed step is a dip that still runs: any count would beat it
        let over = self.retry.is_none_or(|before| v >= before / 2.0);
        if self.climbing && over && now >= self.next && self.climb(room).is_some() {
            return Some("climb");
        }
        let t = self.target;
        if self.held < 3 {
            return None;
        }
        if self.settled == 0.0 {
            self.settled = self.speed;
        } else if (self.speed - self.settled).abs() > self.settled * 0.15f64.max(3.0 * self.var.sqrt()) {
            // the link changed: measure it afresh, then probe, toward fewer when it got slower
            (self.up, self.held, self.wait, self.next) = (self.speed > self.settled, 0, self.first_wait, now);
            return None;
        }
        if now < self.next {
            return None;
        }
        let step = (t / 4).max(1);
        let (up, down) = (t < room, t > self.start);
        if up && (self.up || !down) {
            self.try_count((t + step).min(room), "probe_up")
        } else if down && !self.ending {
            self.try_count((t - step).max(self.start), "probe_down")
        } else {
            self.next = now + self.wait;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::tuning;

    /// A controller from 16 workers up to 64, run for secs seconds in steps of 0.1 s on speed(t, n) bytes/s at n
    /// workers; fail(t, n) gives the failures and 429s of a step. Gives the count of each step and the reasons.
    fn simulate(
        secs: f64,
        speed: impl Fn(f64, usize) -> f64,
        fail: impl Fn(f64, usize) -> (u32, u32),
    ) -> (Vec<usize>, Vec<&'static str>) {
        simulate_on(Controller::new(&tuning(), 16, 64), secs, speed, fail, |_, _| false)
    }

    /// simulate() on the controller c, frozen in the steps where frozen(t, n) holds.
    fn simulate_on(
        mut c: Controller,
        secs: f64,
        speed: impl Fn(f64, usize) -> f64,
        fail: impl Fn(f64, usize) -> (u32, u32),
        frozen: impl Fn(f64, usize) -> bool,
    ) -> (Vec<usize>, Vec<&'static str>) {
        let (mut bytes, mut counts, mut reasons) = (0.0, Vec::new(), Vec::new());
        for step in 0..(secs * 10.0) as usize {
            let t = step as f64 / 10.0;
            bytes += speed(t, c.target) / 10.0;
            let (errors, limited) = fail(t, c.target);
            if let Some(m) = c.update(t, bytes as u64, errors, limited, 64, frozen(t, c.target)) {
                reasons.push(m.reason);
            }
            counts.push(c.target);
        }
        (counts, reasons)
    }

    fn none(_: f64, _: usize) -> (u32, u32) {
        (0, 0)
    }

    /// 5 MB/s per request.
    fn per_request(_: f64, n: usize) -> f64 {
        5e6 * n as f64
    }

    /// A noise of up to 10% either way, the same on each run.
    fn noisy(t: f64) -> f64 {
        let x = ((t * 10.0) as u64).wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407) >> 33;
        1.0 + 0.2 * (x as f64 / (1u64 << 31) as f64 - 0.5)
    }

    #[test]
    fn more_workers_that_pay_climb_by_doubling_to_the_ceiling() {
        let (counts, reasons) = simulate(60.0, per_request, none);
        assert_eq!((counts[9], counts[10], counts[15]), (16, 32, 64), "{reasons:?}");
        assert!(counts[25..].iter().all(|&n| n >= 48), "{reasons:?}");
        assert_eq!(*counts.last().unwrap(), 64);
    }

    #[test]
    fn a_gain_that_ends_at_a_count_holds_near_that_count() {
        let (counts, reasons) = simulate(120.0, |_, n| 5e6 * n.min(40) as f64, none);
        assert!((40..=52).contains(counts.last().unwrap()), "{counts:?} {reasons:?}");
        assert!(reasons.len() <= 14, "{reasons:?}");
    }

    #[test]
    fn a_plateau_holds_the_start_and_probes_less_and_less_often() {
        let (counts, reasons) = simulate(300.0, |_, _| 100e6, none);
        let at_start = counts.iter().filter(|&&n| n == 16).count();
        assert!(at_start * 100 >= counts.len() * 95, "{at_start} of {} {reasons:?}", counts.len());
        assert_eq!(*counts.last().unwrap(), 16);
        assert!(reasons.len() <= 14, "{reasons:?}");
    }

    #[test]
    fn noise_with_no_gain_holds_and_does_not_wander() {
        let (counts, reasons) = simulate(300.0, |t, _| 100e6 * noisy(t), none);
        let at_start = counts.iter().filter(|&&n| n == 16).count();
        assert!(at_start * 100 >= counts.len() * 90, "{at_start} of {} {reasons:?}", counts.len());
        assert_eq!(*counts.last().unwrap(), 16, "{reasons:?}");
    }

    #[test]
    fn a_step_that_slows_the_link_goes_back_and_a_collapse_goes_back_at_once() {
        let vpn = |_: f64, n: usize| if n <= 16 { 13e6 * n as f64 } else { 211e6 * (16.0 / n as f64).sqrt() };
        let (counts, reasons) = simulate(120.0, vpn, none);
        assert_eq!(*counts.last().unwrap(), 16, "{reasons:?}");
        assert!(counts.iter().filter(|&&n| n > 16).count() <= 40, "{reasons:?}");
        let collapse = |_: f64, n: usize| if n <= 16 { 13e6 * n as f64 } else { 50e6 };
        let (counts, reasons) = simulate(120.0, collapse, none);
        assert_eq!(reasons[..5], ["climb", "collapse", "climb", "collapse", "probe_up"], "one retry at once");
        assert_eq!(*counts.last().unwrap(), 16);
        assert!(counts.iter().filter(|&&n| n > 16).count() <= 25, "{reasons:?}");
        let (_, reasons) = simulate(40.0, |_, n| if n == 20 { 30e6 } else { 100e6 }, none);
        assert_eq!(reasons[..5], ["climb", "plateau", "probe_up", "collapse", "probe_up"], "no retry of a small step");
    }

    #[test]
    fn a_link_that_changes_in_the_middle_moves_the_count_both_ways() {
        let (counts, reasons) = simulate(120.0, |t, n| if t < 40.0 { per_request(t, n) } else { 100e6 }, none);
        assert_eq!(counts[399], 64, "{reasons:?}");
        let late = &counts[700..];
        assert!(late.iter().filter(|&&n| n == 16).count() * 10 >= late.len() * 9, "{reasons:?}");
        assert_eq!(*late.last().unwrap(), 16, "{reasons:?}");
        let (counts, reasons) = simulate(120.0, |t, n| if t < 40.0 { 100e6 } else { per_request(t, n) }, none);
        assert_eq!(counts[399], 16, "{reasons:?}");
        assert!(counts[800..].iter().all(|&n| n >= 48), "{reasons:?}");
        let (counts, reasons) = simulate(20.0, |t, n| per_request(t, n) * if t < 1.1 { 1.0 } else { 0.2 }, none);
        assert!(counts[100..].iter().all(|&n| n >= 48), "a fall in the first step up: {reasons:?}");
        let (counts, reasons) = simulate(60.0, |t, _| if t < 6.0 { 100e6 } else { 200e6 }, none);
        assert!(counts.iter().filter(|&&n| n > 16).count() <= 50, "{reasons:?}");
    }

    #[test]
    fn a_429_above_a_count_settles_under_it_for_the_rest_of_the_batch() {
        let (counts, reasons) = simulate(120.0, per_request, |_, n| (u32::from(n > 24), u32::from(n > 24)));
        assert!(reasons.contains(&"rate_limited"), "{reasons:?}");
        let first = counts.iter().position(|&n| n > 24).unwrap();
        assert!(counts[first + 10..].iter().all(|&n| n <= 24), "{reasons:?}");
        let (counts, reasons) = simulate(60.0, per_request, |_, n| (u32::from(n > 8), u32::from(n > 8)));
        assert!(counts[30..].iter().all(|&n| n <= 8), "{counts:?} {reasons:?}");
    }

    #[test]
    fn a_failure_burst_halves_the_count_down_to_the_start_and_a_shrunk_budget_lowers_it_at_once() {
        let (counts, reasons) = simulate(20.0, per_request, |t, _| (if (10.0..10.1).contains(&t) { 3 } else { 0 }, 0));
        assert_eq!((counts[99], counts[105]), (64, 32), "{reasons:?}");
        assert!(counts[105..180].iter().all(|&n| n == 32), "no climb before the wait: {reasons:?}");
        assert_eq!(counts[195], 64, "{reasons:?}");
        let (counts, reasons) = simulate(60.0, per_request, |_, n| (if n > 16 { 3 } else { 1 }, 0));
        assert!(counts.iter().all(|&n| n >= 16), "{reasons:?}");
        let (counts, reasons) = simulate(60.0, per_request, |_, _| (3, 0));
        assert!(counts.iter().all(|&n| n == 16), "a server that always fails some: {reasons:?}");
        let mut c = Controller::new(&tuning(), 16, 64);
        c.update(0.0, 0, 0, 0, 64, false);
        let m = c.update(0.5, 1, 0, 0, 10, false).unwrap();
        assert_eq!((m.old, m.new, m.reason), (16, 10, "budget"));
        let mut bytes = 1;
        for step in 6..60 {
            bytes += 50_000_000;
            c.update(f64::from(step) / 10.0, bytes, 0, 0, 10, false);
        }
        assert_eq!(c.target, 10);
        let m = c.update(6.0, bytes + 50_000_000, 0, 0, 64, false).unwrap();
        assert_eq!((m.old, m.new, m.reason), (10, 20, "climb"), "more room opens the climb at once");
    }

    /// No byte came yet, from a server that is slow to answer or that leaves each running request without an answer.
    #[test]
    fn the_count_climbs_while_no_byte_and_no_failure_comes() {
        let (counts, reasons) = simulate(5.0, |_, _| 0.0, none);
        assert_eq!((counts[10], counts[15]), (32, 64), "{reasons:?}");
        let (counts, reasons) = simulate(20.0, |t, n| if t < 1.2 { 0.0 } else { per_request(t, n) }, none);
        assert!(counts[25..].iter().all(|&n| n >= 48), "{reasons:?}");
    }

    /// The server serves some requests of the start count and refuses the others for 3 s.
    #[test]
    fn a_failure_burst_at_the_start_puts_off_a_small_step_and_no_climb() {
        let (counts, reasons) = simulate(20.0, per_request, |t, _| (if t < 3.0 { 3 } else { 0 }, 0));
        assert!(counts[..100].iter().all(|&n| n == 16), "{reasons:?}");
        assert_eq!(reasons[0], "probe_up", "{reasons:?}");
    }

    /// The server refuses what is above 40: the count settles between the start and the limit, and tries less often.
    #[test]
    fn a_step_that_leads_to_failures_is_undone_and_tried_again_later_and_smaller() {
        let (counts, reasons) = simulate(120.0, per_request, |_, n| (if n > 40 { 9 } else { 0 }, 0));
        assert_eq!(reasons[..4], ["climb", "climb", "errors", "probe_up"], "{reasons:?}");
        assert!(counts[30..].iter().all(|&n| n >= 32), "{reasons:?}");
        assert!(counts.iter().filter(|&&n| n > 40).count() * 10 < counts.len(), "{reasons:?}");
    }

    #[test]
    fn a_kept_file_moves_the_count_up_neither_in_its_tick_nor_with_the_connection_setup_after_it() {
        // the count after each tick of 0.5 s at the given bytes, with a kept file in the ticks of kept
        let counts = |ticks: &[u64], kept: &dyn Fn(usize) -> bool, limited: usize| {
            let mut c = Controller::new(&tuning(), 16, 64);
            let mut bytes = 0;
            c.update(0.0, 0, 0, 0, 64, false);
            let tick = |(i, n): (usize, &u64)| {
                bytes += n;
                c.kept |= kept(i);
                c.update((i + 1) as f64 * 0.5, bytes, 0, u32::from(i == limited), 64, false);
                c.target
            };
            ticks.iter().enumerate().map(tick).collect::<Vec<_>>()
        };
        let network = [&[100_000][..], &[1_000_000; 9]].concat();
        let fresh = counts(&network, &|_| false, 99);
        assert_eq!(fresh, [16, 32, 32, 16, 16, 16, 16, 16, 16, 16]);
        let resumed = [&[0; 8][..], &network].concat();
        assert_eq!(counts(&resumed, &|i| i < 8, 99), [&[16; 8][..], &fresh].concat(), "files at the start");
        assert_eq!(counts(&resumed, &|i| i < 8, 7)[7], 8, "a 429 among them");
        assert_eq!(counts(&network, &|i| i == 2, 99), [16, 32, 32, 32, 16, 16, 16, 16, 16, 16], "one on trial");
        assert_eq!(counts(&network, &|i| i % 2 == 1, 99)[9], 16, "every second tick");
    }

    /// The server resets every connection and answers nothing until the end of the outage, then sends a few bytes.
    #[test]
    fn the_count_climbs_again_soon_after_an_outage_and_not_in_it() {
        for end in [13.3, 30.3] {
            let speed = |t: f64, n| match t {
                t if t < 10.0 || t > end + 0.15 => per_request(t, n),
                t if t > end => 1e4,
                _ => 0.0,
            };
            let (counts, reasons) = simulate(60.0, speed, |t, _| (if (10.0..10.1).contains(&t) { 64 } else { 0 }, 0));
            assert_eq!(counts[99], 64, "{reasons:?}");
            assert!(counts[105..(end * 10.0) as usize].iter().all(|&n| n == 32), "{reasons:?}");
            assert!(counts[(end * 10.0) as usize + 90..].iter().all(|&n| n >= 48), "{counts:?} {reasons:?}");
        }
    }

    /// The link stands still for half a second at each of the dips, and then runs at burst times its speed for a second.
    #[test]
    fn a_dip_in_the_tick_of_a_step_up_costs_one_more_trial_and_not_the_wait() {
        let received = |dips: &[f64], burst: f64| {
            let sum = std::cell::Cell::new(0.0);
            let speed = |t: f64, n| {
                let after = |from, to| dips.iter().any(|dip| (dip + from..dip + to).contains(&t));
                let v = match () {
                    _ if after(0.0, 0.5) => 0.0,
                    _ if after(0.5, 1.5) => burst * per_request(t, n),
                    _ => per_request(t, n),
                };
                sum.set(sum.get() + v / 10.0);
                v
            };
            let (_, reasons) = simulate(10.0, speed, none);
            (sum.get(), reasons)
        };
        let (steady, _) = received(&[], 1.0);
        let cases: [(&[f64], f64); 5] =
            [(&[1.1], 1.0), (&[1.6], 1.0), (&[1.1], 2.2), (&[1.6], 2.2), (&[1.1, 3.1], 1.0)];
        for (dips, burst) in cases {
            let (got, reasons) = received(dips, burst);
            assert!(got > 0.7 * steady, "{dips:?} {burst}: {got} of {steady} {reasons:?}");
        }
    }

    /// More workers slow these links, so a retry judged against the speed of a dip would keep the higher count: a dip
    /// that still runs at the retry, and one to 60% that ends in the retry.
    #[test]
    fn a_retry_is_not_judged_against_the_speed_of_a_dip() {
        let collapse = |n| if n <= 16 { 208e6 } else { 50e6 };
        let sqrt = |n: usize| 100e6 * (16.0 / n.max(16) as f64).sqrt();
        let check = |starts: std::ops::Range<u32>, length: f64, share: f64, link: &dyn Fn(usize) -> f64| {
            for start in starts {
                let dip = f64::from(start) / 10.0;
                let speed = |t: f64, n| link(n) * if (dip..dip + length).contains(&t) { share } else { 1.0 };
                let (counts, reasons) = simulate(20.0, speed, none);
                assert!(counts.iter().filter(|&&n| n > 16).count() <= 40, "{dip} {share}: {reasons:?}");
            }
        };
        check(18..25, 0.5, 0.0, &collapse);
        check(11..17, 2.0, 0.6, &sqrt);
    }

    /// The budget shrinks between the collapse and the retry, and grows again later.
    #[test]
    fn a_retry_ends_with_the_count_it_belongs_to() {
        let mut c = Controller::new(&tuning(), 8, 64);
        let (mut bytes, mut moves) = (0.0, Vec::new());
        for step in 0..120 {
            let t = f64::from(step) / 10.0;
            bytes += if (2.1..2.6).contains(&t) { 0.0 } else { per_request(t, c.target) / 10.0 };
            let room = if (3.2..8.2).contains(&t) { 12 } else { 64 };
            moves.extend(c.update(t, bytes as u64, 0, 0, room, false).map(|m| (m.new, m.reason)));
        }
        let at = moves.iter().position(|m| m.1 == "collapse").unwrap();
        assert_eq!(moves[at + 1..at + 3], [(12, "budget"), (24, "climb")], "{moves:?}");
    }

    /// The batch freezes with the first climb on trial, as a short one does, and runs on when the freeze ends.
    #[test]
    fn a_step_on_trial_gets_its_verdict_in_a_freeze_and_starts_no_other() {
        let run = |speed: &dyn Fn(usize) -> f64| {
            let c = Controller::new(&tuning(), 16, 64);
            simulate_on(c, 6.0, |_, n| speed(n), none, |t, _| (1.1..4.0).contains(&t))
        };
        let (counts, reasons) = run(&|_| 100e6);
        assert_eq!((counts[10], counts[20], counts[59]), (32, 16, 16), "a full link: {reasons:?}");
        let (counts, reasons) = run(&|n| if n > 16 { 40e6 } else { 100e6 });
        assert_eq!((counts[10], counts[15], counts[39]), (32, 16, 16), "a link that collapses: {reasons:?}");
        let (counts, reasons) = run(&|n| per_request(0.0, n));
        assert!(counts[10..40].iter().all(|&n| n == 32), "a step that pays: {reasons:?}");
        assert_eq!((counts[59], reasons), (64, vec!["climb"; 2]), "the climb goes on after the freeze");
    }

    /// The batch freezes with the first step down on trial, which costs speed.
    #[test]
    fn a_step_down_starts_only_with_work_enough_and_goes_back_also_in_a_freeze() {
        let run = |ending: bool| {
            let mut c = Controller::new(&tuning(), 16, 64);
            c.ending = ending;
            let (counts, reasons) = simulate_on(c, 14.0, per_request, none, |_, n| n == 48);
            (counts[139], reasons)
        };
        assert_eq!(run(false), (64, vec!["climb", "climb", "probe_down", "slower"]));
        assert_eq!(run(true), (64, vec!["climb", "climb"]));
    }

    #[test]
    fn a_batch_that_is_frozen_or_ends_soon_at_its_speed_keeps_its_count() {
        for (frozen, enough) in [(true, f64::INFINITY), (false, 80e6)] {
            let mut c = Controller::new(&tuning(), 16, 64);
            c.enough = enough;
            for step in 0..100 {
                assert_eq!(c.update(f64::from(step) / 10.0, step as u64 * 8_000_000, 0, 0, 64, frozen), None);
            }
            c.enough = 81e6;
            let m = c.update(10.0, 800_000_000, 0, 0, 64, false).unwrap();
            assert_eq!((m.new, m.reason), (32, "climb"));
        }
    }
}
