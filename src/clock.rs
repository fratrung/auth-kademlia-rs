//! Local time for record lifetimes and the owner's calendar (ADR 0013).
//! Only the platform supplies UTC. No peer can set it.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A single UTC sample advanced by elapsed time. Share a clone between
/// storage and custody. Acquire a fresh sample after a restart.
#[derive(Clone)]
pub struct LocalClock(pub(crate) Clock);

impl LocalClock {
    /// Ask Linux for the time and its synchronization status together.
    /// Retry after synchronization on InvalidData. Platforms without this
    /// check must supply their own verified UTC sample.
    pub fn synchronized() -> io::Result<Self> {
        #[cfg(test)]
        if let Some(sample) = NEXT_SAMPLE.take() {
            return sample;
        }
        Self::from_verified_utc(platform::synchronized_ms()?)
    }

    /// The caller has verified this *current* Unix time in milliseconds,
    /// for example against a battery-backed RTC with a valid oscillator.
    /// A saved timestamp cannot account for time spent powered off.
    pub fn from_verified_utc(unix_ms: u64) -> io::Result<Self> {
        if unix_ms == 0 || unix_ms > i64::MAX as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UTC sample",
            ));
        }
        Ok(Self::anchored(unix_ms, platform::elapsed()?))
    }

    fn anchored(unix_ms: u64, elapsed: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self(Arc::new(move || unix_ms.saturating_add(millis(elapsed()))))
    }

    /// Milliseconds since the Unix epoch, including suspend on Linux.
    pub fn now_ms(&self) -> u64 {
        (self.0)()
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Nothing survives a restart in this store. Only ages matter.
pub(crate) fn relative() -> Clock {
    match platform::elapsed() {
        Ok(elapsed) => LocalClock::anchored(0, elapsed).0,
        Err(_) => {
            let start = Instant::now();
            Arc::new(move || millis(start.elapsed()))
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    fn boot_time() -> io::Result<Duration> {
        // SAFETY: the kernel fills the timespec on success.
        let mut ts = std::mem::MaybeUninit::uninit();
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, ts.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: clock_gettime succeeded.
        let ts = unsafe { ts.assume_init() };
        Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
    }

    pub(super) fn elapsed() -> io::Result<impl Fn() -> Duration> {
        let start = boot_time()?;
        Ok(move || {
            // A working system clock is required throughout this instance.
            // Never substitute wall time or zero after a failed read.
            boot_time()
                .expect("CLOCK_BOOTTIME unavailable")
                .saturating_sub(start)
        })
    }

    pub(super) fn synchronized_ms() -> io::Result<u64> {
        // SAFETY: timex contains integer fields. Zero modes makes this a
        // read-only query and the buffer is valid for the entire call.
        let mut sample: libc::timex = unsafe { std::mem::zeroed() };
        let state = unsafe { libc::adjtimex(&mut sample) };
        if state < 0 {
            return Err(io::Error::last_os_error());
        }
        checked_ms(state, &sample)
    }

    fn checked_ms(state: i32, sample: &libc::timex) -> io::Result<u64> {
        if state == libc::TIME_ERROR || sample.status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wait for clock synchronization or supply verified UTC",
            ));
        }
        let units_per_ms = if sample.status & libc::STA_NANO != 0 {
            1_000_000
        } else {
            1_000
        };
        let fraction = sample.time.tv_usec;
        if sample.time.tv_sec <= 0 || !(0..1000 * units_per_ms).contains(&fraction) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid kernel time",
            ));
        }
        (sample.time.tv_sec as u64)
            .checked_mul(1000)
            .and_then(|ms| ms.checked_add((fraction / units_per_ms) as u64))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "kernel time out of range"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn reject_an_unsynchronized_or_faulty_clock_even_with_a_plausible_date() {
            // SAFETY: as for the read-only query above.
            let mut sample: libc::timex = unsafe { std::mem::zeroed() };
            sample.time.tv_sec = 1_800_000_000;
            for (state, status) in [
                (libc::TIME_ERROR, 0),
                (0, libc::STA_UNSYNC),
                (0, libc::STA_CLOCKERR),
            ] {
                sample.status = status;
                assert_eq!(
                    checked_ms(state, &sample).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }

        #[test]
        fn the_kernel_can_report_microseconds_or_nanoseconds() {
            // SAFETY: as for the read-only query above.
            let mut sample: libc::timex = unsafe { std::mem::zeroed() };
            sample.time.tv_sec = 1_800_000_000;
            for (status, fraction) in [(0, 567_890), (libc::STA_NANO, 567_890_000)] {
                sample.status = status;
                sample.time.tv_usec = fraction;
                assert_eq!(checked_ms(0, &sample).unwrap(), 1_800_000_000_567);
            }
            sample.time.tv_sec = -1;
            assert!(checked_ms(0, &sample).is_err());
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    pub(super) fn elapsed() -> io::Result<impl Fn() -> Duration> {
        let start = Instant::now();
        Ok(move || start.elapsed())
    }

    pub(super) fn synchronized_ms() -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "supply verified UTC on this platform",
        ))
    }
}

#[cfg(test)]
thread_local! {
    // Override one sample on this test thread only.
    pub(crate) static NEXT_SAMPLE: std::cell::Cell<Option<io::Result<LocalClock>>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn simulated(utc_ms: u64) -> (LocalClock, Arc<std::sync::atomic::AtomicU64>) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let elapsed = Arc::new(AtomicU64::new(0));
    let ticks = elapsed.clone();
    (
        LocalClock::anchored(utc_ms, move || {
            Duration::from_millis(ticks.load(Ordering::Relaxed))
        }),
        elapsed,
    )
}

#[cfg(test)]
#[test]
fn an_explicit_clock_rejects_missing_time_and_shares_its_reference() {
    assert!(LocalClock::from_verified_utc(0).is_err());
    assert!(LocalClock::from_verified_utc(u64::MAX).is_err());
    let clock = LocalClock::from_verified_utc(1_800_000_000_000).unwrap();
    let another = clock.clone();
    let start = clock.now_ms();
    assert!(start >= 1_800_000_000_000);
    assert!(another.now_ms() >= start);
    assert!(Arc::ptr_eq(&clock.0, &another.0));
}
