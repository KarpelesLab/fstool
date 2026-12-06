//! Ctrl-C as a request to stop, shared by `dd` and the interactive shell.
//!
//! [`install`] subscribes to the interrupt signal (`SIGINT` on Unix,
//! `CTRL_C_EVENT` on Windows) through `oscall`, which takes the signal
//! without running any of our code in a handler. From then on Ctrl-C no
//! longer kills the process: long-running loops poll [`interrupted`] and
//! stop cleanly. Without the `unix-host` feature nothing is subscribed and
//! Ctrl-C keeps its default, terminating behaviour.
//!
//! One subscription serves the whole process (oscall allows a single one
//! per signal); [`clear`] resets the latch between shell commands.

use std::sync::atomic::{AtomicBool, Ordering};

/// Latched once an interrupt arrives, until [`clear`].
static LATCH: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "unix-host")]
static SIGNALS: std::sync::OnceLock<Option<oscall::process::Signals>> = std::sync::OnceLock::new();

/// Start taking Ctrl-C as a stop request. Idempotent. If the system refuses
/// the subscription, Ctrl-C simply keeps its default behaviour.
pub fn install() {
    #[cfg(feature = "unix-host")]
    SIGNALS.get_or_init(|| {
        use oscall::process::{Signal, Signals};
        Signals::new(&[Signal::INTERRUPT]).ok()
    });
}

/// True once a Ctrl-C has arrived since the last [`clear`].
pub fn interrupted() -> bool {
    #[cfg(feature = "unix-host")]
    if let Some(Some(signals)) = SIGNALS.get() {
        while signals.try_next().is_some() {
            LATCH.store(true, Ordering::SeqCst);
        }
    }
    LATCH.load(Ordering::SeqCst)
}

/// Forget any Ctrl-C received so far (the shell calls this before each
/// command).
pub fn clear() {
    // Drain what is pending so an old Ctrl-C can't re-latch.
    interrupted();
    LATCH.store(false, Ordering::SeqCst);
}
