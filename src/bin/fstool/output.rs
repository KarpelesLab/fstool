//! Text reports should never unwind a command when a downstream reader
//! closes. Remember the first write error for the CLI thread to return
//! after closing its image handles and finishing any outstanding work.

use std::cell::Cell;
use std::io::{self, Write};

thread_local! {
    static ERROR: Cell<Option<io::Error>> = const { Cell::new(None) };
}

pub(super) fn line(args: std::fmt::Arguments<'_>) {
    ERROR.with(|slot| {
        let error = slot
            .take()
            .or_else(|| writeln!(io::stdout().lock(), "{args}").err());
        slot.set(error);
    });
}

pub(super) fn finish() -> io::Result<()> {
    if let Some(error) = ERROR.take() {
        return Err(error);
    }
    io::stdout().flush()
}
