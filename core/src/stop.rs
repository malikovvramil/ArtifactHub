//! The examiner's "Cancel". A job has a flag of its own, which its worker threads carry, so
//! nothing else is stopped with it.
use anyhow::{bail, Result};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub type Flag = Arc<AtomicBool>;

thread_local!(static FLAG: RefCell<Flag> = RefCell::default());

/// The flag this thread's work answers to.
pub fn flag() -> Flag {
    FLAG.with(|f| f.borrow().clone())
}

/// From here on this thread answers to `flag`.
pub fn follow(flag: Flag) {
    FLAG.with(|f| *f.borrow_mut() = flag);
}

pub fn asked() -> bool {
    FLAG.with(|f| f.borrow().load(Ordering::Relaxed))
}

pub fn check() -> Result<()> {
    if asked() {
        bail!("cancelled");
    }
    Ok(())
}
