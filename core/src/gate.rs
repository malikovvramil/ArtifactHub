//! Jobs on one case run their tools side by side, but put results into its database one at a time:
//! loading replaces tables and builds the timeline again, which two writers must not do at once.
//! Whichever loads last builds the timeline from everything that is there by then.
use crate::stop;
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

#[derive(Default)]
struct Gate {
    held: Mutex<bool>,
    freed: Condvar,
    /// The timeline was emptied and not yet built again.
    incomplete: AtomicBool,
}

static GATES: Mutex<BTreeMap<String, Arc<Gate>>> = Mutex::new(BTreeMap::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn of(folder: &Path) -> Arc<Gate> {
    lock(&GATES).entry(crate::opened::key(folder)).or_default().clone()
}

/// The right to write results into one case, until dropped.
pub struct Held(Arc<Gate>);

impl Drop for Held {
    fn drop(&mut self) {
        *lock(&self.0.held) = false;
        self.0.freed.notify_all();
    }
}

fn take(folder: &Path, cancellable: bool, mut waiting: impl FnMut()) -> Result<Held> {
    let gate = of(folder);
    let mut held = lock(&gate.held);
    if *held {
        waiting();
    }
    while *held {
        if cancellable {
            stop::check()?;
        }
        held = gate.freed.wait_timeout(held, Duration::from_millis(100)).unwrap_or_else(PoisonError::into_inner).0;
    }
    if cancellable {
        stop::check()?;
    }
    *held = true;
    drop(held);
    Ok(Held(gate))
}

/// Wait for the case to be free to load into; "Cancel" ends the wait. Not to be asked for again
/// by the thread that already holds it.
pub fn load(folder: &Path, progress: &dyn Fn(&str)) -> Result<Held> {
    take(folder, true, || progress("Waiting for another run of this computer to finish loading"))
}

/// As `load`, for work that must be finished even after "Cancel".
pub fn wait(folder: &Path) -> Held {
    take(folder, false, || {}).expect("only cancelling fails")
}

/// For a short write from a screen: None while a job is loading.
pub fn try_hold(folder: &Path) -> Option<Held> {
    let gate = of(folder);
    let mut held = lock(&gate.held);
    if *held {
        return None;
    }
    *held = true;
    drop(held);
    Some(Held(gate))
}

pub fn set_incomplete(folder: &Path, incomplete: bool) {
    of(folder).incomplete.store(incomplete, Ordering::SeqCst);
}

pub fn incomplete(folder: &Path) -> bool {
    of(folder).incomplete.load(Ordering::SeqCst)
}
