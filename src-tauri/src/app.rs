//! The app's state, and the ways a command runs work on the open case.

use artifacthub_core::anyhow::{self, bail, Context as _};
use artifacthub_core::case::Case;
use artifacthub_core::files::Viewer;
use artifacthub_core::{computers, gate, jobs::Board, opened::Shared, stop, ti};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tauri::State;

#[derive(Default, Clone)]
pub struct App {
    /// The open case as jobs use it; a job holds it for as long as it runs.
    pub case: Arc<Mutex<Option<Shared>>>,
    /// A second connection to the same case for everything else, so screens work during a job.
    pub reader: Arc<Mutex<Option<Shared>>>,
    pub viewer: Arc<Mutex<Viewer>>,
    /// Set while a job runs or a case is being opened: one at a time.
    pub busy: Arc<AtomicBool>,
    /// The running job's "Cancel".
    pub cancel: stop::Flag,
    /// Disk, memory and network runs, which go on side by side, each with a "Cancel" of its own.
    pub board: Board,
    /// The case's own computer, domain and user names, which reputation checks never send.
    pub own: Arc<Mutex<Option<OwnNames>>>,
    /// "Stop" of the reputation checks that are waiting their turn.
    pub ti_stop: Arc<Mutex<stop::Flag>>,
}

pub type Answer<T> = Result<T, String>;

/// The names that are a case's own, with the folder of that case.
pub type OwnNames = (PathBuf, Arc<ti::Own>);

/// A panic elsewhere must not make every later command fail.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks the app as busy for as long as it lives.
pub struct Running(Arc<AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl App {
    pub fn start(&self) -> Answer<Running> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err("a job is still running: wait for it to end, or cancel it".into());
        }
        self.cancel.store(false, Ordering::SeqCst);
        Ok(Running(self.busy.clone()))
    }
}

/// Work on evidence files must not take the app down: a panic becomes an error message.
fn guarded<T>(work: impl FnOnce() -> anyhow::Result<T>) -> Answer<T> {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(result) => result.map_err(|e| format!("{e:#}")),
        Err(panic) => {
            let why = panic.downcast_ref::<String>().map(String::as_str).or_else(|| panic.downcast_ref::<&str>().copied());
            Err(format!("this stopped on unexpected data: {}", why.unwrap_or("no reason given")))
        }
    }
}

/// Run work on a background thread.
pub async fn background<T: Send + 'static>(work: impl FnOnce() -> anyhow::Result<T> + Send + 'static) -> Answer<T> {
    tauri::async_runtime::spawn_blocking(move || guarded(work)).await.map_err(|e| e.to_string())?
}

/// Quick work on the open case, over the reading connection.
pub async fn with_case<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let reader = app.reader.clone();
    background(move || {
        let guard = lock(&reader);
        work(guard.as_ref().context("open a case first")?)
    })
    .await
}

/// Work that can take long, on a connection of its own, so other reads do not wait for it.
pub async fn with_own_case<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case, &Mutex<Viewer>) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let (reader, viewer) = (app.reader.clone(), app.viewer.clone());
    background(move || {
        let case = lock(&reader).as_ref().context("open a case first")?.another()?;
        work(&case, &viewer)
    })
    .await
}

/// Work that reads or changes other computers of the case too: one at a time, on a connection of
/// its own.
pub async fn across<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let reader = app.reader.clone();
    background(move || {
        let _one = computers::hold();
        let case = lock(&reader).as_ref().context("open a case first")?.another()?;
        work(&case)
    })
    .await
}

/// Long work on the open case. Only one runs at a time, and "Cancel" stops it.
pub async fn job<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case, &Mutex<Viewer>) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let running = app.start()?;
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _running = running;
        let guard = lock(&app.case);
        let case = guard.as_ref().ok_or("open a case first")?;
        // No run of this computer goes on beside it, and none starts until it ends.
        let _alone = app.board.exclusive(&case.folder).map_err(|e| e.to_string())?;
        stop::follow(app.cancel.clone());
        let result = guarded(|| work(case, &app.viewer));
        // The thread is used again for other work.
        stop::follow(Default::default());
        // An error or a panic can leave a transaction open.
        if result.is_err() {
            let _ = case.db.execute_batch("ROLLBACK");
        }
        result
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Tags and the report go by the timeline, which must not be changing under them.
pub fn steady_timeline(case: &Case) -> anyhow::Result<gate::Held> {
    let held = gate::try_hold(&case.folder).context("new results are being loaded into this case: try again in a moment")?;
    if gate::incomplete(&case.folder) {
        bail!("the last load of this case did not finish (a failed run, or the app was closed during it): run it again, or rebuild the timeline on the Case screen");
    }
    Ok(held)
}
