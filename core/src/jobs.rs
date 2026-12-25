//! Runs that go on side by side: a disk, a memory image and a capture, of one computer or of
//! several. Each has a connection to its case, a progress line and a "Cancel" of its own. Their
//! tools run at the same time; their results are loaded one at a time per case (gate.rs).
//!
//! A case takes one disk run, one memory run and one network run at once. Disk and memory runs are
//! heavy, so only `heavy_limit` of them run at a time over all cases; one capture is read at a
//! time beside them.
use crate::case::Case;
use crate::engine::{self, Progress};
use crate::{added, computers, memory, opened, pcap, stop, zeek};
use anyhow::{bail, Result};
use serde::Serialize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum Task {
    /// `tools` None: the ones a scan would have ticked.
    Disk { evidence: PathBuf, tools: Option<Vec<String>> },
    /// No plugins: the quick set.
    Memory { image: PathBuf, pagefile: Option<PathBuf>, plugins: Vec<String>, offline: bool },
    Capture { path: PathBuf },
    Zeek { path: PathBuf },
    /// Files from outside the evidence.
    Added { paths: Vec<PathBuf> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Disk,
    Memory,
    /// A capture or Zeek logs: a case has one set of network tables.
    Network,
    Added,
}

impl Task {
    pub fn kind(&self) -> Kind {
        match self {
            Task::Disk { .. } => Kind::Disk,
            Task::Memory { .. } => Kind::Memory,
            Task::Capture { .. } | Task::Zeek { .. } => Kind::Network,
            Task::Added { .. } => Kind::Added,
        }
    }

    /// What is being read, for the list of runs.
    fn source(&self) -> String {
        let path = match self {
            Task::Disk { evidence, .. } => Some(evidence),
            Task::Memory { image, .. } => Some(image),
            Task::Capture { path } | Task::Zeek { path } => Some(path),
            Task::Added { paths } => paths.first(),
        };
        let name = path.and_then(|p| p.file_name()).unwrap_or_default().to_string_lossy().into_owned();
        match self {
            Task::Added { paths } if paths.len() > 1 => format!("{name} and {} more", paths.len() - 1),
            _ => name,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Waiting,
    Running,
    Done,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub id: u64,
    pub folder: String,
    /// The name of the computer, as it was when the run was started.
    pub computer: String,
    pub kind: Kind,
    pub source: String,
    pub state: State,
    pub line: String,
    /// Goes up each time the case has new results to show: when everything but the file checks
    /// is in, and when the run ends.
    pub loaded: u32,
    /// What failed or was skipped.
    pub problems: Vec<String>,
    pub seconds: f32,
}

impl Status {
    pub fn active(&self) -> bool {
        matches!(self.state, State::Waiting | State::Running)
    }
}

struct Entry {
    status: Status,
    key: String,
    flag: stop::Flag,
    started: Option<Instant>,
}

#[derive(Default)]
struct List {
    jobs: Vec<Entry>,
    last: u64,
    /// Cases held by work that must have them to itself.
    exclusive: Vec<String>,
}

impl List {
    /// Whether this run may start now: there is room, and none that asked before is waiting for it.
    fn may_start(&self, id: u64, limit: usize, one_at_a_time: bool) -> bool {
        let lane = |kind: Kind| match kind {
            _ if one_at_a_time => 0,
            Kind::Disk | Kind::Memory => 0,
            Kind::Network => 1,
            Kind::Added => 2,
        };
        let Some(wanted) = self.jobs.iter().find(|j| j.status.id == id) else { return true };
        let wanted = lane(wanted.status.kind);
        let same = |j: &&Entry| lane(j.status.kind) == wanted;
        let running = self.jobs.iter().filter(same).filter(|j| j.status.state == State::Running).count();
        let room = match wanted {
            _ if one_at_a_time => 1,
            0 => limit,
            1 => 1,
            _ => usize::MAX,
        };
        let first = self.jobs.iter().filter(same).find(|j| j.status.state == State::Waiting && !j.flag.load(Ordering::Relaxed));
        running < room && first.is_some_and(|j| j.status.id == id)
    }
}

type Listener = Box<dyn Fn(Vec<Status>) + Send + Sync>;

struct Inner {
    list: Mutex<List>,
    changed: Condvar,
    /// Also keeps one telling from overtaking another.
    listener: Mutex<Option<Listener>>,
    limit: usize,
    one_at_a_time: AtomicBool,
}

#[derive(Clone)]
pub struct Board(Arc<Inner>);

impl Default for Board {
    fn default() -> Board {
        Board(Arc::new(Inner {
            list: Mutex::default(),
            changed: Condvar::new(),
            listener: Mutex::new(None),
            limit: heavy_limit(),
            one_at_a_time: AtomicBool::new(false),
        }))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn memory_gb() -> usize {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        // Safety: the structure is plain numbers, and its size is set as the call asks.
        unsafe {
            let mut status: MEMORYSTATUSEX = std::mem::zeroed();
            status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            if GlobalMemoryStatusEx(&mut status) != 0 {
                return (status.ullTotalPhys >> 30) as usize;
            }
        }
    }
    8
}

/// How many disk and memory runs go on at once: one for every four processors and every 4 GB of
/// memory, at least one and at most four. Each runs several programs of its own.
pub fn heavy_limit() -> usize {
    let processors = std::thread::available_parallelism().map_or(4, |n| n.get());
    (processors / 4).min(memory_gb() / 4).clamp(1, 4)
}

/// Held by work that must have a case to itself; no run starts on it meanwhile.
pub struct Exclusive {
    board: Board,
    key: String,
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        let mut list = lock(&self.board.0.list);
        if let Some(at) = list.exclusive.iter().position(|k| *k == self.key) {
            list.exclusive.remove(at);
        }
    }
}

impl Board {
    pub fn limit(&self) -> usize {
        self.0.limit
    }

    /// For comparing: every run waits for the one before it.
    pub fn one_at_a_time(&self) {
        self.0.one_at_a_time.store(true, Ordering::SeqCst);
    }

    /// Hear of every change. The listener must not start or cancel a run.
    pub fn listen(&self, listener: impl Fn(Vec<Status>) + Send + Sync + 'static) {
        *lock(&self.0.listener) = Some(Box::new(listener));
    }

    pub fn list(&self) -> Vec<Status> {
        let list = lock(&self.0.list);
        list.jobs
            .iter()
            .map(|j| {
                let mut status = j.status.clone();
                if let (true, Some(started)) = (status.active(), j.started) {
                    status.seconds = started.elapsed().as_secs_f32();
                }
                status
            })
            .collect()
    }

    fn tell(&self) {
        let listener = lock(&self.0.listener);
        if let Some(listener) = listener.as_ref() {
            listener(self.list());
        }
    }

    fn change(&self, id: u64, change: impl FnOnce(&mut Entry)) {
        if let Some(job) = lock(&self.0.list).jobs.iter_mut().find(|j| j.status.id == id) {
            change(job);
        }
        self.0.changed.notify_all();
        self.tell();
    }

    /// Whether a run is waiting or going on for this case; of one kind, when one is named.
    pub fn busy(&self, folder: &Path, kind: Option<Kind>) -> bool {
        let key = opened::key(folder);
        lock(&self.0.list).jobs.iter().any(|j| j.key == key && j.status.active() && kind.is_none_or(|k| k == j.status.kind))
    }

    pub fn exclusive(&self, folder: &Path) -> Result<Exclusive> {
        let key = opened::key(folder);
        let mut list = lock(&self.0.list);
        if list.jobs.iter().any(|j| j.key == key && j.status.active()) {
            bail!("a run is going on for this computer: wait for it to end, or cancel it");
        }
        list.exclusive.push(key.clone());
        Ok(Exclusive { board: self.clone(), key })
    }

    /// Start a run on the case in `folder`; it waits when too many are going on.
    pub fn start(&self, folder: &Path, computer: &str, task: Task) -> Result<u64> {
        let key = opened::key(folder);
        let kind = task.kind();
        let flag = stop::Flag::default();
        let id = {
            let mut list = lock(&self.0.list);
            if list.exclusive.contains(&key) {
                bail!("another job is running on this computer: wait for it to end, or cancel it");
            }
            if list.jobs.iter().any(|j| j.key == key && j.status.kind == kind && j.status.active()) {
                let what = match kind {
                    Kind::Disk => "a disk run",
                    Kind::Memory => "a memory run",
                    Kind::Network => "a network run",
                    Kind::Added => "an adding of files",
                };
                bail!("{what} of this computer is going on already: wait for it to end, or cancel it");
            }
            // An ended run of the same kind has nothing more to say.
            list.jobs.retain(|j| !(j.key == key && j.status.kind == kind));
            list.last += 1;
            let id = list.last;
            list.jobs.push(Entry {
                status: Status {
                    id,
                    folder: folder.to_string_lossy().into_owned(),
                    computer: computer.to_string(),
                    kind,
                    source: task.source(),
                    state: State::Waiting,
                    line: "Waiting for its turn".into(),
                    loaded: 0,
                    problems: Vec::new(),
                    seconds: 0.0,
                },
                key,
                flag: flag.clone(),
                started: None,
            });
            id
        };
        self.tell();
        let (board, folder) = (self.clone(), folder.to_path_buf());
        std::thread::spawn(move || board.work(id, folder, task, flag));
        Ok(id)
    }

    fn work(&self, id: u64, folder: PathBuf, task: Task, flag: stop::Flag) {
        let mut list = lock(&self.0.list);
        while !flag.load(Ordering::Relaxed) && !list.may_start(id, self.0.limit, self.0.one_at_a_time.load(Ordering::SeqCst)) {
            list = self.0.changed.wait_timeout(list, Duration::from_millis(200)).unwrap_or_else(PoisonError::into_inner).0;
        }
        if let Some(job) = list.jobs.iter_mut().find(|j| j.status.id == id) {
            if !flag.load(Ordering::Relaxed) {
                job.status.state = State::Running;
                job.status.line = "Starting".into();
                job.started = Some(Instant::now());
            }
        }
        drop(list);
        self.0.changed.notify_all();
        self.tell();

        stop::follow(flag.clone());
        let report = |said: &str| {
            self.change(id, |job| {
                job.status.line = said.to_string();
                // A partition that was left out must not pass by in the one line.
                if said.starts_with("Disk image: ") {
                    job.status.problems.push(said.to_string());
                }
                if said == engine::READY {
                    job.status.loaded += 1;
                }
            });
        };
        let result = catch_unwind(AssertUnwindSafe(|| -> Result<Vec<String>> {
            stop::check()?;
            let case = {
                // Not while its database is attached to another's to be read.
                let _one = computers::hold();
                opened::open(&folder)?
            };
            perform(&task, &case, &report)
        }))
        .unwrap_or_else(|panic| {
            let why = panic.downcast_ref::<String>().map(String::as_str).or_else(|| panic.downcast_ref::<&str>().copied());
            Err(anyhow::anyhow!("this stopped on unexpected data: {}", why.unwrap_or("no reason given")))
        });
        self.change(id, |job| {
            job.status.seconds = job.started.map_or(0.0, |s| s.elapsed().as_secs_f32());
            job.status.loaded += 1;
            match result {
                Ok(problems) => {
                    job.status.state = State::Done;
                    job.status.problems.extend(problems);
                }
                Err(_) if flag.load(Ordering::Relaxed) => job.status.state = State::Cancelled,
                Err(error) => {
                    job.status.state = State::Failed;
                    job.status.problems.push(format!("{error:#}"));
                }
            }
        });
    }

    pub fn cancel(&self, id: u64) {
        if let Some(job) = lock(&self.0.list).jobs.iter().find(|j| j.status.id == id) {
            job.flag.store(true, Ordering::SeqCst);
        }
        self.0.changed.notify_all();
    }

    pub fn cancel_all(&self) {
        lock(&self.0.list).jobs.iter().for_each(|j| j.flag.store(true, Ordering::SeqCst));
        self.0.changed.notify_all();
    }

    /// Take an ended run off the list.
    pub fn dismiss(&self, id: u64) {
        lock(&self.0.list).jobs.retain(|j| j.status.id != id || j.status.active());
        self.tell();
    }

    /// Until nothing is waiting or running.
    pub fn wait_all(&self) {
        let mut list = lock(&self.0.list);
        while list.jobs.iter().any(|j| j.status.active()) {
            list = self.0.changed.wait_timeout(list, Duration::from_millis(200)).unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

fn perform(task: &Task, case: &Case, progress: Progress) -> Result<Vec<String>> {
    let done = match task {
        Task::Disk { evidence, tools } => engine::run(case, evidence, tools.as_deref(), progress),
        Task::Memory { image, pagefile, plugins, offline } => {
            let plugins = match plugins.is_empty() {
                true => memory::plugins()?.into_iter().filter(|p| p.quick).map(|p| p.id).collect(),
                false => plugins.clone(),
            };
            let options = memory::Options { image, pagefile: pagefile.as_deref(), offline: *offline };
            memory::run(case, &options, &plugins, progress)
        }
        Task::Capture { path } => pcap::run(case, path, progress),
        Task::Zeek { path } => zeek::run(case, path, progress),
        Task::Added { paths } => added::add(case, paths, progress).map(|done| done.problems),
    };
    if done.is_err() {
        // An error or a panic can leave a transaction open.
        let _ = case.db.execute_batch("ROLLBACK");
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, kind: Kind, state: State) -> Entry {
        let status = Status {
            id,
            folder: String::new(),
            computer: String::new(),
            kind,
            source: String::new(),
            state,
            line: String::new(),
            loaded: 0,
            problems: Vec::new(),
            seconds: 0.0,
        };
        Entry { status, key: String::new(), flag: Default::default(), started: None }
    }

    #[test]
    fn heavy_runs_are_limited_and_take_turns() {
        let jobs = vec![
            entry(1, Kind::Disk, State::Running),
            entry(2, Kind::Disk, State::Waiting),
            entry(3, Kind::Memory, State::Waiting),
            entry(4, Kind::Network, State::Waiting),
            entry(5, Kind::Added, State::Waiting),
        ];
        let list = List { jobs, ..List::default() };
        assert!(list.may_start(2, 2, false));
        assert!(!list.may_start(3, 2, false), "after the one that asked before");
        assert!(!list.may_start(2, 1, false), "no room");
        assert!(list.may_start(4, 1, false) && list.may_start(5, 1, false), "lanes of their own");
        assert!(!list.may_start(4, 4, true), "one at a time");
        list.jobs[1].flag.store(true, Ordering::Relaxed);
        assert!(list.may_start(3, 2, false), "a cancelled one is not waited for");
        assert!((1..=4).contains(&heavy_limit()));
    }

    /// Disk runs (built-in passes only, so no program is started) of two computers and of one
    /// computer beside an adding of files, all at once: each loads, and the timeline holds all.
    #[test]
    fn runs_side_by_side_end_with_everything_in_the_case() {
        let dir = std::env::temp_dir().join(format!("ah-jobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let user = dir.join("evidence").join("Users").join("ann");
        std::fs::create_dir_all(&user).unwrap();
        for n in 0..200 {
            std::fs::write(user.join(format!("note{n}.txt")), "made up words").unwrap();
        }
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        std::fs::write(dir.join("outside").join("seen.txt"), "another word").unwrap();
        let (first, second) = (dir.join("case"), dir.join("case").join("computers").join("two"));
        let board = Board::default();
        let heard = Arc::new(Mutex::new(Vec::new()));
        let hear = heard.clone();
        board.listen(move |jobs| *lock(&hear) = jobs);

        // A screen looks at the first case all along, and has a row of its own tagged.
        let screen = opened::open(&first).unwrap();
        screen.db.execute_batch("CREATE TABLE demo_t(x VARCHAR)").unwrap();
        let disk = || Task::Disk { evidence: dir.join("evidence"), tools: Some(vec!["content".into()]) };
        let one = board.start(&first, "one", disk()).unwrap();
        board.start(&second, "two", disk()).unwrap();
        board.start(&first, "one", Task::Added { paths: vec![dir.join("outside").join("seen.txt")] }).unwrap();
        board.start(&first, "one", Task::Capture { path: dir.join("no such capture") }).unwrap();
        assert!(board.busy(&first, Some(Kind::Disk)) || !lock(&heard)[0].active());
        while board.list().iter().any(Status::active) {
            let _ = crate::query::tables(&screen);
            std::thread::sleep(Duration::from_millis(5));
        }
        board.wait_all();

        let states: Vec<(Kind, State)> = board.list().iter().map(|j| (j.kind, j.state)).collect();
        assert_eq!(
            states,
            [(Kind::Disk, State::Done), (Kind::Disk, State::Done), (Kind::Added, State::Done), (Kind::Network, State::Failed)],
            "{:?}",
            board.list()
        );
        let count = |case: &Case, sql: &str| case.db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count(&screen, "SELECT count(*) FROM content"), 200);
        assert_eq!(count(&screen, "SELECT count(*) FROM added_files"), 1);
        assert_eq!(count(&screen, "SELECT count(*) FROM files"), 201);
        let other = opened::open(&second).unwrap();
        assert_eq!(count(&other, "SELECT count(*) FROM content"), 200);
        assert!(!board.busy(&first, None));

        // Alone on a case while other work has it.
        let held = board.exclusive(&first).unwrap();
        assert!(board.start(&first, "one", disk()).is_err());
        drop(held);
        board.dismiss(one);
        assert_eq!(board.list().len(), 3);

        // A cancelled run that was still waiting changes nothing.
        board.one_at_a_time();
        let loading = crate::gate::wait(&first);
        board.start(&first, "one", disk()).unwrap();
        let waiting = board.start(&second, "two", disk()).unwrap();
        assert!(board.exclusive(&second).is_err());
        board.cancel(waiting);
        board.cancel_all();
        board.wait_all();
        drop(loading);
        assert!(board.list().iter().filter(|j| j.id > waiting - 2).all(|j| j.state == State::Cancelled), "{:?}", board.list());
        assert_eq!(count(&screen, "SELECT count(*) FROM content"), 200);
        drop((screen, other));
        let _ = std::fs::remove_dir_all(dir);
    }
}
