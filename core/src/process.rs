//! Waiting for a tool. Each one is put in a Windows job of its own, so it and whatever it starts
//! end on a time limit, on "Cancel" and when this app closes.
use crate::stop;
use anyhow::Result;
use std::process::Child;
use std::time::{Duration, Instant};

#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

    #[repr(C)]
    #[derive(Default)]
    pub struct BasicLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct ExtendedLimits {
        basic: BasicLimits,
        io: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    const EXTENDED_LIMITS: i32 = 9;
    const KILL_ON_JOB_CLOSE: u32 = 0x2000;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const core::ffi::c_void, name: *const u16) -> HANDLE;
        fn SetInformationJobObject(job: HANDLE, class: i32, information: *const core::ffi::c_void, length: u32) -> i32;
        fn AssignProcessToJobObject(job: HANDLE, process: HANDLE) -> i32;
        fn TerminateJobObject(job: HANDLE, code: u32) -> i32;
    }

    /// Closing the handle ends every process in it; Windows closes it if this app ends first.
    pub struct Job(HANDLE);

    impl Job {
        pub fn of(child: &Child) -> Option<Job> {
            let limits = ExtendedLimits { basic: BasicLimits { flags: KILL_ON_JOB_CLOSE, ..Default::default() }, ..Default::default() };
            // SAFETY: the structure matches JOBOBJECT_EXTENDED_LIMIT_INFORMATION and outlives the
            // call; both handles are valid for as long as they are used.
            unsafe {
                let handle = CreateJobObjectW(null(), null());
                if handle.is_null() {
                    return None;
                }
                let job = Job(handle);
                let set = SetInformationJobObject(
                    handle,
                    EXTENDED_LIMITS,
                    (&raw const limits).cast(),
                    size_of::<ExtendedLimits>() as u32,
                );
                (set != 0 && AssignProcessToJobObject(handle, child.as_raw_handle().cast()) != 0).then_some(job)
            }
        }

        pub fn end(&self) {
            // SAFETY: the handle is open until drop.
            unsafe { TerminateJobObject(self.0, 1) };
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    #[cfg(all(test, target_pointer_width = "64"))]
    #[test]
    fn the_limits_have_the_size_windows_expects() {
        assert_eq!(size_of::<ExtendedLimits>(), 144);
    }
}

#[cfg(not(windows))]
mod job {
    pub struct Job;
    impl Job {
        pub fn of(_: &std::process::Child) -> Option<Job> {
            None
        }
        pub fn end(&self) {}
    }
}

/// Wait for a started tool. -2 when it ran past `limit`, an error when "Cancel" was asked;
/// either way it is ended first.
pub fn wait(mut child: Child, limit: Duration) -> Result<i32> {
    let job = job::Job::of(&child);
    let started = Instant::now();
    loop {
        if let Some(exit) = child.try_wait()? {
            return Ok(exit.code().unwrap_or(-1));
        }
        if stop::asked() || started.elapsed() > limit {
            if let Some(job) = &job {
                job.end();
            }
            // Already gone when the job ended it.
            let _ = child.kill();
            child.wait()?;
            stop::check()?;
            return Ok(-2);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    /// A harmless program that would run for half a minute.
    fn slow() -> Child {
        let windows = std::env::var_os("SystemRoot").expect("SystemRoot");
        let ping = std::path::Path::new(&windows).join("System32").join("ping.exe");
        crate::toolmgr::hidden(Command::new(ping).args(["-n", "30", "127.0.0.1"])).stdout(Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn a_tool_ends_on_the_limit_and_on_cancel() {
        let clock = Instant::now();
        assert_eq!(wait(slow(), Duration::from_millis(100)).unwrap(), -2);
        stop::follow(Arc::new(AtomicBool::new(true)));
        assert_eq!(wait(slow(), Duration::from_secs(60)).unwrap_err().to_string(), "cancelled");
        stop::follow(Default::default());
        assert!(clock.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn closing_the_job_ends_the_program() {
        let mut child = slow();
        let job = job::Job::of(&child).expect("a job");
        assert!(child.try_wait().unwrap().is_none());
        drop(job);
        let clock = Instant::now();
        child.wait().unwrap();
        assert!(clock.elapsed() < Duration::from_secs(10));
    }
}
