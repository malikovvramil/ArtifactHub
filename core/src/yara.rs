//! YARA rules over the files of the evidence, of the case and of its memory image, with the YARA-X
//! library kept in tools\. Files of the evidence are read into memory and scanned there: nothing is
//! extracted, and the bytes that matched are not kept.
//!
//! What was not scanned is never passed off as clean: rules that do not compile, files that are too
//! large or can not be read, and sources that are missing are all listed.
use crate::case::Case;
use crate::engine::workers;
use crate::evidence::{Item, Source};
use crate::ingest::columns;
use crate::{stop, toolmgr};
use anyhow::{anyhow, bail, Context as _, Result};
use duckdb::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const TABLE: &str = "yara_hits";
/// The summary of the last run, kept in `info`.
const SUMMARY: &str = "yara_summary";

/// yara_x_capi.dll of YARA-X 1.25.0. No other file is loaded.
const DLL_SHA256: &str = "0af2b63697279e8cc49cd79541d8fb2709affcb07304f6097021d5392bdbf6b3";

/// Larger files are listed as not scanned.
const MAX_FILE: u64 = 64 << 20;
const MAX_HITS: usize = 100_000;
const MAX_NOTES: usize = 300;
const MAX_RULE_FILES: usize = 20_000;
const MAX_RULE_BYTES: u64 = 64 << 20;
/// Seconds for one file, and for one piece of a memory image.
const FILE_TIMEOUT: u64 = 120;
const BLOCK_TIMEOUT: u64 = 900;
/// A memory image is read in pieces of this size; each repeats the end of the one before, so
/// that a string lying across two of them is still found.
const BLOCK: usize = 16 << 20;
const OVERLAP: usize = 64 << 10;
/// Deep structures in hostile files are walked by the library on the scanning thread.
const STACK: usize = 8 << 20;

/// Something to tell the examiner about one rule file or one file that was to be scanned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub file: String,
    pub reason: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Summary {
    /// The rules used; empty when they were the bundled ones.
    pub rules_from: String,
    /// SHA-256 over the rule files, to say later which rules these hits came from.
    pub rules_sha256: String,
    pub rules: usize,
    pub rule_errors: Vec<Note>,
    /// Files scanned, the memory image included.
    pub scanned: usize,
    pub bytes: u64,
    pub too_large: usize,
    pub unreadable: usize,
    pub timed_out: usize,
    /// The files counted above, as many as fit.
    pub skipped: Vec<Note>,
    /// A source that could not be read at all.
    pub problems: Vec<String>,
    /// Rules with at least one hit.
    pub matched: usize,
    pub hits: usize,
    /// Hits over the limit, not kept.
    pub dropped: usize,
    pub seconds: f32,
}

pub fn default_rules() -> PathBuf {
    toolmgr::home().join("tools").join("yara-forge")
}

// ---------------------------------------------------------------- the library

enum CompilerHandle {}
enum RulesHandle {}
enum ScannerHandle {}
enum RuleHandle {}

#[repr(C)]
struct Buffer {
    data: *mut u8,
    length: usize,
}

#[repr(C)]
union MetaValue {
    string: *const c_char,
    /// The largest member of the library's union: a length and a pointer.
    _bytes: [usize; 2],
}

#[repr(C)]
struct Metadata {
    identifier: *const c_char,
    kind: c_int,
    value: MetaValue,
}

const SUCCESS: c_int = 0;
const SCAN_TIMEOUT: c_int = 4;
const META_STRING: c_int = 3;
const RELAXED_RE_SYNTAX: u32 = 2;

type RuleCallback = unsafe extern "C" fn(*const RuleHandle, *mut c_void);
type MetaCallback = unsafe extern "C" fn(*const Metadata, *mut c_void);
type TagCallback = unsafe extern "C" fn(*const c_char, *mut c_void);

macro_rules! library {
    ($($name:ident: fn($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        struct Api { $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)* }

        impl Api {
            #[cfg(windows)]
            unsafe fn bind(module: windows_sys::Win32::Foundation::HMODULE) -> Result<Api> {
                use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
                Ok(Api { $($name: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "C" fn($($arg),*) $(-> $ret)?,
                >(GetProcAddress(module, concat!(stringify!($name), "\0").as_ptr())
                    .context(concat!("the YARA-X library has no ", stringify!($name)))?),)* })
            }
        }
    };
}

library! {
    yrx_last_error: fn() -> *const c_char;
    yrx_buffer_destroy: fn(*mut Buffer);
    yrx_compiler_create: fn(u32, *mut *mut CompilerHandle) -> c_int;
    yrx_compiler_destroy: fn(*mut CompilerHandle);
    yrx_compiler_new_namespace: fn(*mut CompilerHandle, *const c_char) -> c_int;
    yrx_compiler_add_include_dir: fn(*mut CompilerHandle, *const c_char) -> c_int;
    yrx_compiler_add_source_with_origin: fn(*mut CompilerHandle, *const c_char, *const c_char) -> c_int;
    yrx_compiler_errors_json: fn(*mut CompilerHandle, *mut *mut Buffer) -> c_int;
    yrx_compiler_build: fn(*mut CompilerHandle) -> *mut RulesHandle;
    yrx_rules_deserialize: fn(*const u8, usize, *mut *mut RulesHandle) -> c_int;
    yrx_rules_count: fn(*mut RulesHandle) -> c_int;
    yrx_rules_destroy: fn(*mut RulesHandle);
    yrx_scanner_create: fn(*const RulesHandle, *mut *mut ScannerHandle) -> c_int;
    yrx_scanner_destroy: fn(*mut ScannerHandle);
    yrx_scanner_set_timeout: fn(*mut ScannerHandle, u64) -> c_int;
    yrx_scanner_max_matches_per_pattern: fn(*mut ScannerHandle, usize) -> c_int;
    yrx_scanner_on_matching_rule: fn(*mut ScannerHandle, RuleCallback, *mut c_void) -> c_int;
    yrx_scanner_scan: fn(*mut ScannerHandle, *const u8, usize) -> c_int;
    yrx_scanner_scan_block: fn(*mut ScannerHandle, usize, *const u8, usize) -> c_int;
    yrx_scanner_finish: fn(*mut ScannerHandle) -> c_int;
    yrx_rule_identifier: fn(*const RuleHandle, *mut *const u8, *mut usize) -> c_int;
    yrx_rule_iter_metadata: fn(*const RuleHandle, MetaCallback, *mut c_void) -> c_int;
    yrx_rule_iter_tags: fn(*const RuleHandle, TagCallback, *mut c_void) -> c_int;
}

/// The library, once its hash is the expected one. It stays loaded for as long as the program runs.
fn api() -> Result<&'static Api> {
    static API: OnceLock<Api> = OnceLock::new();
    if let Some(api) = API.get() {
        return Ok(api);
    }
    let path = toolmgr::home().join("tools").join("yara-x-capi").join("yara_x_capi.dll");
    let loaded = load(&std::path::absolute(path)?)?;
    Ok(API.get_or_init(|| loaded))
}

#[cfg(windows)]
fn load(path: &Path) -> Result<Api> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::System::LibraryLoader::{LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    // Shared for reading only: the file can not be swapped between the hash and the load.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .with_context(|| format!("the YARA-X library was not found: {}", path.display()))?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    if format!("{:x}", hash.finalize()) != DLL_SHA256 {
        bail!("{} is not the expected YARA-X 1.25.0 library (SHA-256 differs): not loaded", path.display());
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // What it depends on is taken from Windows only, never from a folder someone could write to.
    // SAFETY: a zero-ended path to the file whose hash was just checked.
    unsafe {
        let module = LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            bail!("the YARA-X library could not be loaded: {}", std::io::Error::last_os_error());
        }
        Api::bind(module)
    }
}

#[cfg(not(windows))]
fn load(_: &Path) -> Result<Api> {
    bail!("YARA scanning needs Windows")
}

impl Api {
    /// What the last call on this thread complained about.
    fn error(&self) -> String {
        // SAFETY: the pointer is null or a zero-ended string valid until the next call.
        unsafe {
            let text = (self.yrx_last_error)();
            if text.is_null() {
                "no reason given".into()
            } else {
                CStr::from_ptr(text).to_string_lossy().into_owned()
            }
        }
    }

    fn check(&self, code: c_int) -> Result<()> {
        if code != SUCCESS {
            bail!("YARA-X: {}", self.error());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- rules

struct Rules {
    api: &'static Api,
    handle: *mut RulesHandle,
}

// SAFETY: compiled rules are only read; the library allows one set for scanners on many threads.
unsafe impl Sync for Rules {}

impl Drop for Rules {
    fn drop(&mut self) {
        // SAFETY: made by the library; every scanner borrows `self` and so is gone by now.
        unsafe { (self.api.yrx_rules_destroy)(self.handle) }
    }
}

impl Rules {
    fn count(&self) -> usize {
        // SAFETY: a live rules object.
        unsafe { (self.api.yrx_rules_count)(self.handle) }.max(0) as usize
    }

    fn deserialize(api: &'static Api, data: &[u8]) -> Result<Rules> {
        let mut handle = std::ptr::null_mut();
        // SAFETY: the slice is valid for its length.
        api.check(unsafe { (api.yrx_rules_deserialize)(data.as_ptr(), data.len(), &mut handle) })?;
        Ok(Rules { api, handle })
    }
}

struct Compiler {
    api: &'static Api,
    handle: *mut CompilerHandle,
}

impl Drop for Compiler {
    fn drop(&mut self) {
        // SAFETY: made by the library and destroyed once.
        unsafe { (self.api.yrx_compiler_destroy)(self.handle) }
    }
}

/// Compile the sources, each (name, text) in a namespace of its own, so that two files may name a
/// rule alike. A rule that does not compile is reported and left out; the others stay.
fn compile(api: &'static Api, sources: &[(String, Vec<u8>)], includes: Option<&Path>, errors: &mut Vec<Note>) -> Result<Rules> {
    let mut handle = std::ptr::null_mut();
    // SAFETY: an out pointer of the right type.
    api.check(unsafe { (api.yrx_compiler_create)(RELAXED_RE_SYNTAX, &mut handle) })?;
    let compiler = Compiler { api, handle };
    if let Some(folder) = includes.and_then(|f| CString::new(f.to_string_lossy().as_bytes()).ok()) {
        // SAFETY: a live compiler and a zero-ended string.
        api.check(unsafe { (api.yrx_compiler_add_include_dir)(compiler.handle, folder.as_ptr()) })?;
    }
    for (name, text) in sources {
        stop::check()?;
        let refused = |reason: &str| Note { file: name.clone(), reason: reason.into() };
        if std::str::from_utf8(text).is_err() {
            errors.push(refused("not compiled: the file is not UTF-8 text"));
            continue;
        }
        let (Ok(origin), Ok(source)) = (CString::new(name.as_str()), CString::new(text.as_slice())) else {
            errors.push(refused("not compiled: the file holds a zero byte"));
            continue;
        };
        // SAFETY: a live compiler and zero-ended strings. What fails here is read below.
        unsafe {
            (api.yrx_compiler_new_namespace)(compiler.handle, origin.as_ptr());
            (api.yrx_compiler_add_source_with_origin)(compiler.handle, source.as_ptr(), origin.as_ptr());
        }
    }
    errors.extend(compile_errors(&compiler)?);
    // SAFETY: a live compiler; the rules are owned by the caller.
    let handle = unsafe { (api.yrx_compiler_build)(compiler.handle) };
    if handle.is_null() {
        bail!("the rules could not be built: {}", api.error());
    }
    Ok(Rules { api, handle })
}

fn compile_errors(compiler: &Compiler) -> Result<Vec<Note>> {
    let api = compiler.api;
    let mut buffer = std::ptr::null_mut();
    // SAFETY: a live compiler and an out pointer.
    api.check(unsafe { (api.yrx_compiler_errors_json)(compiler.handle, &mut buffer) })?;
    // SAFETY: the library filled the buffer; it is copied from and then given back.
    let list: serde_json::Value = unsafe {
        let parsed = serde_json::from_slice(std::slice::from_raw_parts((*buffer).data, (*buffer).length));
        (api.yrx_buffer_destroy)(buffer);
        parsed?
    };
    Ok(list.as_array().into_iter().flatten().map(error_note).collect())
}

/// The file, line and title of one compile error. The full report quotes the rule, which is left out.
fn error_note(error: &serde_json::Value) -> Note {
    let title = error["title"].as_str().unwrap_or("does not compile");
    let place = error["text"].as_str().and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("--> ")));
    // "origin:line:column"
    let mut parts = place.unwrap_or("").rsplitn(3, ':');
    let (_, line, file) = (parts.next(), parts.next(), parts.next());
    match (file, line) {
        (Some(file), Some(line)) => Note { file: file.into(), reason: format!("line {line}: {title}") },
        _ => Note { file: error["labels"][0]["code_origin"].as_str().unwrap_or("").into(), reason: title.into() },
    }
}

fn rule_files(folder: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in walkdir::WalkDir::new(folder).sort_by_file_name() {
        stop::check()?;
        let entry = entry.context("the rules folder could not be read")?;
        let rule = entry.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara"));
        if rule && entry.file_type().is_file() {
            if files.len() == MAX_RULE_FILES {
                bail!("more than {MAX_RULE_FILES} rule files: choose a narrower folder");
            }
            files.push(entry.into_path());
        }
    }
    Ok(files)
}

/// The bundled rules (`chosen` empty), or the examiner's file or folder of source rules. Compiled
/// files are only taken from tools\: loading one is trusting it like a program.
fn load_rules(api: &'static Api, chosen: &Path, summary: &mut Summary) -> Result<Rules> {
    let mut hash = Sha256::new();
    let mut taken = |file: &Path, total: &mut u64| -> Result<Vec<u8>> {
        let size = std::fs::metadata(file).with_context(|| format!("can not read {}", file.display()))?.len();
        *total += size;
        if *total > MAX_RULE_BYTES {
            bail!("the rules are over {} MB: choose fewer", MAX_RULE_BYTES >> 20);
        }
        let data = std::fs::read(file).with_context(|| format!("can not read {}", file.display()))?;
        hash.update(&data);
        Ok(data)
    };
    let mut total = 0;
    let rules = if chosen.as_os_str().is_empty() {
        let compiled = default_rules().join("core.yarc");
        let source = default_rules().join("packages").join("core").join("yara-rules-core.yar");
        let ready = compiled.is_file().then(|| taken(&compiled, &mut total).and_then(|data| Rules::deserialize(api, &data)));
        match ready {
            Some(Ok(rules)) => rules,
            // Compiled by another version, or not there: the source says the same.
            _ => {
                if !source.is_file() {
                    bail!("the bundled rules were not found under {}: choose a rules file or folder", default_rules().display());
                }
                compile(api, &[("yara-rules-core.yar".into(), taken(&source, &mut total)?)], None, &mut summary.rule_errors)?
            }
        }
    } else {
        summary.rules_from = chosen.to_string_lossy().into_owned();
        let (files, root) = if chosen.is_dir() {
            (rule_files(chosen)?, Some(chosen))
        } else {
            (vec![chosen.to_path_buf()], chosen.parent())
        };
        if files.is_empty() {
            bail!("no .yar or .yara file in {}", chosen.display());
        }
        let mut sources = Vec::new();
        for file in &files {
            stop::check()?;
            let name = file.strip_prefix(chosen).ok().filter(|p| !p.as_os_str().is_empty());
            let name = name.or_else(|| file.file_name().map(Path::new)).unwrap_or(file);
            sources.push((name.to_string_lossy().replace('\\', "/"), taken(file, &mut total)?));
        }
        compile(api, &sources, root, &mut summary.rule_errors)?
    };
    summary.rules = rules.count();
    summary.rules_sha256 = format!("{:x}", hash.finalize());
    if summary.rules == 0 {
        let why = summary.rule_errors.first().map_or_else(String::new, |n| format!(": {} {}", n.file, n.reason));
        bail!("no rule could be compiled{why}");
    }
    Ok(rules)
}

// ---------------------------------------------------------------- scanning

/// One rule that matched.
#[derive(Debug, Clone, Default, PartialEq)]
struct Matched {
    rule: String,
    tags: String,
    description: String,
    author: String,
}

struct Collect {
    api: &'static Api,
    matched: Vec<Matched>,
}

unsafe extern "C" fn on_meta(meta: *const Metadata, data: *mut c_void) {
    let (meta, matched) = (&*meta, &mut *(data as *mut Matched));
    if meta.kind != META_STRING {
        return;
    }
    let name = CStr::from_ptr(meta.identifier).to_bytes();
    let field = match name {
        b"description" => &mut matched.description,
        b"author" => &mut matched.author,
        _ => return,
    };
    *field = CStr::from_ptr(meta.value.string).to_string_lossy().into_owned();
}

unsafe extern "C" fn on_tag(tag: *const c_char, data: *mut c_void) {
    let tags = &mut (*(data as *mut Matched)).tags;
    if !tags.is_empty() {
        tags.push_str(", ");
    }
    tags.push_str(&CStr::from_ptr(tag).to_string_lossy());
}

unsafe extern "C" fn on_rule(rule: *const RuleHandle, data: *mut c_void) {
    let collect = &mut *(data as *mut Collect);
    let api = collect.api;
    let mut matched = Matched::default();
    let (mut name, mut length) = (std::ptr::null(), 0);
    if (api.yrx_rule_identifier)(rule, &mut name, &mut length) == SUCCESS {
        matched.rule = String::from_utf8_lossy(std::slice::from_raw_parts(name, length)).into_owned();
    }
    let out = &mut matched as *mut Matched as *mut c_void;
    (api.yrx_rule_iter_metadata)(rule, on_meta, out);
    (api.yrx_rule_iter_tags)(rule, on_tag, out);
    collect.matched.push(matched);
}

/// One scanner, for one thread.
struct Scanner<'r> {
    rules: &'r Rules,
    handle: *mut ScannerHandle,
    /// The callback writes here, so it must not move.
    collect: Box<Collect>,
}

impl Drop for Scanner<'_> {
    fn drop(&mut self) {
        // SAFETY: made by the library and destroyed once, before its rules.
        unsafe { (self.rules.api.yrx_scanner_destroy)(self.handle) }
    }
}

impl<'r> Scanner<'r> {
    fn new(rules: &'r Rules, timeout: u64) -> Result<Scanner<'r>> {
        let api = rules.api;
        let mut handle = std::ptr::null_mut();
        // SAFETY: live rules and an out pointer.
        api.check(unsafe { (api.yrx_scanner_create)(rules.handle, &mut handle) })?;
        let mut scanner = Scanner { rules, handle, collect: Box::new(Collect { api, matched: Vec::new() }) };
        let data = &mut *scanner.collect as *mut Collect as *mut c_void;
        // SAFETY: a live scanner; `data` lives as long as it does.
        unsafe {
            api.check((api.yrx_scanner_set_timeout)(handle, timeout))?;
            api.check((api.yrx_scanner_on_matching_rule)(handle, on_rule, data))?;
        }
        Ok(scanner)
    }

    /// Whether the scan finished in time.
    fn ended(&self, code: c_int) -> Result<bool> {
        if code == SCAN_TIMEOUT {
            return Ok(false);
        }
        self.rules.api.check(code)?;
        Ok(true)
    }

    /// The rules that match one file; None when the time ran out.
    fn scan(&mut self, data: &[u8]) -> Result<Option<Vec<Matched>>> {
        self.collect.matched.clear();
        // SAFETY: the slice is valid for its length.
        let code = unsafe { (self.rules.api.yrx_scanner_scan)(self.handle, data.as_ptr(), data.len()) };
        Ok(self.ended(code)?.then(|| std::mem::take(&mut self.collect.matched)))
    }

    /// Scan something too large to hold, in overlapping pieces. Rules see the strings, but not
    /// `filesize`, the file's header or the modules that read a whole file. Returns the SHA-256 and
    /// the rules that match, None when the time ran out. A scanner used this way can not scan files.
    fn scan_pieces(
        &mut self,
        mut from: impl Read,
        (piece, overlap): (usize, usize),
        mut read: impl FnMut(u64),
    ) -> Result<(String, u64, Option<Vec<Matched>>)> {
        let api = self.rules.api;
        // SAFETY: a live scanner. Every match is remembered until the end, so their number is kept low.
        api.check(unsafe { (api.yrx_scanner_max_matches_per_pattern)(self.handle, 1000) })?;
        self.collect.matched.clear();
        let mut buffer = vec![0u8; overlap + piece];
        let (mut kept, mut total, mut hash) = (0, 0u64, Sha256::new());
        loop {
            stop::check()?;
            let mut have = kept;
            while have < kept + piece {
                match from.read(&mut buffer[have..kept + piece])? {
                    0 => break,
                    n => have += n,
                }
            }
            if have == kept {
                break;
            }
            hash.update(&buffer[kept..have]);
            let base = (total - kept as u64) as usize;
            // SAFETY: the slice is valid for its length.
            let code = unsafe { (api.yrx_scanner_scan_block)(self.handle, base, buffer.as_ptr(), have) };
            total += (have - kept) as u64;
            if !self.ended(code)? {
                return Ok((String::new(), total, None));
            }
            kept = overlap.min(have);
            buffer.copy_within(have - kept..have, 0);
            read(total);
        }
        // SAFETY: a live scanner with blocks scanned.
        let code = unsafe { (api.yrx_scanner_finish)(self.handle) };
        let done = self.ended(code)?;
        Ok((format!("{:x}", hash.finalize()), total, done.then(|| std::mem::take(&mut self.collect.matched))))
    }
}

/// Where a file to scan comes from.
enum Origin<'a> {
    Evidence(&'a Item),
    Case(PathBuf),
}

struct Job<'a> {
    source: &'static str,
    path: String,
    size: u64,
    origin: Origin<'a>,
}

enum Outcome {
    Scanned { size: u64, sha256: String, matched: Vec<Matched> },
    TooLarge,
    Unreadable(String),
    TimedOut,
}

struct Hit {
    matched: Matched,
    source: &'static str,
    path: String,
    size: u64,
    sha256: String,
}

fn read(source: Option<&Source>, origin: &Origin) -> Result<Vec<u8>> {
    // One byte over the limit tells a larger file from one of exactly that size.
    let limit = MAX_FILE as usize + 1;
    match origin {
        Origin::Evidence(item) => source.context("no evidence")?.head(item, limit),
        Origin::Case(file) => {
            let mut data = Vec::new();
            std::fs::File::open(file)?.take(limit as u64).read_to_end(&mut data)?;
            Ok(data)
        }
    }
}

fn scan_one(scanner: &mut Scanner, source: Option<&Source>, job: &Job) -> Outcome {
    if job.size > MAX_FILE {
        return Outcome::TooLarge;
    }
    // A damaged or hostile image must not take the whole scan down.
    let data = catch_unwind(AssertUnwindSafe(|| read(source, &job.origin)))
        .unwrap_or_else(|_| Err(anyhow!("reading this file stopped on unexpected data")));
    let data = match data {
        Ok(data) if data.len() as u64 > MAX_FILE => return Outcome::TooLarge,
        Ok(data) => data,
        Err(e) => return Outcome::Unreadable(format!("could not be read: {e:#}")),
    };
    match scanner.scan(&data) {
        // One file the library gives up on does not end the scan.
        Err(e) => Outcome::Unreadable(format!("could not be scanned: {e:#}")),
        Ok(None) => Outcome::TimedOut,
        Ok(Some(matched)) => {
            let sha256 = if matched.is_empty() { String::new() } else { format!("{:x}", Sha256::digest(&data)) };
            Outcome::Scanned { size: data.len() as u64, sha256, matched }
        }
    }
}

#[derive(Default)]
struct Tally {
    summary: Summary,
    hits: Vec<Hit>,
}

impl Tally {
    fn skipped(&mut self, source: &str, path: &str, reason: String) {
        if self.summary.skipped.len() < MAX_NOTES {
            self.summary.skipped.push(Note { file: path.into(), reason: format!("{source}: {reason}") });
        }
    }

    fn take(&mut self, source: &'static str, path: String, listed: u64, outcome: Outcome) {
        match outcome {
            Outcome::Scanned { size, sha256, matched } => {
                self.summary.scanned += 1;
                self.summary.bytes += size;
                for matched in matched {
                    if self.hits.len() >= MAX_HITS {
                        self.summary.dropped += 1;
                    } else {
                        self.hits.push(Hit { matched, source, path: path.clone(), size, sha256: sha256.clone() });
                    }
                }
            }
            Outcome::TooLarge => {
                self.summary.too_large += 1;
                self.skipped(source, &path, format!("{} MB, over the {} MB limit", listed >> 20, MAX_FILE >> 20));
            }
            Outcome::Unreadable(why) => {
                self.summary.unreadable += 1;
                self.skipped(source, &path, why);
            }
            Outcome::TimedOut => {
                self.summary.timed_out += 1;
                self.skipped(source, &path, "scanning it took too long".into());
            }
        }
    }
}

/// Scan the files on several threads; the results come back to this one.
fn scan_files(rules: &Rules, source: Option<&Source>, jobs: Vec<Job>, tally: &mut Tally, progress: &dyn Fn(&str)) -> Result<()> {
    let total = jobs.len();
    let threads = workers(8).min(total.max(1));
    let queue = Mutex::new(jobs.into_iter());
    let (send, receive) = mpsc::channel();
    let flag = stop::flag();
    std::thread::scope(|scope| -> Result<()> {
        for _ in 0..threads {
            let (send, queue, flag) = (send.clone(), &queue, flag.clone());
            std::thread::Builder::new().stack_size(STACK).spawn_scoped(scope, move || {
                stop::follow(flag);
                let mut scanner = match Scanner::new(rules, FILE_TIMEOUT) {
                    Ok(scanner) => scanner,
                    Err(e) => return drop(send.send(Err(e))),
                };
                while !stop::asked() {
                    let Some(job) = queue.lock().expect("queue lock").next() else { break };
                    let outcome = scan_one(&mut scanner, source, &job);
                    if send.send(Ok((job.source, job.path, job.size, outcome))).is_err() {
                        break;
                    }
                }
            })?;
        }
        drop(send);
        let (mut done, mut said) = (0, Instant::now());
        for result in receive {
            stop::check()?;
            let (source, path, size, outcome) = result?;
            tally.take(source, path, size, outcome);
            done += 1;
            if done == total || said.elapsed() >= Duration::from_secs(1) {
                progress(&format!("YARA: files scanned, {} hits ({done}/{total})", tally.hits.len()));
                said = Instant::now();
            }
        }
        stop::check()
    })
}

fn scan_memory(rules: &Rules, image: &Path, tally: &mut Tally, progress: &dyn Fn(&str)) -> Result<()> {
    let path = image.to_string_lossy().into_owned();
    let file = match std::fs::File::open(image) {
        Ok(file) => file,
        Err(e) => {
            tally.summary.problems.push(format!("the memory image was not scanned: {path}: {e}"));
            return Ok(());
        }
    };
    let size = file.metadata()?.len();
    let mut scanner = Scanner::new(rules, BLOCK_TIMEOUT)?;
    let mut said = Instant::now();
    progress("YARA: scanning the memory image");
    let scanned = scanner.scan_pieces(file, (BLOCK, OVERLAP), |done| {
        if said.elapsed() >= Duration::from_secs(1) {
            progress(&format!("YARA: MB of the memory image ({}/{})", done >> 20, size >> 20));
            said = Instant::now();
        }
    });
    stop::check()?;
    match scanned {
        Ok((sha256, size, Some(matched))) => tally.take("Memory image", path, size, Outcome::Scanned { size, sha256, matched }),
        Ok(_) => tally.take("Memory image", path, size, Outcome::TimedOut),
        Err(e) => tally.summary.problems.push(format!("the memory image was not scanned: {path}: {e:#}")),
    }
    Ok(())
}

/// Files the case holds itself: added by the examiner, or dumped from memory.
fn case_files(case: &Case) -> Vec<Job<'static>> {
    let mut jobs = Vec::new();
    for (folder, source) in [("added", "Added file"), ("dumped", "Dumped from memory")] {
        let root = case.folder.join(folder);
        for entry in walkdir::WalkDir::new(&root).follow_links(false).sort_by_file_name().into_iter().filter_map(|e| e.ok()) {
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(rel) = entry.path().strip_prefix(&case.folder) else { continue };
            if meta.is_file() && meta.len() > 0 {
                let path = format!("case:{}", rel.to_string_lossy().replace('\\', "/"));
                jobs.push(Job { source, path, size: meta.len(), origin: Origin::Case(entry.into_path()) });
            }
        }
    }
    jobs
}

/// Scan all the case has with the rules (`chosen` empty: the bundled ones) and rebuild `yara_hits`.
pub fn run(case: &Case, chosen: &Path, progress: &dyn Fn(&str)) -> Result<Summary> {
    let start = Instant::now();
    let info = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).ok().filter(|v| !v.is_empty());
    let evidence = info("evidence").or_else(|| info(crate::computers::PLANNED)).map(PathBuf::from);
    let memory = info("memory").map(PathBuf::from);
    let held = case_files(case);
    if evidence.is_none() && memory.is_none() && held.is_empty() {
        bail!("nothing to scan yet: run the tools on a disk image or folder, add files, or analyse a memory image first");
    }

    let api = api()?;
    progress("YARA: loading the rules");
    let mut tally = Tally::default();
    let rules = load_rules(api, chosen, &mut tally.summary)?;
    tally.summary.rule_errors.truncate(MAX_NOTES);
    progress(&format!("YARA: {} rules loaded", rules.count()));
    stop::check()?;

    let mut source = None;
    if let Some(path) = &evidence {
        progress("YARA: reading the evidence file list");
        match Source::open(path) {
            Ok(opened) => source = Some(opened),
            Err(e) => tally.summary.problems.push(format!("the evidence was not scanned: {}: {e:#}", path.display())),
        }
    }
    if let Some(Source::Disk(disk)) = &source {
        tally.summary.problems.extend(disk.notes.iter().map(|note| format!("disk image: {note}")));
    }
    stop::check()?;
    let items = source.as_ref().map(Source::items).unwrap_or_default();
    let mut jobs: Vec<Job> = items
        .iter()
        .filter(|i| i.size > 0 && !i.path.ends_with(".FileSlack"))
        .map(|i| Job { source: "Evidence", path: i.path.clone(), size: i.size, origin: Origin::Evidence(i) })
        .collect();
    jobs.extend(held);
    scan_files(&rules, source.as_ref(), jobs, &mut tally, progress)?;
    if let Some(image) = &memory {
        scan_memory(&rules, image, &mut tally, progress)?;
    }

    stop::check()?;
    // Runs going on side by side write into a case one at a time.
    let _loading = crate::gate::load(&case.folder, progress)?;
    progress("YARA: saving the hits");
    save(case, tally, start)
}

fn save(case: &Case, tally: Tally, start: Instant) -> Result<Summary> {
    let Tally { mut summary, mut hits } = tally;
    hits.sort_by(|a, b| a.matched.rule.cmp(&b.matched.rule).then_with(|| a.path.cmp(&b.path)));
    // Threads finish in any order; the lists should not differ between two runs.
    summary.skipped.sort_by(|a, b| a.file.cmp(&b.file));
    summary.hits = hits.len();
    summary.matched = hits.chunk_by(|a, b| a.matched.rule == b.matched.rule).count();
    summary.seconds = start.elapsed().as_secs_f32();
    case.db.execute_batch(&format!(
        "BEGIN;
         DROP TABLE IF EXISTS {TABLE};
         CREATE TABLE {TABLE}(Rule VARCHAR, Source VARCHAR, Path VARCHAR, Size BIGINT, Tags VARCHAR,
           Description VARCHAR, Author VARCHAR, SHA256 VARCHAR);"
    ))?;
    let mut appender = case.db.appender(TABLE)?;
    for hit in &hits {
        let m = &hit.matched;
        appender.append_row(params![m.rule, hit.source, hit.path, hit.size as i64, m.tags, m.description, m.author, hit.sha256])?;
    }
    appender.flush()?;
    drop(appender);
    case.set(SUMMARY, &serde_json::to_string(&summary)?)?;
    case.db.execute_batch("COMMIT")?;
    Ok(summary)
}

/// What the last run said, while its hits are still in the case.
pub fn last(case: &Case) -> Result<Option<Summary>> {
    if columns(case, TABLE)?.is_empty() {
        return Ok(None);
    }
    let text: String = case
        .db
        .query_row("SELECT value FROM info WHERE key = ?", [SUMMARY], |r| r.get(0))
        .context("the summary of the YARA run is missing")?;
    Ok(Some(serde_json::from_str(&text)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// The library is downloaded into tools\, which a fresh checkout does not have.
    fn library(test: &str) -> Option<&'static Api> {
        let there = toolmgr::home().join("tools").join("yara-x-capi").join("yara_x_capi.dll").is_file();
        if !there {
            toolmgr::skipped(&format!("{test}: tools\\yara-x-capi is not there"));
            return None;
        }
        Some(api().unwrap())
    }

    const GOOD: &str = r#"
rule Made_Up_Word : sample test
{
    meta:
        description = "finds a made-up word"
        author = "nobody"
        score = 75
    strings:
        $a = "zebrafinch-marker"
    condition:
        $a
}
"#;
    const BAD: &str = "rule Broken { condition: no_such_thing }\n";
    const PAIR: &str = r#"rule Two_Words { strings: $a = "quokka-one" $b = "quokka-two" condition: all of them }"#;

    fn rules(api: &'static Api, errors: &mut Vec<Note>) -> Rules {
        let sources = [("good.yar".to_string(), format!("{GOOD}{BAD}").into_bytes()), ("pair.yar".into(), PAIR.into())];
        compile(api, &sources, None, errors).unwrap()
    }

    #[test]
    fn a_rule_that_does_not_compile_is_reported_and_the_rest_run() {
        let Some(api) = library("a rule that does not compile is reported") else { return };
        let mut errors = Vec::new();
        let rules = rules(api, &mut errors);
        assert_eq!(rules.count(), 2);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].file, "good.yar");
        assert!(errors[0].reason.starts_with("line ") && errors[0].reason.contains("no_such_thing"), "{errors:?}");

        let mut scanner = Scanner::new(&rules, 30).unwrap();
        let found = scanner.scan(b"a zebrafinch-marker here").unwrap().unwrap();
        let expected = Matched {
            rule: "Made_Up_Word".into(),
            tags: "sample, test".into(),
            description: "finds a made-up word".into(),
            author: "nobody".into(),
        };
        assert_eq!(found, [expected]);
        // Nothing is carried from one file into the next.
        assert_eq!(scanner.scan(b"nothing of note").unwrap().unwrap(), []);
    }

    #[test]
    fn pieces_find_what_lies_across_their_edges() {
        let Some(api) = library("pieces find what lies across their edges") else { return };
        let rules = rules(api, &mut Vec::new());
        let mut data = vec![b'.'; 1000];
        // Across the first edge, and the two strings of one rule in different pieces.
        data[95..112].copy_from_slice(b"zebrafinch-marker");
        data[10..20].copy_from_slice(b"quokka-one");
        data[900..910].copy_from_slice(b"quokka-two");
        let mut scanner = Scanner::new(&rules, 30).unwrap();
        let (sha256, size, found) = scanner.scan_pieces(Cursor::new(&data), (100, 32), |_| {}).unwrap();
        assert_eq!((sha256, size), (format!("{:x}", Sha256::digest(&data)), 1000));
        let mut names: Vec<String> = found.unwrap().into_iter().map(|m| m.rule).collect();
        names.sort();
        assert_eq!(names, ["Made_Up_Word", "Two_Words"]);
    }

    #[test]
    fn a_case_is_scanned_and_what_is_left_out_is_said() {
        if library("a case is scanned").is_none() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("ah-yara-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (evidence, rules) = (dir.join("evidence"), dir.join("rules"));
        std::fs::create_dir_all(evidence.join("sub")).unwrap();
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(evidence.join("sub").join("note.txt"), "zebrafinch-marker").unwrap();
        std::fs::write(evidence.join("plain.txt"), "plain words").unwrap();
        std::fs::File::create(evidence.join("large.bin")).unwrap().set_len(MAX_FILE + 1).unwrap();
        std::fs::write(rules.join("good.yar"), GOOD).unwrap();
        std::fs::write(rules.join("bad.yara"), BAD).unwrap();
        std::fs::write(rules.join("readme.txt"), "not a rule").unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        assert!(run(&case, &rules, &|_| {}).unwrap_err().to_string().starts_with("nothing to scan"));
        assert!(last(&case).unwrap().is_none());

        std::fs::create_dir_all(case.folder.join("dumped").join("file-1")).unwrap();
        std::fs::write(case.folder.join("dumped").join("file-1").join("part.dat"), "x zebrafinch-marker").unwrap();
        std::fs::write(dir.join("image.mem"), "quokka-one and quokka-two").unwrap();
        std::fs::write(rules.join("pair.yar"), PAIR).unwrap();
        case.set("evidence", &evidence.to_string_lossy()).unwrap();
        case.set("memory", &dir.join("image.mem").to_string_lossy()).unwrap();

        let done = run(&case, &rules, &|_| {}).unwrap();
        assert_eq!((done.rules, done.matched, done.hits, done.scanned, done.too_large), (2, 2, 3, 4, 1), "{done:?}");
        assert_eq!(done.rule_errors.len(), 1);
        assert_eq!(done.rule_errors[0].file, "bad.yara");
        assert!(done.problems.is_empty(), "{:?}", done.problems);
        let rows: String = case
            .db
            .query_row(&format!("SELECT string_agg(Rule || '|' || Source || '|' || Path, ';' ORDER BY rowid) FROM {TABLE}"), [], |r| r.get(0))
            .unwrap();
        let image = dir.join("image.mem").to_string_lossy().into_owned();
        assert_eq!(
            rows,
            format!("Made_Up_Word|Dumped from memory|case:dumped/file-1/part.dat;Made_Up_Word|Evidence|sub/note.txt;Two_Words|Memory image|{image}")
        );
        assert_eq!(last(&case).unwrap().unwrap().hits, 3);

        // A cancelled run leaves the last results.
        stop::follow(std::sync::Arc::new(true.into()));
        assert_eq!(run(&case, &rules, &|_| {}).unwrap_err().to_string(), "cancelled");
        stop::follow(Default::default());
        assert_eq!(last(&case).unwrap().unwrap().hits, 3);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
