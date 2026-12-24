//! Finds the passwords behind the hashes a case holds, and writes them into a "Password" column
//! of its account tables. `check` tries a wordlist on this computer and sends nothing anywhere;
//! `lookup` is the one that asks a website, and only for NT hashes.
use crate::case::Case;
use crate::engine::{workers, Progress};
use crate::{ingest, ntlmpw, stop};
use anyhow::{bail, Context, Result};
use duckdb::params;
use serde::Serialize;
use sha1::{Digest, Sha1};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Tables holding NT hashes, and the one holding cached domain logons (DCC2).
const NT_TABLES: [&str; 2] = ["ntds_accounts", "sam_accounts"];
const CACHED: &str = "cached_logons";
const COLUMN: &str = "Password";
/// Written for an account that has no password, so that it does not look unchecked.
const EMPTY: &str = "(empty)";
/// Windows passwords are far shorter; longer lines of a list are passed over.
const LONGEST: usize = 512;
const DEFAULT_ITERATIONS: u32 = 10_240;
/// The count comes from the evidence; a silly one must not hold the check for ever.
const MAX_ITERATIONS: u32 = 1_000_000;

#[derive(Serialize, Debug)]
pub struct Checked {
    /// Accounts with a hash that can be checked.
    pub accounts: usize,
    /// Of those, the ones whose password is now known, earlier checks included.
    pub found: usize,
    /// Words of the list that were tried.
    pub words: u64,
    /// Table, user and password of every account whose password is known.
    #[serde(skip)]
    pub hits: Vec<(&'static str, String, String)>,
}

/// MD4 (RFC 1320), which NT hashes are made with.
fn md4(data: &[u8]) -> [u8; 16] {
    fn compress(state: &mut [u32; 4], block: &[u8]) {
        let x: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]));
        let [mut a, mut b, mut c, mut d] = *state;
        macro_rules! step {
            ($a:ident, $b:ident, $c:ident, $d:ident, $mix:expr, $word:expr, $add:expr, $turn:expr) => {
                $a = $a.wrapping_add($mix($b, $c, $d)).wrapping_add(x[$word]).wrapping_add($add).rotate_left($turn)
            };
        }
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        for i in [0, 4, 8, 12] {
            step!(a, b, c, d, f, i, 0, 3);
            step!(d, a, b, c, f, i + 1, 0, 7);
            step!(c, d, a, b, f, i + 2, 0, 11);
            step!(b, c, d, a, f, i + 3, 0, 19);
        }
        for i in [0, 1, 2, 3] {
            step!(a, b, c, d, g, i, 0x5a82_7999, 3);
            step!(d, a, b, c, g, i + 4, 0x5a82_7999, 5);
            step!(c, d, a, b, g, i + 8, 0x5a82_7999, 9);
            step!(b, c, d, a, g, i + 12, 0x5a82_7999, 13);
        }
        for i in [0, 2, 1, 3] {
            step!(a, b, c, d, h, i, 0x6ed9_eba1, 3);
            step!(d, a, b, c, h, i + 8, 0x6ed9_eba1, 9);
            step!(c, d, a, b, h, i + 4, 0x6ed9_eba1, 11);
            step!(b, c, d, a, h, i + 12, 0x6ed9_eba1, 15);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut blocks = data.chunks_exact(64);
    for block in &mut blocks {
        compress(&mut state, block);
    }
    let rest = blocks.remainder();
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let end = if rest.len() < 56 { 64 } else { 128 };
    tail[end - 8..end].copy_from_slice(&(data.len() as u64 * 8).to_le_bytes());
    for block in tail[..end].chunks_exact(64) {
        compress(&mut state, block);
    }
    let mut out = [0u8; 16];
    for (bytes, s) in out.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&s.to_le_bytes());
    }
    out
}

fn utf16(text: &str, out: &mut Vec<u8>) {
    out.clear();
    out.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
}

/// MS-CacheV2: PBKDF2-HMAC-SHA1 over MD4(NT hash + user name), salted with the user name.
/// `password` and `user` (in lower case) are UTF-16LE.
fn dcc2(password: &[u8], user: &[u8], iterations: u32) -> [u8; 16] {
    let mut first = md4(password).to_vec();
    first.extend_from_slice(user);
    let key = md4(&first);
    // HMAC with the two keyed states made once; only the first block of PBKDF2 is needed.
    let keyed = |pad: u8| {
        let mut block = [pad; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        let mut sha = Sha1::new();
        sha.update(block);
        sha
    };
    let (inner, outer) = (keyed(0x36), keyed(0x5c));
    let mac = |data: &[u8], more: &[u8]| {
        let mut first = inner.clone();
        first.update(data);
        first.update(more);
        let mut second = outer.clone();
        second.update(first.finalize());
        second.finalize()
    };
    let mut last = mac(user, &1u32.to_be_bytes());
    let mut out = last;
    for _ in 1..iterations {
        last = mac(&last, &[]);
        out.iter_mut().zip(&last).for_each(|(o, l)| *o ^= l);
    }
    std::array::from_fn(|i| out[i])
}

fn hash_of(text: &str) -> Option<[u8; 16]> {
    let text = text.trim();
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// What a password is checked against.
enum Secret {
    Nt([u8; 16]),
    Cached { user: Vec<u8>, iterations: u32, hash: [u8; 16] },
}

struct Account {
    table: &'static str,
    user: String,
    /// The hash as the table has it, to find the row again.
    stored: String,
    secret: Secret,
    /// Known before this check.
    known: Option<String>,
}

/// The rows of a table with these columns, or none where the table lacks one of the first two.
fn rows(case: &Case, table: &str, wanted: [&str; 4]) -> Result<Vec<[String; 4]>> {
    let have = ingest::columns(case, table)?;
    let has = |name: &str| have.iter().any(|c| c.eq_ignore_ascii_case(name));
    if !has(wanted[0]) || !has(wanted[1]) {
        return Ok(Vec::new());
    }
    let list = wanted.map(|c| match has(c) {
        true => format!("CAST({} AS VARCHAR)", ingest::quote(c)),
        false => "NULL".to_string(),
    });
    let mut stmt = case.db.prepare(&format!("SELECT {} FROM {}", list.join(", "), ingest::quote(table)))?;
    let found = stmt.query_map([], |r| {
        let cell = |i: usize| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
        Ok([cell(0)?, cell(1)?, cell(2)?, cell(3)?])
    })?;
    Ok(found.collect::<std::result::Result<_, _>>()?)
}

fn accounts(case: &Case) -> Result<Vec<Account>> {
    let known = |text: String| (!text.is_empty()).then_some(text);
    let mut list = Vec::new();
    for table in NT_TABLES {
        for [user, stored, password, _] in rows(case, table, ["User", "NTHash", COLUMN, ""])? {
            if let Some(hash) = hash_of(&stored) {
                list.push(Account { table, user, stored, secret: Secret::Nt(hash), known: known(password) });
            }
        }
    }
    for [user, stored, password, iterations] in rows(case, CACHED, ["User", "DCC2", COLUMN, "Iterations"])? {
        // Also taken in the form "$DCC2$10240#user#hash".
        let Some(hash) = hash_of(stored.rsplit('#').next().unwrap_or_default()) else { continue };
        let iterations = match iterations.trim().parse::<u32>() {
            Ok(0) | Err(_) => DEFAULT_ITERATIONS,
            Ok(n) if n <= MAX_ITERATIONS => n,
            Ok(_) => continue,
        };
        let name = user.rsplit('\\').next().unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let mut salt = Vec::new();
        utf16(&name.to_lowercase(), &mut salt);
        let secret = Secret::Cached { user: salt, iterations, hash };
        list.push(Account { table: CACHED, user, stored, secret, known: known(password) });
    }
    Ok(list)
}

/// Lists such as rockyou.txt have lines that are not UTF-8; those are read as Windows-1252.
fn word(line: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(line) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => encoding_rs::WINDOWS_1252.decode_without_bom_handling(line).0,
    }
}

/// The wordlist, opened and past its byte order mark; files that are not plain text are refused.
fn open_list(path: &Path) -> Result<(std::fs::File, u64)> {
    let cannot = || format!("cannot read the wordlist {}", path.display());
    let mut file = std::fs::File::open(path).with_context(cannot)?;
    let size = file.metadata().with_context(cannot)?.len();
    let mut start = Vec::new();
    (&file).take(4).read_to_end(&mut start).with_context(cannot)?;
    if start.starts_with(&[0xff, 0xfe]) || start.starts_with(&[0xfe, 0xff]) {
        bail!("the wordlist is UTF-16 text: save it as UTF-8 and try again");
    }
    if start.starts_with(&[0x1f, 0x8b]) || start.starts_with(b"PK\x03\x04") || start.starts_with(b"7z\xbc\xaf") {
        bail!("the wordlist is still packed: unpack it and pick the text file");
    }
    let mark = if start.starts_with(&[0xef, 0xbb, 0xbf]) { 3 } else { 0 };
    std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(mark))?;
    Ok((file, size))
}

/// Hand the file over in blocks that end at a line end; `send` also gets the bytes read so far.
fn blocks(mut file: impl Read, size: usize, mut send: impl FnMut(Vec<u8>, u64) -> Result<bool>) -> Result<()> {
    let mut held: Vec<u8> = Vec::new();
    let mut read = 0u64;
    // Inside a line too long to be a password.
    let mut skipping = false;
    loop {
        stop::check()?;
        let start = held.len();
        held.resize(start + size, 0);
        let got = file.read(&mut held[start..]).context("cannot read the wordlist")?;
        held.truncate(start + got);
        read += got as u64;
        if skipping {
            match held.iter().position(|b| *b == b'\n') {
                Some(at) => {
                    held.drain(..=at);
                    skipping = false;
                }
                None => held.clear(),
            }
        }
        if got == 0 {
            if !held.is_empty() {
                send(held, read)?;
            }
            return Ok(());
        }
        match held.iter().rposition(|b| *b == b'\n') {
            Some(at) => {
                let rest = held.split_off(at + 1);
                if !send(std::mem::replace(&mut held, rest), read)? {
                    return Ok(());
                }
            }
            None if held.len() > LONGEST => {
                held.clear();
                skipping = true;
            }
            None => {}
        }
    }
}

/// Run every word of the list past `test` on several threads, until `left` is zero. Returns
/// how many words were tried.
fn sweep(
    wordlist: &Path,
    block: usize,
    left: &AtomicUsize,
    test: impl Fn(&str, &[u8]) + Sync,
    mut report: impl FnMut(u64, u64),
) -> Result<u64> {
    let (file, size) = open_list(wordlist)?;
    let threads = workers(32);
    let tried = AtomicU64::new(0);
    let flag = stop::flag();
    std::thread::scope(|scope| {
        let (send, receive) = mpsc::sync_channel::<Vec<u8>>(threads * 2);
        // Held by the workers alone, so that sending fails rather than waits if they are gone.
        let receive = Arc::new(Mutex::new(receive));
        for _ in 0..threads {
            let (receive, flag, tried, test) = (receive.clone(), flag.clone(), &tried, &test);
            scope.spawn(move || {
                stop::follow(flag);
                let mut wide = Vec::new();
                loop {
                    let next = receive.lock().expect("queue lock").recv();
                    let Ok(block) = next else { break };
                    let mut count = 0;
                    // After a cancel the blocks are still taken, so the reader is not held up.
                    for line in block.split(|b| *b == b'\n') {
                        if stop::asked() || left.load(Ordering::Relaxed) == 0 {
                            break;
                        }
                        let line = line.strip_suffix(b"\r").unwrap_or(line);
                        if line.is_empty() || line.len() > LONGEST {
                            continue;
                        }
                        let text = word(line);
                        utf16(&text, &mut wide);
                        test(&text, &wide);
                        count += 1;
                        if count == 16 {
                            tried.fetch_add(count, Ordering::Relaxed);
                            count = 0;
                        }
                    }
                    tried.fetch_add(count, Ordering::Relaxed);
                }
            });
        }
        drop(receive);
        let mut said = Instant::now();
        blocks(file, block, |data, read| {
            if send.send(data).is_err() {
                bail!("the password check stopped unexpectedly");
            }
            if said.elapsed() >= Duration::from_secs(1) {
                report(tried.load(Ordering::Relaxed), (read * 100 / size.max(1)).min(100));
                said = Instant::now();
            }
            Ok(left.load(Ordering::Relaxed) > 0)
        })
    })?;
    stop::check()?;
    Ok(tried.load(Ordering::Relaxed))
}

/// The passwords found so far, one place per account.
struct Board {
    passwords: Vec<OnceLock<String>>,
}

impl Board {
    /// Holding what earlier checks found.
    fn new(accounts: &[Account]) -> Board {
        Board { passwords: accounts.iter().map(|a| a.known.clone().map(OnceLock::from).unwrap_or_default()).collect() }
    }

    fn set(&self, account: usize, password: &str, left: &AtomicUsize) {
        if self.passwords[account].set(password.to_string()).is_ok() {
            left.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn count(&self) -> usize {
        self.passwords.iter().filter(|p| p.get().is_some()).count()
    }
}

/// Look for every password that is not yet known. What is found stays on the board even when
/// this is cancelled.
fn search(accounts: &[Account], wordlist: &Path, board: &Board, words: &mut u64, progress: Progress) -> Result<()> {
    let open = |i: &usize| board.passwords[*i].get().is_none();
    let said = |tried: u64, percent: u64| {
        progress(&format!("{} of {} found, {tried} words tried ({percent}/100)", board.count(), accounts.len()));
    };

    let mut nt: HashMap<[u8; 16], Vec<usize>> = HashMap::new();
    let mut cached = Vec::new();
    for (i, account) in accounts.iter().enumerate().filter(|(i, _)| open(i)) {
        match &account.secret {
            Secret::Nt(hash) => nt.entry(*hash).or_default().push(i),
            Secret::Cached { user, iterations, hash } => cached.push((i, user, *iterations, hash)),
        }
    }

    // NT hashes first: they are quick, and what they give is often the cached password too.
    let left = AtomicUsize::new(nt.values().map(Vec::len).sum());
    let test_nt = |text: &str, wide: &[u8]| {
        if let Some(found) = nt.get(&md4(wide)) {
            found.iter().for_each(|i| board.set(*i, text, &left));
        }
    };
    test_nt(EMPTY, &[]);
    if left.load(Ordering::Relaxed) > 0 {
        *words = sweep(wordlist, 1 << 16, &left, test_nt, said)?;
    }

    let left = AtomicUsize::new(cached.len());
    let test_cached = |text: &str, wide: &[u8]| {
        for (i, user, iterations, hash) in &cached {
            if open(i) && !stop::asked() && dcc2(wide, user, *iterations) == **hash {
                board.set(*i, text, &left);
            }
        }
    };
    if !cached.is_empty() {
        test_cached(EMPTY, &[]);
        let mut known: Vec<&str> = board.passwords.iter().filter_map(|p| p.get()).map(String::as_str).collect();
        known.sort_unstable();
        known.dedup();
        let mut wide = Vec::new();
        for password in known.into_iter().filter(|p| *p != EMPTY) {
            stop::check()?;
            utf16(password, &mut wide);
            test_cached(password, &wide);
        }
    }
    if left.load(Ordering::Relaxed) > 0 {
        // Each word takes thousands of times longer here, so it is handed out in small blocks.
        *words = (*words).max(sweep(wordlist, 1 << 11, &left, test_cached, said)?);
    }
    stop::check()
}

/// Put the newly found passwords into the tables, which get the column even if none was found.
fn save(case: &Case, accounts: &[Account], board: &Board) -> Result<()> {
    for table in NT_TABLES.into_iter().chain([CACHED]) {
        if !accounts.iter().any(|a| a.table == table) {
            continue;
        }
        let name = ingest::quote(table);
        if !ingest::columns(case, table)?.iter().any(|c| c.eq_ignore_ascii_case(COLUMN)) {
            case.db.execute_batch(&format!("ALTER TABLE {name} ADD COLUMN \"{COLUMN}\" VARCHAR"))?;
        }
        let sql = match table {
            // A cached hash belongs to one user name; an NT hash is the password wherever it is.
            CACHED => format!("UPDATE {name} SET \"{COLUMN}\" = ? WHERE \"DCC2\" = ? AND \"User\" = ?"),
            _ => format!("UPDATE {name} SET \"{COLUMN}\" = ? WHERE \"NTHash\" = ?"),
        };
        case.db.execute_batch("BEGIN")?;
        let mut update = case.db.prepare(&sql)?;
        let mut done = std::collections::HashSet::new();
        for (i, account) in accounts.iter().enumerate().filter(|(_, a)| a.table == table && a.known.is_none()) {
            let Some(password) = board.passwords[i].get() else { continue };
            let user = if table == CACHED { account.user.as_str() } else { "" };
            if !done.insert((account.stored.as_str(), user)) {
                continue;
            }
            match table {
                CACHED => update.execute(params![password, account.stored, user])?,
                _ => update.execute(params![password, account.stored])?,
            };
        }
        case.db.execute_batch("COMMIT")?;
    }
    Ok(())
}

/// Check the case's password hashes against `wordlist`. Passwords found by an earlier check are
/// kept and not looked for again. A cancelled check keeps what it had found.
pub fn check(case: &Case, wordlist: &Path, progress: Progress) -> Result<Checked> {
    let accounts = accounts(case)?;
    if accounts.is_empty() {
        bail!("this case has no password hashes to check");
    }
    // A wrong file is told at once, not after the case is changed.
    open_list(wordlist)?;
    let board = Board::new(&accounts);
    let mut words = 0;
    let searched = search(&accounts, wordlist, &board, &mut words, progress);
    save(case, &accounts, &board)?;
    searched?;
    let hits: Vec<_> = accounts
        .iter()
        .zip(&board.passwords)
        .filter_map(|(a, p)| Some((a.table, a.user.clone(), p.get()?.clone())))
        .collect();
    Ok(Checked { accounts: accounts.len(), found: hits.len(), words, hits })
}

#[derive(Serialize, Debug)]
pub struct Looked {
    /// Accounts with an NT hash.
    pub accounts: usize,
    /// Of those, the ones whose password is now known, earlier checks included.
    pub found: usize,
    /// Different hashes the service answered for.
    pub asked: usize,
    /// Hashes left unasked because the free quota ran out, and the seconds until it is back.
    pub unasked: usize,
    pub wait: Option<u64>,
}

/// Look the case's unknown NT hashes up on ntlm.pw, which sends half of each off this computer:
/// only on the examiner's say. Passwords found before a cancel or an error are kept.
pub fn lookup(case: &Case, progress: Progress) -> Result<Looked> {
    lookup_with(case, progress, ntlmpw::ask)
}

fn lookup_with(case: &Case, progress: Progress, ask: impl Fn(&[[u8; 16]]) -> Result<ntlmpw::Answer>) -> Result<Looked> {
    let mut accounts = accounts(case)?;
    accounts.retain(|a| matches!(a.secret, Secret::Nt(_)));
    if accounts.is_empty() {
        bail!("this case has no NT hashes to look up");
    }
    let board = Board::new(&accounts);
    let left = AtomicUsize::new(accounts.len());
    let empty = md4(&[]);
    // Each hash once; the one of no password is known here and is not sent.
    let mut wanted: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
    for (i, account) in accounts.iter().enumerate().filter(|(_, a)| a.known.is_none()) {
        match account.secret {
            Secret::Nt(hash) if hash == empty => board.set(i, EMPTY, &left),
            Secret::Nt(hash) => wanted.entry(hash).or_default().push(i),
            Secret::Cached { .. } => {}
        }
    }
    let hashes: Vec<[u8; 16]> = wanted.keys().copied().collect();
    let (mut asked, mut wait, mut wide) = (0, None, Vec::new());
    let mut run = || -> Result<()> {
        for batch in hashes.chunks(ntlmpw::BATCH) {
            stop::check()?;
            progress(&format!("{} passwords found, hashes asked ({asked}/{})", board.count(), hashes.len()));
            match ask(batch)? {
                ntlmpw::Answer::Found(list) => {
                    for (hash, password) in list {
                        // Only a password that gives this very hash counts: half a hash can match another.
                        let Some(hash) = hash_of(&hash) else { continue };
                        utf16(&password, &mut wide);
                        if md4(&wide) == hash {
                            wanted.get(&hash).into_iter().flatten().for_each(|i| board.set(*i, &password, &left));
                        }
                    }
                    asked += batch.len();
                }
                ntlmpw::Answer::Quota(seconds) => {
                    wait = seconds;
                    break;
                }
            }
        }
        Ok(())
    };
    let ran = run();
    save(case, &accounts, &board)?;
    ran?;
    Ok(Looked { accounts: accounts.len(), found: board.count(), asked, unasked: hashes.len() - asked, wait })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(hash: [u8; 16]) -> String {
        hash.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn nt(password: &str) -> String {
        let mut wide = Vec::new();
        utf16(password, &mut wide);
        hex(md4(&wide))
    }

    fn cached(password: &str, user: &str, iterations: u32) -> String {
        let (mut wide, mut salt) = (Vec::new(), Vec::new());
        utf16(password, &mut wide);
        utf16(&user.to_lowercase(), &mut salt);
        hex(dcc2(&wide, &salt, iterations))
    }

    /// The test values of RFC 1320, then the hashes of "password" and of no password at all.
    #[test]
    fn md4_gives_the_published_answers() {
        for (text, wanted) in [
            ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            ("a", "bde52cb31de33e46245e05fbdbd6fb24"),
            ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
            ("message digest", "d9130a8164549fe818874806e1c7014b"),
            ("abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
            ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"),
            ("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536"),
        ] {
            assert_eq!(hex(md4(text.as_bytes())), wanted, "{text}");
        }
        assert_eq!(nt("password"), "8846f7eaee8fb117ad06bdd830b7586c");
        assert_eq!(nt(""), "31d6cfe0d16ae931b73c59d7e0c089c0");
    }

    /// The example hashcat publishes for mode 2100.
    #[test]
    fn dcc2_gives_the_published_answer() {
        assert_eq!(cached("hashcat", "tom", 10_240), "e4e938d12fe5974dc42a90120bd9c90f");
        assert_eq!(cached("hashcat", "TOM", 10_240), "e4e938d12fe5974dc42a90120bd9c90f");
    }

    #[test]
    fn long_lines_are_passed_over_and_no_line_is_cut() {
        let mut list = b"one\r\ntwo\n".to_vec();
        list.extend(vec![b'x'; 5000]);
        list.extend(b"\nthree\nfour");
        for size in [1, 3, 7, 64, 100_000] {
            let mut lines = Vec::new();
            blocks(&list[..], size, |block, _| {
                lines.extend(block.split(|b| *b == b'\n').filter(|l| !l.is_empty() && l.len() <= LONGEST).map(|l| l.to_vec()));
                Ok(true)
            })
            .unwrap();
            assert_eq!(lines, [&b"one\r"[..], b"two", b"three", b"four"], "blocks of {size}");
        }
    }

    /// A case with made-up accounts in all three tables, and a made-up list beside it.
    fn made_up(name: &str) -> (Case, std::path::PathBuf) {
        let folder = std::env::temp_dir().join(format!("ah-crack-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let case = Case::open(&folder).unwrap();
        let (shared, other) = (nt("Winter-Test-1"), nt("caf\u{e9}-made-up"));
        case.db
            .execute_batch(&format!(
                "CREATE TABLE ntds_accounts(\"User\" VARCHAR, NTHash VARCHAR);
                 INSERT INTO ntds_accounts VALUES ('one', '{shared}'), ('two', '{shared}'), ('blank', '{}'),
                   ('unlisted', '{}'), ('locked', 'could not be opened'), ('none', '');
                 CREATE TABLE sam_accounts(\"User\" VARCHAR, NTHash VARCHAR);
                 INSERT INTO sam_accounts VALUES ('local', '{other}');
                 CREATE TABLE cached_logons(\"User\" VARCHAR, Domain VARCHAR, DCC2 VARCHAR, Iterations VARCHAR);
                 INSERT INTO cached_logons VALUES ('One', 'MADEUP', '{}', '10240'), ('three', 'MADEUP', '{}', ''),
                   ('huge', 'MADEUP', '{}', '4000000000');",
                nt(""),
                nt("not in the list"),
                cached("Winter-Test-1", "one", 10_240),
                cached("only-cached", "three", 10_240),
                cached("only-cached", "huge", 1),
            ))
            .unwrap();
        let list = folder.join("words.txt");
        let mut words = b"\xef\xbb\xbfnope\r\n\r\n\xff\xfe\x81 not text\r\n".to_vec();
        words.extend(b"Winter-Test-1\r\ncaf\xe9-made-up\nonly-cached");
        std::fs::write(&list, words).unwrap();
        (case, list)
    }

    fn column(case: &Case, table: &str) -> Vec<(String, String)> {
        let sql = format!("SELECT \"User\", coalesce(\"Password\", '') FROM {table} ORDER BY rowid");
        let mut stmt = case.db.prepare(&sql).unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        rows.collect::<std::result::Result<_, _>>().unwrap()
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn found_passwords_are_put_beside_their_accounts() {
        let (case, list) = made_up("found");
        let rowids = |case: &Case| -> String {
            case.db.query_row("SELECT string_agg(rowid || \"User\", ',' ORDER BY rowid) FROM ntds_accounts", [], |r| r.get(0)).unwrap()
        };
        let before = rowids(&case);
        let done = check(&case, &list, &|_| {}).unwrap();
        assert_eq!((done.accounts, done.found), (7, 6));
        assert_eq!(
            column(&case, "ntds_accounts"),
            pairs(&[("one", "Winter-Test-1"), ("two", "Winter-Test-1"), ("blank", "(empty)"), ("unlisted", ""), ("locked", ""), ("none", "")])
        );
        assert_eq!(column(&case, "sam_accounts"), pairs(&[("local", "caf\u{e9}-made-up")]));
        assert_eq!(column(&case, "cached_logons"), pairs(&[("One", "Winter-Test-1"), ("three", "only-cached"), ("huge", "")]));
        // The timeline points at rows by their number.
        assert_eq!(rowids(&case), before);

        // Another list adds to what is known and takes nothing away.
        std::fs::write(&list, "not in the list\n").unwrap();
        let again = check(&case, &list, &|_| {}).unwrap();
        assert_eq!((again.accounts, again.found, again.words), (7, 7, 1));
        assert_eq!(column(&case, "ntds_accounts")[0].1, "Winter-Test-1");
        std::fs::remove_dir_all(&case.folder).ok();
    }

    #[test]
    fn a_lookup_takes_only_passwords_that_give_the_hash() {
        let (case, _) = made_up("lookup");
        let sent = Mutex::new(Vec::new());
        let done = lookup_with(&case, &|_| {}, |batch| {
            sent.lock().unwrap().extend_from_slice(batch);
            Ok(ntlmpw::Answer::Found(vec![
                (nt("Winter-Test-1").to_uppercase(), "Winter-Test-1".into()),
                // Not the password of the hash it claims, and a hash that was not asked for.
                (nt("caf\u{e9}-made-up"), "something else".into()),
                (nt("elsewhere"), "elsewhere".into()),
            ]))
        })
        .unwrap();
        // Two accounts share a hash, and the empty one is not sent.
        assert_eq!((done.accounts, done.found, done.asked, done.unasked), (5, 3, 3, 0));
        assert_eq!(sent.lock().unwrap().len(), 3);
        assert!(!sent.lock().unwrap().contains(&md4(&[])));
        assert_eq!(column(&case, "sam_accounts"), pairs(&[("local", "")]));
        assert_eq!(column(&case, "ntds_accounts")[1], ("two".to_string(), "Winter-Test-1".to_string()));
        let full = lookup_with(&case, &|_| {}, |_| Ok(ntlmpw::Answer::Quota(Some(60)))).unwrap();
        assert_eq!((full.found, full.asked, full.unasked, full.wait), (3, 0, 2, Some(60)));
        std::fs::remove_dir_all(&case.folder).ok();
    }

    #[test]
    fn a_cancelled_check_says_so_and_a_wrong_file_is_refused() {
        let (case, list) = made_up("cancel");
        let flag = stop::Flag::default();
        flag.store(true, Ordering::SeqCst);
        stop::follow(flag);
        let cancelled = check(&case, &list, &|_| {});
        stop::follow(Default::default());
        assert_eq!(cancelled.unwrap_err().to_string(), "cancelled");

        for (bytes, told) in [(&b"\xff\xfea\0"[..], "UTF-16"), (b"\x1f\x8b\x08\0", "packed")] {
            std::fs::write(&list, bytes).unwrap();
            assert!(check(&case, &list, &|_| {}).unwrap_err().to_string().contains(told));
        }
        assert!(check(&case, &case.folder.join("missing.txt"), &|_| {}).is_err());
        std::fs::remove_dir_all(&case.folder).ok();
    }
}
