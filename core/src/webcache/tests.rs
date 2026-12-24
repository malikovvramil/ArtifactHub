//! The database read here is made by Windows' own ESE engine, so the reader is checked
//! against the real format. Every name and address in it is invented.
use super::*;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

#[repr(C)]
struct ColumnDef {
    size: u32,
    id: u32,
    kind: u32,
    country: u16,
    language: u16,
    codepage: u16,
    collate: u16,
    max: u32,
    bits: u32,
}

#[link(name = "esent")]
extern "system" {
    fn JetSetSystemParameterA(instance: *mut usize, session: usize, parameter: u32, number: usize, string: *const u8) -> i32;
    fn JetCreateInstanceA(instance: *mut usize, name: *const u8) -> i32;
    fn JetInit(instance: *mut usize) -> i32;
    fn JetTerm2(instance: usize, bits: u32) -> i32;
    fn JetBeginSessionA(instance: usize, session: *mut usize, user: *const u8, password: *const u8) -> i32;
    fn JetEndSession(session: usize, bits: u32) -> i32;
    fn JetCreateDatabaseA(session: usize, file: *const u8, connect: *const u8, database: *mut u32, bits: u32) -> i32;
    fn JetCloseDatabase(session: usize, database: u32, bits: u32) -> i32;
    fn JetBeginTransaction(session: usize) -> i32;
    fn JetCommitTransaction(session: usize, bits: u32) -> i32;
    fn JetCreateTableA(session: usize, database: u32, name: *const u8, pages: u32, density: u32, table: *mut usize) -> i32;
    fn JetCloseTable(session: usize, table: usize) -> i32;
    fn JetAddColumnA(session: usize, table: usize, name: *const u8, def: *const ColumnDef, default: *const c_void, length: u32, id: *mut u32) -> i32;
    fn JetPrepareUpdate(session: usize, table: usize, kind: u32) -> i32;
    fn JetSetColumn(session: usize, table: usize, column: u32, data: *const c_void, length: u32, bits: u32, info: *const c_void) -> i32;
    fn JetUpdate(session: usize, table: usize, bookmark: *mut c_void, size: u32, actual: *mut u32) -> i32;
}

const LONG: u32 = 4;
const LONG_BINARY: u32 = 11;
const LONG_LONG: u32 = 15;
const COMPRESSED: u32 = 0x80000;
const SEPARATE: u32 = 0x40;

#[track_caller]
fn ok(code: i32) {
    assert!(code >= 0, "ESE error {code}");
}

fn c(text: &str) -> Vec<u8> {
    text.bytes().chain([0]).collect()
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

struct Made {
    session: usize,
    database: u32,
}

type Cell = (&'static str, Vec<u8>, u32);

impl Made {
    fn table(&self, name: &str, columns: &[(&str, u32)], rows: &[Vec<Cell>]) {
        let mut table = 0;
        let mut ids = std::collections::HashMap::new();
        // SAFETY: every pointer is to a live local of the length given.
        unsafe {
            ok(JetBeginTransaction(self.session));
            ok(JetCreateTableA(self.session, self.database, c(name).as_ptr(), 1, 80, &mut table));
            for (column, kind) in columns {
                let long = matches!(*kind, LONG_TEXT | LONG_BINARY);
                let def = ColumnDef {
                    size: std::mem::size_of::<ColumnDef>() as u32,
                    id: 0,
                    kind: *kind,
                    country: 0,
                    language: 0,
                    codepage: if *kind == LONG_TEXT { 1200 } else { 0 },
                    collate: 0,
                    max: if long { 1 << 20 } else { 0 },
                    bits: if long { COMPRESSED } else { 0 },
                };
                let mut id = 0;
                ok(JetAddColumnA(self.session, table, c(column).as_ptr(), &def, null(), 0, &mut id));
                ids.insert(*column, id);
            }
            for row in rows {
                ok(JetPrepareUpdate(self.session, table, 0));
                for (column, data, bits) in row {
                    ok(JetSetColumn(self.session, table, ids[column], data.as_ptr().cast(), data.len() as u32, *bits, null()));
                }
                ok(JetUpdate(self.session, table, null_mut(), 0, null_mut()));
            }
            ok(JetCloseTable(self.session, table));
            ok(JetCommitTransaction(self.session, 0));
        }
    }
}

/// `dirty` keeps logs and ends without closing anything, as a computer switched off would.
fn make(folder: &Path, dirty: bool, build: impl FnOnce(&Made)) {
    let text = c(&format!("{}\\", folder.display()));
    let (mut instance, mut session, mut database) = (0, 0, 0);
    // SAFETY: as above; the instance is ended before the function returns.
    unsafe {
        ok(JetSetSystemParameterA(null_mut(), 0, 64, 32768, null()));
        ok(JetCreateInstanceA(&mut instance, c("webcache-test").as_ptr()));
        // System, temporary and log files.
        for parameter in [0, 1, 2] {
            ok(JetSetSystemParameterA(&mut instance, 0, parameter, 0, text.as_ptr()));
        }
        ok(JetSetSystemParameterA(&mut instance, 0, 3, 0, c("V01").as_ptr()));
        ok(JetSetSystemParameterA(&mut instance, 0, 34, 0, c(if dirty { "on" } else { "off" }).as_ptr()));
        ok(JetInit(&mut instance));
        ok(JetBeginSessionA(instance, &mut session, null(), null()));
        let file = c(&folder.join("WebCacheV01.dat").to_string_lossy());
        ok(JetCreateDatabaseA(session, file.as_ptr(), null(), &mut database, 0));
        build(&Made { session, database });
        if dirty {
            // Left dirty on request, which ESE reports as JET_errDirtyShutdown.
            assert_eq!(JetTerm2(instance, 8), -1116);
        } else {
            ok(JetCloseDatabase(session, database, 0));
            ok(JetEndSession(session, 0));
            ok(JetTerm2(instance, 1));
        }
    }
}

#[test]
fn entries_of_a_database_made_by_windows() {
    let dir = std::env::temp_dir().join(format!("ah-webcache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (evidence, out) = (dir.join("evidence"), dir.join("out"));
    std::fs::create_dir_all(&evidence).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    // 2020-01-02 03:04:05 UTC.
    let stamp = ((1_577_934_245u64 + 11_644_473_600) * 10_000_000).to_le_bytes().to_vec();
    let number = |n: u64| n.to_le_bytes().to_vec();
    // Long and varied enough to be kept apart, in several pieces.
    let long = format!("http://long.example.test/?{}", (0..3000).map(|i| format!("p{i}=v&")).collect::<String>());
    make(&evidence, false, |made| {
        let containers = [("ContainerId", LONG_LONG), ("Name", LONG_TEXT), ("Directory", LONG_TEXT), ("SecureDirectories", LONG_TEXT)];
        let container = |id: u64, name: &str, folder: &str| -> Vec<Cell> {
            vec![
                ("ContainerId", number(id), 0),
                ("Name", wide(name), 0),
                ("Directory", wide(folder), 0),
                ("SecureDirectories", wide("AAAAAAAABBBBBBBB"), 0),
            ]
        };
        made.table(
            "Containers",
            &containers,
            &[container(1, "Content", "C:\\Cache\\"), container(2, "MSHist012020010220200103", "x"), container(3, "iedownload", "x")],
        );
        let columns = [
            ("Url", LONG_TEXT), ("Filename", LONG_TEXT), ("AccessedTime", LONG_LONG), ("ModifiedTime", LONG_LONG),
            ("CreationTime", LONG_LONG), ("ExpiryTime", LONG_LONG), ("FileSize", LONG_LONG), ("AccessCount", LONG),
            ("SecureDirectory", LONG), ("ResponseHeaders", LONG_BINARY),
        ];
        let mut cached: Vec<Vec<Cell>> = vec![
            vec![
                ("Url", wide("http://example.test/page.txt"), 0),
                ("Filename", wide("page[1].txt"), 0),
                ("AccessedTime", stamp.clone(), 0),
                ("ModifiedTime", stamp.clone(), 0),
                ("ExpiryTime", number(i64::MAX as u64), 0),
                ("FileSize", number(12), 0),
                ("AccessCount", 3u32.to_le_bytes().to_vec(), 0),
                ("SecureDirectory", 1u32.to_le_bytes().to_vec(), 0),
                ("ResponseHeaders", b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec(), 0),
            ],
            vec![("Url", wide(&long), SEPARATE)],
        ];
        // Enough rows that the table's tree gets more than one level.
        cached.extend((0..3000).map(|i| vec![("Url", wide(&format!("http://many.example.test/{i:05}/{}", "x".repeat(40))), 0)]));
        made.table("Container_1", &columns, &cached);
        made.table(
            "Container_2",
            &columns,
            &[vec![("Url", wide(":2020010220200103: ann@http://visited.example.test/"), 0), ("ModifiedTime", stamp.clone(), 0), ("AccessedTime", stamp.clone(), 0)]],
        );
        let mut record = vec![7u8; 21];
        record.extend(wide("http://example.test/a.zip\0C:\\Users\\ann\\Downloads\\a.zip\0"));
        made.table("Container_3", &columns, &[vec![("Url", wide("http://example.test/a.zip"), 0), ("ResponseHeaders", record, 0)]]);
    });

    let database = evidence.join("WebCacheV01.dat");
    let said = parse(&database, &out).unwrap();
    assert!(said.contains("closed cleanly") && said.contains("3004 entries"), "{said}");
    assert!(out.join("webcache_entries.csv").is_file() && !out.join(".webcache-work").exists());
    let (rows, damaged) = entries(&database).unwrap();
    assert_eq!(damaged, 0);
    let find = |url: &str| rows.iter().find(|r| r[2] == url).unwrap_or_else(|| panic!("no entry {url}"));
    let first = find("http://example.test/page.txt");
    assert_eq!(first[0..2], ["Cached file", "Content"]);
    assert_eq!(first[3..7], ["2020-01-02 03:04:05", "2020-01-02 03:04:05", "", ""]);
    assert_eq!(first[7..], ["page[1].txt", "C:\\Cache\\BBBBBBBB\\page[1].txt", "", "12", "3", "HTTP/1.1 200 OK | Content-Type: text/plain"]);
    assert!(rows.iter().any(|r| r[2] == long), "the long address is put back whole");
    assert_eq!(rows.iter().filter(|r| r[2].starts_with("http://many.example.test/")).count(), 3000);
    let visit = find("http://visited.example.test/");
    assert_eq!((visit[0].as_str(), visit[3].as_str(), visit[4].as_str()), ("Web history", "2020-01-02 03:04:05", ""));
    assert_eq!(find("http://example.test/a.zip")[9], "C:\\Users\\ann\\Downloads\\a.zip");

    // Left as a switched-off computer leaves it: the logs are replayed, on a copy.
    let machine = dir.join("machine");
    let (off, again) = (machine.join("Users/ann/AppData/Local/Microsoft/Windows/WebCache"), dir.join("again"));
    std::fs::create_dir_all(&off).unwrap();
    std::fs::create_dir_all(&again).unwrap();
    make(&off, true, |made| {
        made.table("Containers", &[("ContainerId", LONG_LONG), ("Name", LONG_TEXT)], &[vec![("ContainerId", number(1), 0), ("Name", wide("History"), 0)]]);
        let row = vec![("Url", wide("Visited: ann@http://late.example.test/"), 0), ("AccessedTime", stamp.clone(), 0)];
        made.table("Container_1", &[("Url", LONG_TEXT), ("AccessedTime", LONG_LONG)], &[row]);
    });
    let dirtied = std::fs::read(off.join("WebCacheV01.dat")).unwrap();
    assert!(!Db::open(&off.join("WebCacheV01.dat")).unwrap().clean);
    let said = parse(&off.join("WebCacheV01.dat"), &again).unwrap();
    assert!(said.contains("replayed on a copy") && said.contains("1 entries"), "{said}");
    assert!(std::fs::read_to_string(again.join("webcache_entries.csv")).unwrap().contains("\"http://late.example.test/\""));
    assert!(std::fs::read(off.join("WebCacheV01.dat")).unwrap() == dirtied, "the evidence is not written to");

    // Through a whole run: the table, the user from the folder and the timeline.
    let case = crate::case::Case::open(&dir.join("case")).unwrap();
    let only = ["webcache".to_string()];
    assert_eq!(crate::engine::run(&case, &machine, Some(&only), &|_| {}).unwrap(), Vec::<String>::new());
    let event: (String, String, String) = case
        .db
        .query_row("SELECT event_type, user_name, path FROM events", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap();
    assert_eq!(event, ("Web history accessed".into(), "ann".into(), "http://late.example.test/".into()));
    drop(case);

    // Not a database, one cut off, one with bytes changed all over: never a crash.
    let other = dir.join("other");
    std::fs::write(&other, b"nothing like a database").unwrap();
    assert!(entries(&other).is_err());
    let whole = std::fs::read(&database).unwrap();
    for keep in [whole.len() / 2, 5 * 32768, 240] {
        std::fs::write(&other, &whole[..keep]).unwrap();
        let _ = entries(&other);
    }
    for seed in 1..40usize {
        let mut bad = whole.clone();
        for at in (2 * 32768 + seed * 7..bad.len()).step_by(131 + seed) {
            bad[at] = bad[at].wrapping_add((seed as u8).wrapping_mul(29));
        }
        std::fs::write(&other, &bad).unwrap();
        let _ = entries(&other);
    }
    let _ = std::fs::remove_dir_all(dir);
}
