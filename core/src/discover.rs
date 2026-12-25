//! What a folder of evidence holds: which files are disk images, memory images, captures and
//! autoruns listings, told by their content as far as they have a signature, and which computer
//! each belongs to. Nothing is guessed silently: what can not be told is left for the examiner.
//! Files are only read.
use crate::case::Case;
use crate::engine::{parallel, Progress};
use crate::evidence::Source;
use crate::hive::Hive;
use crate::{computers, disk, opened, pcap, stop};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

/// How far below the given folder files are looked for, and how many are looked at.
const MAX_DEPTH: usize = 5;
const MAX_FILES: usize = 5_000;
const MAX_ENTRIES: usize = 50_000;
/// Files that are not evidence are listed up to here.
const MAX_IGNORED: usize = 200;
/// A memory image known only by its name is at least this large.
const MIN_MEMORY: u64 = 16 << 20;
/// A SYSTEM hive larger than this is not read for the computer's name.
const MAX_HIVE: u64 = 512 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Disk,
    Memory,
    Pagefile,
    Capture,
    Autoruns,
    Ignored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    pub path: String,
    /// The path below the folder that was given.
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    /// Which of the plan's computers it belongs to; None until it is known.
    #[serde(default)]
    pub computer: Option<usize>,
    /// Whether it is read when the plan is run.
    pub include: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Computer {
    pub name: String,
    /// Its folder when the case has it already; else it is made when the plan is run.
    #[serde(default)]
    pub folder: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub folder: String,
    pub computers: Vec<Computer>,
    pub items: Vec<Item>,
}

/// What one file is; the text says more, or why it is not read.
fn classify(path: &Path, size: u64) -> (Kind, String) {
    use Kind::*;
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let extension = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let ignored = |why: &str| (Ignored, why.to_string());
    let mut head = Vec::new();
    if File::open(path).and_then(|f| f.take(4096).read_to_end(&mut head)).is_err() {
        return ignored("could not be read");
    }
    let starts = |magic: &[u8]| head.starts_with(magic);

    if starts(b"EVF\x09\x0d\x0a\xff\x00") {
        // The header says which piece of the set this is.
        let segment = head.get(9..11).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
        return match (segment, extension.as_str()) {
            (1, "e01") => (Disk, "E01 image".into()),
            (1, _) => ignored("an E01 image under another extension: name it .E01 to have it read"),
            _ => ignored("a further part of an E01 image, read with its first part"),
        };
    }
    if starts(b"EVF2") || starts(b"LVF\x09") || starts(b"LEF2") {
        return ignored("Ex01 and L01 images are not read by ArtifactHub");
    }
    if starts(b"ADSEGMENTEDFILE") {
        return match extension.as_str() {
            "ad1" if path.with_extension("ad2").exists() => ignored("split AD1 images are not supported"),
            "ad1" => (Disk, "AD1 logical image".into()),
            _ => ignored("a further part of an AD1 image"),
        };
    }
    if starts(b"vhdxfile") {
        return match extension.as_str() {
            "vhdx" => (Disk, "VHDX image".into()),
            _ => ignored("a VHDX image under another extension: name it .vhdx to have it read"),
        };
    }
    if starts(b"KDMV") || starts(b"# Disk DescriptorFile") || extension == "vmdk" {
        return ignored("a VMDK disk: ArtifactHub does not read VMDK, convert it to E01 or raw");
    }
    if starts(b"conectix") || extension == "vhd" {
        return ignored("a VHD disk: ArtifactHub does not read VHD, convert it to E01 or raw");
    }
    if starts(b"QFI\xfb") || starts(b"<<< Oracle VM VirtualBox Disk Image") {
        return ignored("a virtual disk format ArtifactHub does not read, convert it to E01 or raw");
    }
    if pcap::check_format(path).is_ok() {
        return (Capture, "packet capture".into());
    }
    if starts(b"PAGEDU64") || starts(b"PAGEDUMP") {
        return (Memory, "Windows crash dump".into());
    }
    if starts(b"EMiL") {
        return (Memory, "LiME memory image".into());
    }
    if starts(b"MDMP") {
        return ignored("a dump of one process, not a memory image");
    }
    if name == "pagefile.sys" || (matches!(extension.as_str(), "sys" | "bin") && name.contains("pagefile")) {
        return (Pagefile, "pagefile, read with the memory image".into());
    }
    if extension == "e01" {
        return ignored("not an E01 image, despite its name");
    }
    if extension == "csv" {
        return if autoruns_header(&head) {
            (Autoruns, "Autoruns listing, added to the case".into())
        } else {
            ignored("a CSV that is not an Autoruns listing")
        };
    }

    let whole_disk = looks_like_disk(path, &head, size);
    match extension.as_str() {
        "dd" | "raw" | "img" | "001" if whole_disk => (Disk, "raw disk image".into()),
        "mem" | "vmem" | "lime" | "raw" | "dmp" if !whole_disk && size >= MIN_MEMORY => {
            (Memory, "memory image, told by its name: it has no signature".into())
        }
        _ if whole_disk => ignored("looks like a raw disk image: name it .dd to have it read"),
        _ => ignored("not evidence ArtifactHub reads by itself"),
    }
}

/// A partition table with a partition that starts inside the file, or an NTFS or BitLocker volume.
fn looks_like_disk(path: &Path, head: &[u8], size: u64) -> bool {
    if head.len() < 512 {
        return false;
    }
    if &head[3..11] == b"NTFS    " || &head[3..11] == b"-FVE-FS-" {
        return true;
    }
    if disk::looks_like(path).is_none() {
        return false;
    }
    // A FAT volume, or a table whose entries make sense.
    head[510..512] != [0x55, 0xAA]
        || head[3..11].starts_with(b"MSDOS")
        || head[54..59] == *b"FAT16"
        || head[82..87] == *b"FAT32"
        || (0..4).map(|i| 446 + i * 16).any(|at| {
            let start = u32::from_le_bytes(head[at + 8..at + 12].try_into().expect("four bytes"));
            head[at + 4] != 0 && (head[at + 4] == 0xEE || (start > 0 && u64::from(start) * 512 < size))
        })
}

/// The first line of an Autoruns CSV, which autorunsc writes as UTF-16.
fn autoruns_header(head: &[u8]) -> bool {
    let text = match head {
        [0xFF, 0xFE, rest @ ..] => {
            let units: Vec<u16> = rest.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(head).into_owned(),
    };
    let first = text.lines().next().unwrap_or_default().to_lowercase();
    first.contains("entry location") && (first.contains("image path") || first.contains("launch string"))
}

/// A folder that holds a Windows volume, as collection tools leave it.
fn is_triage(folder: &Path) -> bool {
    ["Windows/System32/config/SYSTEM", "C/Windows/System32/config/SYSTEM"].iter().any(|p| folder.join(p).is_file())
}

/// The pieces of an E01 set together, so the list shows what the image weighs.
fn segments(first: &Path) -> (u64, usize) {
    let (mut size, mut count) = (0, 0);
    for number in 1..=99 {
        let Ok(meta) = std::fs::metadata(first.with_extension(format!("E{number:02}"))) else { break };
        size += meta.len();
        count += 1;
    }
    (size, count)
}

struct Walk {
    items: Vec<Item>,
    files: usize,
    ignored: usize,
}

impl Walk {
    fn push(&mut self, root: &Path, path: &Path, kind: Kind, size: u64, note: String) {
        if kind == Kind::Ignored {
            self.ignored += 1;
            if self.ignored > MAX_IGNORED {
                return;
            }
        }
        let below = path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned();
        let name = if below.is_empty() { path.file_name().unwrap_or_default().to_string_lossy().into_owned() } else { below };
        self.items.push(Item {
            path: path.to_string_lossy().into_owned(),
            name,
            kind,
            size,
            computer: None,
            include: kind != Kind::Ignored,
            note,
        });
    }

    fn file(&mut self, root: &Path, path: &Path) {
        let Ok(meta) = std::fs::metadata(path) else { return };
        self.files += 1;
        let (kind, mut note) = classify(path, meta.len());
        let mut size = meta.len();
        if kind == Kind::Disk && path.extension().is_some_and(|e| e.eq_ignore_ascii_case("e01")) {
            let (all, count) = segments(path);
            if count > 1 {
                size = all;
                note = format!("E01 image in {count} parts");
            }
        }
        self.push(root, path, kind, size, note);
    }
}

/// Every file of the folder, classified. Case folders are passed over, and a triage folder is one
/// disk: only the files lying directly in it are looked at besides.
fn look(root: &Path, progress: Progress) -> Result<Vec<Item>> {
    let mut walk = Walk { items: Vec::new(), files: 0, ignored: 0 };
    let mut entries = walkdir::WalkDir::new(root).follow_links(false).max_depth(MAX_DEPTH).sort_by_file_name().into_iter();
    let mut number = 0;
    while let Some(entry) = entries.next() {
        stop::check()?;
        number += 1;
        if number > MAX_ENTRIES || walk.files >= MAX_FILES {
            progress("The folder holds too many files: the rest were not looked at");
            break;
        }
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if entry.file_type().is_dir() {
            if Case::exists(path) {
                walk.push(root, path, Kind::Ignored, 0, "an ArtifactHub case".into());
                entries.skip_current_dir();
            } else if is_triage(path) {
                walk.push(root, path, Kind::Disk, 0, "triage folder".into());
                let beside = std::fs::read_dir(path).into_iter().flatten().flatten();
                for file in beside.filter(|f| f.file_type().is_ok_and(|t| t.is_file())).take(100) {
                    // Only what is plainly further evidence; the rest belongs to the folder.
                    let size = file.metadata().map_or(0, |m| m.len());
                    if matches!(classify(&file.path(), size).0, Kind::Memory | Kind::Capture | Kind::Autoruns) {
                        walk.file(root, &file.path());
                    }
                }
                entries.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_file() {
            walk.file(root, path);
        }
    }
    if walk.ignored > MAX_IGNORED {
        let more = walk.ignored - MAX_IGNORED;
        walk.items.push(Item {
            path: String::new(),
            name: format!("and {more} more files"),
            kind: Kind::Ignored,
            size: 0,
            computer: None,
            include: false,
            note: "not evidence ArtifactHub reads by itself".into(),
        });
    }
    walk.items.sort_by(|a, b| (a.kind, a.name.to_lowercase()).cmp(&(b.kind, b.name.to_lowercase())));
    Ok(walk.items)
}

/// The name Windows had for itself, read from the SYSTEM hive of a disk or triage folder. Only
/// that one file is read out of it, into memory.
pub fn windows_name(evidence: &Path) -> Result<Option<String>> {
    let source = Source::open(evidence)?;
    let items = source.items();
    let wanted = ["windows/system32/config/system", "c/windows/system32/config/system"];
    let found = wanted.iter().find_map(|w| items.iter().find(|i| i.path.eq_ignore_ascii_case(w) && i.size > 0));
    let Some(item) = found else { return Ok(None) };
    if item.size > MAX_HIVE {
        return Ok(None);
    }
    name_in(&Hive::from_bytes(source.read(item)?)?)
}

fn name_in(hive: &Hive) -> Result<Option<String>> {
    let current = hive.raw("Select", "Current")?;
    let current = u32::from_le_bytes(current.get(..4).context("no current control set")?.try_into()?);
    let data = hive.raw(&format!(r"ControlSet{current:03}\Control\ComputerName\ComputerName"), "ComputerName")?;
    let units: Vec<u16> = data.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).take_while(|c| *c != 0).collect();
    // It comes from the evidence, so it is kept short and free of control characters.
    let clean: String = String::from_utf16_lossy(&units).chars().filter(|c| !c.is_control()).take(60).collect();
    Ok(Some(clean.trim().to_string()).filter(|n| !n.is_empty()))
}

/// Whether `text` holds the computer's name as a word of its own: letters and digits are compared,
/// whatever separates them, so "autorunsc-harbor-dc01" mentions HARBOR-DC01 and not DC0.
fn mentions(text: &str, name: &str) -> Option<usize> {
    let plain = |c: char| c.to_lowercase().next().unwrap_or(c);
    let wanted: Vec<char> = name.chars().filter(|c| c.is_alphanumeric()).map(plain).collect();
    if wanted.len() < 3 {
        return None;
    }
    let all: Vec<char> = text.chars().collect();
    let letters: Vec<(usize, char)> = all.iter().enumerate().filter(|(_, c)| c.is_alphanumeric()).map(|(i, c)| (i, plain(*c))).collect();
    let found = letters.windows(wanted.len()).any(|window| {
        let (first, last) = (window[0].0, window[window.len() - 1].0);
        window.iter().map(|w| w.1).eq(wanted.iter().copied())
            && (first == 0 || !all[first - 1].is_alphanumeric())
            && all.get(last + 1).is_none_or(|c| !c.is_alphanumeric())
    });
    found.then_some(wanted.len())
}

/// The one computer whose name the file's own name mentions, else its folders', nearest first.
/// The longest name wins; two different computers with as long a one leave it open.
fn whose(root: &Path, path: &Path, names: &[Option<String>]) -> Option<usize> {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let mut texts = vec![stem];
    // The given folder itself is the last to be asked.
    let above = root.parent().unwrap_or(root);
    let folders = path.parent().and_then(|p| p.strip_prefix(above).ok());
    if let Some(folders) = folders {
        texts.extend(folders.components().rev().map(|c| c.as_os_str().to_string_lossy().into_owned()));
    }
    for text in texts {
        let mut hits: Vec<(usize, usize)> = names
            .iter()
            .enumerate()
            .filter_map(|(at, name)| Some((mentions(&text, name.as_deref()?)?, at)))
            .collect();
        hits.sort_by(|a, b| b.cmp(a));
        match hits.as_slice() {
            [] => continue,
            [(_, at)] => return Some(*at),
            [(long, at), (next, _), ..] => return (long > next).then_some(*at),
        }
    }
    None
}

fn same_file(recorded: Option<&String>, path: &str) -> bool {
    recorded.is_some_and(|r| opened::key(Path::new(r)) == opened::key(Path::new(path)))
}

/// Give every item its computer. `held` are the case's computers as they are; `windows` the name
/// read from each disk item, in the order of the disks.
fn assign(root: &Path, held: &[computers::Held], mut items: Vec<Item>, windows: &[(String, Option<String>)]) -> (Vec<Computer>, Vec<Item>) {
    // A case folder that holds nothing yet is filled by the first new computer.
    let empty = |c: &computers::Held| c.main && c.evidence.is_none() && c.memory.is_none() && c.capture.is_none() && c.added.is_empty();
    let held: Vec<&computers::Held> = held.iter().filter(|c| !(empty(c) && held.len() == 1)).collect();
    let mut list: Vec<Computer> = held
        .iter()
        .map(|c| Computer { name: c.name.clone(), folder: Some(c.folder.to_string_lossy().into_owned()) })
        .collect();
    // What file names are compared with; a computer of an empty case folder has no real name.
    let mut names: Vec<Option<String>> = held.iter().map(|c| (!empty(c)).then(|| c.name.clone())).collect();
    let stem = |path: &str| computers::name_from(Path::new(path));
    let free = |list: &[Computer], wanted: &str| {
        let taken = |n: &str| list.iter().any(|c| c.name.eq_ignore_ascii_case(n));
        (1..1000)
            .map(|n| if n == 1 { wanted.to_string() } else { format!("{wanted} {n}") })
            .find(|n| !taken(n))
            .unwrap_or_else(|| wanted.to_string())
    };
    // Which computers have a disk, a memory image, a capture or a pagefile in this plan.
    let mut used: Vec<(usize, Kind)> = Vec::new();

    for item in items.iter_mut().filter(|i| i.kind == Kind::Disk) {
        if let Some(at) = held.iter().position(|c| same_file(c.evidence.as_ref(), &item.path)) {
            item.computer = Some(at);
            item.include = false;
            item.note.push_str("; parsed in this case already (tick to parse it again)");
            used.push((at, Kind::Disk));
            continue;
        }
        let name = windows.iter().find(|w| w.0 == item.path).and_then(|w| w.1.clone());
        let same = name.as_ref().and_then(|name| {
            (0..list.len()).find(|at| {
                list[*at].name.eq_ignore_ascii_case(name)
                    && !used.contains(&(*at, Kind::Disk))
                    && held.get(*at).is_none_or(|c| c.evidence.is_none())
            })
        });
        let at = same.unwrap_or_else(|| {
            let wanted = name.clone().unwrap_or_else(|| stem(&item.path));
            let shown = free(&list, &wanted);
            if name.is_some() && shown != wanted {
                item.note.push_str("; another disk has the same computer name");
            }
            list.push(Computer { name: shown.clone(), folder: None });
            names.push(Some(name.clone().unwrap_or(shown)));
            list.len() - 1
        });
        if name.is_none() {
            item.note.push_str("; its computer name could not be read");
        }
        item.computer = Some(at);
        used.push((at, Kind::Disk));
    }

    // With no disk anywhere, each memory image is a computer of its own, unless its name says
    // it belongs to one there is.
    let no_disk = !items.iter().any(|i| i.kind == Kind::Disk) && held.iter().all(|c| c.evidence.is_none());
    for kind in [Kind::Memory, Kind::Pagefile, Kind::Autoruns] {
        for item in items.iter_mut().filter(|i| i.kind == kind) {
            let path = PathBuf::from(&item.path);
            let mut at = whose(root, &path, &names);
            if at.is_none() && no_disk && kind == Kind::Memory {
                let shown = free(&list, &stem(&item.path));
                list.push(Computer { name: shown.clone(), folder: None });
                names.push(Some(shown));
                at = Some(list.len() - 1);
            }
            item.computer = at;
            let Some(at) = at else {
                item.include = false;
                item.note.push_str("; no computer name in its file name: choose whose it is");
                continue;
            };
            let known = held.get(at);
            let done = match kind {
                Kind::Memory => known.is_some_and(|c| same_file(c.memory.as_ref(), &item.path)),
                Kind::Autoruns => known.is_some_and(|c| c.added.iter().any(|a| same_file(Some(a), &item.path))),
                _ => false,
            };
            if done {
                item.include = false;
                item.note.push_str("; in this case already");
            } else if kind != Kind::Autoruns && used.contains(&(at, kind)) {
                item.include = false;
                item.note.push_str("; this computer has one already in this list: a computer holds one");
            } else if kind == Kind::Memory && known.is_some_and(|c| c.memory.is_some()) {
                item.note.push_str("; replaces the memory image analysed before");
            }
            used.push((at, kind));
        }
    }

    for item in items.iter_mut().filter(|i| i.kind == Kind::Capture) {
        if list.is_empty() {
            list.push(Computer { name: stem(&item.path), folder: None });
        }
        // A capture covers the whole network, so it goes with the first computer.
        item.computer = Some(0);
        if held.first().is_some_and(|c| same_file(c.capture.as_ref(), &item.path)) {
            item.include = false;
            item.note.push_str("; in this case already");
        } else if used.contains(&(0, Kind::Capture)) {
            item.include = false;
            item.note.push_str("; a computer holds one capture: give this one another computer or leave it out");
        } else if held.first().is_some_and(|c| c.capture.is_some()) {
            item.note.push_str("; replaces the capture read before");
        } else {
            item.note.push_str("; covers the network, kept with the first computer");
        }
        used.push((0, Kind::Capture));
    }
    (list, items)
}

/// Look through `folder` and say what would be read, for the case in `case_folder` (which need not
/// exist yet). Nothing is made or changed.
pub fn plan(folder: &Path, case_folder: &Path, progress: Progress) -> Result<Plan> {
    let root = std::path::absolute(folder)?;
    if !root.is_dir() {
        bail!("choose the folder that holds the evidence");
    }
    check_apart(case_folder, &root)?;
    progress("Looking through the folder");
    let items = look(&root, progress)?;

    let disks: Vec<String> = items.iter().filter(|i| i.kind == Kind::Disk).map(|i| i.path.clone()).collect();
    let mut windows = Vec::new();
    progress(&format!("Reading the computer name of {} disk(s)", disks.len()));
    parallel(
        disks,
        2,
        |path| {
            let name = catch_unwind(AssertUnwindSafe(|| windows_name(Path::new(&path))))
                .unwrap_or_else(|_| Err(anyhow::anyhow!("reading it stopped on unexpected data")));
            (path, name)
        },
        |(path, name)| {
            let shown = Path::new(&path).file_name().unwrap_or_default().to_string_lossy().into_owned();
            match &name {
                Ok(Some(name)) => progress(&format!("{shown}: computer {name}")),
                Ok(None) => progress(&format!("{shown}: no computer name found")),
                Err(error) => progress(&format!("{shown}: could not be read: {error:#}")),
            }
            windows.push((path, name.ok().flatten()));
            Ok(())
        },
    )?;
    stop::check()?;

    let case_folder = computers::root_of(&std::path::absolute(case_folder)?);
    let held = if Case::exists(&case_folder) {
        let _one = computers::hold();
        computers::holdings(&*opened::open(&case_folder)?)?
    } else {
        Vec::new()
    };
    let (computers, items) = assign(&root, &held, items, &windows);
    Ok(Plan { folder: root.to_string_lossy().into_owned(), computers, items })
}

/// A case inside the evidence folder would be read as evidence.
pub(crate) fn check_apart(case_folder: &Path, evidence: &Path) -> Result<()> {
    let case_folder = std::path::absolute(case_folder)?;
    // The case folder may not be there yet: its nearest folder that is says where it would be.
    let there = case_folder.ancestors().find(|p| p.exists()).unwrap_or(&case_folder);
    let real = there.canonicalize()?.join(case_folder.strip_prefix(there).unwrap_or(Path::new("")));
    if real.starts_with(evidence.canonicalize()?) {
        bail!("the case folder must not be inside the evidence folder");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ah-discover-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A made-up file of `size` bytes that starts with `head`.
    pub(crate) fn make(path: &Path, head: &[u8], size: u64) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, head).unwrap();
        if size > head.len() as u64 {
            std::fs::OpenOptions::new().write(true).open(path).unwrap().set_len(size).unwrap();
        }
    }

    fn e01(segment: u16) -> Vec<u8> {
        let mut head = b"EVF\x09\x0d\x0a\xff\x00\x01".to_vec();
        head.extend(segment.to_le_bytes());
        head
    }

    #[test]
    fn files_are_told_by_what_they_hold() {
        let dir = scratch("kinds");
        let mut mbr = vec![0u8; 512];
        mbr[446 + 4] = 7;
        mbr[446 + 8] = 1;
        mbr[510..].copy_from_slice(&[0x55, 0xAA]);
        let mut ntfs = vec![0u8; 512];
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        let autoruns: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain("Time,Entry Location,Entry,Enabled,Image Path\r\n".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let big = MIN_MEMORY;
        let cases: &[(&str, &[u8], u64, Kind)] = &[
            ("a.E01", &e01(1), 100, Kind::Disk),
            ("a.E02", &e01(2), 100, Kind::Ignored),
            ("b.E01", b"not an image", 100, Kind::Ignored),
            ("c.ad1", b"ADSEGMENTEDFILE\0", 100, Kind::Disk),
            ("d.vhdx", b"vhdxfile", 100, Kind::Disk),
            ("e.vmdk", b"KDMV", 100, Kind::Ignored),
            ("f.raw", &mbr, 4096, Kind::Disk),
            ("g.raw", b"", big, Kind::Memory),
            ("h.dd", &ntfs, 4096, Kind::Disk),
            ("i.mem", b"", big, Kind::Memory),
            ("j.mem", b"", 100, Kind::Ignored),
            ("k.bin", b"PAGEDU64", 100, Kind::Memory),
            ("l.dmp", b"MDMP", 100, Kind::Ignored),
            ("m.cap", &[0xd4, 0xc3, 0xb2, 0xa1], 100, Kind::Capture),
            ("n.dat", &[0x0a, 0x0d, 0x0d, 0x0a], 100, Kind::Capture),
            ("pagefile.sys", b"", 100, Kind::Pagefile),
            ("o.csv", &autoruns, 0, Kind::Autoruns),
            ("p.csv", b"Name,Value\r\n", 0, Kind::Ignored),
            ("q.txt", b"notes", 0, Kind::Ignored),
            ("r.bin", &mbr, 4096, Kind::Ignored),
        ];
        for (name, head, size, expected) in cases {
            make(&dir.join(name), head, *size);
            let (kind, note) = classify(&dir.join(name), std::fs::metadata(dir.join(name)).unwrap().len());
            assert_eq!(kind, *expected, "{name}: {note}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_are_matched_as_words() {
        assert!(mentions("harbordc01", "HARBOR-DC01").is_some());
        assert!(mentions("autorunsc-harbor-dc01", "HARBOR-DC01").is_some());
        assert!(mentions("autoruns-desktop-q7kx2ab", "DESKTOP-Q7KX2AB").is_some());
        assert!(mentions("20240101_1200_DESKTOP-Q7KX2AB", "DESKTOP-Q7KX2AB").is_some());
        assert!(mentions("harbordc01", "DC01").is_none());
        assert!(mentions("desktop-q7kx2ab", "DESK").is_none());
        assert!(mentions("my pc", "pc").is_none(), "too short to mean anything");
        let names = |list: &[&str]| list.iter().map(|n| Some(n.to_string())).collect::<Vec<_>>();
        let root = Path::new(r"C:\evidence\case");
        let file = |p: &str| root.join(p);
        assert_eq!(whose(root, &file("web-01.mem"), &names(&["WEB", "WEB-01"])), Some(1), "the longer name");
        assert_eq!(whose(root, &file("alpha-bravo.mem"), &names(&["alpha", "bravo"])), None, "two alike");
        assert_eq!(whose(root, &file(r"HOST7\ram.mem"), &names(&["HOST7"])), Some(0), "by its folder");
        assert_eq!(whose(root, &file("ram.mem"), &names(&["HOST7"])), None);
    }

    /// The shape of a lab folder: two disks, their memory and listings, one capture; all made up.
    #[test]
    fn a_folder_becomes_a_plan_by_computer_name() {
        let dir = scratch("plan");
        let root = dir.join("evidence");
        make(&root.join("0417_DESKTOP-AB12.E01"), &e01(1), 100);
        make(&root.join("0417_DESKTOP-AB12.E02"), &e01(2), 100);
        make(&root.join(r"E01-SRV\0347_CDrive.E01"), &e01(1), 100);
        make(&root.join("DESKTOP-AB12.mem"), b"", MIN_MEMORY);
        make(&root.join("acmedc01.mem"), b"", MIN_MEMORY);
        make(&root.join("unknown.mem"), b"", MIN_MEMORY);
        let header = b"Time,Entry Location,Entry,Enabled,Launch String\n";
        make(&root.join("autoruns-desktop-ab12.csv"), header, 0);
        make(&root.join("autorunsc-acme-dc01.csv"), header, 0);
        make(&root.join("net.pcap"), &[0xd4, 0xc3, 0xb2, 0xa1], 100);
        make(&root.join("readme.txt"), b"x", 0);
        let items = look(&root, &|_| {}).unwrap();
        let of = |name: &str| items.iter().find(|i| i.name == name).unwrap();
        assert_eq!(of("0417_DESKTOP-AB12.E01").note, "E01 image in 2 parts");
        // As if the hives had been read: the server's disk does not name it.
        let windows: Vec<(String, Option<String>)> = vec![
            (of("0417_DESKTOP-AB12.E01").path.clone(), Some("DESKTOP-AB12".into())),
            (of(r"E01-SRV\0347_CDrive.E01").path.clone(), Some("ACME-DC01".into())),
        ];
        let (computers, items) = assign(&root, &[], items.clone(), &windows);
        let names: Vec<&str> = computers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["DESKTOP-AB12", "ACME-DC01"]);
        let got: Vec<(&str, Option<usize>, bool)> =
            items.iter().filter(|i| i.kind != Kind::Ignored).map(|i| (i.name.as_str(), i.computer, i.include)).collect();
        assert_eq!(
            got,
            [
                ("0417_DESKTOP-AB12.E01", Some(0), true),
                (r"E01-SRV\0347_CDrive.E01", Some(1), true),
                ("acmedc01.mem", Some(1), true),
                ("DESKTOP-AB12.mem", Some(0), true),
                ("unknown.mem", None, false),
                ("net.pcap", Some(0), true),
                ("autoruns-desktop-ab12.csv", Some(0), true),
                ("autorunsc-acme-dc01.csv", Some(1), true),
            ]
        );
        // Without any disk, each memory image stands for a computer of its own.
        let memory: Vec<Item> = look(&root, &|_| {}).unwrap().into_iter().filter(|i| i.kind == Kind::Memory).collect();
        let (computers, items) = assign(&root, &[], memory, &[]);
        assert_eq!(computers.len(), 3);
        assert!(items.iter().all(|i| i.include && i.computer.is_some()));
        // A case inside the evidence folder is refused.
        assert!(check_apart(&root.join("case"), &root).is_err());
        assert!(check_apart(&dir.join("case"), &root).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_a_case_has_is_not_read_twice_by_itself() {
        let dir = scratch("again");
        let root = dir.join("evidence");
        make(&root.join("pc.E01"), &e01(1), 100);
        make(&root.join("PC-77.mem"), b"", MIN_MEMORY);
        let items = look(&root, &|_| {}).unwrap();
        let disk = items.iter().find(|i| i.kind == Kind::Disk).unwrap().path.clone();
        let held = [computers::Held {
            name: "PC-77".into(),
            folder: dir.join("case"),
            main: true,
            evidence: Some(disk.clone()),
            memory: None,
            capture: None,
            added: Vec::new(),
            error: None,
        }];
        let (computers, items) = assign(&root, &held, items, &[(disk, Some("PC-77".into()))]);
        assert_eq!(computers.len(), 1);
        assert_eq!(computers[0].folder.as_deref(), Some(dir.join("case").to_str().unwrap()));
        let got: Vec<(Kind, Option<usize>, bool)> = items.iter().map(|i| (i.kind, i.computer, i.include)).collect();
        assert_eq!(got, [(Kind::Disk, Some(0), false), (Kind::Memory, Some(0), true)]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
