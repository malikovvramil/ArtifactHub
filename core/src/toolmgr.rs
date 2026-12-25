//! Find the EZ tools, verify their signatures and hash them.
use crate::signature;
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

const SIGNER: &str = "CN=ZimTech LLC,";

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub path: PathBuf,
    /// Every file the tool loads as code was let through.
    pub signed: bool,
    pub sha256: String,
    /// Each of those files, the program first: what it was and why it was let through or not.
    pub files: Vec<Loaded>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Loaded {
    /// From the program's folder.
    pub file: PathBuf,
    pub sha256: String,
    pub check: &'static str,
}

const SIGNED: &str = "publisher signature";
const AS_DOWNLOADED: &str = "unsigned, same as when downloaded";
const NO_RECORD: &str = "unsigned, no download record";
const DIFFERS: &str = "unsigned, differs from the download record";
const REFUSED: &str = "refused";

pub fn hidden(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    command
}

/// The folder that holds `tools\` and `cases\`: ARTIFACTHUB_HOME, else the one
/// found from where the executable is.
pub fn home() -> PathBuf {
    match std::env::var_os("ARTIFACTHUB_HOME") {
        Some(home) => home.into(),
        None => home_of(&std::env::current_exe().unwrap_or_default()),
    }
}

/// The nearest ancestor of the executable that has a `tools` folder or is the source
/// checkout it was built in (so that cases and keys do not land in `target\`, which
/// `cargo clean` removes), else the folder of the executable.
fn home_of(exe: &Path) -> PathBuf {
    exe.ancestors()
        .skip(1)
        .find(|dir| dir.join("tools").is_dir() || dir.join("Cargo.toml").is_file())
        .or_else(|| exe.parent())
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn search_dirs() -> Vec<PathBuf> {
    let program_data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    vec![home().join("tools"), PathBuf::from(program_data).join("chocolatey").join("lib")]
}

/// First match wins, so our own tools folder is preferred over Chocolatey.
pub fn find(names: &[String]) -> HashMap<String, PathBuf> {
    let mut found = HashMap::new();
    for base in search_dirs() {
        for entry in WalkDir::new(base).into_iter().filter_map(|e| e.ok()) {
            let file = entry.file_name().to_string_lossy();
            if let Some(name) = names.iter().find(|n| n.eq_ignore_ascii_case(&file)) {
                found.entry(name.clone()).or_insert_with(|| entry.path().to_path_buf());
            }
        }
    }
    found
}

/// Whether a file carries a valid signature of its own from this publisher, given as
/// "CN=name,". Windows' verifier is asked directly, so nothing goes online.
pub fn signed_by(path: &Path, signer: &str) -> Result<bool> {
    let found = signature::check(path);
    Ok(found.status == "valid" && found.signer == signer.trim_start_matches("CN=").trim_end_matches(','))
}

pub fn sha256(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

/// The files a tool loads as code: itself, every DLL beside it (a .NET program takes its own
/// from there) and the plugins that RECmd and the viewers load from `Plugins` and below.
fn loaded(exe: &Path) -> Result<Vec<PathBuf>> {
    let folder = exe.parent().unwrap_or(exe);
    let mut files = vec![exe.to_path_buf()];
    for (from, depth) in [(folder.to_path_buf(), 1), (folder.join("Plugins"), usize::MAX)] {
        if !from.is_dir() {
            continue;
        }
        // Links are followed, as the program that loads these follows them.
        for entry in WalkDir::new(from).min_depth(1).max_depth(depth).follow_links(true) {
            let path = entry?.into_path();
            if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")) {
                files.push(path);
            }
        }
    }
    Ok(files)
}

/// SQLite's own library, which the publisher ships unsigned beside some tools. Only there,
/// only under this name, and never for a program or one of its plugins.
fn shipped_unsigned(exe: &Path, file: &Path) -> bool {
    file.parent() == exe.parent() && file.file_name().is_some_and(|n| n.eq_ignore_ascii_case("e_sqlite3.dll"))
}

/// get-tools.ps1 writes the SHA-256 of the unsigned library, as it came in the publisher's zip,
/// beside it. That only shows the library is still that one: the zip itself is trusted as it was
/// downloaded, whoever can write to the folder can change both files, and a tool put there by
/// hand has no record, so its library is let through and only noted.
fn against_record(library: &Path, sha256: &str) -> &'static str {
    let mut record = library.as_os_str().to_owned();
    record.push(".sha256");
    match std::fs::read_to_string(record) {
        Ok(text) if text.trim_start_matches('\u{feff}').trim().eq_ignore_ascii_case(sha256) => AS_DOWNLOADED,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => NO_RECORD,
        _ => DIFFERS,
    }
}

pub fn resolve(names: &[String]) -> Result<HashMap<String, Status>> {
    // Tools in one folder share their DLLs, which are checked once.
    let mut seen: HashMap<PathBuf, (bool, String)> = HashMap::new();
    let mut result = HashMap::new();
    for (name, path) in find(names) {
        let folder = path.parent().unwrap_or(&path);
        let listed = loaded(&path);
        let files: Vec<Loaded> = listed
            .iter()
            .flatten()
            .map(|file| {
                let (signed, sha256) = seen
                    .entry(file.clone())
                    .or_insert_with(|| (signed_by(file, SIGNER).unwrap_or(false), sha256(file).unwrap_or_default()))
                    .clone();
                // A file that can not be read has no hash to record, so it is not let through.
                let check = if signed && !sha256.is_empty() {
                    SIGNED
                } else if !sha256.is_empty() && shipped_unsigned(&path, file) {
                    against_record(file, &sha256)
                } else {
                    REFUSED
                };
                Loaded { file: file.strip_prefix(folder).unwrap_or(file).to_path_buf(), sha256, check }
            })
            .collect();
        // A folder that can not be listed may hold anything.
        let trusted = listed.is_ok() && files.iter().all(|f| f.check != REFUSED && f.check != DIFFERS);
        let hash = sha256(&path)?;
        result.insert(name, Status { path, signed: trusted, sha256: hash, files });
    }
    Ok(result)
}

/// Say that a test did not run. Written past the test harness, which shows nothing a passing
/// test prints.
#[cfg(test)]
pub(crate) fn skipped(what: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "skipped: {what}");
}

#[cfg(test)]
mod home_tests {
    use super::*;

    #[test]
    fn home_is_the_nearest_tools_folder_or_checkout() {
        let root = std::env::temp_dir().join(format!("ah-home-{}", std::process::id()));
        let bin = root.join("target").join("release");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("artifacthub.exe");
        std::fs::write(root.join("Cargo.toml"), "").unwrap();
        assert_eq!(home_of(&exe), root);
        std::fs::create_dir(bin.join("tools")).unwrap();
        assert_eq!(home_of(&exe), bin);
        std::fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod signing_tests {
    use super::*;

    #[test]
    fn dlls_beside_a_tool_and_in_its_plugins_count_as_loaded() {
        let root = std::env::temp_dir().join(format!("ah-loaded-{}", std::process::id()));
        std::fs::create_dir_all(root.join("Plugins").join("more")).unwrap();
        std::fs::create_dir_all(root.join("Maps")).unwrap();
        for file in ["a.exe", "a.dll", "b.DLL", "a.json", "Plugins/p.dll", "Plugins/more/q.dll", "Maps/x.dll"] {
            std::fs::write(root.join(file), "").unwrap();
        }
        let mut found = loaded(&root.join("a.exe")).unwrap();
        found.sort();
        let mut expected: Vec<PathBuf> =
            ["a.exe", "a.dll", "b.DLL", "Plugins/p.dll", "Plugins/more/q.dll"].iter().map(|f| root.join(f)).collect();
        expected.sort();
        assert_eq!(found, expected);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_sqlite_beside_a_tool_may_be_unsigned() {
        let exe = Path::new(r"C:\tools\a\a.exe");
        assert!(shipped_unsigned(exe, Path::new(r"C:\tools\a\E_SQLite3.dll")));
        for file in [r"C:\tools\a\a.exe", r"C:\tools\a\a.dll", r"C:\tools\a\other.dll", r"C:\tools\a\Plugins\e_sqlite3.dll"] {
            assert!(!shipped_unsigned(exe, Path::new(file)), "{file}");
        }
    }

    #[test]
    fn the_unsigned_library_is_held_to_the_record_of_its_download() {
        let dir = std::env::temp_dir().join(format!("ah-record-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let library = dir.join("e_sqlite3.dll");
        std::fs::write(&library, "made up").unwrap();
        let hash = sha256(&library).unwrap();
        assert_eq!(against_record(&library, &hash), NO_RECORD);
        // As PowerShell writes it: upper case, with a line end.
        std::fs::write(dir.join("e_sqlite3.dll.sha256"), format!("{}\r\n", hash.to_uppercase())).unwrap();
        assert_eq!(against_record(&library, &hash), AS_DOWNLOADED);
        std::fs::write(&library, "another").unwrap();
        assert_eq!(against_record(&library, &sha256(&library).unwrap()), DIFFERS);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_signed_tool_is_known_in_a_folder_with_any_name() {
        // Only where the tools are installed; an unsigned file is refused everywhere.
        let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tools");
        let signed = WalkDir::new(tools).into_iter().filter_map(|e| e.ok()).find(|e| e.file_name() == "SBECmd.exe");
        let dir = std::env::temp_dir().join(format!("ah-tool-\u{e9}\u{259}\u{4e2d}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("SBECmd.exe");
        std::fs::write(&exe, "not a program").unwrap();
        assert!(!signed_by(&exe, SIGNER).unwrap());
        if let Some(signed) = signed {
            std::fs::copy(signed.path(), &exe).unwrap();
            assert!(signed_by(&exe, SIGNER).unwrap());
            assert!(!signed_by(&exe, "CN=Somebody Else,").unwrap());
        } else {
            skipped("the publisher's signature on a copy of SBECmd.exe: it is not in tools\\");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
