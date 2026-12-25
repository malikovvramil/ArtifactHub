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
    pub signed: bool,
    pub sha256: String,
}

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

pub fn resolve(names: &[String]) -> Result<HashMap<String, Status>> {
    // Tools in one folder share their DLLs, which are checked once.
    let mut checked: HashMap<PathBuf, bool> = HashMap::new();
    let mut ok = |file: &PathBuf| {
        *checked.entry(file.clone()).or_insert_with(|| signed_by(file, SIGNER).unwrap_or(false))
    };
    let mut result = HashMap::new();
    for (name, path) in find(names) {
        // A folder that can not be listed may hold anything.
        let trusted = loaded(&path).is_ok_and(|files| files.iter().all(&mut ok));
        let hash = sha256(&path)?;
        result.insert(name, Status { path, signed: trusted, sha256: hash });
    }
    Ok(result)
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
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
