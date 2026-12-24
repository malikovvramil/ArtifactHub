//! Find the EZ tools, verify their signatures and hash them.
use anyhow::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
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

/// The first ancestor of the executable that has a `tools` folder, else the source
/// checkout it was built in (so that cases and keys do not land in `target\`, which
/// `cargo clean` removes), else the folder of the executable.
fn home_of(exe: &Path) -> PathBuf {
    let above = || exe.ancestors().skip(1);
    above()
        .find(|dir| dir.join("tools").is_dir())
        .or_else(|| above().find(|dir| dir.join("Cargo.toml").is_file()))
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

fn signatures(paths: &[PathBuf], signer: &str) -> Result<HashMap<String, bool>> {
    let script = format!(
        "$input | ForEach-Object {{ $s = Get-AuthenticodeSignature -LiteralPath $_; \
         \"$($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject.StartsWith('{signer}'))|$_\" }}"
    );
    let mut child = hidden(Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script]))
        .env_remove("PSModulePath")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let input: String = paths.iter().map(|p| format!("{}\r\n", p.display())).collect();
    child.stdin.take().expect("piped").write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| line.split_once('|'))
        .map(|(ok, path)| (path.trim().to_string(), ok == "True"))
        .collect())
}

/// Whether a file carries a valid signature of this publisher, given as its subject starts.
pub fn signed_by(path: &Path, signer: &str) -> Result<bool> {
    let signed = signatures(&[path.to_path_buf()], signer)?;
    Ok(signed.get(&path.display().to_string()).copied().unwrap_or(false))
}

pub fn sha256(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

pub fn resolve(names: &[String]) -> Result<HashMap<String, Status>> {
    let found = find(names);
    // A .NET apphost loads the DLL beside it, so that file must be signed too.
    let targets: Vec<PathBuf> = found
        .values()
        .flat_map(|exe| [exe.clone(), exe.with_extension("dll")])
        .filter(|p| p.exists())
        .collect();
    let signed = signatures(&targets, SIGNER)?;
    let ok = |p: &Path| signed.get(&p.display().to_string()).copied().unwrap_or(false);
    let mut result = HashMap::new();
    for (name, path) in found {
        let dll = path.with_extension("dll");
        let trusted = ok(&path) && (!dll.exists() || ok(&dll));
        let hash = sha256(&path)?;
        result.insert(name, Status { path, signed: trusted, sha256: hash });
    }
    Ok(result)
}

#[cfg(test)]
mod home_tests {
    use super::*;

    #[test]
    fn home_is_the_tools_folder_then_the_checkout_then_beside_the_program() {
        let root = std::env::temp_dir().join(format!("ah-home-{}", std::process::id()));
        let bin = root.join("target").join("release");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("artifacthub.exe");
        assert_eq!(home_of(&exe), bin);
        std::fs::write(root.join("Cargo.toml"), "").unwrap();
        assert_eq!(home_of(&exe), root);
        std::fs::create_dir(bin.join("tools")).unwrap();
        assert_eq!(home_of(&exe), bin);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
