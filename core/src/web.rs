//! What the online checks share: one HTTPS request through the curl that ships with Windows, file
//! hashes, and API keys kept encrypted for the Windows account.
use crate::toolmgr;
use anyhow::{bail, Context, Result};
use sha2::Digest;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

/// Send one request described as curl config lines. Keys go in this way, on standard input,
/// because other programs can read a command line. Returns the status and the answer.
pub fn curl(config: &str) -> Result<(u16, String)> {
    crate::settings::ensure_online()?;
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let mut command = Command::new(windows.join("System32").join("curl.exe"));
    command.args(["--silent", "--show-error", "--proto", "=https", "--max-time", "60", "--write-out", "\n%{http_code}", "--config", "-"]);
    let mut child = toolmgr::hidden(&mut command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("curl could not be started")?;
    child.stdin.take().context("no input pipe")?.write_all(config.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, status) = text.rsplit_once('\n').context("no status in the answer")?;
    Ok((status.trim().parse()?, body.to_string()))
}

pub fn file_hash<H: Digest + std::io::Write>(file: &Path) -> Result<String> {
    let mut hash = H::new();
    std::io::copy(&mut std::fs::File::open(file)?, &mut hash)?;
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn sha256(file: &Path) -> Result<String> {
    file_hash::<sha2::Sha256>(file)
}

/// Encrypt or decrypt with the Windows account's own key (DPAPI).
pub fn protect(data: &[u8], open: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: the input outlives the call; the output is copied and then freed as documented.
    unsafe {
        let done = if open {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        };
        if done == 0 {
            bail!("Windows could not {} the key", if open { "read" } else { "protect" });
        }
        let copy = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        Ok(copy)
    }
}

/// Where a service's key is kept: `<name>.key` in the app folder.
fn key_file(name: &str) -> PathBuf {
    toolmgr::home().join(format!("{name}.key"))
}

pub fn has_key(name: &str) -> bool {
    key_file(name).is_file()
}

/// The key is written into a curl config line, so only plain characters are accepted.
pub fn save_key(name: &str, key: &str) -> Result<()> {
    let key = key.trim();
    if !(8..=128).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        bail!("that does not look like an API key");
    }
    std::fs::write(key_file(name), protect(key.as_bytes(), false)?)?;
    Ok(())
}

pub fn forget_key(name: &str) -> Result<()> {
    if has_key(name) {
        std::fs::remove_file(key_file(name))?;
    }
    Ok(())
}

pub fn key(name: &str) -> Result<String> {
    let sealed = std::fs::read(key_file(name)).context("no API key saved for this service: enter it under API keys")?;
    Ok(String::from_utf8(protect(&sealed, true)?)?)
}
