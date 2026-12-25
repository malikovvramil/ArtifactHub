//! The few choices that hold for the whole app, in `settings.json` in the app folder.
use crate::toolmgr;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Nothing is sent anywhere: no online checks and no symbol downloads.
    pub offline: bool,
    /// Where new cases are made; empty for `cases` in the app folder.
    pub cases: String,
}

fn file() -> PathBuf {
    toolmgr::home().join("settings.json")
}

fn read(path: &Path) -> Settings {
    match std::fs::read(path) {
        // A file that cannot be understood may have said offline, so it counts as that.
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Settings { offline: true, ..Settings::default() }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Settings::default(),
        Err(_) => Settings { offline: true, ..Settings::default() },
    }
}

pub fn load() -> Settings {
    read(&file())
}

pub fn save(settings: &Settings) -> Result<()> {
    std::fs::write(file(), serde_json::to_string_pretty(settings)?)?;
    Ok(())
}

/// The folder new cases are made in.
pub fn cases_folder() -> PathBuf {
    let chosen = load().cases;
    if chosen.trim().is_empty() {
        toolmgr::home().join("cases")
    } else {
        PathBuf::from(chosen)
    }
}

/// Called by everything that would send something.
pub fn ensure_online() -> Result<()> {
    if load().offline {
        bail!("offline mode is on, so nothing is sent: it is turned off under Settings");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_is_the_defaults_and_a_broken_one_is_offline() {
        let dir = std::env::temp_dir().join(format!("ah-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.json");
        assert_eq!(read(&path), Settings::default());
        std::fs::write(&path, r#"{"cases":"D:\\made-up"}"#).unwrap();
        assert_eq!(read(&path), Settings { offline: false, cases: r"D:\made-up".into() });
        std::fs::write(&path, "{broken").unwrap();
        assert!(read(&path).offline);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
