//! The text inside users' own files, so a search finds words and not just names.
use crate::evidence::{Item, Source};
use crate::{files, ingest, native};
use anyhow::Result;
use std::path::Path;

/// Larger files are counted as skipped, not silently ignored.
const MAX_SIZE: u64 = 5 << 20;
const MAX_CHARS: usize = 200_000;
/// Formats that are never plain text; reading them would only cost time.
const BINARY: [&str; 34] = [
    "jpg", "jpeg", "png", "gif", "bmp", "ico", "tif", "webp", "exe", "dll", "sys", "msi", "cab", "zip", "7z", "rar",
    "gz", "jar", "pdf", "doc", "docx", "xlsx", "pptx", "db", "sqlite", "pst", "ost", "mp3", "mp4", "avi", "lnk", "pf",
    "dat", "ttf",
];

pub struct Indexed {
    pub read: usize,
    pub too_large: usize,
}

pub fn index(source: &Source, items: &[&Item], out: &Path) -> Result<Indexed> {
    let mut rows = Vec::new();
    let mut too_large = 0;
    for item in items {
        let name = item.path.rsplit('/').next().unwrap_or("");
        let extension = name.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_lowercase());
        if item.size == 0 || BINARY.contains(&extension.as_str()) || name.ends_with(".FileSlack") || name == "$I30" {
            continue;
        }
        if item.size > MAX_SIZE {
            too_large += 1;
            continue;
        }
        // One unreadable file must not end the index.
        let Ok(data) = source.read(item) else { continue };
        let Some(text) = files::decode(&data) else { continue };
        let text: String = text.chars().filter(|c| *c != '\0').take(MAX_CHARS).collect();
        if text.trim().is_empty() {
            continue;
        }
        let user = ingest::user_of_path(&item.path).unwrap_or_default();
        rows.push(vec![user, item.path.clone(), item.size.to_string(), text]);
    }
    native::write_csv(&out.join("content.csv"), &["User", "path", "size", "text"], &rows)?;
    Ok(Indexed { read: rows.len(), too_large })
}
