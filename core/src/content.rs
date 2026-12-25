//! The text inside users' own files, so a search finds words and not just names.
use crate::case::Missed;
use crate::evidence::{Item, Source};
use crate::{docs, files, ingest, native, stop};
use anyhow::Result;
use std::path::Path;

/// Larger files are told of as skipped, not silently ignored.
const MAX_SIZE: u64 = 5 << 20;
const MAX_CHARS: usize = 200_000;
/// Formats with no text to find; reading them would only cost time.
const BINARY: [&str; 30] = [
    "jpg", "jpeg", "png", "gif", "bmp", "ico", "tif", "webp", "exe", "dll", "sys", "msi", "cab", "zip", "7z", "rar",
    "gz", "jar", "doc", "db", "sqlite", "pst", "ost", "mp3", "mp4", "avi", "lnk", "pf",
    "dat", "ttf",
];

pub struct Indexed {
    pub read: usize,
    pub too_large: usize,
    /// Files whose words a search will not find, or not all of them.
    pub missed: Vec<Missed>,
}

pub fn index(source: &Source, items: &[&Item], out: &Path) -> Result<Indexed> {
    let mut rows = Vec::new();
    let mut too_large = 0;
    let mut missed = Vec::new();
    let mut miss = |item: &Item, reason: String| missed.push(Missed { area: "text search", item: item.path.clone(), reason });
    for item in items {
        stop::check()?;
        let name = item.path.rsplit('/').next().unwrap_or("");
        let extension = name.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_lowercase());
        if item.size == 0 || BINARY.contains(&extension.as_str()) || name.ends_with(".FileSlack") || name == "$I30" {
            continue;
        }
        if item.size > MAX_SIZE {
            too_large += 1;
            miss(item, format!("larger than {} MB: its text was not searched", MAX_SIZE >> 20));
            continue;
        }
        // One unreadable file must not end the index.
        let data = match source.read(item) {
            Ok(data) => data,
            Err(e) => {
                miss(item, format!("could not be read: {e:#}"));
                continue;
            }
        };
        let text = match docs::text_of_bytes(&data, name) {
            Ok(Some(text)) => text,
            Ok(None) => match files::decode(&data) {
                Some(text) => text,
                None => continue,
            },
            // A damaged or locked document has no text to index.
            Err(e) => {
                miss(item, format!("its text could not be read: {e:#}"));
                continue;
            }
        };
        let mut chars = text.chars().filter(|c| *c != '\0');
        let text: String = chars.by_ref().take(MAX_CHARS).collect();
        if chars.next().is_some() {
            miss(item, format!("only its first {MAX_CHARS} characters are searched"));
        }
        if text.trim().is_empty() {
            continue;
        }
        let user = ingest::user_of_path(&item.path).unwrap_or_default();
        rows.push(vec![user, item.path.clone(), item.size.to_string(), text]);
    }
    native::write_csv(&out.join("content.csv"), &["User", "path", "size", "text"], &rows)?;
    Ok(Indexed { read: rows.len(), too_large, missed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn words_inside_documents_are_indexed() {
        let dir = std::env::temp_dir().join(format!("ah-content-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("in")).unwrap();
        std::fs::create_dir_all(dir.join("out")).unwrap();
        let mut zip = zip::ZipWriter::new(std::fs::File::create(dir.join("in/a.docx")).unwrap());
        zip.start_file("word/document.xml", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(b"<d><p><r><t>findable words</t></r></p></d>").unwrap();
        zip.finish().unwrap();
        std::fs::write(dir.join("in/b.txt"), "plain words").unwrap();
        std::fs::write(dir.join("in/c.pdf"), "%PDF-1.7 damaged").unwrap();
        std::fs::write(dir.join("in/d.log"), "long ".repeat(MAX_CHARS / 4)).unwrap();
        std::fs::write(dir.join("in/e.log"), vec![b'x'; MAX_SIZE as usize + 1]).unwrap();

        let source = Source::open(&dir.join("in")).unwrap();
        let items = source.items();
        let done = index(&source, &items.iter().collect::<Vec<_>>(), &dir.join("out")).unwrap();
        assert_eq!((done.read, done.too_large), (3, 1));
        let told = |name: &str, what: &str| done.missed.iter().any(|m| m.item == name && m.reason.contains(what));
        assert!(told("d.log", "first 200000") && told("e.log", "larger than 5 MB"), "{:?}", done.missed);
        let csv = std::fs::read_to_string(dir.join("out/content.csv")).unwrap();
        assert!(csv.contains("findable words") && csv.contains("plain words"), "{csv}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
