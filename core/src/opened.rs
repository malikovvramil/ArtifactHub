//! A database file is opened once in this process. The screens and every running job get a
//! connection of their own to it from here, and it is closed when the last of them is gone.
use crate::case::Case;
use anyhow::Result;
use std::ops::Deref;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The connection a database was opened with; the others are made from it.
type First = Mutex<Case>;

static OPEN: Mutex<Vec<(String, Arc<First>)>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One way of writing a folder, to tell cases apart by.
pub(crate) fn key(folder: &Path) -> String {
    let full = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
    full.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

/// A connection to a case that keeps its database listed as open for as long as it lives.
pub struct Shared {
    // Declared first, and taken first: the connection goes before what it was made from.
    case: Option<Case>,
    first: Option<Arc<First>>,
}

impl Shared {
    /// A connection that is not listed here, such as a read-only one.
    pub(crate) fn alone(case: Case) -> Shared {
        Shared { case: Some(case), first: None }
    }

    /// A further connection to the same case.
    pub fn another(&self) -> Result<Shared> {
        Ok(Shared { case: Some(self.deref().another()?), first: self.first.clone() })
    }
}

impl Deref for Shared {
    type Target = Case;

    fn deref(&self) -> &Case {
        self.case.as_ref().expect("only taken when dropped")
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // Under the lock, so that nobody opens the file while it is being closed.
        let mut open = lock(&OPEN);
        self.case.take();
        self.first.take();
        open.retain(|(_, first)| Arc::strong_count(first) > 1);
    }
}

/// Open a case, or connect to it if it is open already; makes it when there is none.
pub fn open(folder: &Path) -> Result<Shared> {
    let wanted = key(folder);
    let mut open = lock(&OPEN);
    if let Some((_, first)) = open.iter().find(|(k, _)| *k == wanted) {
        let case = lock(first).another()?;
        return Ok(Shared { case: Some(case), first: Some(first.clone()) });
    }
    let first = Case::open(folder)?;
    let case = first.another()?;
    let first = Arc::new(Mutex::new(first));
    open.push((wanted, first.clone()));
    Ok(Shared { case: Some(case), first: Some(first) })
}

/// A connection to a case only if it is open already.
pub fn existing(folder: &Path) -> Option<Result<Shared>> {
    let wanted = key(folder);
    let open = lock(&OPEN);
    let (_, first) = open.iter().find(|(k, _)| *k == wanted)?;
    let first = first.clone();
    let case = lock(&first).another();
    Some(case.map(|case| Shared { case: Some(case), first: Some(first) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_is_opened_once_and_closed_with_the_last_connection() {
        let dir = std::env::temp_dir().join(format!("ah-opened-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(existing(&dir).is_none());
        let first = open(&dir).unwrap();
        let second = open(&dir.join("")).unwrap();
        second.db.execute_batch("CREATE TABLE made(x INTEGER); INSERT INTO made VALUES (1)").unwrap();
        let count = |case: &Case| case.db.query_row("SELECT count(*) FROM made", [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!(count(&first), 1);
        drop(first);
        let third = second.another().unwrap();
        drop(second);
        assert_eq!(count(&existing(&dir).unwrap().unwrap()), 1);
        drop(third);
        assert!(existing(&dir).is_none());
        // Closed for good: it can be opened as any file again.
        assert_eq!(count(&Case::open(&dir).unwrap()), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
