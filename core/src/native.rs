//! Parsers built into the program, for formats the EZ tools do not read. Each one
//! writes CSV files into `out`, which are then loaded like any tool output.
use anyhow::{bail, Result};
use std::io::Write as _;
use std::path::Path;

/// Writes nothing when there are no rows.
pub fn write_csv(path: &Path, header: &[&str], rows: &[Vec<String>]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let line = |cells: &mut dyn Iterator<Item = &str>| {
        cells.map(|c| format!("\"{}\"", c.replace('"', "\"\""))).collect::<Vec<_>>().join(",") + "\r\n"
    };
    file.write_all(line(&mut header.iter().copied()).as_bytes())?;
    for row in rows {
        file.write_all(line(&mut row.iter().map(String::as_str)).as_bytes())?;
    }
    file.flush()?;
    Ok(())
}

pub fn parse(id: &str, input: &Path, out: &Path) -> Result<()> {
    match id {
        "skype" => crate::skype::parse(input, out),
        "outlook" => crate::outlook::parse(input, out),
        "ntds" => crate::ntds::parse(input, out),
        "sam" => crate::sam::parse(input, out),
        "resident" => crate::resident::parse(input, out),
        _ => bail!("no built-in parser for {id}: {}", input.display()),
    }
}
