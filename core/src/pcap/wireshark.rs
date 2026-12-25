//! Running tshark and reading the packets it prints.
use crate::engine::{Progress, TIMEOUT};
use crate::{process, toolmgr};
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const SIGNER: &str = "CN=Wireshark Foundation,";

pub(crate) fn tshark() -> Result<PathBuf> {
    let programs = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let exe = PathBuf::from(programs).join("Wireshark").join("tshark.exe");
    if !exe.is_file() {
        bail!("Wireshark is not installed: {} is missing", exe.display());
    }
    if !toolmgr::signed_by(&exe, SIGNER)? {
        bail!("{} does not carry a valid Wireshark Foundation signature, so it is not run", exe.display());
    }
    Ok(exe)
}

/// Only the two capture formats: tshark would try many other file types on anything else.
pub(crate) fn check_format(path: &Path) -> Result<()> {
    let mut magic = [0u8; 4];
    std::fs::File::open(path)?.read_exact(&mut magic).context("this file is too short to be a capture")?;
    const KNOWN: [[u8; 4]; 5] = [
        [0xd4, 0xc3, 0xb2, 0xa1], [0xa1, 0xb2, 0xc3, 0xd4], // pcap, microseconds
        [0x4d, 0x3c, 0xb2, 0xa1], [0xa1, 0xb2, 0x3c, 0x4d], // pcap, nanoseconds
        [0x0a, 0x0d, 0x0d, 0x0a], // pcapng
    ];
    if !KNOWN.contains(&magic) {
        bail!("this is not a .pcap or .pcapng capture");
    }
    Ok(())
}

/// One packet as tshark prints it: every field is a list, as it may occur more than once.
pub(crate) struct Packet<'a>(&'a Map<String, Value>);

impl<'a> Packet<'a> {
    pub(crate) fn all(&self, field: &str) -> impl Iterator<Item = &'a str> {
        let name = field.replace('.', "_");
        self.0.get(&name).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
    }

    pub(crate) fn get(&self, field: &str) -> &'a str {
        self.all(field).next().unwrap_or_default()
    }

    pub(crate) fn number(&self, field: &str) -> u64 {
        self.get(field).parse().unwrap_or(0)
    }

    pub(crate) fn is(&self, field: &str) -> bool {
        matches!(self.get(field), "True" | "1")
    }
}

/// Take in what tshark prints: a JSON object a line, an "index" line before each packet.
/// `size` is that of the capture file, to say how far along this is.
pub(super) fn packets(input: impl BufRead, size: u64, what: &str, progress: Progress, mut each: impl FnMut(&Packet)) -> Result<()> {
    let (mut said, mut seen, mut count) = (Instant::now(), 0u64, 0u64);
    for line in input.split(b'\n') {
        let line = line?;
        let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(&String::from_utf8_lossy(&line)) else { continue };
        let Some(Value::Object(layers)) = object.remove("layers") else { continue };
        let packet = Packet(&layers);
        each(&packet);
        count += 1;
        // About what the packet takes in the file.
        seen += packet.number("frame.cap_len") + 16;
        if said.elapsed() >= Duration::from_secs(2) {
            const MB: u64 = 1024 * 1024;
            progress(&format!("{what}: {count} packets ({}/{})", seen.min(size) / MB, size / MB + 1));
            said = Instant::now();
        }
    }
    Ok(())
}

/// One pass of tshark over the capture: the fields asked for, of every packet `filter` keeps (all
/// of them when it is empty), each given to `each`. Returns how tshark ended and the command run.
/// What it complains of goes to `<out>/<log>`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn tshark_pass(
    exe: &Path,
    file: &Path,
    out: &Path,
    log: &str,
    filter: &str,
    fields: &[&str],
    what: &str,
    progress: Progress,
    each: impl FnMut(&Packet) + Send,
) -> Result<(i32, String)> {
    tshark_with(exe, file, out, log, &[], filter, fields, what, progress, each)
}

/// `tshark_pass` with more of tshark's own settings.
#[allow(clippy::too_many_arguments)]
pub(super) fn tshark_with(
    exe: &Path,
    file: &Path,
    out: &Path,
    log: &str,
    settings: &[&str],
    filter: &str,
    fields: &[&str],
    what: &str,
    progress: Progress,
    each: impl FnMut(&Packet) + Send,
) -> Result<(i32, String)> {
    // An empty settings folder, so the examiner's own Wireshark settings do not change what is read.
    let config = out.join("wireshark");
    std::fs::create_dir_all(&config)?;
    let mut command = Command::new(exe);
    // -n: no name is looked up. Bodies are neither decompressed nor written anywhere by tshark.
    command.arg("-n").arg("-r").arg(file);
    // Segments that arrived out of order are put back, or their messages would be missed.
    command.args(["-o", "http.decompress_body:FALSE", "-o", "tcp.reassemble_out_of_order:TRUE", "-T", "ek"]);
    for setting in settings {
        command.args(["-o", setting]);
    }
    if !filter.is_empty() {
        command.args(["-Y", filter]);
    }
    for field in fields {
        command.args(["-e", field]);
    }
    let shown = if filter.is_empty() { String::new() } else { format!(" -Y \"{filter}\"") };
    let described = format!("{} -n -r {} -o http.decompress_body:FALSE{shown} -T ek (packet fields)", exe.display(), file.display());
    let mut child = toolmgr::hidden(&mut command)
        .current_dir(out)
        .env("WIRESHARK_CONFIG_DIR", &config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(out.join(log))?)
        .spawn()
        .context("tshark could not be started")?;
    let size = file.metadata()?.len();
    let output = child.stdout.take().context("no output from tshark")?;
    let (code, read) = std::thread::scope(|scope| {
        let reader = scope.spawn(move || packets(std::io::BufReader::new(output), size, what, progress, each));
        let code = process::wait(child, TIMEOUT);
        (code, reader.join())
    });
    let code = code?;
    read.map_err(|_| anyhow::anyhow!("reading this capture stopped on unexpected data"))??;
    Ok((code, described))
}
