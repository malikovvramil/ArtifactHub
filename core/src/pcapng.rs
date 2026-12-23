//! What a pcapng capture says beside its packets: the processes of the computer it was made on, and
//! which process each packet belongs to. tshark 4.6 reads neither, so they are read here. Windows
//! capture tools (Dumpcap 5 among them) write a custom block for every process and, on each packet,
//! the option "epb_processid_threadid".
//!
//! The file is untrusted: every length is checked, and nothing larger than `LARGEST` is held.
use anyhow::Result;
use std::io::{BufReader, Read};
use std::path::Path;

const SECTION: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];
const OBSOLETE_PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;
const CUSTOM: u32 = 0x0bad;
const CUSTOM_NOT_COPIED: u32 = 0x4000_0bad;
/// Whose custom blocks describe processes.
const PROCESS_PEN: u32 = 32622;
const PROCESS_RECORD: u32 = 3;
const PROCESS_OPTION: u16 = 8;
const LARGEST: u32 = 16 << 20;
const MOST_PROCESSES: usize = 100_000;
const NOBODY: u32 = u32::MAX;

#[derive(Debug, Default, Clone)]
pub(crate) struct Process {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub command_line: String,
    pub parent: Option<u32>,
    pub user: String,
    /// Nanoseconds since 1970, UTC.
    pub started: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct Owners {
    pub processes: Vec<Process>,
    /// The process of each record, numbered as tshark numbers frames: packets and custom blocks.
    pids: Vec<u32>,
}

impl Owners {
    pub fn records(&self) -> u64 {
        self.pids.len() as u64
    }

    /// The process frame `number` (from 1) belongs to.
    pub fn of(&self, number: u64) -> Option<u32> {
        let at = usize::try_from(number.checked_sub(1)?).ok()?;
        self.pids.get(at).copied().filter(|&pid| pid != NOBODY)
    }

    /// Whether the file says anything about processes at all.
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty() && self.pids.iter().all(|&p| p == NOBODY)
    }

    /// How many packets each process has.
    pub fn counts(&self) -> std::collections::BTreeMap<u32, u64> {
        let mut counts = std::collections::BTreeMap::new();
        for &pid in self.pids.iter().filter(|&&p| p != NOBODY) {
            *counts.entry(pid).or_default() += 1;
        }
        counts
    }
}

struct Order {
    little: bool,
}

impl Order {
    fn u16(&self, data: &[u8], at: usize) -> Option<u16> {
        let b: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    }

    fn u32(&self, data: &[u8], at: usize) -> Option<u32> {
        let b: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    }

    fn u64(&self, data: &[u8], at: usize) -> Option<u64> {
        let b: [u8; 8] = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    }

    /// (code, value) pairs, each padded to four bytes, up to the zero code.
    fn values<'a>(&self, mut data: &'a [u8]) -> Vec<(u16, &'a [u8])> {
        let mut found = Vec::new();
        while let (Some(code), Some(length)) = (self.u16(data, 0), self.u16(data, 2)) {
            let end = 4 + usize::from(length);
            let Some(value) = data.get(4..end).filter(|_| code != 0) else { break };
            found.push((code, value));
            data = data.get(end.next_multiple_of(4)..).unwrap_or_default();
        }
        found
    }

    fn process(&self, block: &[u8]) -> Option<Process> {
        if self.u32(block, 0)? != PROCESS_PEN || self.u32(block, 4)? != PROCESS_RECORD {
            return None;
        }
        let mut process = Process { pid: self.u32(block, 12)?, ..Process::default() };
        // Zero bytes end a string and part the arguments of a command line.
        let text = |value: &[u8]| {
            let parts: Vec<_> = value.split(|&b| b == 0).filter(|p| !p.is_empty()).map(String::from_utf8_lossy).collect();
            parts.join(" ")
        };
        for (code, value) in self.values(block.get(16..)?) {
            match code {
                2 => process.name = text(value),
                3 => process.path = text(value),
                4 => process.command_line = text(value),
                5 => process.parent = self.u32(value, 0),
                7 => process.user = text(value),
                9 => process.started = self.u64(value, 0),
                _ => {}
            }
        }
        Some(process)
    }

    /// The process an enhanced packet block says its packet belongs to.
    fn owner(&self, body: &[u8]) -> Option<u32> {
        let captured = usize::try_from(self.u32(body, 12)?).ok()?;
        let options = 20usize.checked_add(captured.checked_next_multiple_of(4)?)?;
        let found = self.values(body.get(options..)?).into_iter().find(|(code, _)| *code == PROCESS_OPTION)?;
        self.u32(found.1, 0)
    }
}

/// What the capture says about processes; nothing for a .pcap file, which cannot say.
pub(crate) fn read(path: &Path) -> Result<Owners> {
    Ok(parse(BufReader::with_capacity(1 << 20, std::fs::File::open(path)?))?)
}

fn parse(mut input: impl Read) -> std::io::Result<Owners> {
    let mut owners = Owners::default();
    let mut order = Order { little: true };
    let mut body = Vec::new();
    let mut head = [0u8; 8];
    let mut first = true;
    // A cut-off file ends the reading; what came before the cut still counts.
    while input.read_exact(&mut head).is_ok() {
        let section = head[..4] == SECTION;
        if first && !section {
            break;
        }
        first = false;
        let mut read = 8;
        if section {
            let mut magic = [0u8; 4];
            if input.read_exact(&mut magic).is_err() {
                break;
            }
            order.little = match magic {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => break,
            };
            read = 12;
        }
        let (Some(kind), Some(size)) = (order.u32(&head, 0), order.u32(&head, 4)) else { break };
        if size < 12 || size % 4 != 0 || u64::from(size) < read {
            break;
        }
        let left = u64::from(size) - read;
        let packet = matches!(kind, OBSOLETE_PACKET | SIMPLE_PACKET | ENHANCED_PACKET | CUSTOM | CUSTOM_NOT_COPIED);
        if !section && packet {
            owners.pids.push(NOBODY);
        }
        if section || size > LARGEST || !matches!(kind, ENHANCED_PACKET | CUSTOM | CUSTOM_NOT_COPIED) {
            if std::io::copy(&mut input.by_ref().take(left), &mut std::io::sink())? != left {
                break;
            }
            continue;
        }
        body.resize(left as usize, 0);
        if input.read_exact(&mut body).is_err() {
            break;
        }
        // The last four bytes repeat the length.
        let block = &body[..body.len().saturating_sub(4)];
        if kind == ENHANCED_PACKET {
            if let Some(pid) = order.owner(block) {
                *owners.pids.last_mut().expect("just added") = pid;
            }
        } else if owners.processes.len() < MOST_PROCESSES {
            owners.processes.extend(order.process(block));
        }
    }
    Ok(owners)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A pcapng block around `body`.
    pub(crate) fn block(kind: u32, mut body: Vec<u8>) -> Vec<u8> {
        body.resize(body.len().next_multiple_of(4), 0);
        let size = (body.len() as u32 + 12).to_le_bytes();
        [&kind.to_le_bytes(), &size, body.as_slice(), &size].concat()
    }

    fn value(code: u16, data: &[u8]) -> Vec<u8> {
        let mut out = [code.to_le_bytes(), (data.len() as u16).to_le_bytes()].concat();
        out.extend(data);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    pub(crate) fn process_block(pid: u32, parent: u32, name: &str, command: &str, started: u64) -> Vec<u8> {
        let values = [
            value(2, name.as_bytes()),
            value(3, format!("C:\\made-up\\{name}\0").as_bytes()),
            value(4, command.as_bytes()),
            value(5, &parent.to_le_bytes()),
            value(7, b"PC\\someone"),
            value(9, &started.to_le_bytes()),
        ]
        .concat();
        let head = [PROCESS_PEN, PROCESS_RECORD, values.len() as u32 + 8, pid].map(u32::to_le_bytes).concat();
        block(CUSTOM, [head, values].concat())
    }

    /// An Ethernet frame, at `at` microseconds, belonging to process `pid`.
    pub(crate) fn packet_block(at: u64, frame: &[u8], pid: Option<u32>) -> Vec<u8> {
        let mut body = [0, (at >> 32) as u32, at as u32, frame.len() as u32, frame.len() as u32].map(u32::to_le_bytes).concat();
        body.extend(frame);
        body.resize(body.len().next_multiple_of(4), 0);
        if let Some(pid) = pid {
            body.extend(value(PROCESS_OPTION, &[pid, 0].map(u32::to_le_bytes).concat()));
            body.extend([0; 4]);
        }
        block(ENHANCED_PACKET, body)
    }

    pub(crate) fn file(blocks: &[Vec<u8>]) -> Vec<u8> {
        let section = block(0x0a0d_0d0a, [&0x1a2b_3c4du32.to_le_bytes()[..], &[1, 0, 0, 0], &[0xff; 8]].concat());
        let interface = block(1, [1, 0, 0xff, 0xff, 0, 0].map(u16::to_le_bytes).concat());
        [section, interface, blocks.concat()].concat()
    }

    #[test]
    fn processes_and_their_packets_are_read_and_nonsense_stops_it() {
        let data = file(&[
            process_block(100, 4, "a.exe", "a.exe\0-x\0", 7),
            packet_block(1, b"one", Some(100)),
            packet_block(2, b"two22", None),
            packet_block(3, b"three", Some(200)),
        ]);
        let owners = parse(data.as_slice()).unwrap();
        let p = &owners.processes[0];
        assert_eq!((p.pid, p.parent, p.name.as_str(), p.command_line.as_str(), p.started), (100, Some(4), "a.exe", "a.exe -x", Some(7)));
        // The process block counts as a frame, as tshark counts it.
        assert_eq!((owners.records(), owners.of(2), owners.of(3), owners.of(4), owners.of(9)), (4, Some(100), None, Some(200), None));
        for length in 0..data.len() {
            parse(&data[..length]).unwrap();
        }
        let mut broken = data.clone();
        let at = broken.len() - 30;
        broken[at..].fill(0xff);
        parse(broken.as_slice()).unwrap();
        assert!(parse(b"\xd4\xc3\xb2\xa1 a plain pcap".as_slice()).unwrap().is_empty());
    }
}
