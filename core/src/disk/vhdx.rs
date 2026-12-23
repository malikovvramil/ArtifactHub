//! VHDX virtual disks (what KAPE and Hyper-V write), read as the disk they hold without mounting.
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const KB: u64 = 1024;

// Identifiers from the VHDX specification, in the byte order they have in the file.
const BAT: [u8; 16] = [0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08];
const METADATA: [u8; 16] = [0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E];
const FILE_PARAMETERS: [u8; 16] = [0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B];
const DISK_SIZE: [u8; 16] = [0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8];
const SECTOR_SIZE: [u8; 16] = [0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F];

pub struct Vhdx {
    file: File,
    block: u64,
    /// Data blocks between two sector bitmap entries of the table.
    chunk: u64,
    size: u64,
    table: Vec<u64>,
    at: u64,
    /// It was not closed cleanly: its last writes are still in the log, which is not replayed.
    pub dirty: bool,
}

fn u32at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn u64at(data: &[u8], at: usize) -> u64 {
    u64::from(u32at(data, at)) | u64::from(u32at(data, at + 4)) << 32
}

fn read_exactly(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut data = vec![0u8; len];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut data).context("the VHDX file is cut short")?;
    Ok(data)
}

impl Vhdx {
    pub fn open(path: &Path) -> Result<Vhdx> {
        let mut file = File::open(path)?;
        if read_exactly(&mut file, 0, 8)? != b"vhdxfile" {
            bail!("this is not a VHDX file");
        }
        // Two headers are kept; the one written last counts.
        let dirty = [64, 128]
            .iter()
            .filter_map(|at| read_exactly(&mut file, at * KB, 4096).ok())
            .filter(|header| header.starts_with(b"head"))
            .max_by_key(|header| u64at(header, 8))
            .context("the VHDX has no readable header")?[48..64]
            .iter()
            .any(|b| *b != 0);
        let regions = [192, 256]
            .iter()
            .filter_map(|at| read_exactly(&mut file, at * KB, 64 * KB as usize).ok())
            .find(|table| table.starts_with(b"regi"))
            .context("the VHDX has no region table")?;
        let region = |id: [u8; 16]| {
            (0..(u32at(&regions, 8) as usize).min(2047))
                .map(|i| &regions[16 + i * 32..48 + i * 32])
                .find(|entry| entry[..16] == id)
                .map(|entry| (u64at(entry, 16), u64::from(u32at(entry, 24))))
                .context("the VHDX is missing a region")
        };

        let (metadata, _) = region(METADATA)?;
        let entries = read_exactly(&mut file, metadata, 64 * KB as usize)?;
        if !entries.starts_with(b"metadata") {
            bail!("the VHDX metadata is damaged");
        }
        let mut item = |id: [u8; 16], len: usize| -> Result<Vec<u8>> {
            let at = (0..usize::from(u16::from_le_bytes([entries[10], entries[11]])).min(2047))
                .map(|i| &entries[32 + i * 32..64 + i * 32])
                .find(|entry| entry[..16] == id)
                .context("the VHDX is missing part of its metadata")?;
            read_exactly(&mut file, metadata.saturating_add(u64::from(u32at(at, 16))), len)
        };
        let parameters = item(FILE_PARAMETERS, 8)?;
        let block = u64::from(u32at(&parameters, 0));
        let size = u64at(&item(DISK_SIZE, 8)?, 0);
        let sector = u64::from(u32at(&item(SECTOR_SIZE, 4)?, 0));
        if u32at(&parameters, 4) & 2 != 0 {
            bail!("this VHDX only holds changes to a parent disk, which is not supported");
        }
        if !block.is_power_of_two() || !(1 << 20..=256 << 20).contains(&block) || !matches!(sector, 512 | 4096) || size > 1 << 46 {
            bail!("the VHDX metadata is damaged");
        }
        let chunk = (sector << 23) / block;

        // No longer than its region or the file, whatever size the disk claims to be.
        let (start, length) = region(BAT)?;
        let blocks = size.div_ceil(block);
        let wanted = (blocks + blocks / chunk) * 8;
        let held = file.metadata()?.len().saturating_sub(start);
        let raw = read_exactly(&mut file, start, wanted.min(length).min(held) as usize)?;
        let table = raw.chunks_exact(8).map(|entry| u64at(entry, 0)).collect();
        Ok(Vhdx { file, block, chunk, size, table, at: 0, dirty })
    }
}

impl Read for Vhdx {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.size {
            return Ok(0);
        }
        let (number, inside) = (self.at / self.block, self.at % self.block);
        let room = (buf.len() as u64).min(self.block - inside).min(self.size - self.at) as usize;
        let entry = self.table.get((number + number / self.chunk) as usize).copied().unwrap_or(0);
        // State 6 is a block that is in the file; every other state reads as zeros.
        let done = if entry & 7 == 6 {
            self.file.seek(SeekFrom::Start((entry >> 20 << 20).saturating_add(inside)))?;
            match self.file.read(&mut buf[..room])? {
                0 if room > 0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the VHDX file is cut short")),
                n => n,
            }
        } else {
            buf[..room].fill(0);
            room
        };
        self.at += done as u64;
        Ok(done)
    }
}

impl Seek for Vhdx {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
        };
        self.at = at.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: usize = 1 << 20;

    /// A 3 MB disk in 1 MB blocks: the first and third are stored, the middle one is not.
    fn sample() -> Vec<u8> {
        let mut data = vec![0u8; 5 * MB];
        let mut put = |at: usize, bytes: &[u8]| data[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"vhdxfile");
        put(64 << 10, b"head");
        let regions = 192 << 10;
        put(regions, b"regi");
        put(regions + 8, &2u32.to_le_bytes());
        for (i, (id, start)) in [(METADATA, MB), (BAT, 2 * MB)].into_iter().enumerate() {
            let at = regions + 16 + i * 32;
            put(at, &id);
            put(at + 16, &(start as u64).to_le_bytes());
            put(at + 24, &(MB as u32).to_le_bytes());
        }
        put(MB, b"metadata");
        put(MB + 10, &3u16.to_le_bytes());
        for (i, (id, value)) in [(FILE_PARAMETERS, MB as u64), (DISK_SIZE, 3 * MB as u64), (SECTOR_SIZE, 512)].into_iter().enumerate() {
            let at = MB + 32 + i * 32;
            let offset = 64 * 1024 + i * 16;
            put(at, &id);
            put(at + 16, &(offset as u32).to_le_bytes());
            put(MB + offset, &value.to_le_bytes());
        }
        put(2 * MB, &(3u64 << 20 | 6).to_le_bytes());
        put(2 * MB + 16, &(4u64 << 20 | 6).to_le_bytes());
        put(3 * MB, &[b'a'; MB]);
        put(4 * MB, &[b'c'; MB]);
        data
    }

    #[test]
    fn a_virtual_disk_is_read_block_by_block() {
        let path = std::env::temp_dir().join(format!("artifacthub-vhdx-{}.vhdx", std::process::id()));
        std::fs::write(&path, sample()).unwrap();
        let mut disk = Vhdx::open(&path).unwrap();
        assert!(!disk.dirty);
        let mut all = Vec::new();
        disk.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), 3 * MB);
        assert!(all[..MB].iter().all(|&b| b == b'a'));
        assert!(all[MB..2 * MB].iter().all(|&b| b == 0));
        assert!(all[2 * MB..].iter().all(|&b| b == b'c'));
        drop(disk);
        std::fs::write(&path, &sample()[..MB + 100]).unwrap();
        assert!(Vhdx::open(&path).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
