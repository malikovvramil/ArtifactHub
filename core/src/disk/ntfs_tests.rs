//! `Disk` on NTFS, from a raw image and from an E01. Both are built here from made-up content.

use super::*;
use flate2::{write::ZlibEncoder, Compression};

const CLUSTER: usize = 1024;
const RECORD: usize = 1024;
const CLUSTERS: usize = 192;
const MFT: usize = 4;
const MFT_RECORDS: usize = 32;
const UPCASE: usize = 40;
const INDEX: usize = 170;

fn put(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn aligned(length: usize) -> usize {
    length.next_multiple_of(8)
}

/// The fields every attribute starts with, then its name.
fn header(kind: u32, name: &str, name_at: usize, length: usize) -> Vec<u8> {
    let mut a = vec![0u8; length];
    put(&mut a, 0, &kind.to_le_bytes());
    put(&mut a, 4, &(length as u32).to_le_bytes());
    a[9] = name.encode_utf16().count() as u8;
    put(&mut a, 10, &(name_at as u16).to_le_bytes());
    put(&mut a, name_at, &utf16(name));
    a
}

fn resident(kind: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let at = aligned(24 + utf16(name).len());
    let mut a = header(kind, name, 24, aligned(at + value.len()));
    put(&mut a, 16, &(value.len() as u32).to_le_bytes());
    put(&mut a, 20, &(at as u16).to_le_bytes());
    put(&mut a, at, value);
    a
}

/// `runs` are (first cluster, how many), in the order of the content.
fn non_resident(kind: u32, name: &str, runs: &[(usize, usize)], size: usize) -> Vec<u8> {
    let mut list = Vec::new();
    let mut previous = 0i32;
    for &(first, count) in runs {
        // Four bytes of length and four of distance from the run before, which may be negative.
        list.push(0x44);
        list.extend((count as u32).to_le_bytes());
        list.extend((first as i32 - previous).to_le_bytes());
        previous = first as i32;
    }
    list.push(0);
    let at = aligned(64 + utf16(name).len());
    let mut a = header(kind, name, 64, aligned(at + list.len()));
    a[8] = 1;
    let clusters: usize = runs.iter().map(|run| run.1).sum();
    put(&mut a, 24, &(clusters as u64 - 1).to_le_bytes());
    put(&mut a, 32, &(at as u16).to_le_bytes());
    put(&mut a, 40, &((clusters * CLUSTER) as u64).to_le_bytes());
    put(&mut a, 48, &(size as u64).to_le_bytes());
    put(&mut a, 56, &(size as u64).to_le_bytes());
    put(&mut a, at, &list);
    a
}

/// The last two bytes of each sector are kept aside and replaced by a number, as NTFS stores records.
fn protect(record: &mut [u8], array: usize) {
    let number = [1, 0];
    put(record, 4, &(array as u16).to_le_bytes());
    put(record, 6, &(record.len() as u16 / 512 + 1).to_le_bytes());
    put(record, array, &number);
    for sector in 0..record.len() / 512 {
        let end = sector * 512 + 510;
        let kept = [record[end], record[end + 1]];
        put(record, array + 2 + sector * 2, &kept);
        put(record, end, &number);
    }
}

fn record(volume: &mut [u8], number: usize, directory: bool, attributes: &[Vec<u8>]) {
    let data = &mut volume[MFT * CLUSTER + number * RECORD..][..RECORD];
    put(data, 0, b"FILE");
    put(data, 16, &1u16.to_le_bytes());
    put(data, 18, &1u16.to_le_bytes());
    put(data, 20, &56u16.to_le_bytes());
    put(data, 22, &(if directory { 3u16 } else { 1 }).to_le_bytes());
    put(data, 28, &(RECORD as u32).to_le_bytes());
    let mut at = 56;
    for attribute in attributes {
        put(data, at, attribute);
        at += attribute.len();
    }
    put(data, at, &[0xFF; 4]);
    put(data, 24, &(at as u32 + 8).to_le_bytes());
    protect(data, 48);
}

/// Windows file time of a Unix second, with .123456 of a second on top.
fn ticks(seconds: u64) -> u64 {
    116_444_736_000_000_000 + seconds * 10_000_000 + 1_234_560
}

/// $STANDARD_INFORMATION. Each record is created a minute after the one before it, from
/// 2023-11-14 22:13:20 for record 24; modified an hour later and accessed a day later.
fn information(number: u64) -> Vec<u8> {
    let created = 1_700_000_000 + (number - 24) * 60;
    let mut value = vec![0u8; 48];
    put(&mut value, 0, &ticks(created).to_le_bytes());
    put(&mut value, 8, &ticks(created + 3600).to_le_bytes());
    put(&mut value, 16, &ticks(created + 7200).to_le_bytes());
    put(&mut value, 24, &ticks(created + 86400).to_le_bytes());
    resident(0x10, "", &value)
}

/// A directory entry. Namespace 1 is the long name, 2 the short one, 3 a name that is both. The times
/// and size in the key stay zero: the listing has to take them from the file's own record.
fn named(number: u64, name: &str, namespace: u8) -> Vec<u8> {
    let key = 66 + utf16(name).len();
    let mut e = vec![0u8; aligned(16 + key)];
    let length = e.len() as u16;
    put(&mut e, 0, &(number | 1 << 48).to_le_bytes());
    put(&mut e, 8, &length.to_le_bytes());
    put(&mut e, 10, &(key as u16).to_le_bytes());
    e[16 + 64] = name.encode_utf16().count() as u8;
    e[16 + 65] = namespace;
    put(&mut e, 16 + 66, &utf16(name));
    e
}

/// The entry that ends a node, which may lead to a node further down.
fn last(below: Option<u64>) -> Vec<u8> {
    let mut e = vec![0u8; if below.is_some() { 24 } else { 16 }];
    let length = e.len() as u16;
    put(&mut e, 8, &length.to_le_bytes());
    e[12] = 2;
    if let Some(cluster) = below {
        e[12] = 3;
        put(&mut e, 16, &cluster.to_le_bytes());
    }
    e
}

/// $INDEX_ROOT of a folder. A large one goes on in $INDEX_ALLOCATION.
fn index_root(entries: &[u8], large: bool) -> Vec<u8> {
    let mut value = vec![0u8; 32];
    put(&mut value, 0, &0x30u32.to_le_bytes());
    put(&mut value, 4, &1u32.to_le_bytes());
    put(&mut value, 8, &(CLUSTER as u32).to_le_bytes());
    value[12] = 1;
    put(&mut value, 16, &16u32.to_le_bytes());
    put(&mut value, 20, &(16 + entries.len() as u32).to_le_bytes());
    put(&mut value, 24, &(16 + entries.len() as u32).to_le_bytes());
    value[28] = u8::from(large);
    value.extend_from_slice(entries);
    resident(0x90, "$I30", &value)
}

/// `big.bin`: no two clusters of it are alike.
fn big() -> Vec<u8> {
    (0..3000u32).map(|i| (i % 251) as u8).collect()
}

/// A volume with a resident file, a fragmented one and a folder holding a file with a second stream.
fn volume() -> Vec<u8> {
    let mut v = vec![0u8; CLUSTERS * CLUSTER];

    put(&mut v, 0, &[0xEB, 0x52, 0x90]);
    put(&mut v, 3, b"NTFS    ");
    put(&mut v, 11, &512u16.to_le_bytes());
    v[13] = (CLUSTER / 512) as u8;
    v[21] = 0xF8;
    let sectors = (CLUSTERS * CLUSTER / 512 - 1) as u64;
    put(&mut v, 40, &sectors.to_le_bytes());
    put(&mut v, 48, &(MFT as u64).to_le_bytes());
    put(&mut v, 56, &2u64.to_le_bytes());
    v[64] = 0xF6; // 2^10 bytes a file record.
    v[68] = 1; // One cluster an index record.
    put(&mut v, 72, &0x1234_5678u64.to_le_bytes());
    put(&mut v, 510, &[0x55, 0xAA]);

    let mft = non_resident(0x80, "", &[(MFT, MFT_RECORDS)], MFT_RECORDS * RECORD);
    record(&mut v, 0, false, &[mft]);

    // The root: itself, then the names in the order NTFS sorts them. One file has a short name too.
    let root = [named(5, ".", 3), named(25, "big.bin", 3), named(26, "Documents", 3), named(24, "hello.txt", 1)];
    let mut root = root.concat();
    root.extend(named(24, "HELLO~1.TXT", 2));
    root.extend(last(None));
    record(&mut v, 5, true, &[index_root(&root, false)]);

    // $UpCase: only the letters a to z have a capital here.
    let upcase = non_resident(0x80, "", &[(UPCASE, 128)], 128 * CLUSTER);
    record(&mut v, 10, false, &[upcase]);
    for c in 0..=u16::MAX {
        let upper = if (97..=122).contains(&c) { c - 32 } else { c };
        put(&mut v, UPCASE * CLUSTER + usize::from(c) * 2, &upper.to_le_bytes());
    }

    record(&mut v, 24, false, &[information(24), resident(0x80, "", b"Hello from a made-up file.\r\n")]);

    // The third cluster of big.bin lies before the first two; what follows its end is not part of it.
    let runs = [(180, 2), (175, 1)];
    record(&mut v, 25, false, &[information(25), non_resident(0x80, "", &runs, big().len())]);
    v[175 * CLUSTER..176 * CLUSTER].fill(0xEE);
    put(&mut v, 180 * CLUSTER, &big()[..2 * CLUSTER]);
    put(&mut v, 175 * CLUSTER, &big()[2 * CLUSTER..]);

    // Documents keeps its entries outside its record, in an index record.
    let allocation = non_resident(0xA0, "$I30", &[(INDEX, 1)], CLUSTER);
    record(&mut v, 26, true, &[information(26), index_root(&last(Some(0)), true), allocation]);
    let entries = [named(27, "notes.txt", 3), last(None)].concat();
    let node = &mut v[INDEX * CLUSTER..][..CLUSTER];
    put(node, 0, b"INDX");
    put(node, 24, &24u32.to_le_bytes());
    put(node, 28, &(24 + entries.len() as u32).to_le_bytes());
    put(node, 32, &(CLUSTER as u32 - 24).to_le_bytes());
    put(node, 48, &entries);
    protect(node, 40);

    let notes = resident(0x80, "", b"Made-up notes.");
    let zone = resident(0x80, "Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\n");
    record(&mut v, 27, false, &[information(27), notes, zone]);

    // NTFS keeps a copy of the boot sector at the very end.
    let end = v.len() - 512;
    v.copy_within(0..512, end);
    v
}

fn adler32(data: &[u8]) -> u32 {
    let (a, b) = data.iter().fold((1u32, 0u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    b << 16 | a
}

/// Append one E01 section: its descriptor, then what it holds.
fn section(image: &mut Vec<u8>, kind: &str, body: &[u8]) {
    let mut descriptor = [0u8; 76];
    put(&mut descriptor, 0, kind.as_bytes());
    let size = 76 + body.len() as u64;
    // The last section points at itself.
    let next = image.len() as u64 + if kind == "done" { 0 } else { size };
    put(&mut descriptor, 16, &next.to_le_bytes());
    put(&mut descriptor, 24, &size.to_le_bytes());
    let check = adler32(&descriptor[..72]);
    put(&mut descriptor, 72, &check.to_le_bytes());
    image.extend(descriptor);
    image.extend_from_slice(body);
}

/// The data in an E01 of one segment, every second chunk of it compressed.
fn e01(data: &[u8]) -> Vec<u8> {
    const CHUNK: usize = 64 * 512;
    let mut image = b"EVF\x09\x0D\x0A\xFF\x00\x01\x01\x00\x00\x00".to_vec();

    let mut description = vec![0u8; 1052];
    description[0] = 1;
    put(&mut description, 4, &(data.len().div_ceil(CHUNK) as u32).to_le_bytes());
    put(&mut description, 8, &64u32.to_le_bytes());
    put(&mut description, 12, &512u32.to_le_bytes());
    put(&mut description, 16, &(data.len() as u64 / 512).to_le_bytes());
    let check = adler32(&description[..1048]);
    put(&mut description, 1048, &check.to_le_bytes());
    section(&mut image, "volume", &description);

    // A chunk is stored either compressed, or as it is with its checksum after it.
    let start = image.len() + 76;
    let mut stored = Vec::new();
    let mut offsets = Vec::new();
    for (number, chunk) in data.chunks(CHUNK).enumerate() {
        let at = (start + stored.len()) as u32;
        if number % 2 == 0 {
            offsets.extend(at.to_le_bytes());
            stored.extend_from_slice(chunk);
            stored.extend(adler32(chunk).to_le_bytes());
        } else {
            offsets.extend((at | 0x8000_0000).to_le_bytes());
            let mut packed = ZlibEncoder::new(Vec::new(), Compression::default());
            packed.write_all(chunk).unwrap();
            stored.extend(packed.finish().unwrap());
        }
    }
    section(&mut image, "sectors", &stored);

    let mut table = vec![0u8; 24];
    put(&mut table, 0, &(offsets.len() as u32 / 4).to_le_bytes());
    let check = adler32(&table[..16]);
    put(&mut table, 16, &check.to_le_bytes());
    table.extend_from_slice(&offsets);
    table.extend(adler32(&offsets).to_le_bytes());
    section(&mut image, "table", &table);
    section(&mut image, "done", &[]);
    image
}

/// Write the image to a temporary file, open it and check all that is in it.
fn check(extension: &str, image: &[u8], kind: &str) {
    let name = format!("artifacthub-ntfs-{}.{extension}", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, image).unwrap();
    assert!(is_image(&path));
    assert_eq!(looks_like(&path), Some(kind));
    let disk = Disk::open(&path).unwrap();
    assert!(disk.notes.is_empty(), "{:?}", disk.notes);

    let listed: Vec<_> = disk.files.iter().map(|f| (f.path.as_str(), f.size, f.record)).collect();
    assert_eq!(
        listed,
        [
            ("big.bin", 3000, 25),
            ("hello.txt", 28, 24),
            ("Documents/notes.txt", 14, 27),
            ("Documents/notes.txt:Zone.Identifier", 26, 27),
        ]
    );

    let times: Vec<_> =
        disk.files.iter().map(|f| [&f.created, &f.modified, &f.accessed].map(|t| t.as_deref().unwrap())).collect();
    let notes = ["2023-11-14 22:16:20.123456", "2023-11-14 23:16:20.123456", "2023-11-15 22:16:20.123456"];
    assert_eq!(
        times,
        [
            ["2023-11-14 22:14:20.123456", "2023-11-14 23:14:20.123456", "2023-11-15 22:14:20.123456"],
            ["2023-11-14 22:13:20.123456", "2023-11-14 23:13:20.123456", "2023-11-15 22:13:20.123456"],
            notes,
            notes,
        ]
    );

    let content: Vec<_> = (0..disk.files.len())
        .map(|i| {
            let mut out = Vec::new();
            disk.copy_to(i, &mut out).unwrap();
            out
        })
        .collect();
    assert_eq!(content[0], big());
    assert_eq!(content[1], b"Hello from a made-up file.\r\n");
    assert_eq!(content[2], b"Made-up notes.");
    assert_eq!(content[3], b"[ZoneTransfer]\r\nZoneId=3\r\n");

    drop(disk);
    std::fs::remove_file(&path).unwrap();
}

/// A file whose runs end before the size it is listed with must not pass for the whole one.
#[test]
fn a_file_shorter_than_listed_is_an_error() {
    let mut image = volume();
    record(&mut image, 25, false, &[information(25), non_resident(0x80, "", &[(180, 2)], big().len())]);
    let path = std::env::temp_dir().join(format!("artifacthub-ntfs-short-{}.raw", std::process::id()));
    std::fs::write(&path, image).unwrap();
    let disk = Disk::open(&path).unwrap();
    let why = disk.copy_to(0, &mut Vec::new()).unwrap_err().to_string();
    assert_eq!(why, "the file is cut short: 2048 of 3000 bytes could be read");
    drop(disk);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn ntfs_volumes_are_read_from_a_raw_image() {
    check("raw", &volume(), "an NTFS disk image");
}

#[test]
fn ntfs_volumes_are_read_behind_a_partition_table() {
    let volume = volume();
    let mut disk = vec![0u8; 63 * 512];
    disk[446 + 4] = 7;
    put(&mut disk, 446 + 8, &63u32.to_le_bytes());
    put(&mut disk, 446 + 12, &(volume.len() as u32 / 512).to_le_bytes());
    put(&mut disk, 510, &[0x55, 0xAA]);
    disk.extend(volume);
    check("dd", &disk, "a disk image with a partition table");
}

#[test]
fn ntfs_volumes_are_read_from_an_e01() {
    check("E01", &e01(&volume()), "an E01 disk image");
}
