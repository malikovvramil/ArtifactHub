//! Authenticode checks with Windows' own verifier. Nothing goes online: revocation is not
//! checked, and only certificates and catalogs already on this computer are used.
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::mem::{size_of, zeroed};
use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::Catalog::*;
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::*;

pub const CHANGED: &str = "changed after signing";
pub const BLOCKED: &str = "publisher blocked";
pub const PADDED: &str = "signed, extra data inside the signature";

pub struct Signature {
    pub status: &'static str,
    pub signer: String,
}

/// The file is only read, never run.
pub fn check(file: &Path) -> Signature {
    judge(file, None)
}

/// The same for a file that is already open. One that Windows is to delete when it is closed
/// can only be read through that handle.
pub fn check_open(file: &Path, open: &File) -> Signature {
    judge(file, Some(open))
}

fn judge(file: &Path, open: Option<&File>) -> Signature {
    let (code, signer) = verify(file, open);
    let status = match code {
        0 => "valid",
        0x800B_0100 | 0x800B_0003 | 0x800B_0001 => "no signature found",
        0x8009_6010 => CHANGED,
        0x800B_0101 => "certificate expired",
        0x800B_0109 | 0x800B_010A => "certificate not trusted",
        0x800B_0111 => BLOCKED,
        _ => "could not be verified",
    };
    // Most of Windows carries no signature of its own: its hash is listed in a signed catalog.
    if status == "no signature found" {
        if let Some(catalog) = catalog_of(file) {
            let (code, signer) = verify(&catalog, None);
            if code == 0 {
                return Signature { status: "valid (catalog)", signer };
            }
        }
    }
    let extra = status == "valid" && std::fs::read(file).is_ok_and(|data| padded(&data));
    Signature { status: if extra { PADDED } else { status }, signer }
}

/// True when a program's certificate table holds more than its signature. Windows accepts such
/// bytes without checking them (CVE-2013-3900), so they can carry anything.
fn padded(data: &[u8]) -> bool {
    let u16_at = |at: usize| data.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| data.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let table = || {
        let pe = data.starts_with(b"MZ").then(|| u32_at(0x3C)).flatten()?;
        if data.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let optional = pe + 24;
        let directories = match u16_at(optional)? {
            0x10B => optional + 96,
            0x20B => optional + 112,
            _ => return None,
        };
        let (start, size) = (u32_at(directories + 32)?, u32_at(directories + 36)?);
        data.get(start..start.checked_add(size)?)
    };
    let Some(mut rest) = table() else { return false };
    while rest.len() >= 8 {
        let length = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if length < 8 || length > rest.len() {
            break;
        }
        if rest[6..8] != [2, 0] || !only_a_signature(&rest[8..length]) {
            return true;
        }
        rest = &rest[length.next_multiple_of(8).min(rest.len())..];
    }
    rest.iter().any(|b| *b != 0)
}

/// One DER sequence, followed by nothing but alignment zeros.
fn only_a_signature(body: &[u8]) -> bool {
    let end = match body {
        [0x30, n, ..] if *n < 0x80 => 2 + *n as usize,
        [0x30, n @ 0x81..=0x83, rest @ ..] => {
            let count = (*n - 0x80) as usize;
            let Some(length) = rest.get(..count) else { return false };
            2 + count + length.iter().fold(0, |sum, b| sum << 8 | *b as usize)
        }
        _ => return false,
    };
    body.get(end..).is_some_and(|tail| tail.len() < 8 && tail.iter().all(|b| *b == 0))
}

fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn verify(file: &Path, open: Option<&File>) -> (u32, String) {
    let name = wide(file.as_os_str());
    let mut info: WINTRUST_FILE_INFO = unsafe { zeroed() };
    info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    info.pcwszFilePath = name.as_ptr();
    if let Some(open) = open {
        info.hFile = open.as_raw_handle().cast();
    }
    let mut data: WINTRUST_DATA = unsafe { zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: every structure outlives both calls; the second one frees what the first allocated.
    unsafe {
        let code = WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast()) as u32;
        let signer = signer_of(data.hWVTStateData);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast());
        (code, signer)
    }
}

unsafe fn signer_of(state: windows_sys::Win32::Foundation::HANDLE) -> String {
    let provider = WTHelperProvDataFromStateData(state);
    if provider.is_null() {
        return String::new();
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
        return String::new();
    }
    let certificate = (*(*signer).pasCertChain).pCert;
    if certificate.is_null() {
        return String::new();
    }
    let mut name = [0u16; 256];
    let length = CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), name.as_mut_ptr(), 256);
    String::from_utf16_lossy(&name[..length.saturating_sub(1) as usize])
}

/// The catalog on this computer that lists the file's hash.
fn catalog_of(file: &Path) -> Option<PathBuf> {
    let mut handle = std::fs::File::open(file).ok()?;
    for algorithm in ["SHA256", "SHA1"] {
        let name = wide(algorithm.as_ref());
        handle.seek(SeekFrom::Start(0)).ok()?;
        let mut found = None;
        // SAFETY: buffers are sized as passed, and each context is released before returning.
        unsafe {
            let mut admin = 0isize;
            if CryptCATAdminAcquireContext2(&mut admin, null(), name.as_ptr(), null(), 0) == 0 {
                continue;
            }
            let mut hash = [0u8; 64];
            let mut length = hash.len() as u32;
            if CryptCATAdminCalcHashFromFileHandle2(admin, handle.as_raw_handle().cast(), &mut length, hash.as_mut_ptr(), 0) != 0 {
                let catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), length, 0, null_mut());
                if catalog != 0 {
                    let mut info: CATALOG_INFO = zeroed();
                    info.cbStruct = size_of::<CATALOG_INFO>() as u32;
                    if CryptCATCatalogInfoFromContext(catalog, &mut info, 0) != 0 {
                        let end = info.wszCatalogFile.iter().position(|c| *c == 0).unwrap_or(0);
                        found = Some(PathBuf::from(String::from_utf16_lossy(&info.wszCatalogFile[..end])));
                    }
                    CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                }
            }
            CryptCATAdminReleaseContext(admin, 0);
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy_with_a_byte_changed(from: &Path, name: &str) -> PathBuf {
        let mut data = std::fs::read(from).unwrap();
        let middle = data.len() / 2;
        data[middle] ^= 0xFF;
        let to = std::env::temp_dir().join(format!("ah-sig-{name}-{}", std::process::id()));
        std::fs::write(&to, data).unwrap();
        to
    }

    #[test]
    fn bytes_hidden_beside_a_signature_are_noticed() {
        // The smallest header that names a certificate table, and a two byte "signature".
        let program = |certificate: &[u8]| {
            let mut data = vec![0u8; 0x200];
            data[..2].copy_from_slice(b"MZ");
            data[0x3C] = 0x40;
            data[0x40..0x44].copy_from_slice(b"PE\0\0");
            data[0x58..0x5A].copy_from_slice(&0x20Bu16.to_le_bytes());
            let directory = 0x58 + 112 + 32;
            let length = 8 + certificate.len();
            data[directory..directory + 4].copy_from_slice(&0x200u32.to_le_bytes());
            data[directory + 4..directory + 8].copy_from_slice(&(length.next_multiple_of(8) as u32).to_le_bytes());
            data.extend_from_slice(&(length.next_multiple_of(8) as u32).to_le_bytes());
            data.extend_from_slice(&[0, 2, 2, 0]);
            data.extend_from_slice(certificate);
            data.resize(0x200 + length.next_multiple_of(8), 0);
            data
        };
        assert!(!padded(&program(&[0x30, 2, 5, 0])));
        assert!(padded(&program(&[0x30, 2, 5, 0, b'x'])));
        assert!(padded(&program(&[0x30, 2, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])));
        assert!(!padded(b"MZ short"));
    }

    #[test]
    fn windows_files_are_known_and_changed_ones_are_not() {
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let notepad = windows.join("System32").join("notepad.exe");
        let found = check(&notepad);
        assert!(found.status.starts_with("valid"), "{}", found.status);
        assert!(found.signer.contains("Microsoft"), "{}", found.signer);
        let changed = copy_with_a_byte_changed(&notepad, "notepad");
        assert!(!check(&changed).status.starts_with("valid"));
        let _ = std::fs::remove_file(changed);
        // A file with its own signature, when the tools are installed here.
        let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tools");
        let signed = walkdir::WalkDir::new(tool).into_iter().filter_map(|e| e.ok()).find(|e| e.file_name() == "SBECmd.exe");
        if let Some(signed) = signed {
            assert_eq!(check(signed.path()).status, "valid");
            let changed = copy_with_a_byte_changed(signed.path(), "sbecmd");
            assert_eq!(check(&changed).status, CHANGED);
            let _ = std::fs::remove_file(changed);
        } else {
            crate::toolmgr::skipped("a program with its own signature: SBECmd.exe is not in tools\\");
        }
    }
}
