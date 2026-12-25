//! Local accounts, cached domain logons and LSA secrets, from the SAM, SECURITY and SYSTEM
//! hives of one computer. The files are only read, and nothing here tries to recover a password.
use crate::hive::Hive;
use crate::ntds::{boot_key, decrypt, rc4, since_1601, without_rid, Cipher};
use anyhow::{anyhow, bail, Context, Result};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::path::Path;

/// Text Windows mixes into the keys of the SAM, each with its closing zero.
const QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
const DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";
const NOT_OPENED: &str = "could not be opened";

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// A Windows time, 100 ns steps since 1601, as text.
fn time_at(data: &[u8], at: usize) -> String {
    let ticks = data.get(at..at + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
    since_1601(ticks.unwrap_or(0) / 10_000_000)
}

fn utf16(data: &[u8]) -> String {
    let units = data.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut hash = Md5::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// AES in CBC, the data filled up with zeros to whole blocks.
fn aes(key: &[u8], start: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut data = data.to_vec();
    data.resize(data.len().div_ceil(16) * 16, 0);
    decrypt(Cipher::Aes, key, start, &data)
}

/// The key the SAM's hashes are locked with, out of the account domain's "F" value.
fn sam_key(f: &[u8], boot: &[u8; 16]) -> Result<[u8; 16]> {
    let data = f.get(0x68..).filter(|d| d.len() >= 56).context("the SAM key is too short")?;
    let key = match data[0] {
        // RC4, up to Windows 10 1511 and Server 2012 R2; it carries its own check.
        1 => {
            let locked = md5(&[&data[8..24], QWERTY, boot, DIGITS]);
            let plain = rc4(&locked, &data[24..56]);
            if md5(&[&plain[..16], DIGITS, &plain[..16], QWERTY]) != plain[16..32] {
                bail!("the SYSTEM hive does not open this SAM: is it from the same computer?");
            }
            plain
        }
        // AES since then.
        2 => {
            let length = u32_at(data, 12).unwrap_or(0) as usize;
            let body = data.get(32..).and_then(|d| d.get(..length)).filter(|d| d.len() >= 16);
            aes(boot, &data[16..32], body.context("the SAM key is damaged")?)?
        }
        other => bail!("unknown SAM key version {other}"),
    };
    key.get(..16).and_then(|k| k.try_into().ok()).context("the SAM key is damaged")
}

/// One stored hash of a local account: 2 bytes of key number, 2 saying how it is locked, then
/// for RC4 the hash, for AES 4 of offset, 16 of salt and the data. Empty when none is stored.
fn sam_hash(stored: &[u8], key: &[u8; 16], rid: u32, word: &[u8]) -> String {
    let middle = match stored.get(2) {
        Some(1) if stored.len() >= 20 => Some(rc4(&md5(&[key, &rid.to_le_bytes(), word]), &stored[4..20])),
        Some(2) if stored.len() >= 40 => aes(key, &stored[8..24], &stored[24..]).ok(),
        // Only the header: the account has no such hash.
        None | Some(1 | 2) => return String::new(),
        Some(_) => None,
    };
    middle.and_then(|m| without_rid(&m, rid)).map(|h| hex(&h)).unwrap_or_else(|| NOT_OPENED.to_string())
}

/// User, RID, Enabled, NTHash, LMHash, LastLogon, PasswordSet.
fn accounts(sam: &Hive, boot: &[u8; 16]) -> Result<Vec<Vec<String>>> {
    let domain = r"SAM\Domains\Account";
    let key = sam_key(&sam.raw(domain, "F")?, boot)?;
    let users = format!(r"{domain}\Users");
    let mut found = Vec::new();
    for subkey in sam.key(&users)?.subkeys {
        // Beside one key per RID there is only "Names".
        let Ok(rid) = u32::from_str_radix(&subkey, 16) else { continue };
        let path = format!(r"{users}\{subkey}");
        let (Ok(f), Ok(v)) = (sam.raw(&path, "F"), sam.raw(&path, "V")) else { continue };
        // "V" starts with a table of places; they count from the end of that table.
        let field = |at: usize| -> &[u8] {
            let part = || {
                let start = (u32_at(&v, at)? as usize).checked_add(0xCC)?;
                v.get(start..start.checked_add(u32_at(&v, at + 4)? as usize)?)
            };
            part().unwrap_or_default()
        };
        let enabled = match f.get(0x38) {
            Some(flags) if flags & 1 == 0 => "Yes",
            Some(_) => "No",
            None => "",
        };
        found.push((
            rid,
            vec![
                utf16(field(0x0C)),
                rid.to_string(),
                enabled.to_string(),
                sam_hash(field(0xA8), &key, rid, b"NTPASSWORD\0"),
                sam_hash(field(0x9C), &key, rid, b"LMPASSWORD\0"),
                time_at(&f, 8),
                time_at(&f, 24),
            ],
        ));
    }
    found.sort_by_key(|a| a.0);
    Ok(found.into_iter().map(|a| a.1).collect())
}

/// One value locked by the LSA, from Windows Vista on: a 28 byte header, 32 of salt, then
/// AES-256 one block at a time. Inside: the length, 12 bytes, the secret.
fn lsa_open(value: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    let (salt, data) = value
        .get(28..)
        .filter(|v| v.len() >= 48)
        .map(|v| v.split_at(32))
        .context("the secret is too short")?;
    let mut sha = Sha256::new();
    sha.update(key);
    for _ in 0..1000 {
        sha.update(salt);
    }
    let data = &data[..data.len() / 16 * 16];
    let mut plain = aes(&sha.finalize(), &[0; 16], data)?;
    // Windows only offers chaining here; taking the chain out again gives single blocks.
    for (byte, before) in plain.iter_mut().skip(16).zip(data) {
        *byte ^= before;
    }
    let length = u32_at(&plain, 0).context("the secret is damaged")? as usize;
    let secret = plain.get(16..).and_then(|p| p.get(..length));
    Ok(secret.context("the secret did not open")?.to_vec())
}

/// The LSA's own key, which its secrets are locked with.
fn lsa_key(security: &Hive, boot: &[u8; 16]) -> Result<Vec<u8>> {
    let list = security
        .raw(r"Policy\PolEKList", "")
        .map_err(|_| anyhow!("no PolEKList: LSA secrets of Windows before Vista are not read"))?;
    let open = lsa_open(&list, boot)?;
    Ok(open.get(52..84).context("the LSA key is damaged")?.to_vec())
}

/// Keys, and the computer account's random password: hex even when they happen to print.
const BINARY: [&str; 3] = ["$MACHINE.ACC", "DPAPI_SYSTEM", "NL$KM"];

/// The secret as text when it reads as text (UTF-16), else as hex. Random bytes decode to
/// all sorts of scripts, so only the common ones count as text.
fn readable(name: &str, secret: &[u8]) -> String {
    if secret.len().is_multiple_of(2) && !BINARY.iter().any(|b| b.eq_ignore_ascii_case(name)) {
        let text = utf16(secret);
        let text = text.trim_end_matches('\0');
        let common = |c: char| matches!(c, ' '..='~' | '\u{a0}'..='\u{5ff}' | '\t' | '\r' | '\n');
        if !text.is_empty() && text.chars().all(common) {
            return text.to_string();
        }
    }
    hex(secret)
}

/// Name, Value, Updated.
fn secrets(security: &Hive, key: &[u8]) -> Result<Vec<Vec<String>>> {
    let mut found = Vec::new();
    for name in security.key(r"Policy\Secrets")?.subkeys {
        let path = format!(r"Policy\Secrets\{name}");
        let Ok(value) = security.raw(&format!(r"{path}\CurrVal"), "") else { continue };
        if value.is_empty() {
            continue;
        }
        let open = lsa_open(&value, key).map(|s| readable(&name, &s)).unwrap_or_else(|_| NOT_OPENED.to_string());
        let updated = security.raw(&format!(r"{path}\CupdTime"), "").map(|t| time_at(&t, 0)).unwrap_or_default();
        found.push(vec![name, open, updated]);
    }
    Ok(found)
}

/// How often the cached hash is stretched.
fn iterations(stored: Option<u32>) -> u32 {
    match stored {
        None => 10240,
        Some(n) if n > 10240 => n & !0x3ff,
        Some(n) => n * 1024,
    }
}

/// One cache entry: 96 bytes of lengths and keys, then the locked part, which holds the hash
/// and, from byte 72, the names, each filled up to four bytes. None for an empty slot.
fn cached_entry(entry: &[u8], key: &[u8]) -> Option<(String, String, String)> {
    let iv = entry.get(64..80).filter(|iv| iv.iter().any(|b| *b != 0))?;
    if u32_at(entry, 48)? & 1 == 0 {
        return None;
    }
    let length = |at: usize| Some(usize::from(u16::from_le_bytes(entry.get(at..at + 2)?.try_into().ok()?)));
    let (user, domain, dns) = (length(0)?, length(2)?, length(60)?);
    let plain = aes(key, iv, entry.get(96..)?).ok()?;
    let names = plain.get(72..)?;
    let after = |n: usize| n.div_ceil(4) * 4;
    let text = |start: usize, len: usize| names.get(start..start + len).map(utf16);
    let full = text(after(user) + after(domain), dns).filter(|d| !d.is_empty());
    let domain = full.or_else(|| text(after(user), domain))?;
    Some((text(0, user)?, domain, hex(plain.get(..16)?)))
}

/// User, Domain, DCC2, Iterations.
fn cached(security: &Hive, key: &[u8]) -> Result<Vec<Vec<String>>> {
    // A computer that never cached a logon may have neither the key nor its secret.
    let Ok(cache) = security.key("Cache") else { return Ok(Vec::new()) };
    let stored = security.raw("Cache", "NL$IterationCount").ok().and_then(|v| u32_at(&v, 0));
    let slots: Vec<Vec<u8>> = cache
        .values
        .iter()
        .filter(|v| v.name.strip_prefix("NL$").is_some_and(|n| n.parse::<u32>().is_ok()))
        .filter_map(|v| security.raw("Cache", &v.name).ok())
        .filter(|e| e.get(64..80).is_some_and(|iv| iv.iter().any(|b| *b != 0)))
        .collect();
    if slots.is_empty() {
        return Ok(Vec::new());
    }
    let secret = security.raw(r"Policy\Secrets\NL$KM\CurrVal", "").context("the key of the logon cache is missing")?;
    let secret = lsa_open(&secret, key)?;
    let cache_key = secret.get(..16).context("the key of the logon cache is damaged")?;
    let rounds = iterations(stored).to_string();
    Ok(slots
        .iter()
        .filter_map(|entry| cached_entry(entry, cache_key))
        .map(|(user, domain, hash)| vec![user, domain, hash, rounds.clone()])
        .collect())
}

/// Writes sam_accounts.csv, lsa_secrets.csv and cached_logons.csv. The SECURITY and SYSTEM
/// hives are the ones beside the SAM.
pub fn parse(sam: &Path, out: &Path) -> Result<()> {
    let folder = sam.parent().context("the SAM hive has no folder")?;
    let system = Hive::open(&folder.join("SYSTEM")).context("the SYSTEM hive beside the SAM could not be read")?;
    let boot = boot_key(&system)?;
    let mut problems = Vec::new();

    match Hive::open_with_logs(sam).and_then(|sam| accounts(&sam, &boot)) {
        Ok(rows) => {
            let header = ["User", "RID", "Enabled", "NTHash", "LMHash", "LastLogon", "PasswordSet"];
            crate::native::write_csv(&out.join("sam_accounts.csv"), &header, &rows)?;
        }
        Err(e) => problems.push(format!("SAM: {e:#}")),
    }

    let security = Hive::open_with_logs(&folder.join("SECURITY"))
        .and_then(|hive| lsa_key(&hive, &boot).map(|key| (hive, key)));
    match security {
        Ok((security, key)) => {
            match secrets(&security, &key) {
                Ok(rows) => {
                    let header = ["Name", "Value", "Updated"];
                    crate::native::write_csv(&out.join("lsa_secrets.csv"), &header, &rows)?;
                }
                Err(e) => problems.push(format!("LSA secrets: {e:#}")),
            }
            match cached(&security, &key) {
                Ok(rows) => {
                    let header = ["User", "Domain", "DCC2", "Iterations"];
                    crate::native::write_csv(&out.join("cached_logons.csv"), &header, &rows)?;
                }
                Err(e) => problems.push(format!("Cached logons: {e:#}")),
            }
        }
        Err(e) => problems.push(format!("SECURITY: {e:#}")),
    }
    if !problems.is_empty() {
        bail!("{}", problems.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_text_or_hex() {
        let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(readable("DefaultPassword", &wide("Made-up 1!\0")), "Made-up 1!");
        assert_eq!(readable("$MACHINE.ACC", &wide("ab")), "61006200");
        assert_eq!(readable("other", &[0x01, 0x00, 0xfd, 0xf6]), "0100fdf6");
        assert_eq!(readable("other", &[0x41]), "41");
        assert_eq!(iterations(None), 10240);
        assert_eq!(iterations(Some(10)), 10240);
        assert_eq!(iterations(Some(20000)), 19456);
    }

    #[test]
    fn a_missing_hash_is_left_empty() {
        let key = [7; 16];
        assert_eq!(sam_hash(&[], &key, 1000, b"NTPASSWORD\0"), "");
        assert_eq!(sam_hash(&[1, 0, 1, 0], &key, 1000, b"NTPASSWORD\0"), "");
        assert_eq!(sam_hash(&[1, 0, 9, 0], &key, 1000, b"NTPASSWORD\0"), NOT_OPENED);
    }

    /// Slots that are not in use give nothing, and a short entry is no trouble.
    #[test]
    fn empty_cache_slots_are_skipped() {
        assert!(cached_entry(&[0; 200], &[0; 16]).is_none());
        assert!(cached_entry(&[1; 40], &[0; 16]).is_none());
    }
}
