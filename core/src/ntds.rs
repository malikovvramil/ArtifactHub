//! Domain accounts, their password hashes and group memberships, from a domain controller's
//! ntds.dit and SYSTEM hive. Both files are only read, and nothing here tries to recover a
//! password.
use crate::ese::{number, text, Db, Table, Value};
use crate::hive::Hive;
use anyhow::{bail, Context, Result};
use md5::{Digest, Md5};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

/// The directory names its columns by number.
const COLUMNS: [&str; 13] = [
    "ATTm590045", // sAMAccountName
    "ATTr589970", // objectSid
    "ATTj590126", // sAMAccountType
    "ATTj589832", // userAccountControl
    "ATTk589914", // unicodePwd
    "ATTk589879", // dBCSPwd
    "ATTq589920", // pwdLastSet
    "ATTq589876", // lastLogonTimestamp
    "ATTl131074", // whenCreated
    "ATTk590689", // pekList
    "DNT_col",    // the object's number in this database, which links use
    "ATTj589922", // primaryGroupID
    "ATTm589825", // name
];

/// link_table rows of the "member" attribute carry this number.
const MEMBER_LINK: u64 = 1;
/// Longest name kept for a group or a member; the directory itself allows 256.
const NAME_LIMIT: usize = 256;
/// Most groups written into one account's Groups column.
const GROUPS_SHOWN: usize = 100;
/// Most privileged groups followed through nesting; a real forest has a few dozen.
const PRIVILEGED_LIMIT: usize = 64;

#[derive(Clone, Copy)]
pub(crate) enum Cipher {
    /// AES-128, chained from the given start block.
    Aes,
    /// DES, one block at a time.
    Des,
}

/// Decryption by Windows itself.
#[cfg(windows)]
pub(crate) fn decrypt(cipher: Cipher, key: &[u8], start: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::*;
    let (name, block) = match cipher {
        Cipher::Aes => (BCRYPT_AES_ALGORITHM, 16),
        Cipher::Des => (BCRYPT_DES_ALGORITHM, 8),
    };
    let data = &data[..data.len() / block * block];
    let mut out = vec![0u8; data.len()];
    let mut start = start.to_vec();
    let mut made = 0;
    // SAFETY: every pointer comes with the length of the live buffer it points into, and the
    // two handles are closed before returning.
    let status = unsafe {
        let mut algorithm = std::ptr::null_mut();
        let mut handle = std::ptr::null_mut();
        let mut status = BCryptOpenAlgorithmProvider(&mut algorithm, name, std::ptr::null(), 0);
        if status >= 0 && matches!(cipher, Cipher::Des) {
            let mode: Vec<u16> = "ChainingModeECB\0".encode_utf16().collect();
            status = BCryptSetProperty(algorithm, BCRYPT_CHAINING_MODE, mode.as_ptr().cast(), (mode.len() * 2) as u32, 0);
        }
        if status >= 0 {
            status = BCryptGenerateSymmetricKey(algorithm, &mut handle, std::ptr::null_mut(), 0, key.as_ptr(), key.len() as u32, 0);
        }
        if status >= 0 {
            let (first, length) = if start.is_empty() { (std::ptr::null_mut(), 0) } else { (start.as_mut_ptr(), start.len() as u32) };
            status = BCryptDecrypt(
                handle, data.as_ptr(), data.len() as u32, std::ptr::null(), first, length,
                out.as_mut_ptr(), out.len() as u32, &mut made, 0,
            );
        }
        if !handle.is_null() {
            BCryptDestroyKey(handle);
        }
        if !algorithm.is_null() {
            BCryptCloseAlgorithmProvider(algorithm, 0);
        }
        status
    };
    if status < 0 {
        bail!("Windows could not decrypt (status {status:#x})");
    }
    out.truncate(made as usize);
    Ok(out)
}

#[cfg(not(windows))]
pub(crate) fn decrypt(_: Cipher, _: &[u8], _: &[u8], _: &[u8]) -> Result<Vec<u8>> {
    bail!("password values can only be opened on Windows")
}

pub(crate) fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[usize::from(i)]);
            s.swap(usize::from(i), usize::from(j));
            b ^ s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))]
        })
        .collect()
}

/// RC4 with the MD5 of a key and its salt, the salt taken `times` over.
pub(crate) fn salted_rc4(key: &[u8], salt: &[u8], times: usize, data: &[u8]) -> Vec<u8> {
    let mut md5 = Md5::new();
    md5.update(key);
    for _ in 0..times {
        md5.update(salt);
    }
    rc4(&md5.finalize(), data)
}

/// Windows keeps the boot key as 32 hex digits in a shuffled order.
fn unshuffle(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let raw: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect::<Option<_>>()?;
    Some([8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7].map(|i| raw[i]))
}

/// The key that locks the database's own keys, spread over the class names of four registry keys.
pub(crate) fn boot_key(hive: &Hive) -> Result<[u8; 16]> {
    let current = hive
        .key("Select")?
        .values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case("Current"))
        .and_then(|v| v.data.split(' ').next()?.parse::<u32>().ok())
        .unwrap_or(1);
    let mut pieces = String::new();
    for name in ["JD", "Skew1", "GBG", "Data"] {
        pieces.push_str(&hive.class(&format!("ControlSet{current:03}\\Control\\Lsa\\{name}"))?);
    }
    unshuffle(&pieces).context("the SYSTEM hive has no boot key")
}

/// The keys password values are locked with, out of the domain's "pekList".
fn password_keys(list: &[u8], boot: &[u8; 16]) -> Result<Vec<[u8; 16]>> {
    if list.len() < 24 + 32 + 20 {
        bail!("the password key list is too short");
    }
    let (salt, body) = (&list[8..24], &list[24..]);
    let plain = match list[0] {
        // Up to Windows Server 2012 R2, then from 2016.
        2 => salted_rc4(boot, salt, 1000, body),
        3 => decrypt(Cipher::Aes, boot, salt, body)?,
        other => bail!("unknown password key version {other}"),
    };
    let keys: Vec<[u8; 16]> = plain
        .get(32..)
        .unwrap_or_default()
        .chunks_exact(20)
        .enumerate()
        .take_while(|(n, entry)| entry[..4] == (*n as u32).to_le_bytes())
        .map(|(_, entry)| entry[4..].try_into().expect("16 bytes"))
        .collect();
    if keys.is_empty() {
        bail!("the SYSTEM hive does not open this database: is it from the same computer?");
    }
    Ok(keys)
}

/// Seven bytes spread over the eight a DES key is written as.
pub(crate) fn des_key(s: [u8; 7]) -> [u8; 8] {
    [
        s[0] >> 1,
        (s[0] & 1) << 6 | s[1] >> 2,
        (s[1] & 3) << 5 | s[2] >> 3,
        (s[2] & 7) << 4 | s[3] >> 4,
        (s[3] & 15) << 3 | s[4] >> 5,
        (s[4] & 31) << 2 | s[5] >> 6,
        (s[5] & 63) << 1 | s[6] >> 7,
        s[6] & 127,
    ]
    .map(|b| b << 1)
}

/// One locked password value: 8 bytes saying how, 16 of salt, then the hash, which is also
/// locked with the account's own number (RID).
fn unlock(value: &[u8], keys: &[[u8; 16]], rid: u32) -> Option<[u8; 16]> {
    let key = keys.get(usize::from(*value.get(4)?))?;
    let salt = value.get(8..24)?;
    let middle = if value[0] == 0x13 {
        decrypt(Cipher::Aes, key, salt, value.get(28..44)?).ok()?
    } else {
        salted_rc4(key, salt, 1, value.get(24..40)?)
    };
    without_rid(&middle, rid)
}

/// The last layer of a stored hash: two DES blocks keyed by the account's number.
pub(crate) fn without_rid(middle: &[u8], rid: u32) -> Option<[u8; 16]> {
    let r = rid.to_le_bytes();
    let first = des_key([r[0], r[1], r[2], r[3], r[0], r[1], r[2]]);
    let second = des_key([r[3], r[0], r[1], r[2], r[3], r[0], r[1]]);
    let mut hash = decrypt(Cipher::Des, &first, &[], middle.get(..8)?).ok()?;
    hash.extend(decrypt(Cipher::Des, &second, &[], middle.get(8..16)?).ok()?);
    hash.try_into().ok()
}

/// Seconds since 1601 as text; empty for "never" and for nonsense.
pub(crate) fn since_1601(seconds: u64) -> String {
    seconds
        .checked_sub(11_644_473_600)
        .filter(|s| *s > 0 && *s < 1 << 35)
        .and_then(|s| crate::evidence::unix_time(Ok(UNIX_EPOCH.checked_add(Duration::from_secs(s))?)))
        .unwrap_or_default()
}

/// A directory object, as far as group membership is concerned.
struct Object {
    dnt: u64,
    name: String,
    kind: &'static str,
    sid: Vec<u8>,
    /// The number of the group an account belongs to without being listed in it; 0 for none.
    primary_group: u32,
}

/// Where a group stands among those that give control of a domain or its controllers, most
/// powerful first. They are known by SID, since names can be translated or changed.
fn privilege(sid: &[u8], name: &str) -> Option<usize> {
    // (inside S-1-5-32 rather than a domain, last number)
    const KNOWN: [(bool, u32); 11] = [
        (true, 544),  // Administrators
        (false, 512), // Domain Admins
        (false, 519), // Enterprise Admins
        (false, 518), // Schema Admins
        (true, 548),  // Account Operators
        (true, 549),  // Server Operators
        (true, 551),  // Backup Operators
        (true, 550),  // Print Operators
        (false, 520), // Group Policy Creator Owners
        (false, 526), // Key Admins
        (false, 527), // Enterprise Key Admins
    ];
    let builtin = match (sid.len(), sid.get(8..12)) {
        (16, Some([32, 0, 0, 0])) => true,
        (28, Some([21, 0, 0, 0])) => false,
        _ => return None,
    };
    let rid = u32::from_be_bytes(sid[sid.len() - 4..].try_into().ok()?);
    KNOWN
        .iter()
        .position(|k| *k == (builtin, rid))
        // DnsAdmins has no fixed number.
        .or_else(|| (!builtin && name.eq_ignore_ascii_case("DnsAdmins")).then_some(KNOWN.len()))
}

/// The rows of ntds_groups (Group, Member, MemberType, How), privileged groups first, and for
/// each member the text of its Groups column. `links` are (group, member) object numbers.
fn memberships(objects: &[Object], links: &[(u64, u64)]) -> (Vec<Vec<String>>, HashMap<u64, String>) {
    let by_dnt: HashMap<u64, usize> = objects.iter().enumerate().map(|(i, o)| (o.dnt, i)).collect();
    let by_sid: HashMap<&[u8], usize> =
        objects.iter().enumerate().filter(|(_, o)| o.kind == "Group").map(|(i, o)| (o.sid.as_slice(), i)).collect();
    // (member, group or the number of a primary group that is not there, how)
    let mut found: BTreeSet<(usize, Result<usize, u32>, &str)> = BTreeSet::new();
    for (group, member) in links {
        if let (Some(&group), Some(&member)) = (by_dnt.get(group), by_dnt.get(member)) {
            found.insert((member, Ok(group), "direct"));
        }
    }
    for (member, object) in objects.iter().enumerate() {
        // The group is in the account's own domain: the same SID with another last number.
        let Some(domain) = object.sid.len().checked_sub(4).map(|at| &object.sid[..at]) else { continue };
        if object.primary_group == 0 {
            continue;
        }
        let sid = [domain, &object.primary_group.to_be_bytes()].concat();
        let group = by_sid.get(sid.as_slice()).copied().ok_or(object.primary_group);
        found.insert((member, group, "primary group"));
    }

    // Which privileged groups each group is inside, directly or through other groups.
    let mut inside: HashMap<usize, Vec<usize>> = HashMap::new();
    for (member, group, _) in &found {
        if let Ok(group) = group {
            if objects[*member].kind == "Group" {
                inside.entry(*group).or_default().push(*member);
            }
        }
    }
    let rank = |i: usize| privilege(&objects[i].sid, &objects[i].name);
    let mut through: HashMap<usize, Vec<usize>> = HashMap::new();
    for top in (0..objects.len()).filter(|&i| objects[i].kind == "Group" && rank(i).is_some()).take(PRIVILEGED_LIMIT) {
        let mut waiting = vec![top];
        let mut seen = HashSet::from([top]);
        while let Some(group) = waiting.pop() {
            for &child in inside.get(&group).into_iter().flatten() {
                if seen.insert(child) {
                    through.entry(child).or_default().push(top);
                    waiting.push(child);
                }
            }
        }
    }

    let name = |group: &Result<usize, u32>| match group {
        Ok(i) => objects[*i].name.clone(),
        Err(rid) => format!("RID {rid}"),
    };
    let order = |group: &Result<usize, u32>| (group.ok().and_then(rank).unwrap_or(usize::MAX), name(group).to_lowercase());

    let mut columns = HashMap::new();
    let found: Vec<_> = found.into_iter().collect();
    for of_member in found.chunk_by(|a, b| a.0 == b.0) {
        let member = of_member[0].0;
        let own: HashSet<usize> = of_member.iter().filter_map(|f| f.1.ok()).collect();
        let nested: BTreeSet<usize> = own
            .iter()
            .flat_map(|g| through.get(g).into_iter().flatten().copied())
            .filter(|g| !own.contains(g) && *g != member)
            .collect();
        let mut list: Vec<_> = of_member
            .iter()
            .map(|f| (order(&f.1), name(&f.1)))
            .chain(nested.iter().map(|&g| (order(&Ok(g)), format!("{} (nested)", objects[g].name))))
            .collect();
        list.sort();
        let more = list.len().saturating_sub(GROUPS_SHOWN);
        let mut shown: Vec<String> = list.into_iter().take(GROUPS_SHOWN).map(|g| g.1).collect();
        if more > 0 {
            shown.push(format!("and {more} more"));
        }
        columns.insert(objects[member].dnt, shown.join("; "));
    }

    let mut rows: Vec<_> = found
        .iter()
        .map(|(member, group, how)| {
            let member = &objects[*member];
            let row = vec![name(group), member.name.clone(), member.kind.to_string(), how.to_string()];
            (order(group), member.name.to_lowercase(), row)
        })
        .collect();
    rows.sort();
    (rows.into_iter().map(|r| r.2).collect(), columns)
}

/// The (group, member) object numbers of every membership that is still in force.
fn member_links(db: &mut Db, tables: &[Table]) -> Result<Vec<(u64, u64)>> {
    let table = tables.iter().find(|t| t.name == "link_table").context("the database has no link table")?;
    let columns = ["link_DNT", "backlink_DNT", "link_base", "link_deltime", "link_deactivetime"];
    let (rows, _) = db.rows(table, &columns, 5_000_000)?;
    let value = |v: &Value| match v {
        Value::Bytes(b) => Some(number(b)),
        _ => None,
    };
    Ok(rows
        .iter()
        // A removed member stays in the table for a while, marked with the time of removal.
        .filter(|r| value(&r[2]) == Some(MEMBER_LINK) && matches!((&r[3], &r[4]), (Value::Null, Value::Null)))
        .filter_map(|r| Some((value(&r[0])?, value(&r[1])?)))
        .collect())
}

/// Writes ntds_accounts.csv and ntds_groups.csv. The SYSTEM hive is looked for in the folders above the database.
pub fn parse(database: &Path, out: &Path) -> Result<()> {
    let system = database
        .ancestors()
        .flat_map(|d| [d.join("Windows/System32/config/SYSTEM"), d.join("System32/config/SYSTEM")])
        .find(|p| p.is_file())
        .context("the SYSTEM hive that goes with this database was not found")?;
    let boot = boot_key(&Hive::open(&system)?)?;
    let mut db = Db::open(database)?;
    let tables = db.tables()?;
    let table = tables.iter().find(|t| t.name == "datatable").context("not an Active Directory database")?;
    let links = member_links(&mut db, &tables)?;
    let linked: HashSet<u64> = links.iter().flat_map(|l| [l.0, l.1]).collect();
    let (mut rows, _) = db.rows(table, &COLUMNS, 5_000_000)?;
    let kind = |value: &Value| match value {
        Value::Bytes(b) => match number(b) {
            0x3000_0000 => Some("User"),
            0x3000_0001 => Some("Computer"),
            0x3000_0002 => Some("Trust"),
            _ => None,
        },
        _ => None,
    };
    let group = |value: &Value| match value {
        // Security and distribution groups, global or local, and application groups.
        Value::Bytes(b) => matches!(number(b) & !1, 0x1000_0000 | 0x2000_0000 | 0x4000_0000),
        _ => false,
    };
    rows.retain(|row| {
        kind(&row[2]).is_some()
            || group(&row[2])
            || !matches!(row[9], Value::Null)
            || matches!(&row[10], Value::Bytes(b) if linked.contains(&number(b)))
    });
    db.resolve(table, &mut rows)?;
    let bytes = |value: &Value| match value {
        Value::Bytes(b) => Some(b.clone()),
        _ => None,
    };
    let list = rows.iter().find_map(|row| bytes(&row[9])).context("the database has no password key list")?;
    let keys = password_keys(&list, &boot)?;
    let name = table.column(COLUMNS[0]).context("the database has no account names")?;
    let full_name = table.column(COLUMNS[12]);
    let amount = |value: &Value| bytes(value).map(|b| number(&b)).unwrap_or(0);

    let objects: Vec<Object> = rows
        .iter()
        .filter_map(|row| {
            let dnt = amount(&row[10]);
            let sid = bytes(&row[1]).unwrap_or_default();
            let kind = match kind(&row[2]) {
                Some(kind) => kind,
                None if group(&row[2]) => "Group",
                // Something a group lists that is not an account of this directory.
                None if !linked.contains(&dnt) => return None,
                None if !sid.is_empty() => "Foreign principal",
                None => "Other",
            };
            let shown = bytes(&row[0]).map(|b| text(name, &b)).or_else(|| Some(text(full_name?, &bytes(&row[12])?)));
            let shown = shown.unwrap_or_else(|| format!("object {dnt}"));
            Some(Object {
                dnt,
                name: shown.chars().take(NAME_LIMIT).map(|c| if c.is_control() { ' ' } else { c }).collect(),
                kind,
                sid,
                primary_group: u32::try_from(amount(&row[11])).unwrap_or(0),
            })
        })
        .collect();
    let (group_rows, mut member_of) = memberships(&objects, &links);

    let mut accounts = Vec::new();
    for row in &rows {
        let (Some(kind), Some(user), Some(sid)) = (kind(&row[2]), bytes(&row[0]), bytes(&row[1])) else { continue };
        // The last part of the SID is stored big-endian.
        let Some(rid) = sid.len().checked_sub(4).map(|at| u32::from_be_bytes(sid[at..].try_into().expect("four bytes"))) else {
            continue;
        };
        let hash = |value: &Value| match bytes(value) {
            Some(locked) => match unlock(&locked, &keys, rid) {
                Some(open) => open.iter().map(|b| format!("{b:02x}")).collect(),
                None => "could not be opened".to_string(),
            },
            None => String::new(),
        };
        let enabled = if amount(&row[3]) & 2 == 0 { "Yes" } else { "No" };
        accounts.push((
            rid,
            vec![
                text(name, &user),
                rid.to_string(),
                kind.to_string(),
                enabled.to_string(),
                hash(&row[4]),
                hash(&row[5]),
                since_1601(amount(&row[6]) / 10_000_000),
                since_1601(amount(&row[7]) / 10_000_000),
                since_1601(amount(&row[8])),
                member_of.remove(&amount(&row[10])).unwrap_or_default(),
            ],
        ));
    }
    accounts.sort_by_key(|a| a.0);
    let accounts: Vec<Vec<String>> = accounts.into_iter().map(|a| a.1).collect();
    let header = ["User", "RID", "Type", "Enabled", "NTHash", "LMHash", "PasswordSet", "LastLogon", "Created", "Groups"];
    crate::native::write_csv(&out.join("ntds_accounts.csv"), &header, &accounts)?;
    crate::native::write_csv(&out.join("ntds_groups.csv"), &["Group", "Member", "MemberType", "How"], &group_rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap()).collect()
    }

    /// The published test values of the three ciphers.
    #[test]
    #[cfg(windows)]
    fn ciphers_give_the_published_answers() {
        assert_eq!(rc4(b"Key", b"Plaintext"), hex("bbf316e8d940af0ad3"));
        let des = decrypt(Cipher::Des, &hex("133457799bbcdff1"), &[], &hex("85e813540f0ab405")).unwrap();
        assert_eq!(des, hex("0123456789abcdef"));
        let aes = decrypt(
            Cipher::Aes,
            &hex("2b7e151628aed2a6abf7158809cf4f3c"),
            &hex("000102030405060708090a0b0c0d0e0f"),
            &hex("7649abac8119b246cee98e9b12e9197d"),
        )
        .unwrap();
        assert_eq!(aes, hex("6bc1bee22e409f96e93d7e117393172a"));
    }

    #[test]
    fn the_boot_key_is_put_back_in_order() {
        let key = unshuffle("000102030405060708090a0b0c0d0e0f").unwrap();
        assert_eq!(key, [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7]);
        assert!(unshuffle("short").is_none());
        assert_eq!(since_1601(0), "");
        assert_eq!(since_1601(u64::MAX / 10_000_000), "");
    }

    /// S-1-5-21-1-2-3-`rid`, or S-1-5-32-`rid` for a built-in group, as the database keeps them.
    fn sid(builtin: bool, rid: u32) -> Vec<u8> {
        let numbers: &[u32] = if builtin { &[32] } else { &[21, 1, 2, 3] };
        let mut sid = vec![1, numbers.len() as u8 + 1, 0, 0, 0, 0, 0, 5];
        numbers.iter().for_each(|n| sid.extend(n.to_le_bytes()));
        sid.extend(rid.to_be_bytes());
        sid
    }

    #[test]
    fn groups_are_listed_with_the_privileged_ones_first() {
        let object = |dnt, name: &str, kind, sid, primary_group| Object { dnt, name: name.into(), kind, sid, primary_group };
        let objects = [
            object(1, "Administrators", "Group", sid(true, 544), 0),
            object(2, "Domain Admins", "Group", sid(false, 512), 0),
            object(3, "Domain Users", "Group", sid(false, 513), 0),
            object(4, "Helpers", "Group", sid(false, 1100), 0),
            object(5, "alice", "User", sid(false, 1101), 513),
            object(6, "bob", "User", sid(false, 1102), 999),
        ];
        // Helpers are Domain Admins, who are Administrators, who (in a loop) are Helpers. The
        // last link points to an object that is not there.
        let links = [(1, 2), (2, 4), (4, 1), (4, 5), (4, 5), (2, 77)];
        let (rows, of) = memberships(&objects, &links);
        assert_eq!(of[&5], "Administrators (nested); Domain Admins (nested); Domain Users; Helpers");
        assert_eq!(of[&6], "RID 999");
        assert_eq!(of[&2], "Administrators");
        assert_eq!(rows[0], ["Administrators", "Domain Admins", "Group", "direct"]);
        assert_eq!(rows[1], ["Domain Admins", "Helpers", "Group", "direct"]);
        assert!(rows.contains(&["Domain Users", "alice", "User", "primary group"].map(String::from).to_vec()));
        assert_eq!(rows.len(), 6);
    }

    #[test]
    fn privilege_goes_by_the_sid() {
        assert_eq!(privilege(&sid(true, 544), "Administratoren"), Some(0));
        assert_eq!(privilege(&sid(false, 544), "Administrators"), None);
        assert!(privilege(&sid(false, 1105), "DnsAdmins").is_some());
        assert_eq!(privilege(&[1, 2], "DnsAdmins"), None);
    }
}
