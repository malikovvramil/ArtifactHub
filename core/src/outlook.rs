//! Outlook mail stores, read with Microsoft's `outlook-pst` crate: .pst, and .ost in the
//! layout Outlook 2003-2010 used. The file is untrusted evidence and is only opened for
//! reading. A damaged folder, message or attachment is reported in its own row and the rest
//! is still read.
use crate::evidence::{safe_relpath, unix_time};
use crate::native::write_csv;
use anyhow::{anyhow, bail, Context, Result};
use encoding_rs::Encoding;
use outlook_pst::ltp::prop_context::PropertyValue;
use outlook_pst::ltp::table_context::{TableContext, TableRowData};
use outlook_pst::messaging::attachment::{AnsiAttachment, Attachment, AttachmentData, UnicodeAttachment};
use outlook_pst::messaging::message::{AnsiMessage, Message, UnicodeMessage};
use outlook_pst::messaging::store::{AnsiStore, EntryId, Store, UnicodeStore};
use outlook_pst::ndb::node_id::{NodeId, NodeIdType, NID_ROOT_FOLDER};
use outlook_pst::{AnsiPstFile, PstReader, UnicodePstFile};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, UNIX_EPOCH};

const BODY_MAX: usize = 100_000;
const HEADERS_MAX: usize = 20_000;
const FIELD_MAX: usize = 20_000;
/// Markup read from one HTML or RTF body.
const MARKUP_MAX: usize = 4_000_000;
/// All bodies and headers together; the rows are held in memory until they are written.
const TEXT_TOTAL_MAX: usize = 512 << 20;
const DEPTH_MAX: usize = 64;

const MESSAGE_HEADER: [&str; 12] =
    ["Time", "Folder", "From", "To", "Cc", "Subject", "Body", "Attachments", "AttachmentCount", "Sent", "Received", "Headers"];
const ATTACHMENT_HEADER: [&str; 11] =
    ["Time", "Folder", "From", "To", "Subject", "FileName", "Size", "SavedAs", "Problem", "Warning", "Text"];

/// Subject, times, sender, recipients and code page: enough to identify a message.
const BASIC_PROPS: [u16; 17] = [
    0x0037, 0x0039, 0x0042, 0x0064, 0x0065, 0x0C1A, 0x0C1E, 0x0C1F, 0x0E02, 0x0E03, 0x0E04, 0x0E06, 0x3007,
    0x3FDE, 0x3FFD, 0x5D01, 0x5D02,
];
/// Transport headers, plain body, compressed RTF body, HTML body.
const TEXT_PROPS: [u16; 4] = [0x007D, 0x1000, 0x1009, 0x1013];

pub fn parse(input: &Path, out: &Path) -> Result<()> {
    let mut head = [0u8; 14];
    File::open(input)?.read_exact(&mut head).context("too short to be an Outlook data file")?;
    if &head[..4] != b"!BDN" {
        bail!("not an Outlook data file: {}", input.display());
    }
    let mut run = Run { out, messages: Vec::new(), attachments: Vec::new(), saved: 0, text: 0 };
    match u16::from_le_bytes([head[10], head[11]]) {
        14 | 15 => run.store(|| AnsiStore::read(Rc::new(AnsiPstFile::read_from(reader(input)?)?)))?,
        23 => run.store(|| UnicodeStore::read(Rc::new(UnicodePstFile::read_from(reader(input)?)?)))?,
        v @ 36.. => bail!("this is the Outlook 2013 or later .ost layout (version {v}), which is not supported"),
        v => bail!("unknown Outlook data file version {v}"),
    }
    write_csv(&out.join("outlook_messages.csv"), &MESSAGE_HEADER, &run.messages)?;
    write_csv(&out.join("outlook_attachments.csv"), &ATTACHMENT_HEADER, &run.attachments)?;
    Ok(())
}

// ---- opening ----

/// An .ost differs from a .pst in two header fields that the crate insists on. They are
/// replaced in memory only; the file itself is not touched.
struct PatchedHeader {
    file: File,
    head: Vec<u8>,
}

impl Read for PatchedHeader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.file.stream_position()?;
        let n = self.file.read(buf)?;
        if let Ok(start) = usize::try_from(start) {
            for (byte, patch) in buf[..n].iter_mut().zip(self.head.iter().skip(start)) {
                *byte = *patch;
            }
        }
        Ok(n)
    }
}

impl Seek for PatchedHeader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.file.seek(to)
    }
}

/// The checksum of [MS-PST] 5.3.
fn crc(data: &[u8]) -> u32 {
    data.iter().fold(0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |c, _| (c >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(c & 1)))
    })
}

fn reader(input: &Path) -> io::Result<Box<dyn PstReader>> {
    let mut file = File::open(input)?;
    let mut head = Vec::new();
    (&mut file).take(564).read_to_end(&mut head)?;
    file.rewind()?;
    // "SO" marks an .ost. A header whose checksum is already wrong is left for the crate to refuse.
    if head.len() < 528 || &head[8..10] != b"SO" || head[4..8] != crc(&head[8..479]).to_le_bytes() {
        return Ok(Box::new(file));
    }
    let unicode = head[10] == 23;
    if unicode && head[524..528] != crc(&head[8..524]).to_le_bytes() {
        return Ok(Box::new(file));
    }
    head[8..10].copy_from_slice(b"SM");
    head[12..14].copy_from_slice(&19u16.to_le_bytes());
    let partial = crc(&head[8..479]).to_le_bytes();
    head[4..8].copy_from_slice(&partial);
    if unicode {
        let full = crc(&head[8..524]).to_le_bytes();
        head[524..528].copy_from_slice(&full);
    }
    Ok(Box::new(PatchedHeader { file, head }))
}

/// The two on-disk formats have separate types in the crate.
trait Backend: Store {
    type Msg: Message + 'static;
    fn message(store: &Rc<Self>, id: &EntryId, props: &[u16]) -> io::Result<Rc<Self::Msg>>;
    fn attachment(message: &Rc<Self::Msg>, node: NodeId, props: &[u16]) -> io::Result<Rc<dyn Attachment>>;
}

macro_rules! backend {
    ($store:ty, $message:ty, $attachment:ty) => {
        impl Backend for $store {
            type Msg = $message;
            fn message(store: &Rc<Self>, id: &EntryId, props: &[u16]) -> io::Result<Rc<$message>> {
                <$message>::read(store.clone(), id, Some(props))
            }
            fn attachment(message: &Rc<$message>, node: NodeId, props: &[u16]) -> io::Result<Rc<dyn Attachment>> {
                let attachment: Rc<dyn Attachment> = <$attachment>::read(message.clone(), node, Some(props))?;
                Ok(attachment)
            }
        }
    };
}
backend!(UnicodeStore, UnicodeMessage, UnicodeAttachment);
backend!(AnsiStore, AnsiMessage, AnsiAttachment);

struct Failure {
    text: String,
    /// The crate panicked, which leaves its file lock unusable: the store must be reopened.
    panicked: bool,
}

/// Run one read of untrusted data, turning a panic into an ordinary failure.
fn guard<T>(read: impl FnOnce() -> io::Result<T>) -> Result<T, Failure> {
    match catch_unwind(AssertUnwindSafe(read)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(Failure { text: cap(e.to_string(), 500), panicked: false }),
        Err(_) => Err(Failure { text: "damaged data stopped the reader".into(), panicked: true }),
    }
}

// ---- folders ----

/// What a folder's contents table says about a message, used if the message cannot be opened.
struct Listed {
    id: NodeId,
    subject: String,
    from: String,
    received: String,
}

struct Listing {
    name: String,
    folders: Vec<NodeId>,
    messages: Vec<Listed>,
    problems: Vec<&'static str>,
}

fn list_folder(store: &dyn Store, id: NodeId) -> io::Result<Listing> {
    let folder = store.open_folder(&store.properties().make_entry_id(id)?)?;
    let properties = folder.properties();
    let name = cap(clean(&properties.display_name().unwrap_or_default()), 200);
    let mut listing = Listing { name, folders: Vec::new(), messages: Vec::new(), problems: Vec::new() };

    match folder.hierarchy_table() {
        Some(table) => listing.folders = table.rows_matrix().map(|row| NodeId::from(u32::from(row.id()))).collect(),
        None if matches!(properties.has_sub_folders(), Ok(true)) => {
            listing.problems.push("[the list of subfolders could not be read]")
        }
        None => {}
    }
    // A search folder only points at messages that live elsewhere.
    if matches!(id.id_type(), Ok(NodeIdType::SearchFolder)) {
        return Ok(listing);
    }
    match folder.contents_table() {
        Some(table) => {
            let western = encoding_rs::WINDOWS_1252;
            for row in table.rows_matrix() {
                let value = |prop| cell(table, row, prop);
                listing.messages.push(Listed {
                    id: NodeId::from(u32::from(row.id())),
                    subject: subject(value(0x0037).as_ref(), western),
                    from: field(value(0x0042).as_ref(), western),
                    received: time(value(0x0E06).as_ref()),
                });
            }
        }
        None if properties.content_count().is_ok_and(|n| n > 0) => {
            listing.problems.push("[the messages of this folder could not be listed]")
        }
        None => {}
    }
    Ok(listing)
}

fn cell(table: &Rc<dyn TableContext>, row: &TableRowData, prop: u16) -> Option<PropertyValue> {
    let context = table.context();
    let index = context.columns().iter().position(|c| c.prop_id() == prop)?;
    let value = row.columns(context).ok()?.into_iter().nth(index)??;
    table.read_column(&value, context.columns()[index].prop_type()).ok()
}

// ---- messages ----

struct Mail {
    time: String,
    folder: String,
    from: String,
    to: String,
    cc: String,
    subject: String,
    body: String,
    sent: String,
    received: String,
    headers: String,
    /// Code page of the message's 8-bit strings, also used for its attachment names.
    ansi: &'static Encoding,
}

impl Mail {
    fn read(message: &dyn Message, folder: &str, no_text: Option<&str>) -> Mail {
        let properties = message.properties();
        let get = |prop| properties.get(prop);
        let code_page = |prop| match get(prop) {
            Some(PropertyValue::Integer32(page)) => Some(*page),
            _ => None,
        };
        let ansi = encoding(code_page(0x3FFD).or_else(|| code_page(0x3FDE)).unwrap_or(1252));
        let text = |prop| field(get(prop), ansi);

        let person = |name, email, kind, smtp| address(&text(name), &text(email), &text(kind), &text(smtp));
        let mut from = person(0x0042, 0x0065, 0x0064, 0x5D02);
        if from.is_empty() {
            from = person(0x0C1A, 0x0C1F, 0x0C1E, 0x5D01);
        }

        let (mut to, mut cc, mut bcc) = (Vec::new(), Vec::new(), Vec::new());
        if let Some(table) = message.recipient_table() {
            for row in table.rows_matrix().take(5000) {
                let value = |prop| field(cell(table, row, prop).as_ref(), ansi);
                let who = address(&value(0x3001), &value(0x3003), &value(0x3002), &value(0x39FE));
                match cell(table, row, 0x0C15) {
                    _ if who.is_empty() => {}
                    Some(PropertyValue::Integer32(2)) => cc.push(who),
                    Some(PropertyValue::Integer32(3)) => bcc.push(format!("Bcc: {who}")),
                    _ => to.push(who),
                }
            }
        }
        // Without a recipient list, the display strings still name people.
        for (list, prop, prefix) in [(&mut to, 0x0E04, ""), (&mut cc, 0x0E03, ""), (&mut bcc, 0x0E02, "Bcc: ")] {
            let shown = text(prop);
            if list.is_empty() && !shown.is_empty() {
                list.push(format!("{prefix}{shown}"));
            }
        }
        cc.append(&mut bcc);

        let sent = time(get(0x0039));
        let received = time(get(0x0E06));
        let time = [&received, &sent, &time(get(0x3007))].into_iter().find(|t| !t.is_empty()).cloned().unwrap_or_default();
        let body = match no_text {
            Some(why) => format!("[the body and headers could not be read: {why}]"),
            None => body(get(0x1000), get(0x1013), get(0x1009), ansi, encoding(code_page(0x3FDE).unwrap_or(1252))),
        };
        Mail {
            time,
            folder: folder.to_string(),
            from,
            to: cap(to.join("; "), FIELD_MAX),
            cc: cap(cc.join("; "), FIELD_MAX),
            subject: subject(get(0x0037), ansi),
            body: cap(body, BODY_MAX),
            sent,
            received,
            headers: cap(text(0x007D), HEADERS_MAX),
            ansi,
        }
    }
}

struct Run<'a> {
    out: &'a Path,
    messages: Vec<Vec<String>>,
    attachments: Vec<Vec<String>>,
    saved: u64,
    text: usize,
}

/// One row of outlook_attachments.csv, without the columns taken from its message.
#[derive(Default)]
struct Attached {
    name: String,
    size: String,
    saved_as: String,
    problem: String,
    /// What the attachment hides or pretends to be.
    warning: String,
    /// Words inside it, so that a search finds them.
    text: String,
}

impl Run<'_> {
    fn store<S: Backend>(&mut self, open: impl Fn() -> io::Result<Rc<S>>) -> Result<()> {
        let open = || guard(&open).map_err(|e| anyhow!("cannot open the mail file: {}", e.text));
        let mut store = open()?;
        let mut queue = vec![(NID_ROOT_FOLDER, String::new(), 0usize)];
        let (mut folders_seen, mut messages_seen) = (HashSet::new(), HashSet::new());
        while let Some((id, parent, depth)) = queue.pop() {
            if !folders_seen.insert(u32::from(id)) {
                continue;
            }
            let listing = match guard(|| list_folder(store.as_ref(), id)) {
                Ok(listing) => listing,
                Err(e) if depth == 0 => bail!("cannot read the top folder: {}", e.text),
                Err(e) => {
                    self.note(&parent, &format!("[a folder in here could not be read: {}]", e.text));
                    if e.panicked {
                        store = open()?;
                    }
                    continue;
                }
            };
            // The unnamed top folder holds everything else and is left out of the path.
            let path = match depth {
                0 => String::new(),
                1 => listing.name,
                _ => format!("{parent}/{}", listing.name),
            };
            for problem in &listing.problems {
                self.note(&path, problem);
            }
            if depth < DEPTH_MAX {
                queue.extend(listing.folders.into_iter().rev().map(|child| (child, path.clone(), depth + 1)));
            } else if !listing.folders.is_empty() {
                self.note(&path, "[folders nested deeper than this were not read]");
            }
            for listed in listing.messages {
                if !messages_seen.insert(u32::from(listed.id)) {
                    continue;
                }
                if let Err(e) = self.message(&mut store, &open, listed.id, &path) {
                    let mail = Mail {
                        time: listed.received.clone(),
                        folder: path.clone(),
                        from: listed.from,
                        to: String::new(),
                        cc: String::new(),
                        subject: listed.subject,
                        body: format!("[this message could not be read: {}]", e.text),
                        sent: String::new(),
                        received: listed.received,
                        headers: String::new(),
                        ansi: encoding_rs::WINDOWS_1252,
                    };
                    self.push(mail, &[]);
                    if e.panicked {
                        store = open()?;
                    }
                }
            }
        }
        Ok(())
    }

    /// A row that records something which could not be read, so that it is not silently missing.
    fn note(&mut self, folder: &str, what: &str) {
        let mut row = vec![String::new(); MESSAGE_HEADER.len()];
        row[1] = folder.to_string();
        row[6] = what.to_string();
        self.messages.push(row);
    }

    fn push(&mut self, mut mail: Mail, attached: &[Attached]) {
        for a in attached {
            self.attachments.push(vec![
                mail.time.clone(),
                mail.folder.clone(),
                mail.from.clone(),
                mail.to.clone(),
                mail.subject.clone(),
                a.name.clone(),
                a.size.clone(),
                a.saved_as.clone(),
                a.problem.clone(),
                a.warning.clone(),
                a.text.clone(),
            ]);
        }
        self.text = self.text.saturating_add(mail.body.len() + mail.headers.len());
        if self.text > TEXT_TOTAL_MAX {
            mail.body = "[body left out: this mail file holds too much text]".into();
            mail.headers.clear();
        }
        let names = attached.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join("; ");
        self.messages.push(vec![
            mail.time,
            mail.folder,
            mail.from,
            mail.to,
            mail.cc,
            mail.subject,
            mail.body,
            names,
            attached.len().to_string(),
            mail.sent,
            mail.received,
            mail.headers,
        ]);
    }

    fn message<S: Backend>(
        &mut self,
        store: &mut Rc<S>,
        open: &impl Fn() -> Result<Rc<S>>,
        id: NodeId,
        folder: &str,
    ) -> Result<(), Failure> {
        let entry = guard(|| store.properties().make_entry_id(id))?;
        let everything: Vec<u16> = BASIC_PROPS.iter().chain(&TEXT_PROPS).copied().collect();
        let mut no_text = None;
        let mut message = match guard(|| S::message(store, &entry, &everything)) {
            Ok(message) => message,
            // A damaged body must not cost the sender, recipients and attachments.
            Err(first) => {
                if first.panicked {
                    *store = reopen(open)?;
                }
                no_text = Some(first.text);
                guard(|| S::message(store, &entry, &BASIC_PROPS))?
            }
        };
        let mail = guard(|| Ok(Mail::read(message.as_ref(), folder, no_text.as_deref())))?;

        let listed: Vec<(NodeId, Attached)> = guard(|| Ok(attachment_rows(message.as_ref(), mail.ansi)))?;
        let mut attached = Vec::new();
        for (node, mut row) in listed {
            match guard(|| S::attachment(&message, node, &everything)) {
                Ok(attachment) => {
                    let saved = guard(|| {
                        self.save(attachment.as_ref(), &mail, &mut row);
                        Ok(())
                    });
                    if let Err(e) = saved {
                        row.problem = format!("could not be read: {}", e.text);
                        if e.panicked {
                            *store = reopen(open)?;
                            message = guard(|| S::message(store, &entry, &BASIC_PROPS))?;
                        }
                    }
                }
                Err(e) => {
                    row.problem = format!("could not be read: {}", e.text);
                    if e.panicked {
                        *store = reopen(open)?;
                        message = guard(|| S::message(store, &entry, &BASIC_PROPS))?;
                    }
                }
            }
            if row.name.is_empty() {
                row.name = "(unnamed attachment)".into();
            }
            attached.push(row);
        }
        self.push(mail, &attached);
        Ok(())
    }

    /// Fill in an attachment row, writing the file if the data is in the store. An attached
    /// message gets a row of its own in outlook_messages.csv instead.
    fn save(&mut self, attachment: &dyn Attachment, outer: &Mail, row: &mut Attached) {
        let properties = attachment.properties();
        let text = |prop| field(properties.get(prop), outer.ansi);
        if let Some(name) = [0x3707, 0x3704, 0x3001].into_iter().map(text).find(|n| !n.is_empty()) {
            row.name = name;
        }
        match attachment.data() {
            Some(AttachmentData::Binary(data)) => {
                row.size = data.buffer().len().to_string();
                row.warning = crate::hidden::inspect(&row.name.replace(':', "_"), data.buffer())
                    .into_iter()
                    .filter(|f| f.severity != "low")
                    .map(|f| f.reason)
                    .collect::<Vec<_>>()
                    .join("; ");
                self.saved += 1;
                match self.write(&row.name, data.buffer()) {
                    Ok(saved_as) => {
                        row.text = self.words(&saved_as, data.buffer());
                        row.saved_as = saved_as;
                    }
                    Err(e) => row.problem = format!("could not be written: {e}"),
                }
            }
            Some(AttachmentData::Message(inner)) => {
                let folder = format!("{}/(attached message)", outer.folder);
                let mail = Mail::read(inner.as_ref(), &folder, None);
                if row.name.is_empty() {
                    row.name = mail.subject.clone();
                }
                row.problem = "attached message: see its own row in outlook_messages".into();
                let inside: Vec<Attached> = attachment_rows(inner.as_ref(), mail.ansi)
                    .into_iter()
                    .map(|(_, mut a)| {
                        a.problem = "inside an attached message: not extracted".into();
                        a
                    })
                    .collect();
                self.push(mail, &inside);
            }
            None => {
                let link = [0x370D, 0x3708].into_iter().map(text).find(|p| !p.is_empty()).unwrap_or_default();
                row.problem = if link.is_empty() {
                    "no data is stored for this attachment".into()
                } else {
                    format!("only a link is stored: {link}")
                };
            }
        }
    }

    /// Text of a saved document or text file, within the same total as message bodies.
    fn words(&mut self, saved_as: &str, data: &[u8]) -> String {
        const EACH: usize = 100_000;
        if data.len() > 5 << 20 || self.text > TEXT_TOTAL_MAX {
            return String::new();
        }
        let found = match crate::docs::document_text(&self.out.join(saved_as)) {
            Ok(Some(text)) => Some(text),
            Ok(None) => crate::files::decode(data),
            Err(_) => None,
        };
        let text: String = found.unwrap_or_default().chars().filter(|c| *c != '\0').take(EACH).collect();
        self.text = self.text.saturating_add(text.len());
        text
    }

    /// Returns the path relative to `out`.
    fn write(&self, name: &str, data: &[u8]) -> io::Result<String> {
        let file_name = safe_relpath(&name.replace(['/', '\\'], "_"));
        let folder = self.out.join("attachments").join(self.saved.to_string());
        std::fs::create_dir_all(&folder)?;
        let mut file = File::create_new(folder.join(&file_name))?;
        io::Write::write_all(&mut file, data)?;
        Ok(format!("attachments/{}/{}", self.saved, file_name.to_string_lossy()))
    }
}

fn reopen<S>(open: &impl Fn() -> Result<Rc<S>>) -> Result<Rc<S>, Failure> {
    open().map_err(|e| Failure { text: e.to_string(), panicked: false })
}

/// The attachment table: one node per attachment, with what the table knows about it.
fn attachment_rows(message: &dyn Message, ansi: &'static Encoding) -> Vec<(NodeId, Attached)> {
    let Some(table) = message.attachment_table() else { return Vec::new() };
    table
        .rows_matrix()
        .take(5000)
        .map(|row| {
            let name = [0x3707, 0x3704, 0x3001]
                .into_iter()
                .map(|prop| field(cell(table, row, prop).as_ref(), ansi))
                .find(|n| !n.is_empty())
                .unwrap_or_default();
            let size = match cell(table, row, 0x0E20) {
                Some(PropertyValue::Integer32(n)) => n.to_string(),
                _ => String::new(),
            };
            (NodeId::from(u32::from(row.id())), Attached { name, size, ..Attached::default() })
        })
        .collect()
}

// ---- values ----

fn clean(text: &str) -> String {
    text.replace("\r\n", "\n").chars().filter(|&c| c == '\n' || c == '\t' || !c.is_control()).collect()
}

fn cap(mut text: String, max: usize) -> String {
    if let Some((end, _)) = text.char_indices().nth(max) {
        text.truncate(end);
    }
    text
}

fn encoding(code_page: i32) -> &'static Encoding {
    let label = match code_page {
        65001 => "utf-8".to_string(),
        874 | 1250..=1258 => format!("windows-{code_page}"),
        932 => "shift_jis".to_string(),
        936 | 54936 => "gb18030".to_string(),
        949 => "euc-kr".to_string(),
        950 => "big5".to_string(),
        20866 => "koi8-r".to_string(),
        21866 => "koi8-u".to_string(),
        28592..=28606 => format!("iso-8859-{}", code_page - 28590),
        50220..=50222 => "iso-2022-jp".to_string(),
        51932 => "euc-jp".to_string(),
        _ => "windows-1252".to_string(),
    };
    Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::WINDOWS_1252)
}

/// A string property. The crate's own conversion of 8-bit strings ignores the code page.
fn string(value: Option<&PropertyValue>, ansi: &'static Encoding) -> String {
    match value {
        Some(PropertyValue::Unicode(text)) => String::from_utf16_lossy(text.buffer()),
        Some(PropertyValue::String8(text)) => ansi.decode_without_bom_handling(text.buffer()).0.into_owned(),
        _ => String::new(),
    }
}

fn field(value: Option<&PropertyValue>, ansi: &'static Encoding) -> String {
    cap(clean(&string(value, ansi)).trim().to_string(), HEADERS_MAX)
}

fn subject(value: Option<&PropertyValue>, ansi: &'static Encoding) -> String {
    let text = string(value, ansi);
    // A leading U+0001 and one more character mark where the "RE:" prefix ends.
    let text = match text.strip_prefix('\u{1}') {
        Some(rest) => rest.chars().skip(1).collect(),
        None => text,
    };
    cap(clean(&text), FIELD_MAX)
}

/// "Name <address>", or whichever of the two exists.
fn address(name: &str, email: &str, kind: &str, smtp: &str) -> String {
    // Exchange stores an internal directory name where the address would be.
    let email = if !smtp.is_empty() && (email.is_empty() || kind.eq_ignore_ascii_case("EX")) { smtp } else { email };
    let name = name.trim_matches(['\'', '"']);
    match (name.is_empty(), email.is_empty()) {
        (false, false) if !name.eq_ignore_ascii_case(email) => format!("{name} <{email}>"),
        (_, false) => email.to_string(),
        _ => name.to_string(),
    }
}

/// A FILETIME as "YYYY-MM-DD HH:MM:SS" UTC; empty when unset.
fn time(value: Option<&PropertyValue>) -> String {
    const UNIX_START: i64 = 116_444_736_000_000_000;
    let Some(PropertyValue::Time(ticks)) = value else { return String::new() };
    if *ticks <= UNIX_START {
        return String::new();
    }
    let since = Duration::from_secs((ticks - UNIX_START) as u64 / 10_000_000);
    UNIX_EPOCH.checked_add(since).and_then(|t| unix_time(Ok(t))).unwrap_or_default()
}

// ---- bodies ----

fn body(
    plain: Option<&PropertyValue>,
    html: Option<&PropertyValue>,
    rtf: Option<&PropertyValue>,
    ansi: &'static Encoding,
    internet: &'static Encoding,
) -> String {
    let plain = string(plain, ansi);
    if !plain.trim().is_empty() {
        return clean(&cap(plain, BODY_MAX + BODY_MAX / 10));
    }
    let html = match html {
        Some(PropertyValue::Binary(data)) => {
            let data = data.buffer();
            internet.decode(&data[..data.len().min(MARKUP_MAX)]).0.into_owned()
        }
        other => cap(string(other, ansi), MARKUP_MAX),
    };
    let text = html_to_text(&html);
    if !text.is_empty() {
        return text;
    }
    let Some(PropertyValue::Binary(packed)) = rtf else { return String::new() };
    match unpack_rtf(packed.buffer()) {
        Some(rtf) => rtf_to_text(&rtf),
        None => "[only an RTF body exists and it could not be decoded]".into(),
    }
}

/// Decompress PidTagRtfCompressed. The sizes in its header are checked first, because the
/// decompressor allocates and slices by them.
fn unpack_rtf(data: &[u8]) -> Option<String> {
    let word = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize);
    let (raw, kind) = (word(4)?, word(8)?);
    word(12)?;
    let uncompressed = kind == 0x414C_454D;
    if data.len() > MARKUP_MAX || raw > MARKUP_MAX * 4 || (uncompressed && raw > data.len() - 16) {
        return None;
    }
    catch_unwind(|| compressed_rtf::decompress_rtf(data).ok()).ok().flatten()
}

fn html_to_text(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut text = String::new();
    let mut at = 0;
    while at < bytes.len() && text.len() < BODY_MAX * 4 {
        match bytes[at] {
            b'<' if lower[at..].starts_with("<!--") => match lower[at + 4..].find("-->") {
                Some(end) => at += 4 + end + 3,
                None => break,
            },
            b'<' if bytes.get(at + 1).is_some_and(|b| b.is_ascii_alphabetic() || b"/!?".contains(b)) => {
                let Some(end) = tag_end(&bytes[at..]) else { break };
                let inner = &lower[at + 1..at + end];
                let closing = inner.starts_with('/');
                let name: String = inner.trim_start_matches('/').chars().take_while(char::is_ascii_alphanumeric).collect();
                at += end + 1;
                match name.as_str() {
                    "script" | "style" | "title" | "xml" if !closing && !inner.ends_with('/') => {
                        match lower[at..].find(&format!("</{name}")) {
                            Some(skip) => at += skip,
                            None => break,
                        }
                    }
                    "br" | "p" | "div" | "tr" | "li" | "ul" | "ol" | "table" | "blockquote" | "hr" | "h1" | "h2" | "h3"
                    | "h4" | "h5" | "h6" => text.push('\n'),
                    "td" | "th" if !closing => text.push(' '),
                    _ => {}
                }
            }
            b'&' => {
                let (c, used) = entity(&html[at..]);
                text.push(c);
                at += used;
            }
            _ => {
                let c = html[at..].chars().next().unwrap_or(' ');
                text.push(if c.is_whitespace() && c != '\u{a0}' { ' ' } else { c });
                at += c.len_utf8();
            }
        }
    }
    tidy(&text)
}

/// Position of the '>' that closes the tag starting at `tag[0]`, skipping quoted values.
fn tag_end(tag: &[u8]) -> Option<usize> {
    let (mut quote, mut last) = (0u8, 0u8);
    for (i, &b) in tag.iter().enumerate().skip(1) {
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'>' {
            return Some(i);
        } else if (b == b'"' || b == b'\'') && last == b'=' {
            quote = b;
        }
        if !b.is_ascii_whitespace() {
            last = b;
        }
    }
    None
}

/// The character reference at the start of `text`, and how many bytes it takes.
fn entity(text: &str) -> (char, usize) {
    let Some(end) = text.bytes().take(12).position(|b| b == b';') else { return ('&', 1) };
    let name = &text[1..end];
    let number = match name.strip_prefix('#') {
        Some(n) => match n.strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => n.parse().ok(),
        },
        None => None,
    };
    let c = match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "copy" => Some('©'),
        "reg" => Some('®'),
        "trade" => Some('™'),
        "euro" => Some('€'),
        "pound" => Some('£'),
        "middot" => Some('·'),
        "bull" => Some('•'),
        "hellip" => Some('…'),
        "ndash" => Some('–'),
        "mdash" => Some('—'),
        "lsquo" => Some('‘'),
        "rsquo" => Some('’'),
        "ldquo" => Some('“'),
        "rdquo" => Some('”'),
        _ => number.and_then(char::from_u32).filter(|c| !c.is_control() || *c == '\n' || *c == '\t'),
    };
    c.map_or(('&', 1), |c| (c, end + 1))
}

/// Trim every line and allow at most one blank line in a row.
fn tidy(text: &str) -> String {
    let mut out = String::new();
    let mut blank = false;
    for line in text.split('\n') {
        let line = line.split([' ', '\t', '\r']).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank = !out.is_empty();
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank { "\n\n" } else { "\n" });
        }
        blank = false;
        out.push_str(&clean(&line));
    }
    out
}

/// The text of an RTF document. Outlook often wraps the original HTML in RTF ("\fromhtml");
/// that HTML is put back together first and then treated like any other.
fn rtf_to_text(rtf: &str) -> String {
    #[derive(Clone, Copy)]
    struct Group {
        skip: bool,
        /// Between \htmlrtf and \htmlrtf0: formatting that is not part of the original HTML.
        rtf_only: bool,
        /// Characters that follow \u as a stand-in for readers without Unicode.
        fallback: usize,
    }
    fn flush(bytes: &mut Vec<u8>, units: &mut Vec<u16>, ansi: &'static Encoding, out: &mut String) {
        if !bytes.is_empty() {
            out.push_str(&ansi.decode_without_bom_handling(bytes).0);
            bytes.clear();
        }
        if !units.is_empty() {
            out.push_str(&String::from_utf16_lossy(units));
            units.clear();
        }
    }

    // The decompressor gives one char per byte.
    let input: Vec<u8> = rtf.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect();
    let mut group = Group { skip: false, rtf_only: false, fallback: 1 };
    let mut stack: Vec<Group> = Vec::new();
    let mut ansi = encoding_rs::WINDOWS_1252;
    let (mut out, mut bytes, mut units) = (String::new(), Vec::new(), Vec::new());
    let (mut at, mut pending_skip, mut from_html) = (0, 0usize, false);

    while at < input.len() && out.len() < MARKUP_MAX {
        let byte = input[at];
        at += 1;
        // A plain character, or a control symbol or word that stands for one.
        let mut literal = None;
        match byte {
            b'{' => {
                if stack.len() < 10_000 {
                    stack.push(group);
                }
                pending_skip = 0;
            }
            b'}' => {
                group = stack.pop().unwrap_or(group);
                pending_skip = 0;
            }
            b'\r' | b'\n' => {}
            b'\\' => {
                let Some(&next) = input.get(at) else { break };
                if next.is_ascii_alphabetic() {
                    let start = at;
                    while input.get(at).is_some_and(u8::is_ascii_alphabetic) {
                        at += 1;
                    }
                    let word = &input[start..at];
                    let start = at;
                    if input.get(at) == Some(&b'-') {
                        at += 1;
                    }
                    while input.get(at).is_some_and(u8::is_ascii_digit) {
                        at += 1;
                    }
                    let number: Option<i64> = std::str::from_utf8(&input[start..at]).ok().and_then(|n| n.parse().ok());
                    if input.get(at) == Some(&b' ') {
                        at += 1;
                    }
                    match word {
                        b"par" | b"line" | b"sect" | b"page" | b"row" => literal = Some(b'\n'),
                        b"tab" | b"cell" => literal = Some(b'\t'),
                        b"emdash" | b"endash" => literal = Some(b'-'),
                        b"lquote" | b"rquote" => literal = Some(b'\''),
                        b"ldblquote" | b"rdblquote" => literal = Some(b'"'),
                        b"bullet" => literal = Some(b'*'),
                        b"ansicpg" => ansi = encoding(number.and_then(|n| i32::try_from(n).ok()).unwrap_or(1252)),
                        b"fromhtml" => from_html = true,
                        b"htmlrtf" => group.rtf_only = number != Some(0),
                        // Announced with \*, which marked the group as skippable.
                        b"htmltag" => group.skip = false,
                        b"uc" => group.fallback = number.unwrap_or(1).clamp(0, 64) as usize,
                        b"u" if !group.skip && !group.rtf_only => {
                            flush(&mut bytes, &mut Vec::new(), ansi, &mut out);
                            units.push(number.unwrap_or(0) as u16);
                            pending_skip = group.fallback;
                        }
                        b"bin" => at = at.saturating_add(number.unwrap_or(0).max(0) as usize),
                        b"fonttbl" | b"colortbl" | b"stylesheet" | b"info" | b"pict" | b"object" | b"header" | b"footer"
                        | b"listtable" | b"listoverridetable" | b"mhtmltag" => group.skip = true,
                        _ => {}
                    }
                } else {
                    at += 1;
                    match next {
                        b'\'' => {
                            let hex = input.get(at..at + 2).and_then(|h| std::str::from_utf8(h).ok());
                            literal = hex.and_then(|h| u8::from_str_radix(h, 16).ok());
                            at += 2;
                        }
                        b'\\' | b'{' | b'}' => literal = Some(next),
                        b'~' => literal = Some(b' '),
                        b'_' => literal = Some(b'-'),
                        b'\r' | b'\n' => literal = Some(b'\n'),
                        b'*' => group.skip = true,
                        _ => {}
                    }
                }
            }
            other => literal = Some(other),
        }
        if let Some(c) = literal {
            if pending_skip > 0 {
                pending_skip -= 1;
            } else if !group.skip && !group.rtf_only {
                if !units.is_empty() {
                    flush(&mut Vec::new(), &mut units, ansi, &mut out);
                }
                bytes.push(c);
                if c == b'\n' || bytes.len() > 4096 && c == b' ' {
                    flush(&mut bytes, &mut units, ansi, &mut out);
                }
            }
        }
    }
    flush(&mut bytes, &mut units, ansi, &mut out);
    if from_html {
        html_to_text(&out)
    } else {
        tidy(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_becomes_text() {
        let html = "<head><style>p{}</style></head><p title=\"a>b\">A &amp; B</p><!--x--><div>&#x41;\n  1 < 2</div>";
        assert_eq!(html_to_text(html), "A & B\n\nA 1 < 2");
    }

    #[test]
    fn rtf_becomes_text() {
        let rtf = r"{\rtf1\ansi\ansicpg1251{\fonttbl{\f0 Arial;}}{\*\generator x;}\pard \'cf\u1088?\{ok\}\par two}";
        assert_eq!(rtf_to_text(rtf), "Пр{ok}\ntwo");
        let html = r"{\rtf1\ansi\fromhtml1{\*\htmltag64 <p>}\htmlrtf {\htmlrtf0 Hi{\*\htmltag72 </p>}\htmlrtf }\htmlrtf0 }";
        assert_eq!(rtf_to_text(html), "Hi");
        assert_eq!(rtf_to_text(r"{\rtf1 \'"), "");
    }

    #[test]
    fn hostile_input_is_refused() {
        assert!(unpack_rtf(&[0; 5]).is_none());
        let mut huge = [0u8; 16];
        huge[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unpack_rtf(&huge).is_none());
        let dir = std::env::temp_dir().join(format!("ah-outlook-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bad.pst");
        let mut data = b"!BDN\0\0\0\0SM\x17\0\x13\0".to_vec();
        data.resize(4096, 0xFF);
        std::fs::write(&file, &data).unwrap();
        assert!(parse(&file, &dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
