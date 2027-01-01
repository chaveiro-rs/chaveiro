// SPDX-License-Identifier: GPL-3.0-or-later

//! The KDBX XML document: `KeePassFile` with its `Meta` and `Root` group tree, read into
//! groups and entries.
//!
//! Protected values are decrypted as they are met, in document order, because the inner
//! stream is one keystream shared by every protected value of the file. History entries
//! are read, so their protected values advance the stream, and then dropped. Elements this
//! crate does not know are skipped. Protected values are not looked for inside them, as
//! KeePass never writes any.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT;
use zeroize::Zeroizing;

use crate::crypto::InnerStream;
use crate::error::KdbxError;
use crate::gzip::gunzip;
use crate::limits::ParseLimits;
use crate::model::{Attachment, Entry, Field, Group, SecretBytes, SecretString, Times, Uuid};
use crate::time::parse_time;
use crate::wiped::lossy_text;
use crate::xml::{Event, StartTag, XmlReader};

/// What the XML held.
#[derive(Debug)]
pub(crate) struct Document {
    pub(crate) name: String,
    pub(crate) recycle_bin_enabled: bool,
    pub(crate) recycle_bin_uuid: Option<Uuid>,
    /// `Meta/HeaderHash` (KDBX 3): the SHA-256 of the header the file claims.
    pub(crate) header_hash: Option<Vec<u8>>,
    pub(crate) groups: Vec<Group>,
    pub(crate) entries: Vec<Entry>,
}

/// Reads the document `xml`. `inner_binaries` is the KDBX 4 attachment pool from the inner
/// header (referenced by index); KDBX 3 files fill the pool from `Meta/Binaries`.
pub(crate) fn parse_document(
    xml: &str,
    stream: &mut InnerStream,
    inner_binaries: Vec<SecretBytes>,
    limits: &ParseLimits,
) -> Result<Document, KdbxError> {
    let pool = inner_binaries
        .into_iter()
        .enumerate()
        .map(|(index, data)| (index.to_string(), data))
        .collect();
    let mut parser = Parser {
        xml: XmlReader::new(xml, limits.max_xml_depth, limits.max_xml_elements),
        stream,
        pool,
        limits,
        document: Document {
            name: String::new(),
            recycle_bin_enabled: true,
            recycle_bin_uuid: None,
            header_hash: None,
            groups: Vec::new(),
            entries: Vec::new(),
        },
        attachment_bytes: 0,
        pool_bytes: 0,
        seen_root: false,
    };
    parser.parse()?;
    Ok(parser.document)
}

struct Parser<'a, 'k> {
    xml: XmlReader<'a>,
    stream: &'k mut InnerStream,
    pool: HashMap<String, SecretBytes>,
    limits: &'k ParseLimits,
    document: Document,
    /// Bytes of attachments copied into entries, so one binary referenced from many entries
    /// cannot multiply past the payload cap.
    attachment_bytes: usize,
    /// Bytes of the KDBX 3 pool in `Meta/Binaries`, referenced or not: each binary is
    /// decoded and inflated within what is left of the payload cap, so many small
    /// compressed binaries cannot add up past it. Kept apart from `attachment_bytes`, which
    /// counts the copies entries make of the same binaries.
    pool_bytes: usize,
    seen_root: bool,
}

impl<'a> Parser<'a, '_> {
    fn parse(&mut self) -> Result<(), KdbxError> {
        match self.xml.next_required()? {
            Event::Start(tag) if tag.name == "KeePassFile" => {}
            Event::Start(tag) => {
                return Err(KdbxError::corrupt(
                    "XML root",
                    "KeePassFile",
                    tag.name.chars().take(32).collect::<String>(),
                ));
            }
            _ => return Err(KdbxError::corrupt("XML root", "KeePassFile", "no element")),
        }
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => match tag.name {
                    "Meta" => self.parse_meta()?,
                    "Root" => self.parse_root()?,
                    _ => self.xml.skip_element()?,
                },
                Event::End => break,
                Event::Text(_) => {}
            }
        }
        // Whatever follows the root must still be well-formed markup.
        while self.xml.next_event()?.is_some() {}
        if !self.seen_root {
            return Err(KdbxError::corrupt("KeePassFile", "a Root element", "none"));
        }
        Ok(())
    }

    fn parse_meta(&mut self) -> Result<(), KdbxError> {
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => match tag.name {
                    "DatabaseName" => self.document.name = self.xml.read_text()?.into_owned(),
                    "RecycleBinEnabled" => {
                        self.document.recycle_bin_enabled = parse_bool(&self.xml.read_text()?);
                    }
                    "RecycleBinUUID" => {
                        let uuid = parse_uuid(&self.xml.read_text()?)?;
                        self.document.recycle_bin_uuid = (!uuid.is_nil()).then_some(uuid);
                    }
                    "HeaderHash" => {
                        let text = self.xml.read_text()?;
                        self.document.header_hash =
                            Some(decode_base64("HeaderHash", &text)?.to_vec());
                    }
                    "Binaries" => self.parse_meta_binaries()?,
                    _ => self.xml.skip_element()?,
                },
                Event::End => return Ok(()),
                Event::Text(_) => {}
            }
        }
    }

    /// The KDBX 3 attachment pool: `<Binary ID="n" Compressed="True">base64</Binary>`.
    fn parse_meta_binaries(&mut self) -> Result<(), KdbxError> {
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) if tag.name == "Binary" => {
                    let id = tag.attribute("ID").ok_or_else(|| {
                        KdbxError::corrupt("Meta Binary", "an ID attribute", "none")
                    })?;
                    let id = id.to_owned();
                    let text = self.xml.read_text()?;
                    let budget = self.limits.max_payload_bytes.saturating_sub(self.pool_bytes);
                    let data = self.binary_bytes_within(&tag, &text, budget)?;
                    self.pool_bytes = self.pool_bytes.saturating_add(data.len());
                    if self.pool_bytes > self.limits.max_payload_bytes {
                        return Err(KdbxError::limit(
                            "attachment pool bytes",
                            self.limits.max_payload_bytes as u64,
                            "more than the cap",
                        ));
                    }
                    if self.pool.len() >= self.limits.max_binaries {
                        return Err(KdbxError::limit(
                            "binaries",
                            self.limits.max_binaries as u64,
                            "more binaries",
                        ));
                    }
                    self.pool.insert(id, SecretBytes::new(data));
                }
                Event::Start(_) => self.xml.skip_element()?,
                Event::End => return Ok(()),
                Event::Text(_) => {}
            }
        }
    }

    fn parse_root(&mut self) -> Result<(), KdbxError> {
        self.seen_root = true;
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) if tag.name == "Group" => self.parse_group(None)?,
                Event::Start(_) => self.xml.skip_element()?,
                Event::End => return Ok(()),
                Event::Text(_) => {}
            }
        }
    }

    /// Reads a group and, recursively, its entries and subgroups. The recursion is bounded
    /// by the XML depth cap.
    fn parse_group(&mut self, parent: Option<usize>) -> Result<(), KdbxError> {
        if self.document.groups.len() >= self.limits.max_groups {
            return Err(KdbxError::limit("groups", self.limits.max_groups as u64, "more groups"));
        }
        let index = self.document.groups.len();
        let parent_path = parent
            .and_then(|parent| self.document.groups.get(parent))
            .map(|group| group.path.clone())
            .unwrap_or_default();
        self.document.groups.push(Group {
            uuid: Uuid::default(),
            name: String::new(),
            path: Vec::new(),
            parent,
            in_recycle_bin: false,
        });
        // Entries and subgroups copy this group's path, so the name has to be known by the
        // time the first child arrives. KeePass writes `Name` before any child.
        let mut children_started = false;
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => match tag.name {
                    "UUID" => {
                        let uuid = parse_uuid(&self.xml.read_text()?)?;
                        self.group_mut(index)?.uuid = uuid;
                    }
                    "Name" => {
                        if children_started {
                            return Err(KdbxError::corrupt(
                                "group Name",
                                "before the group's entries and subgroups",
                                "after them",
                            ));
                        }
                        let name = self.xml.read_text()?.into_owned();
                        let mut path = parent_path.clone();
                        // The root group's name is not part of any path.
                        if parent.is_some() {
                            path.push(name.clone());
                        }
                        let group = self.group_mut(index)?;
                        group.name = name;
                        group.path = path;
                    }
                    "Entry" => {
                        children_started = true;
                        let mut entry = self.parse_entry(false)?;
                        if self.document.entries.len() >= self.limits.max_entries {
                            return Err(KdbxError::limit(
                                "entries",
                                self.limits.max_entries as u64,
                                "more entries",
                            ));
                        }
                        entry.group = index;
                        entry.group_path = self.group_mut(index)?.path.clone();
                        self.document.entries.push(entry);
                    }
                    "Group" => {
                        children_started = true;
                        self.parse_group(Some(index))?;
                    }
                    _ => self.xml.skip_element()?,
                },
                Event::End => return Ok(()),
                Event::Text(_) => {}
            }
        }
    }

    fn group_mut(&mut self, index: usize) -> Result<&mut Group, KdbxError> {
        self.document
            .groups
            .get_mut(index)
            .ok_or_else(|| KdbxError::corrupt("group", "a group that was just added", "none"))
    }

    /// Reads an entry. A history entry is read the same way so that its protected values
    /// advance the inner stream; the caller drops it.
    fn parse_entry(&mut self, in_history: bool) -> Result<Entry, KdbxError> {
        let mut entry = Entry {
            uuid: Uuid::default(),
            group: 0,
            group_path: Vec::new(),
            in_recycle_bin: false,
            fields: Vec::new(),
            tags: Vec::new(),
            times: Times::default(),
            attachments: Vec::new(),
        };
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => match tag.name {
                    "UUID" => entry.uuid = parse_uuid(&self.xml.read_text()?)?,
                    "String" => {
                        let field = self.parse_string()?;
                        self.check_entry_size(&entry)?;
                        entry.fields.push(field);
                    }
                    "Binary" => {
                        if let Some(attachment) = self.parse_entry_binary(in_history)? {
                            self.check_entry_size(&entry)?;
                            entry.attachments.push(attachment);
                        }
                    }
                    "Tags" => {
                        entry.tags = self
                            .xml
                            .read_text()?
                            .split([',', ';'])
                            .map(str::trim)
                            .filter(|tag| !tag.is_empty())
                            .map(str::to_owned)
                            .collect();
                    }
                    "Times" => entry.times = self.parse_times()?,
                    "History" => self.parse_history()?,
                    _ => self.xml.skip_element()?,
                },
                Event::End => return Ok(entry),
                Event::Text(_) => {}
            }
        }
    }

    fn check_entry_size(&self, entry: &Entry) -> Result<(), KdbxError> {
        if entry.fields.len() + entry.attachments.len() >= self.limits.max_fields_per_entry {
            return Err(KdbxError::limit(
                "strings and attachments per entry",
                self.limits.max_fields_per_entry as u64,
                "more of them",
            ));
        }
        Ok(())
    }

    fn parse_history(&mut self) -> Result<(), KdbxError> {
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) if tag.name == "Entry" => {
                    self.parse_entry(true)?;
                }
                Event::Start(_) => self.xml.skip_element()?,
                Event::End => return Ok(()),
                Event::Text(_) => {}
            }
        }
    }

    /// `<String><Key>k</Key><Value Protected="True">…</Value></String>`.
    fn parse_string(&mut self) -> Result<Field, KdbxError> {
        let mut key = None;
        let mut value = SecretString::new(String::new());
        let mut protected = false;
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => match tag.name {
                    "Key" => key = Some(self.xml.read_text()?.into_owned()),
                    "Value" => {
                        let encrypted = tag.flag("Protected");
                        protected = encrypted || tag.flag("ProtectInMemory");
                        let text = self.xml.read_text()?;
                        value = if encrypted {
                            self.decrypt_text(&text)?
                        } else {
                            SecretString::new(text.into_owned())
                        };
                    }
                    _ => self.xml.skip_element()?,
                },
                Event::End => break,
                Event::Text(_) => {}
            }
        }
        let key = key.ok_or_else(|| KdbxError::corrupt("entry String", "a Key element", "none"))?;
        Ok(Field { key, value, protected })
    }

    /// `<Binary><Key>name</Key><Value Ref="3"/></Binary>`, or the content inline.
    fn parse_entry_binary(&mut self, in_history: bool) -> Result<Option<Attachment>, KdbxError> {
        let mut name = None;
        let mut data: Option<SecretBytes> = None;
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => match tag.name {
                    "Key" => name = Some(self.xml.read_text()?.into_owned()),
                    "Value" => {
                        let text = self.xml.read_text()?;
                        if let Some(reference) = tag.attribute("Ref") {
                            // What a history entry names is dropped with it, so it is not
                            // copied out of the pool, which can hold hundreds of megabytes.
                            if !in_history {
                                let binary = self.pool.get(reference).ok_or_else(|| {
                                    KdbxError::corrupt(
                                        "attachment reference",
                                        "the ID of a binary in the pool",
                                        reference.chars().take(16).collect::<String>(),
                                    )
                                })?;
                                data = Some(binary.clone());
                            }
                        } else {
                            // Even a history entry's inline content is read: when protected
                            // it advances the stream.
                            data = Some(SecretBytes::new(self.binary_bytes(&tag, &text)?));
                        }
                    }
                    _ => self.xml.skip_element()?,
                },
                Event::End => break,
                Event::Text(_) => {}
            }
        }
        let name =
            name.ok_or_else(|| KdbxError::corrupt("entry Binary", "a Key element", "none"))?;
        if in_history {
            return Ok(None);
        }
        let data = data.unwrap_or_else(|| SecretBytes::new(Zeroizing::new(Vec::new())));
        self.attachment_bytes = self.attachment_bytes.saturating_add(data.len());
        if self.attachment_bytes > self.limits.max_payload_bytes {
            return Err(KdbxError::limit(
                "attachment bytes in entries",
                self.limits.max_payload_bytes as u64,
                "more than the cap",
            ));
        }
        Ok(Some(Attachment { name, data }))
    }

    fn parse_times(&mut self) -> Result<Times, KdbxError> {
        let mut times = Times::default();
        loop {
            match self.xml.next_required()? {
                Event::Start(tag) => {
                    let text = self.xml.read_text()?;
                    match tag.name {
                        "CreationTime" => times.creation = parse_time(&text),
                        "LastModificationTime" => times.last_modification = parse_time(&text),
                        "LastAccessTime" => times.last_access = parse_time(&text),
                        "ExpiryTime" => times.expiry = parse_time(&text),
                        "Expires" => times.expires = parse_bool(&text),
                        _ => {}
                    }
                }
                Event::End => return Ok(times),
                Event::Text(_) => {}
            }
        }
    }

    /// Decrypts a protected string value: base64, then the next keystream bytes.
    fn decrypt_text(&mut self, text: &str) -> Result<SecretString, KdbxError> {
        let mut bytes = decode_base64("protected value", text)?;
        self.stream.apply(&mut bytes)?;
        // Invalid UTF-8 reads as replacement characters, as KeePass does.
        let mut plain = lossy_text(bytes);
        Ok(SecretString::new(std::mem::take(&mut *plain)))
    }

    /// The bytes of a `Binary` element: base64, then decrypted if protected, then
    /// decompressed if compressed, in that order.
    fn binary_bytes(
        &mut self,
        tag: &StartTag<'a>,
        text: &str,
    ) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
        self.binary_bytes_within(tag, text, self.limits.max_payload_bytes)
    }

    /// [`Parser::binary_bytes`], inflating to at most `max_inflated` bytes.
    fn binary_bytes_within(
        &mut self,
        tag: &StartTag<'a>,
        text: &str,
        max_inflated: usize,
    ) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
        let mut bytes = decode_base64("attachment", text)?;
        if tag.flag("Protected") {
            self.stream.apply(&mut bytes)?;
        }
        if tag.flag("Compressed") {
            return gunzip(&bytes, max_inflated);
        }
        Ok(bytes)
    }
}

fn parse_bool(text: &str) -> bool {
    text.trim().eq_ignore_ascii_case("true")
}

/// An identifier. No text is the nil one, as KeePass and KeePassXC read it.
fn parse_uuid(text: &str) -> Result<Uuid, KdbxError> {
    let bytes = decode_base64("UUID", text)?;
    if bytes.is_empty() {
        return Ok(Uuid::default());
    }
    <[u8; 16]>::try_from(bytes.as_slice()).map(Uuid::from_bytes).map_err(|_| {
        KdbxError::corrupt("UUID", "16 bytes of base64", format!("{} bytes", bytes.len()))
    })
}

/// Decodes base64, ignoring whitespace, into a wiped-on-drop buffer.
pub(crate) fn decode_base64(
    what: &'static str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, KdbxError> {
    let compact;
    let input: &[u8] = if text.bytes().any(|byte| byte.is_ascii_whitespace()) {
        // Sized once: a buffer that grows frees what it held unwiped.
        let mut joined = Zeroizing::new(Vec::with_capacity(text.len()));
        joined.extend(text.bytes().filter(|byte| !byte.is_ascii_whitespace()));
        compact = joined;
        &compact
    } else {
        text.as_bytes()
    };
    let mut decoded = Zeroizing::new(vec![0u8; input.len() / 4 * 3 + 3]);
    let length = STANDARD_PAD_INDIFFERENT.decode_slice(input, &mut decoded).map_err(|_| {
        KdbxError::corrupt(what, "base64", format!("{} characters that are not", input.len()))
    })?;
    decoded.truncate(length);
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::InnerStreamKind;
    use crate::test_support::Protector;

    const KEY: &[u8] = b"inner stream key";

    fn stream(kind: InnerStreamKind) -> InnerStream {
        InnerStream::new(kind, KEY).unwrap()
    }

    fn parse(xml: &str) -> Result<Document, KdbxError> {
        parse_with(xml, Vec::new(), &ParseLimits::HARD)
    }

    fn parse_with(
        xml: &str,
        binaries: Vec<SecretBytes>,
        limits: &ParseLimits,
    ) -> Result<Document, KdbxError> {
        parse_document(xml, &mut stream(InnerStreamKind::ChaCha20), binaries, limits)
    }

    fn wrap(root: &str) -> String {
        format!(
            "<KeePassFile><Meta><DatabaseName>db</DatabaseName></Meta><Root>{root}</Root></KeePassFile>"
        )
    }

    fn string(key: &str, value: &str) -> String {
        format!("<String><Key>{key}</Key><Value>{value}</Value></String>")
    }

    #[test]
    fn reads_meta_groups_entries_and_fields_in_document_order() {
        let doc = parse(&format!(
            "<KeePassFile><Meta><DatabaseName>Vault &amp; co</DatabaseName>\
             <RecycleBinEnabled>True</RecycleBinEnabled>\
             <RecycleBinUUID>AQEBAQEBAQEBAQEBAQEBAQ==</RecycleBinUUID><Generator>x</Generator></Meta>\
             <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>\
             <Entry><UUID>AgICAgICAgICAgICAgICAg==</UUID>{}{}{}<Tags>a;b, c,,</Tags></Entry>\
             <Group><Name>Sub</Name><Group><Name>Deep</Name><Entry>{}</Entry></Group></Group>\
             </Group></Root></KeePassFile>",
            string("Title", "t"),
            string("custom", "v"),
            string("Title", "second"),
            string("Title", "deep"),
        ))
        .unwrap();
        assert_eq!(doc.name, "Vault & co");
        assert!(doc.recycle_bin_enabled);
        assert_eq!(doc.recycle_bin_uuid, Some(Uuid::from_bytes([1; 16])));
        assert_eq!(doc.groups.len(), 3);
        assert_eq!(doc.groups[0].path, Vec::<String>::new());
        assert_eq!(doc.groups[2].path, ["Sub", "Deep"]);
        assert_eq!(doc.groups[2].parent, Some(1));
        assert_eq!(doc.entries.len(), 2);
        let first = &doc.entries[0];
        assert_eq!(first.uuid, Uuid::from_bytes([2; 16]));
        let keys: Vec<&str> = first.fields.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["Title", "custom", "Title"]);
        assert_eq!(first.tags, ["a", "b", "c"]);
        assert_eq!((first.group, first.group_path.clone()), (0, Vec::<String>::new()));
        assert_eq!(doc.entries[1].group_path, ["Sub", "Deep"]);
        assert_eq!(doc.entries[1].title(), Some("deep"));
    }

    #[test]
    fn a_nil_recycle_bin_uuid_means_none_and_the_bin_is_enabled_by_default() {
        let doc = parse(
            "<KeePassFile><Meta><RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID>\
             <RecycleBinEnabled>false</RecycleBinEnabled></Meta><Root/></KeePassFile>",
        )
        .unwrap();
        assert_eq!(doc.recycle_bin_uuid, None);
        assert!(!doc.recycle_bin_enabled);
        assert!(parse("<KeePassFile><Root/></KeePassFile>").unwrap().recycle_bin_enabled);
    }

    #[test]
    fn protected_values_are_decrypted_in_document_order_across_history_and_groups() {
        let mut protector = Protector::new(InnerStreamKind::ChaCha20, KEY);
        let first = protector.protect(b"first-password");
        let history_old = protector.protect(b"old-password");
        let history_older = protector.protect(b"older-password");
        let nested = protector.protect(b"nested-password");
        let last = protector.protect(b"last-password");
        let protected = |key: &str, value: &str| {
            format!("<String><Key>{key}</Key><Value Protected=\"True\">{value}</Value></String>")
        };
        let doc = parse(&wrap(&format!(
            "<Group><Name>R</Name>\
             <Entry>{}<History><Entry>{}</Entry><Entry>{}</Entry></History></Entry>\
             <Group><Name>S</Name><Entry>{}</Entry></Group>\
             <Entry>{}</Entry></Group>",
            protected("Password", &first),
            protected("Password", &history_old),
            protected("Password", &history_older),
            protected("Password", &nested),
            protected("Password", &last),
        )))
        .unwrap();
        let passwords: Vec<&str> =
            doc.entries.iter().map(|e| e.password().unwrap().expose()).collect();
        assert_eq!(passwords, ["first-password", "nested-password", "last-password"]);
        assert!(doc.entries[0].field("Password").unwrap().protected);
    }

    #[test]
    fn the_salsa20_inner_stream_decrypts_the_same_way() {
        let mut protector = Protector::new(InnerStreamKind::Salsa20, KEY);
        let value = protector.protect("pässwörd".as_bytes());
        let xml = wrap(&format!(
            "<Group><Name>R</Name><Entry><String><Key>Password</Key><Value Protected=\"True\">{value}</Value></String></Entry></Group>"
        ));
        let doc = parse_document(
            &xml,
            &mut stream(InnerStreamKind::Salsa20),
            Vec::new(),
            &ParseLimits::HARD,
        )
        .unwrap();
        assert_eq!(doc.entries[0].password().unwrap().expose(), "pässwörd");
    }

    #[test]
    fn protect_in_memory_marks_a_field_protected_without_decrypting_it() {
        let doc = parse(&wrap(
            "<Group><Name>R</Name><Entry><String><Key>k</Key><Value ProtectInMemory=\"True\">plain</Value></String></Entry></Group>",
        ))
        .unwrap();
        let field = doc.entries[0].field("k").unwrap();
        assert_eq!((field.value.expose(), field.protected), ("plain", true));
    }

    #[test]
    fn invalid_utf8_in_a_protected_value_reads_as_replacement_characters() {
        let mut protector = Protector::new(InnerStreamKind::ChaCha20, KEY);
        let value = protector.protect(&[b'a', 0xFF, b'b']);
        let doc = parse(&wrap(&format!(
            "<Group><Name>R</Name><Entry><String><Key>k</Key><Value Protected=\"True\">{value}</Value></String></Entry></Group>"
        )))
        .unwrap();
        assert_eq!(doc.entries[0].field("k").unwrap().value.expose(), "a\u{FFFD}b");
    }

    #[test]
    fn unknown_elements_anywhere_are_skipped() {
        let doc = parse(
            "<KeePassFile><Future><X/></Future><Meta><Unknown>1</Unknown><DatabaseName>n</DatabaseName>\
             <CustomIcons><Icon><UUID>AA==</UUID></Icon></CustomIcons></Meta>\
             <Root><Mystery/><Group><Name>R</Name><Notes>n</Notes><IconID>49</IconID><EnableAutoType>null</EnableAutoType>\
             <Entry><IconID>0</IconID><AutoType><Enabled>True</Enabled><Association><Window>w</Window></Association></AutoType>\
             <String><Key>Title</Key><Value>t</Value><Extra/></String><CustomData><Item><Key>a</Key></Item></CustomData></Entry>\
             </Group><DeletedObjects><DeletedObject><UUID>AA==</UUID></DeletedObject></DeletedObjects></Root></KeePassFile>",
        )
        .unwrap();
        assert_eq!(doc.name, "n");
        assert_eq!(doc.entries[0].title(), Some("t"));
    }

    #[test]
    fn times_are_read_in_both_spellings() {
        let doc = parse(&wrap(&format!(
            "<Group><Name>R</Name><Entry><Times><CreationTime>2020-01-02T03:04:05Z</CreationTime>\
             <LastModificationTime>{}</LastModificationTime><LastAccessTime>garbage</LastAccessTime>\
             <ExpiryTime>2030-01-01T00:00:00Z</ExpiryTime><Expires>True</Expires><UsageCount>3</UsageCount></Times></Entry></Group>",
            crate::time::format_binary(1_700_000_000),
        )))
        .unwrap();
        let times = doc.entries[0].times;
        assert_eq!(times.creation, Some(1_577_934_245));
        assert_eq!(times.last_modification, Some(1_700_000_000));
        assert_eq!(times.last_access, None);
        assert_eq!(times.expiry, Some(1_893_456_000));
        assert!(times.expires);
    }

    #[test]
    fn attachments_resolve_references_into_the_pool_and_inline_content() {
        let pool = vec![
            SecretBytes::new(Zeroizing::new(b"zero".to_vec())),
            SecretBytes::new(Zeroizing::new(b"one".to_vec())),
        ];
        let doc = parse_with(
            &wrap(
                "<Group><Name>R</Name><Entry>\
                 <Binary><Key>a.txt</Key><Value Ref=\"1\"/></Binary>\
                 <Binary><Key>b.txt</Key><Value Ref=\"0\"></Value></Binary>\
                 <Binary><Key>c.txt</Key><Value>aGVsbG8=</Value></Binary>\
                 <Binary><Key>empty</Key></Binary></Entry></Group>",
            ),
            pool,
            &ParseLimits::HARD,
        )
        .unwrap();
        let entry = &doc.entries[0];
        assert_eq!(entry.attachment("a.txt").unwrap().data.expose(), b"one");
        assert_eq!(entry.attachment("b.txt").unwrap().data.expose(), b"zero");
        assert_eq!(entry.attachment("c.txt").unwrap().data.expose(), b"hello");
        assert!(entry.attachment("empty").unwrap().data.is_empty());
    }

    #[test]
    fn a_dangling_reference_is_an_error_except_in_history() {
        let entry_with = |reference: &str| {
            format!("<Entry><Binary><Key>a</Key><Value Ref=\"{reference}\"/></Binary></Entry>")
        };
        let error =
            parse(&wrap(&format!("<Group><Name>R</Name>{}</Group>", entry_with("9")))).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(attachment reference): expected the ID of a binary in the pool | received: 9"
        );
        let in_history = format!(
            "<Group><Name>R</Name><Entry><History>{}</History></Entry></Group>",
            entry_with("9")
        );
        assert!(parse(&wrap(&in_history)).is_ok());
    }

    #[test]
    fn kdbx3_meta_binaries_fill_the_pool_with_compression_and_protection() {
        let mut protector = Protector::new(InnerStreamKind::ChaCha20, KEY);
        let compressed = base64_of(&crate::gzip::gzip_compress(b"compressed attachment"));
        let protected = protector.protect(b"protected attachment");
        let xml = format!(
            "<KeePassFile><Meta><Binaries>\
             <Binary ID=\"0\" Compressed=\"True\">{compressed}</Binary>\
             <Binary ID=\"1\" Protected=\"True\">{protected}</Binary>\
             <Binary ID=\"2\">cGxhaW4=</Binary></Binaries></Meta>\
             <Root><Group><Name>R</Name><Entry>\
             <Binary><Key>c</Key><Value Ref=\"0\"/></Binary><Binary><Key>p</Key><Value Ref=\"1\"/></Binary>\
             <Binary><Key>n</Key><Value Ref=\"2\"/></Binary></Entry></Group></Root></KeePassFile>"
        );
        let doc = parse(&xml).unwrap();
        let entry = &doc.entries[0];
        assert_eq!(entry.attachment("c").unwrap().data.expose(), b"compressed attachment");
        assert_eq!(entry.attachment("p").unwrap().data.expose(), b"protected attachment");
        assert_eq!(entry.attachment("n").unwrap().data.expose(), b"plain");
    }

    #[test]
    fn a_protected_inline_attachment_in_history_still_advances_the_stream() {
        let mut protector = Protector::new(InnerStreamKind::ChaCha20, KEY);
        let history_binary = protector.protect(b"history attachment bytes");
        let after = protector.protect(b"after");
        let xml = wrap(&format!(
            "<Group><Name>R</Name><Entry><History><Entry>\
             <Binary><Key>old</Key><Value Protected=\"True\">{history_binary}</Value></Binary></Entry></History>\
             <String><Key>k</Key><Value Protected=\"True\">{after}</Value></String></Entry></Group>"
        ));
        let doc = parse(&xml).unwrap();
        assert_eq!(doc.entries[0].field("k").unwrap().value.expose(), "after");
        assert!(doc.entries[0].attachments.is_empty());
    }

    #[test]
    fn a_group_name_after_its_children_is_refused() {
        let error = parse(&wrap("<Group><Entry/><Name>late</Name></Group>")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(group Name): expected before the group's entries and subgroups | received: after them"
        );
    }

    #[test]
    fn structural_errors_name_what_is_wrong() {
        assert_eq!(
            parse("<Other/>").unwrap_err().to_string(),
            "(XML root): expected KeePassFile | received: Other"
        );
        assert_eq!(
            parse("<KeePassFile><Meta/></KeePassFile>").unwrap_err().to_string(),
            "(KeePassFile): expected a Root element | received: none"
        );
        assert!(
            parse(&wrap(
                "<Group><Name>R</Name><Entry><String><Value>v</Value></String></Entry></Group>"
            ))
            .is_err()
        );
        assert!(parse(&wrap("<Group><UUID>!!</UUID></Group>")).is_err());
        assert!(parse(&wrap("<Group><UUID>AAAA</UUID></Group>")).is_err());
        assert!(parse("<KeePassFile><Meta></KeePassFile>").is_err());
        assert!(parse(&format!("{}<junk", wrap(""))).is_err());
    }

    #[test]
    fn counts_depth_and_size_caps_stop_the_read() {
        let limits = ParseLimits { max_entries: 1, ..ParseLimits::HARD };
        assert!(matches!(
            parse_with(&wrap("<Group><Name>R</Name><Entry/><Entry/></Group>"), Vec::new(), &limits),
            Err(KdbxError::LimitExceeded { what: "entries", .. })
        ));
        let limits = ParseLimits { max_groups: 2, ..ParseLimits::HARD };
        assert!(matches!(
            parse_with(&wrap("<Group><Group><Group/></Group></Group>"), Vec::new(), &limits),
            Err(KdbxError::LimitExceeded { what: "groups", .. })
        ));
        let limits = ParseLimits { max_fields_per_entry: 2, ..ParseLimits::HARD };
        let three = format!("<Group><Entry>{0}{0}{0}</Entry></Group>", string("k", "v"));
        assert!(matches!(
            parse_with(&wrap(&three), Vec::new(), &limits),
            Err(KdbxError::LimitExceeded { what: "strings and attachments per entry", .. })
        ));
        let limits = ParseLimits { max_xml_depth: 8, ..ParseLimits::HARD };
        let deep = "<Group>".repeat(9) + &"</Group>".repeat(9);
        assert!(matches!(
            parse_with(&wrap(&deep), Vec::new(), &limits),
            Err(KdbxError::LimitExceeded { what: "XML element depth", .. })
        ));
        let limits = ParseLimits { max_binaries: 1, ..ParseLimits::HARD };
        let binaries = "<KeePassFile><Meta><Binaries><Binary ID=\"0\"/><Binary ID=\"1\"/></Binaries></Meta><Root/></KeePassFile>";
        assert!(matches!(
            parse_with(binaries, Vec::new(), &limits),
            Err(KdbxError::LimitExceeded { what: "binaries", .. })
        ));
    }

    #[test]
    fn one_binary_referenced_many_times_cannot_multiply_past_the_payload_cap() {
        let pool = vec![SecretBytes::new(Zeroizing::new(vec![7u8; 600]))];
        let reference = "<Binary><Key>a</Key><Value Ref=\"0\"/></Binary>";
        let xml =
            wrap(&format!("<Group><Entry>{reference}</Entry><Entry>{reference}</Entry></Group>"));
        let limits = ParseLimits { max_payload_bytes: 1000, ..ParseLimits::HARD };
        assert!(matches!(
            parse_with(&xml, pool, &limits),
            Err(KdbxError::LimitExceeded { what: "attachment bytes in entries", .. })
        ));
    }

    #[test]
    fn a_decompressed_attachment_over_the_cap_is_a_bomb_refusal() {
        let bomb = base64_of(&crate::gzip::gzip_compress(&vec![0u8; 1 << 20]));
        let xml = format!(
            "<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">{bomb}</Binary></Binaries></Meta><Root/></KeePassFile>"
        );
        let limits = ParseLimits { max_payload_bytes: 4096, ..ParseLimits::HARD };
        assert!(matches!(
            parse_with(&xml, Vec::new(), &limits),
            Err(KdbxError::LimitExceeded { what: "decompressed payload bytes", .. })
        ));
    }

    #[test]
    fn pool_binaries_under_the_cap_alone_but_over_it_together_are_refused() {
        // Three binaries of 3000 bytes each, none of them referenced: each stays under the
        // 4096-byte cap, together they pass it.
        let one = base64_of(&crate::gzip::gzip_compress(&[0u8; 3000]));
        let binaries: String = (0..3)
            .map(|id| format!("<Binary ID=\"{id}\" Compressed=\"True\">{one}</Binary>"))
            .collect();
        let xml = format!(
            "<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root/></KeePassFile>"
        );
        let limits = ParseLimits { max_payload_bytes: 4096, ..ParseLimits::HARD };
        let result = parse_with(&xml, Vec::new(), &limits);
        assert!(
            matches!(
                result,
                Err(KdbxError::LimitExceeded { what: "decompressed payload bytes", .. })
            ),
            "(pool of 3 x 3000 bytes, cap 4096): expected LimitExceeded for decompressed payload \
             bytes | received: {:?}",
            result.map(|_| "the document")
        );
        let uncompressed = base64_of(&[1u8; 3000]);
        let binaries: String =
            (0..2).map(|id| format!("<Binary ID=\"{id}\">{uncompressed}</Binary>")).collect();
        let xml = format!(
            "<KeePassFile><Meta><Binaries>{binaries}</Binaries></Meta><Root/></KeePassFile>"
        );
        let result = parse_with(&xml, Vec::new(), &limits);
        assert!(
            matches!(result, Err(KdbxError::LimitExceeded { what: "attachment pool bytes", .. })),
            "(pool of 2 x 3000 uncompressed bytes, cap 4096): expected LimitExceeded for the \
             pool | received: {:?}",
            result.map(|_| "the document")
        );
        // Under the cap together, the pool reads.
        let xml = format!(
            "<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">{one}</Binary>\
             </Binaries></Meta><Root/></KeePassFile>"
        );
        assert!(parse_with(&xml, Vec::new(), &limits).is_ok(), "(one binary under the cap)");
    }

    #[test]
    fn base64_text_may_wrap_across_lines() {
        let doc = parse(&wrap(
            "<Group><Name>R</Name><Entry><Binary><Key>a</Key><Value>aGVs\n   bG8=\n</Value></Binary></Entry></Group>",
        ))
        .unwrap();
        assert_eq!(doc.entries[0].attachment("a").unwrap().data.expose(), b"hello");
    }

    /// Regression: an empty identifier, which KeePass and KeePassXC read as the nil one,
    /// stopped the whole file from opening.
    #[test]
    fn an_empty_uuid_is_the_nil_one_and_any_other_length_is_refused() {
        let file = |uuid: &str| {
            format!(
                "<KeePassFile><Meta><RecycleBinUUID>{uuid}</RecycleBinUUID></Meta><Root><Group>\
                 <UUID>{uuid}</UUID><Entry><UUID>{uuid}</UUID></Entry></Group></Root></KeePassFile>"
            )
        };
        for empty in ["", " \n "] {
            let doc = parse(&file(empty)).unwrap();
            assert_eq!(doc.recycle_bin_uuid, None, "(RecycleBinUUID {empty:?}): expected no bin");
            assert!(doc.groups[0].uuid.is_nil() && doc.entries[0].uuid.is_nil());
        }
        for (wrong, length) in [("AQID", 3), ("AQEBAQEBAQEBAQEBAQEBAQEB", 18)] {
            assert_eq!(
                parse(&file(wrong)).unwrap_err().to_string(),
                format!("(UUID): expected 16 bytes of base64 | received: {length} bytes")
            );
        }
    }

    #[test]
    fn header_hash_is_returned_for_the_caller_to_compare() {
        let doc =
            parse("<KeePassFile><Meta><HeaderHash>AQID</HeaderHash></Meta><Root/></KeePassFile>")
                .unwrap();
        assert_eq!(doc.header_hash, Some(vec![1, 2, 3]));
    }

    fn base64_of(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }
}
