// SPDX-License-Identifier: GPL-3.0-or-later

//! The KDBX XML document as a tree that keeps everything in it, for the editor.
//!
//! The reader (`document`) takes what it understands and drops the rest. A writer cannot:
//! a database saved by chaveiro has to hold every element and attribute another client put
//! there (custom data, icons, deleted objects, history, plugin settings). So the editor
//! reads the document into this generic tree, changes the few elements it means to change,
//! and writes the tree back.
//!
//! Protected values are the one place where the tree is not the file: they are decrypted when
//! read and encrypted when written, under a new key stream. They are found by the same rule
//! the reader uses, `Entry/String/Value` and `Entry/Binary/Value` of an entry that is in a
//! group or in a history, and `Meta/Binaries/Binary`, so the two walk the keystream in step.
//!
//! Attachments are the other: the tree holds none. Whether the file kept them in the KDBX 4
//! inner header, in `Meta/Binaries` (KDBX 3) or inside the entry, they are read into one
//! [`BinaryPool`] and every entry refers to its attachment by the index in that pool. A save
//! writes the pool where its version keeps it. `Meta/Binaries` stays in the tree as an empty
//! element, so that a KDBX 3 save puts the binaries back where they were.
//!
//! What the tree does not keep: comments, processing instructions, the `DOCTYPE`, the
//! indentation, and the difference between `<a/>` and `<a></a>`. KeePass clients write none
//! of the first three, and the others carry no information.

use std::collections::HashMap;
use std::fmt::Write as _;

use zeroize::Zeroizing;

use crate::crypto::InnerStream;
use crate::document::decode_base64;
use crate::error::KdbxError;
use crate::gzip::{gunzip, gzip_compress};
use crate::limits::ParseLimits;
use crate::model::SecretBytes;
use crate::wiped::{WipedText, lossy_text};
use crate::xml::{Event, XmlReader};

/// An attachment of the pool, with the flags the KDBX 4 inner header gives it.
#[derive(Clone)]
pub(crate) struct PoolBinary {
    /// Bit 0: protect in memory. KDBX 3 says the same with `Protected="True"`.
    pub(crate) flags: u8,
    pub(crate) data: SecretBytes,
}

impl PoolBinary {
    pub(crate) fn is_protected(&self) -> bool {
        self.flags & 1 == 1
    }
}

/// The attachments of a document, whichever way the file stored them, and the `Ref` each
/// one answered to in the file.
pub(crate) struct BinaryPool {
    pub(crate) binaries: Vec<PoolBinary>,
    /// The file's own `Ref` value of each binary: its index in the inner header, or its `ID`
    /// in `Meta/Binaries`, which replaces an inner header binary of the same name as the
    /// reader does.
    ids: HashMap<String, usize>,
    /// Bytes decoded from the XML so far, bounded by the payload cap: a gzip bomb split over
    /// many binaries stops as one would.
    decoded_bytes: usize,
}

impl BinaryPool {
    /// The pool of a KDBX 4 inner header, `Ref` by index, or an empty one for KDBX 3.
    pub(crate) fn from_inner_header(binaries: Vec<PoolBinary>) -> Self {
        let ids = (0..binaries.len()).map(|index| (index.to_string(), index)).collect();
        Self { binaries, ids, decoded_bytes: 0 }
    }

    /// Adds a binary decoded from the XML, under the caps.
    fn push_decoded(
        &mut self,
        binary: PoolBinary,
        limits: &ParseLimits,
    ) -> Result<usize, KdbxError> {
        if self.binaries.len() >= limits.max_binaries {
            return Err(KdbxError::limit("binaries", limits.max_binaries as u64, "more binaries"));
        }
        self.binaries.push(binary);
        Ok(self.binaries.len() - 1)
    }

    /// The bytes of a `Binary` value the XML holds: base64, then decrypted when protected,
    /// then decompressed when compressed, as the reader takes them.
    fn decode(
        &mut self,
        element: &Element,
        stream: &mut InnerStream,
        limits: &ParseLimits,
    ) -> Result<PoolBinary, KdbxError> {
        // Unprotected and uncompressed, the text is the attachment in base64.
        let text = Zeroizing::new(element.text());
        let mut bytes = decode_base64("attachment", &text)?;
        let protected = element.flag("Protected");
        if protected {
            stream.apply(&mut bytes)?;
        }
        let budget = limits.max_payload_bytes.saturating_sub(self.decoded_bytes);
        if element.flag("Compressed") {
            bytes = gunzip(&bytes, budget)?;
        } else if bytes.len() > budget {
            return Err(KdbxError::limit(
                "decompressed payload bytes",
                limits.max_payload_bytes as u64,
                "more attachment bytes",
            ));
        }
        self.decoded_bytes = self.decoded_bytes.saturating_add(bytes.len());
        Ok(PoolBinary { flags: u8::from(protected), data: SecretBytes::new(bytes) })
    }
}

/// A piece of an element's content.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Element(Element),
    /// Character data, wiped on drop: a protected value is held here decrypted.
    Text(Zeroizing<String>),
}

/// An XML element with its attributes and content, in document order.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Element {
    pub(crate) name: String,
    pub(crate) attributes: Vec<(String, String)>,
    pub(crate) children: Vec<Node>,
}

// No text in the output: a tree holds secrets.
impl std::fmt::Debug for Element {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Element")
            .field("name", &self.name)
            .field("attributes", &self.attributes.len())
            .field("children", &self.children.len())
            .finish()
    }
}

impl Element {
    pub(crate) fn new(name: &str) -> Self {
        Self { name: name.to_owned(), attributes: Vec::new(), children: Vec::new() }
    }

    /// An element holding only `text`.
    pub(crate) fn leaf(name: &str, text: &str) -> Self {
        let mut element = Self::new(name);
        element.set_text(text);
        element
    }

    pub(crate) fn with_attribute(mut self, name: &str, value: &str) -> Self {
        self.set_attribute(name, value);
        self
    }

    pub(crate) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }

    pub(crate) fn set_attribute(&mut self, name: &str, value: &str) {
        match self.attributes.iter_mut().find(|(key, _)| key == name) {
            Some((_, existing)) => value.clone_into(existing),
            None => self.attributes.push((name.to_owned(), value.to_owned())),
        }
    }

    /// True when attribute `name` is the text `True` in any case, as KeePass writes booleans
    /// and the reader takes them.
    pub(crate) fn flag(&self, name: &str) -> bool {
        self.attribute(name).is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
    }

    /// The first child element named `name`.
    pub(crate) fn child(&self, name: &str) -> Option<&Element> {
        self.elements().find(|child| child.name == name)
    }

    pub(crate) fn child_mut(&mut self, name: &str) -> Option<&mut Element> {
        self.children.iter_mut().find_map(|node| match node {
            Node::Element(child) if child.name == name => Some(child),
            _ => None,
        })
    }

    /// The child elements, in order.
    pub(crate) fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(child) => Some(child),
            Node::Text(_) => None,
        })
    }

    pub(crate) fn elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|node| match node {
            Node::Element(child) => Some(child),
            Node::Text(_) => None,
        })
    }

    /// The text of the element: its character data pieces joined, in a buffer made at its
    /// final size. One that grew would free the smaller ones unwiped.
    pub(crate) fn text(&self) -> String {
        let mut text = String::with_capacity(self.text_len());
        text.extend(self.text_pieces());
        text
    }

    /// The length of [`Element::text`] in bytes, without copying what may be a secret.
    pub(crate) fn text_len(&self) -> usize {
        self.text_pieces().map(str::len).sum()
    }

    fn text_pieces(&self) -> impl Iterator<Item = &str> {
        self.children.iter().filter_map(|node| match node {
            Node::Text(text) => Some(text.as_str()),
            Node::Element(_) => None,
        })
    }

    /// Makes one node of each run of text pieces that follow each other, as comments and
    /// CDATA sections leave them. Like [`Element::text`], into a buffer of the final size.
    fn join_text_runs(&mut self) {
        let is_text = |node: &Node| matches!(node, Node::Text(_));
        if !self.children.windows(2).any(|pair| pair.iter().all(is_text)) {
            return;
        }
        let mut nodes = std::mem::take(&mut self.children).into_iter().peekable();
        while let Some(node) = nodes.next() {
            let Node::Text(first) = node else {
                self.children.push(node);
                continue;
            };
            let mut run = vec![first];
            while let Some(Node::Text(next)) = nodes.next_if(is_text) {
                run.push(next);
            }
            let mut joined =
                Zeroizing::new(String::with_capacity(run.iter().map(|piece| piece.len()).sum()));
            for piece in &run {
                joined.push_str(piece);
            }
            self.children.push(Node::Text(joined));
        }
    }

    /// Replaces the content with `text`; an empty text leaves the element empty.
    pub(crate) fn set_text(&mut self, text: &str) {
        self.children.clear();
        if !text.is_empty() {
            self.children.push(Node::Text(Zeroizing::new(text.to_owned())));
        }
    }

    /// The text of the child element `name`.
    pub(crate) fn child_text(&self, name: &str) -> Option<String> {
        self.child(name).map(Element::text)
    }

    /// Sets the text of child `name`, adding the child at the end when it is not there.
    pub(crate) fn set_child_text(&mut self, name: &str, text: &str) {
        match self.child_mut(name) {
            Some(child) => child.set_text(text),
            None => self.children.push(Node::Element(Element::leaf(name, text))),
        }
    }

    /// Removes every child element named `name`; true when there was one.
    pub(crate) fn remove_children(&mut self, name: &str) -> bool {
        let before = self.children.len();
        self.children.retain(|node| !matches!(node, Node::Element(child) if child.name == name));
        self.children.len() != before
    }

    pub(crate) fn push(&mut self, child: Element) {
        self.children.push(Node::Element(child));
    }

    /// The levels of elements from this one down to its deepest descendant, itself counted:
    /// 1 for an element without child elements.
    pub(crate) fn height(&self) -> usize {
        1 + self.elements().map(Element::height).max().unwrap_or(0)
    }

    /// Whether the element holds a child element.
    fn has_elements(&self) -> bool {
        self.children.iter().any(|node| matches!(node, Node::Element(_)))
    }
}

/// Whether the element `name` with `parents` above it (outermost first) holds a value the
/// inner stream protects: the `Value` of a `String` or `Binary` of an entry, and the entry is
/// where the reader looks for entries.
fn holds_protectable_value(name: &str, parents: &[&str]) -> bool {
    let mut above = parents.iter().rev();
    let in_entry = matches!(
        (above.next(), above.next(), above.next()),
        (Some(&("String" | "Binary")), Some(&"Entry"), Some(&("Group" | "History")))
    );
    // `Root` is the second element of the document: `KeePassFile/Root/Group/...`.
    name == "Value" && in_entry && parents.get(1) == Some(&"Root")
}

/// Whether `value`, under `parents`, is a string the inner stream protects. The `Value` of a
/// `Binary` is not: its bytes go to the pool (see [`resolve_attachment`]).
fn is_protected_string(value: &Element, parents: &[&str]) -> bool {
    parents.last() == Some(&"String") && value.flag("Protected")
}

/// Whether element `name` under `parents` is the attachment pool KDBX 3 keeps in `Meta`.
fn is_meta_binaries(name: &str, parents: &[&str]) -> bool {
    name == "Binaries" && parents == ["KeePassFile", "Meta"]
}

/// Whether element `name` under `parents` is one binary of that pool.
fn is_meta_binary(name: &str, parents: &[&str]) -> bool {
    name == "Binary" && parents == ["KeePassFile", "Meta", "Binaries"]
}

/// Reads `xml` into a tree, decrypting protected values with `stream` in document order, and
/// moves every attachment into `pool` (see the module documentation).
///
/// # Errors
/// Malformed markup, a protected value or attachment that is not base64, an attachment
/// reference that names no binary, a limit exceeded.
pub(crate) fn parse_tree(
    xml: &str,
    stream: &mut InnerStream,
    limits: &ParseLimits,
    pool: &mut BinaryPool,
) -> Result<Element, KdbxError> {
    let mut reader = XmlReader::new(xml, limits.max_xml_depth, limits.max_xml_elements);
    let mut open: Vec<Element> = Vec::new();
    loop {
        let Some(event) = reader.next_event()? else {
            return Err(KdbxError::corrupt("XML document", "a root element", "none"));
        };
        match event {
            Event::Start(tag) => {
                open.push(Element {
                    name: tag.name.to_owned(),
                    attributes: tag
                        .attributes
                        .iter()
                        .map(|(name, value)| ((*name).to_owned(), String::from(&**value)))
                        .collect(),
                    children: Vec::new(),
                });
            }
            Event::Text(text) => {
                // Each piece is its own node until the element ends and its size is known.
                if let Some(top) = open.last_mut() {
                    top.children.push(Node::Text(Zeroizing::new(text.into_owned())));
                }
            }
            Event::End => {
                let Some(mut element) = open.pop() else {
                    return Err(KdbxError::corrupt("XML document", "an open element", "none"));
                };
                element.join_text_runs();
                if element.has_elements() {
                    // Indentation between child elements is not content.
                    element.children.retain(|node| match node {
                        Node::Text(text) => !text.trim().is_empty(),
                        Node::Element(_) => true,
                    });
                }
                let parents: Vec<&str> = open.iter().map(|parent| parent.name.as_str()).collect();
                if is_meta_binary(&element.name, &parents) {
                    let id = element.attribute("ID").ok_or_else(|| {
                        KdbxError::corrupt("Meta Binary", "an ID attribute", "none")
                    })?;
                    let id = id.to_owned();
                    let binary = pool.decode(&element, stream, limits)?;
                    let index = pool.push_decoded(binary, limits)?;
                    pool.ids.insert(id, index);
                    // The binary lives in the pool now; a save writes it back.
                    continue;
                }
                if is_meta_binaries(&element.name, &parents) {
                    element.children.clear();
                }
                if holds_protectable_value(&element.name, &parents) {
                    if parents.last() == Some(&"Binary") {
                        resolve_attachment(&mut element, stream, limits, pool)?;
                    } else if is_protected_string(&element, &parents) {
                        decrypt_in_place(&mut element, stream)?;
                    }
                }
                match open.last_mut() {
                    Some(parent) => parent.push(element),
                    None => {
                        // Whatever follows the root must still be well-formed markup.
                        while reader.next_event()?.is_some() {}
                        return Ok(element);
                    }
                }
            }
        }
    }
}

/// Points the `Value` of an entry's attachment at its index in `pool`: a `Ref` the file
/// gave is translated, and bytes stored inside the entry move into the pool, which is where
/// every version keeps them after a save.
fn resolve_attachment(
    value: &mut Element,
    stream: &mut InnerStream,
    limits: &ParseLimits,
    pool: &mut BinaryPool,
) -> Result<(), KdbxError> {
    let index = match value.attribute("Ref") {
        Some(reference) => pool.ids.get(reference).copied().ok_or_else(|| {
            KdbxError::corrupt(
                "attachment reference",
                "the ID of a binary in the pool",
                reference.chars().take(16).collect::<String>(),
            )
        })?,
        None => {
            let binary = pool.decode(value, stream, limits)?;
            let index = pool.push_decoded(binary, limits)?;
            value.attributes.clear();
            value.children.clear();
            index
        }
    };
    value.set_attribute("Ref", &index.to_string());
    Ok(())
}

fn decrypt_in_place(value: &mut Element, stream: &mut InnerStream) -> Result<(), KdbxError> {
    let text = value.text();
    let mut bytes = decode_base64("protected value", &text)?;
    stream.apply(&mut bytes)?;
    // Invalid UTF-8 reads as replacement characters, as the reader does.
    let plain = lossy_text(bytes);
    value.children = if plain.is_empty() { Vec::new() } else { vec![Node::Text(plain)] };
    Ok(())
}

/// The attachment `Ref` of every `Binary` of an entry (history included), in document order
/// and repeated as often as the document repeats them.
pub(crate) fn attachment_references(root: &Element) -> Vec<String> {
    fn walk<'a>(element: &'a Element, path: &mut Vec<&'a str>, out: &mut Vec<String>) {
        if holds_protectable_value(&element.name, path)
            && path.last() == Some(&"Binary")
            && let Some(reference) = element.attribute("Ref")
        {
            out.push(reference.to_owned());
        }
        path.push(&element.name);
        for child in element.elements() {
            walk(child, path, out);
        }
        path.pop();
    }
    let mut out = Vec::new();
    walk(root, &mut Vec::new(), &mut out);
    out
}

/// What a KDBX 3 document carries in `Meta` that KDBX 4 keeps elsewhere.
pub(crate) struct Kdbx3Meta<'a> {
    /// The pool, written as `Meta/Binaries` in this order: `ID` is the index.
    pub(crate) binaries: &'a [&'a PoolBinary],
    /// Whether each binary is gzipped (`Compressed="True"`), which KeePass does exactly when
    /// the database is compressed.
    pub(crate) compress: bool,
    /// The base64 SHA-256 of the file's header, for `Meta/HeaderHash`.
    pub(crate) header_hash: String,
}

/// Writes `root` as a document, encrypting protected values with `stream` in document order.
/// `references` maps each attachment `Ref` of the tree to the one the new pool uses.
/// `kdbx3` is `None` for KDBX 4, which keeps its pool in the inner header and drops the
/// placeholder `Meta/Binaries`.
///
/// # Errors
/// An attachment `Ref` that `references` does not know, or a stream that ran out.
pub(crate) fn write_tree(
    root: &Element,
    stream: &mut InnerStream,
    references: &HashMap<String, String>,
    kdbx3: Option<&Kdbx3Meta<'_>>,
) -> Result<Zeroizing<String>, KdbxError> {
    let mut writer = TreeWriter { out: WipedText::new(), stream, references, kdbx3 };
    writer.out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n");
    writer.element(root, &mut Vec::new())?;
    writer.out.push('\n');
    Ok(writer.out.into_inner())
}

struct TreeWriter<'w> {
    /// The document: every value the file does not protect is in it as plain text, so it
    /// grows without leaving an unwiped block behind.
    out: WipedText,
    stream: &'w mut InnerStream,
    references: &'w HashMap<String, String>,
    kdbx3: Option<&'w Kdbx3Meta<'w>>,
}

impl TreeWriter<'_> {
    fn element<'a>(
        &mut self,
        element: &'a Element,
        path: &mut Vec<&'a str>,
    ) -> Result<(), KdbxError> {
        if is_meta_binaries(&element.name, path) {
            // Kept in the tree only to mark where KDBX 3 holds its pool.
            return match self.kdbx3 {
                Some(kdbx3) => self.meta_binaries(kdbx3),
                None => Ok(()),
            };
        }
        let is_meta = element.name == "Meta" && path.as_slice() == ["KeePassFile"];
        let protected =
            holds_protectable_value(&element.name, path) && is_protected_string(element, path);
        self.start_tag(element, path)?;
        if writes_no_content(element, protected) && !(is_meta && self.kdbx3.is_some()) {
            self.out.push_str("/>");
            return Ok(());
        }
        self.out.push('>');
        if protected {
            let mut bytes = Zeroizing::new(element.text().into_bytes());
            self.stream.apply(&mut bytes)?;
            self.out.push_base64(&bytes);
        } else if let (true, Some(kdbx3)) = (is_meta, self.kdbx3) {
            path.push(&element.name);
            self.meta_children(element, path, kdbx3)?;
            path.pop();
        } else {
            if let (true, Some(kdbx3)) = (path.is_empty(), self.kdbx3)
                && element.child("Meta").is_none()
            {
                // A KDBX 3 document without Meta still needs one for its header hash and
                // pool. It goes first, as KeePass writes it, so its protected binaries take
                // the keystream before anything in Root.
                self.out.push_str("<Meta>");
                self.header_hash(kdbx3);
                if !kdbx3.binaries.is_empty() {
                    self.meta_binaries(kdbx3)?;
                }
                self.out.push_str("</Meta>");
            }
            path.push(&element.name);
            for node in &element.children {
                match node {
                    Node::Text(text) => escape_text(&mut self.out, text),
                    Node::Element(child) => self.element(child, path)?,
                }
            }
            path.pop();
        }
        self.out.push_str("</");
        self.out.push_str(&element.name);
        self.out.push('>');
        Ok(())
    }

    fn start_tag(&mut self, element: &Element, path: &[&str]) -> Result<(), KdbxError> {
        self.out.push('<');
        self.out.push_str(&element.name);
        let remap_reference = path.last() == Some(&"Binary")
            && element.name == "Value"
            && holds_protectable_value(&element.name, path);
        for (name, value) in &element.attributes {
            self.out.push(' ');
            self.out.push_str(name);
            self.out.push_str("=\"");
            if remap_reference && name == "Ref" {
                let new = self.references.get(value).ok_or_else(|| {
                    KdbxError::corrupt(
                        "attachment reference",
                        "the index of a binary in the pool",
                        value.chars().take(16).collect::<String>(),
                    )
                })?;
                escape_attribute(&mut self.out, new);
            } else {
                escape_attribute(&mut self.out, value);
            }
            self.out.push('"');
        }
        Ok(())
    }

    /// The children of a KDBX 3 `Meta`: `HeaderHash` holds the new header's hash, after
    /// `Generator` as KeePass writes it when the file had none, and the pool goes where the
    /// file had `Binaries`, or last.
    fn meta_children<'a>(
        &mut self,
        meta: &'a Element,
        path: &mut Vec<&'a str>,
        kdbx3: &Kdbx3Meta<'_>,
    ) -> Result<(), KdbxError> {
        let has_hash = meta.child("HeaderHash").is_some();
        let has_generator = meta.child("Generator").is_some();
        if !has_hash && !has_generator {
            self.header_hash(kdbx3);
        }
        for node in &meta.children {
            match node {
                Node::Text(text) => escape_text(&mut self.out, text),
                Node::Element(child) if child.name == "HeaderHash" => self.header_hash(kdbx3),
                Node::Element(child) => {
                    self.element(child, path)?;
                    if child.name == "Generator" && !has_hash {
                        self.header_hash(kdbx3);
                    }
                }
            }
        }
        if meta.child("Binaries").is_none() && !kdbx3.binaries.is_empty() {
            self.meta_binaries(kdbx3)?;
        }
        Ok(())
    }

    fn header_hash(&mut self, kdbx3: &Kdbx3Meta<'_>) {
        self.out.push_str("<HeaderHash>");
        self.out.push_str(&kdbx3.header_hash);
        self.out.push_str("</HeaderHash>");
    }

    /// `<Binaries>` with one `<Binary ID="n">` per pool binary: XORed with the inner stream
    /// when protected, else gzipped when the database is, then base64. KeePass 2 never
    /// compresses a protected binary and reads one without decompressing it, so a protected
    /// binary that was also compressed would read back as its gzip stream there.
    fn meta_binaries(&mut self, kdbx3: &Kdbx3Meta<'_>) -> Result<(), KdbxError> {
        if kdbx3.binaries.is_empty() {
            self.out.push_str("<Binaries/>");
            return Ok(());
        }
        self.out.push_str("<Binaries>");
        for (index, binary) in kdbx3.binaries.iter().enumerate() {
            let _ = write!(self.out, "<Binary ID=\"{index}\"");
            let compress = kdbx3.compress && !binary.is_protected();
            let mut bytes = if compress {
                gzip_compress(binary.data.expose())
            } else {
                Zeroizing::new(binary.data.expose().to_vec())
            };
            if compress {
                self.out.push_str(" Compressed=\"True\"");
            }
            if binary.is_protected() {
                self.out.push_str(" Protected=\"True\"");
                self.stream.apply(&mut bytes)?;
            }
            self.out.push('>');
            // Straight into the document: a `String` of the base64 would be a plain copy of
            // the attachment, freed as it stands.
            self.out.push_base64(&bytes);
            self.out.push_str("</Binary>");
        }
        self.out.push_str("</Binaries>");
        Ok(())
    }
}

/// Whether `element` writes nothing between its tags: no child element, and text that is
/// empty once encrypted (`protected`) or once the characters XML cannot hold are dropped.
/// Such an element is written as `<Name/>`, the way it reads back, so a saved file saved
/// again comes out the same.
fn writes_no_content(element: &Element, protected: bool) -> bool {
    element.children.iter().all(|node| match node {
        Node::Text(text) if protected => text.is_empty(),
        Node::Text(text) => !text.chars().any(is_xml_character),
        Node::Element(_) => false,
    })
}

/// Whether `character` may appear in an XML 1.0 document at all, as a character or as a
/// reference. KeePass removes the others (control characters, unpaired surrogates cannot
/// occur in a `str`) when it writes, and so does this.
fn is_xml_character(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}')
        || character >= '\u{10000}'
}

fn escape_text(out: &mut WipedText, text: &str) {
    for character in text.chars().filter(|character| is_xml_character(*character)) {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            // A bare carriage return would read back as a line feed.
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

fn escape_attribute(out: &mut WipedText, text: &str) {
    for character in text.chars().filter(|character| is_xml_character(*character)) {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            // Attribute values are normalised: whitespace characters survive as references.
            '\t' | '\n' | '\r' => {
                let _ = write!(out, "&#{};", u32::from(character));
            }
            other => out.push(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::*;
    use crate::crypto::InnerStreamKind;

    const KEY: &[u8] = b"tree test stream key";

    fn stream() -> InnerStream {
        InnerStream::new(InnerStreamKind::ChaCha20, KEY).unwrap()
    }

    fn limits() -> ParseLimits {
        ParseLimits { max_xml_depth: 64, max_xml_elements: 10_000, ..ParseLimits::HARD }
    }

    /// A KDBX 4 pool of eight one-byte binaries, so `Ref` 0 to 7 resolve to themselves.
    fn eight_binaries() -> BinaryPool {
        BinaryPool::from_inner_header(
            (0..8u8)
                .map(|n| PoolBinary { flags: 1, data: SecretBytes::new(Zeroizing::new(vec![n])) })
                .collect(),
        )
    }

    fn parse(xml: &str) -> Result<Element, KdbxError> {
        parse_tree(xml, &mut stream(), &limits(), &mut eight_binaries())
    }

    fn parse_with_pool(xml: &str, pool: &mut BinaryPool) -> Result<Element, KdbxError> {
        parse_tree(xml, &mut stream(), &limits(), pool)
    }

    fn identity_references() -> HashMap<String, String> {
        (0..8).map(|index| (index.to_string(), index.to_string())).collect()
    }

    fn write(root: &Element) -> String {
        write_tree(root, &mut stream(), &identity_references(), None).unwrap().to_string()
    }

    fn pool_bytes(pool: &BinaryPool) -> Vec<(u8, Vec<u8>)> {
        pool.binaries.iter().map(|binary| (binary.flags, binary.data.expose().to_vec())).collect()
    }

    fn entry_binary_value(tree: &Element) -> &Element {
        tree.child("Root")
            .and_then(|root| root.child("Group"))
            .and_then(|group| group.child("Entry"))
            .and_then(|entry| entry.child("Binary"))
            .and_then(|binary| binary.child("Value"))
            .unwrap()
    }

    /// An entry whose password is protected, under `Root/Group`, as KeePass writes it.
    fn entry_document(protected: &str) -> String {
        format!(
            "<KeePassFile><Root><Group><Entry><String><Key>Password</Key>\
             <Value Protected=\"True\">{protected}</Value></String></Entry></Group></Root></KeePassFile>"
        )
    }

    #[test]
    fn unknown_elements_attributes_and_text_survive_a_round_trip() {
        let xml = "<KeePassFile><Meta><CustomData><Item><Key>k &amp; v</Key>\
                   <Value Extra=\"x&quot;y\">a &lt;b&gt;</Value><LastModificationTime>t</LastModificationTime>\
                   </Item></CustomData><Unknown a=\"1\" b=\"2\"><Deep/></Unknown></Meta>\
                   <Root><Group/></Root></KeePassFile>";
        let tree = parse(xml).unwrap();
        let written = write(&tree);
        let again = parse(&written).unwrap();
        assert_eq!(tree, again, "(tree after a round trip): expected it unchanged");
        assert!(written.contains("<Unknown a=\"1\" b=\"2\"><Deep/></Unknown>"), "{written}");
        assert!(written.contains("<Value Extra=\"x&quot;y\">a &lt;b&gt;</Value>"), "{written}");
    }

    #[test]
    fn the_height_of_an_element_counts_it_and_its_deepest_descendant() {
        let tree = parse("<A><B/><C><D>text</D></C></A>").unwrap();
        assert_eq!(tree.height(), 3, "(height of A > C > D): expected 3");
        assert_eq!(Element::leaf("Leaf", "text").height(), 1, "(height of a leaf)");
    }

    /// Found by the editor fuzz target: a value of control characters only was written as
    /// `<Value></Value>` and read back as `<Value/>`, so a second save differed from the first.
    #[test]
    fn a_value_that_writes_no_text_is_written_as_it_reads_back() {
        let mut tree = parse(&entry_document("")).unwrap();
        let mut plain = Element::new("Value");
        plain.children.push(Node::Text(Zeroizing::new("\u{1}\u{2}".to_owned())));
        let mut protected = Element::new("Value");
        protected.attributes.push(("Protected".to_owned(), "True".to_owned()));
        protected.children.push(Node::Text(Zeroizing::new(String::new())));
        let entry = tree
            .child_mut("Root")
            .and_then(|root| root.child_mut("Group"))
            .and_then(|group| group.child_mut("Entry"))
            .unwrap();
        for (key, value) in [("Plain", plain), ("Password", protected)] {
            let mut string = Element::new("String");
            string.push(Element::leaf("Key", key));
            string.push(value);
            entry.push(string);
        }
        let written = write(&tree);
        assert!(
            written.contains("<Key>Plain</Key><Value/>")
                && written.contains("<Key>Password</Key><Value Protected=\"True\"/>")
                && !written.contains("></Value>"),
            "(values with no text to write): expected <Value/> | received: {written}"
        );
        assert_eq!(write(&parse(&written).unwrap()), written, "(second write)");
    }

    #[test]
    fn indentation_is_dropped_and_text_of_a_leaf_is_kept_exactly() {
        let tree = parse("<a>\n  <b>  padded  </b>\n  <c/>\n</a>").unwrap();
        assert_eq!(tree.children.len(), 2, "(indentation between children): expected none");
        assert_eq!(tree.child_text("b").as_deref(), Some("  padded  "));
    }

    #[test]
    fn split_text_joins_into_one_piece_of_its_own_size() {
        let tree = parse("<a> x<!---->y<![CDATA[ z]]></a>").unwrap();
        assert_eq!(tree.children.len(), 1, "(split text): expected one node");
        let text = tree.text();
        assert_eq!((text.as_str(), text.capacity()), (" xy z", 5));

        // Runs on each side of a child element stay apart, and the space beside an `x` is
        // part of its run, not indentation.
        let tree = parse("<a> <!---->x<b/>y<!---->z</a>").unwrap();
        assert_eq!(tree.children.len(), 3, "(mixed content): expected two runs and an element");
        let text = tree.text();
        assert_eq!((text.as_str(), text.capacity()), (" xyz", 4));
    }

    #[test]
    fn a_protected_value_is_decrypted_in_the_tree_and_encrypted_again_with_the_same_stream() {
        let mut encryptor = stream();
        let mut bytes = b"hunter2".to_vec();
        encryptor.apply(&mut bytes).unwrap();
        let tree = parse(&entry_document(&STANDARD.encode(bytes))).unwrap();
        let value = tree
            .child("Root")
            .and_then(|root| root.child("Group"))
            .and_then(|group| group.child("Entry"))
            .and_then(|entry| entry.child("String"))
            .and_then(|string| string.child("Value"))
            .unwrap();
        assert_eq!(value.text(), "hunter2");
        // A fresh stream at the same position encrypts to the same text.
        let written = write(&tree);
        assert!(!written.contains("hunter2"), "(written document): expected no plaintext");
        assert_eq!(parse(&written).unwrap(), tree);
    }

    #[test]
    fn a_protected_value_outside_an_entry_is_left_as_it_is() {
        let xml = "<KeePassFile><Meta><X><Value Protected=\"True\">AAAA</Value></X></Meta>\
                   <Root><Group/></Root></KeePassFile>";
        let tree = parse(xml).unwrap();
        let written = write(&tree);
        assert!(written.contains("<Value Protected=\"True\">AAAA</Value>"), "{written}");
    }

    #[test]
    fn an_attachment_stored_inside_the_entry_moves_into_the_pool() {
        let mut encryptor = stream();
        let mut protected = gzip_compress(b"inline and protected");
        encryptor.apply(&mut protected).unwrap();
        let mut after = b"after".to_vec();
        encryptor.apply(&mut after).unwrap();
        let xml = format!(
            "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key>\
             <Value Protected=\"True\" Compressed=\"True\">{}</Value></Binary>\
             <String><Key>k</Key><Value Protected=\"True\">{}</Value></String>\
             </Entry></Group></Root></KeePassFile>",
            STANDARD.encode(protected),
            STANDARD.encode(after)
        );
        let mut pool = BinaryPool::from_inner_header(Vec::new());
        let tree = parse_with_pool(&xml, &mut pool).unwrap();
        assert_eq!(
            pool_bytes(&pool),
            vec![(1, b"inline and protected".to_vec())],
            "(pool after an inline attachment): expected its decrypted, inflated bytes"
        );
        let value = entry_binary_value(&tree);
        assert_eq!(
            (value.attributes.clone(), value.children.len()),
            (vec![("Ref".to_owned(), "0".to_owned())], 0),
            "(inline value): expected a reference to the pool and no content"
        );
        // The string after it still decrypts: the attachment advanced the stream.
        let string = tree
            .child("Root")
            .and_then(|root| root.child("Group"))
            .and_then(|group| group.child("Entry"))
            .and_then(|entry| entry.child("String"))
            .and_then(|string| string.child("Value"))
            .unwrap();
        assert_eq!(string.text(), "after");
    }

    #[test]
    fn the_length_of_a_text_is_that_of_its_joined_pieces() {
        let mut element = Element::leaf("a", "h\u{e9}");
        element.children.push(Node::Element(Element::leaf("b", "not counted")));
        element.children.push(Node::Text(Zeroizing::new("llo".to_owned())));
        assert_eq!(element.text_len(), element.text().len());
        assert_eq!(element.text_len(), 6);
        assert_eq!(Element::new("empty").text_len(), 0);
    }

    #[test]
    fn meta_binaries_move_into_the_pool_by_id_and_leave_an_empty_marker() {
        let mut encryptor = stream();
        let mut protected = b"protected meta binary".to_vec();
        encryptor.apply(&mut protected).unwrap();
        let compressed = gzip_compress(b"compressed meta binary");
        let xml = format!(
            "<KeePassFile><Meta><Binaries>\n  <Binary ID=\"7\" Protected=\"True\">{}</Binary>\n  \
             <Binary ID=\"x\" Compressed=\"True\">{}</Binary></Binaries></Meta>\
             <Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"x\"/></Binary>\
             <Binary><Key>b</Key><Value Ref=\"7\"/></Binary></Entry></Group></Root></KeePassFile>",
            STANDARD.encode(protected),
            STANDARD.encode(compressed),
        );
        let mut pool = BinaryPool::from_inner_header(Vec::new());
        let tree = parse_with_pool(&xml, &mut pool).unwrap();
        assert_eq!(
            pool_bytes(&pool),
            vec![(1, b"protected meta binary".to_vec()), (0, b"compressed meta binary".to_vec())]
        );
        let binaries = tree.child("Meta").and_then(|meta| meta.child("Binaries")).unwrap();
        assert!(binaries.children.is_empty(), "(Meta Binaries): expected an empty marker");
        assert_eq!(attachment_references(&tree), ["1", "0"]);
    }

    #[test]
    fn a_reference_to_no_binary_is_named() {
        let xml = "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"9\"/>\
                   </Binary></Entry></Group></Root></KeePassFile>";
        assert_eq!(
            parse(xml).unwrap_err().to_string(),
            "(attachment reference): expected the ID of a binary in the pool | received: 9"
        );
        let no_id = "<KeePassFile><Meta><Binaries><Binary>AA==</Binary></Binaries></Meta>\
                     <Root/></KeePassFile>";
        assert_eq!(
            parse(no_id).unwrap_err().to_string(),
            "(Meta Binary): expected an ID attribute | received: none"
        );
    }

    #[test]
    fn decoded_attachments_stop_at_the_payload_cap_and_the_binary_count() {
        let bomb = STANDARD.encode(gzip_compress(&[0u8; 4096]));
        let xml = format!(
            "<KeePassFile><Meta><Binaries><Binary ID=\"0\" Compressed=\"True\">{bomb}</Binary>\
             <Binary ID=\"1\" Compressed=\"True\">{bomb}</Binary></Binaries></Meta><Root/></KeePassFile>"
        );
        let small = ParseLimits { max_payload_bytes: 6000, ..limits() };
        let error =
            parse_tree(&xml, &mut stream(), &small, &mut BinaryPool::from_inner_header(Vec::new()))
                .unwrap_err();
        assert!(
            matches!(error, KdbxError::LimitExceeded { what: "decompressed payload bytes", .. }),
            "(two 4 KiB binaries under a 6000-byte cap): expected the cap | received: {error}"
        );
        let one_binary = ParseLimits { max_binaries: 1, ..limits() };
        let error = parse_tree(
            &xml,
            &mut stream(),
            &one_binary,
            &mut BinaryPool::from_inner_header(Vec::new()),
        )
        .unwrap_err();
        assert!(matches!(error, KdbxError::LimitExceeded { what: "binaries", .. }), "{error}");
    }

    #[test]
    fn attachment_references_are_renumbered_on_write_and_an_unknown_one_is_named() {
        let xml = "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"5\"/>\
                   </Binary></Entry></Group></Root></KeePassFile>";
        let tree = parse(xml).unwrap();
        let mapping: HashMap<String, String> = [("5".to_owned(), "0".to_owned())].into();
        let written = write_tree(&tree, &mut stream(), &mapping, None).unwrap();
        assert!(written.contains("<Value Ref=\"0\"/>"), "{}", written.as_str());
        let error = write_tree(&tree, &mut stream(), &HashMap::new(), None).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(attachment reference): expected the index of a binary in the pool | received: 5"
        );
    }

    #[test]
    fn a_kdbx_3_write_puts_the_pool_and_the_header_hash_in_meta() {
        let xml = "<KeePassFile><Meta><Generator>g</Generator><Binaries/><CustomData/></Meta>\
                   <Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"0\"/></Binary>\
                   <Binary><Key>b</Key><Value Ref=\"1\"/></Binary></Entry></Group></Root></KeePassFile>";
        let tree = parse(xml).unwrap();
        let protected =
            PoolBinary { flags: 1, data: SecretBytes::new(Zeroizing::new(b"p".to_vec())) };
        let plain = PoolBinary { flags: 0, data: SecretBytes::new(Zeroizing::new(b"q".to_vec())) };
        for compress in [false, true] {
            let kdbx3 = Kdbx3Meta {
                binaries: &[&protected, &plain],
                compress,
                header_hash: "SEFTSA==".to_owned(),
            };
            let written =
                write_tree(&tree, &mut stream(), &identity_references(), Some(&kdbx3)).unwrap();
            assert!(
                written.contains("<Generator>g</Generator><HeaderHash>SEFTSA==</HeaderHash>"),
                "(header hash after Generator): {}",
                written.as_str()
            );
            // Only the plain binary is compressed: KeePass 2 never decompresses a protected one.
            let compressed = if compress { " Compressed=\"True\"" } else { "" };
            assert!(
                written.contains("<Binary ID=\"0\" Protected=\"True\">")
                    && written.contains(&format!("<Binary ID=\"1\"{compressed}>")),
                "(binaries, database compressed {compress}): expected the protected one \
                 uncompressed | received: {}",
                written.as_str()
            );
            let mut pool = BinaryPool::from_inner_header(Vec::new());
            let again = parse_with_pool(&written, &mut pool).unwrap();
            assert_eq!(pool_bytes(&pool), vec![(1, b"p".to_vec()), (0, b"q".to_vec())]);
            assert_eq!(attachment_references(&again), ["0", "1"]);
            let hash = again.child("Meta").and_then(|meta| meta.child_text("HeaderHash"));
            assert_eq!(hash.as_deref(), Some("SEFTSA=="));
            // Written a second time, the hash is replaced, not added.
            let kdbx3 = Kdbx3Meta { header_hash: "T1RIRVI=".to_owned(), ..kdbx3 };
            let rewritten =
                write_tree(&again, &mut stream(), &identity_references(), Some(&kdbx3)).unwrap();
            assert_eq!(rewritten.matches("<HeaderHash>").count(), 1, "{}", rewritten.as_str());
            assert!(rewritten.contains("<HeaderHash>T1RIRVI=</HeaderHash>"));
        }
    }

    #[test]
    fn a_kdbx_3_write_adds_meta_binaries_and_a_hash_where_the_file_had_none() {
        let tree =
            parse("<KeePassFile><Meta><DatabaseName>n</DatabaseName></Meta><Root/></KeePassFile>")
                .unwrap();
        let binary = PoolBinary { flags: 0, data: SecretBytes::new(Zeroizing::new(b"z".to_vec())) };
        let kdbx3 =
            Kdbx3Meta { binaries: &[&binary], compress: false, header_hash: "SA==".to_owned() };
        let written = write_tree(&tree, &mut stream(), &HashMap::new(), Some(&kdbx3)).unwrap();
        assert!(
            written.contains(
                "<Meta><HeaderHash>SA==</HeaderHash><DatabaseName>n</DatabaseName>\
                 <Binaries><Binary ID=\"0\">eg==</Binary></Binaries></Meta>"
            ),
            "{}",
            written.as_str()
        );
    }

    #[test]
    fn a_kdbx_3_write_adds_a_meta_before_root_when_the_document_had_none() {
        let tree = parse("<KeePassFile><Root><Group/></Root></KeePassFile>").unwrap();
        let protected =
            PoolBinary { flags: 1, data: SecretBytes::new(Zeroizing::new(b"p".to_vec())) };
        let kdbx3 =
            Kdbx3Meta { binaries: &[&protected], compress: false, header_hash: "SA==".to_owned() };
        let written = write_tree(&tree, &mut stream(), &HashMap::new(), Some(&kdbx3)).unwrap();
        assert!(
            written.contains("<KeePassFile><Meta><HeaderHash>SA==</HeaderHash><Binaries><Binary"),
            "(KDBX 3 document without Meta): expected a Meta with the hash and pool first | \
             received: {}",
            written.as_str()
        );
        // The pool reads back: the protected binary took the first keystream bytes.
        let mut pool = BinaryPool::from_inner_header(Vec::new());
        parse_with_pool(&written, &mut pool).unwrap();
        assert_eq!(pool_bytes(&pool), vec![(1, b"p".to_vec())]);
        // KDBX 4 keeps no Meta for a document without one.
        assert!(!write(&tree).contains("<Meta"), "(KDBX 4 without Meta): {}", write(&tree));
    }

    #[test]
    fn a_kdbx_4_write_drops_the_meta_binaries_marker() {
        let tree = parse(
            "<KeePassFile><Meta><Binaries><Binary ID=\"0\">AA==</Binary></Binaries><X/></Meta>\
                   <Root/></KeePassFile>",
        )
        .unwrap();
        let written = write(&tree);
        assert!(written.contains("<Meta><X/></Meta>"), "(KDBX 4 Meta): {written}");
    }

    #[test]
    fn characters_xml_cannot_hold_are_dropped_and_the_rest_is_escaped() {
        let mut tree = Element::new("a");
        tree.set_attribute("v", "q\"<&>\n\t");
        tree.push(Element::leaf("t", "a\u{1}b\u{0}c & <d> \r\n end"));
        let written = write(&tree);
        let again = parse(&written).unwrap();
        assert_eq!(again.attribute("v"), Some("q\"<&>\n\t"));
        assert_eq!(again.child_text("t").as_deref(), Some("abc & <d> \r\n end"));
    }

    #[test]
    fn a_tree_never_prints_its_text() {
        let tree = Element::leaf("Password", "hunter2");
        assert!(!format!("{tree:?}").contains("hunter2"));
    }

    #[test]
    fn element_helpers_set_replace_and_remove() {
        let mut element = Element::new("e");
        element.set_child_text("x", "1");
        element.set_child_text("x", "2");
        element.set_child_text("y", "");
        assert_eq!(element.child_text("x").as_deref(), Some("2"));
        assert_eq!(element.child_text("y").as_deref(), Some(""));
        assert!(element.remove_children("x"));
        assert!(!element.remove_children("x"));
        element.set_attribute("a", "1");
        element.set_attribute("a", "2");
        assert_eq!(element.attribute("a"), Some("2"));
        assert!(!element.flag("a"));
        assert!(Element::new("e").with_attribute("f", " TRUE ").flag("f"));
    }

    #[test]
    fn markup_that_is_not_a_document_is_refused() {
        assert!(parse("<a><b></a>").is_err());
        assert!(parse("").is_err());
        assert!(parse("<a/><b/>").is_err());
    }
}
