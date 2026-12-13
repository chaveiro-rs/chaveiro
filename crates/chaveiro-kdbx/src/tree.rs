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
//! group or in a history, so the two walk the keystream in step.
//!
//! What the tree does not keep: comments, processing instructions, the `DOCTYPE`, the
//! indentation, and the difference between `<a/>` and `<a></a>`. KeePass clients write none
//! of the first three, and the others carry no information.

use std::collections::HashMap;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::crypto::InnerStream;
use crate::document::decode_base64;
use crate::error::KdbxError;
use crate::xml::{Event, XmlReader};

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

    /// The text of the element: its character data pieces joined.
    pub(crate) fn text(&self) -> String {
        self.children
            .iter()
            .filter_map(|node| match node {
                Node::Text(text) => Some(text.as_str()),
                Node::Element(_) => None,
            })
            .collect()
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
/// `Binary` is never one in KDBX 4: its bytes are in the pool, and the reader does not
/// advance the stream for it.
fn is_protected_string(value: &Element, parents: &[&str]) -> bool {
    parents.last() == Some(&"String") && value.flag("Protected")
}

/// Reads `xml` into a tree, decrypting protected values with `stream` in document order.
///
/// # Errors
/// Malformed markup, a protected value that is not base64, an attachment stored in the entry
/// instead of the pool (which KDBX 4 does not do), a limit exceeded.
pub(crate) fn parse_tree(
    xml: &str,
    stream: &mut InnerStream,
    max_depth: usize,
    max_elements: usize,
) -> Result<Element, KdbxError> {
    let mut reader = XmlReader::new(xml, max_depth, max_elements);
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
                        .map(|(name, value)| ((*name).to_owned(), value.as_ref().to_owned()))
                        .collect(),
                    children: Vec::new(),
                });
            }
            Event::Text(text) => {
                if let Some(top) = open.last_mut() {
                    match top.children.last_mut() {
                        Some(Node::Text(existing)) => existing.push_str(&text),
                        _ => top.children.push(Node::Text(Zeroizing::new(text.into_owned()))),
                    }
                }
            }
            Event::End => {
                let Some(mut element) = open.pop() else {
                    return Err(KdbxError::corrupt("XML document", "an open element", "none"));
                };
                if element.has_elements() {
                    // Indentation between child elements is not content.
                    element.children.retain(|node| match node {
                        Node::Text(text) => !text.trim().is_empty(),
                        Node::Element(_) => true,
                    });
                }
                let parents: Vec<&str> = open.iter().map(|parent| parent.name.as_str()).collect();
                if holds_protectable_value(&element.name, &parents) {
                    reject_inline_attachment(&element, &parents)?;
                    if is_protected_string(&element, &parents) {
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

/// KDBX 4 keeps attachments in the pool of the inner header and refers to them by `Ref`. An
/// entry that carries the bytes itself is a KDBX 3 layout the editor does not rewrite.
fn reject_inline_attachment(value: &Element, parents: &[&str]) -> Result<(), KdbxError> {
    if parents.last() == Some(&"Binary") && value.attribute("Ref").is_none() {
        return Err(KdbxError::unsupported(
            "attachment of an entry",
            "a reference to the attachment pool (KDBX 4)",
            "the attachment's bytes inside the entry",
        ));
    }
    Ok(())
}

fn decrypt_in_place(value: &mut Element, stream: &mut InnerStream) -> Result<(), KdbxError> {
    let text = value.text();
    let mut bytes = decode_base64("protected value", &text)?;
    stream.apply(&mut bytes)?;
    let raw = std::mem::take(&mut *bytes);
    // Invalid UTF-8 reads as replacement characters, as the reader does.
    let plain = match String::from_utf8(raw) {
        Ok(plain) => Zeroizing::new(plain),
        Err(error) => {
            let bytes = Zeroizing::new(error.into_bytes());
            Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned())
        }
    };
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

/// Writes `root` as a document, encrypting protected values with `stream` in document order.
/// `references` maps each attachment `Ref` of the tree to the one the new pool uses.
///
/// # Errors
/// An attachment `Ref` that `references` does not know, or a stream that ran out.
pub(crate) fn write_tree(
    root: &Element,
    stream: &mut InnerStream,
    references: &HashMap<String, String>,
) -> Result<Zeroizing<String>, KdbxError> {
    let mut out = Zeroizing::new(String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n",
    ));
    let mut path: Vec<&str> = Vec::new();
    write_element(&mut out, root, &mut path, stream, references)?;
    out.push('\n');
    Ok(out)
}

fn write_element<'a>(
    out: &mut String,
    element: &'a Element,
    path: &mut Vec<&'a str>,
    stream: &mut InnerStream,
    references: &HashMap<String, String>,
) -> Result<(), KdbxError> {
    out.push('<');
    out.push_str(&element.name);
    let remap_reference = path.last() == Some(&"Binary")
        && element.name == "Value"
        && holds_protectable_value(&element.name, path);
    for (name, value) in &element.attributes {
        out.push(' ');
        out.push_str(name);
        out.push_str("=\"");
        if remap_reference && name == "Ref" {
            let new = references.get(value).ok_or_else(|| {
                KdbxError::corrupt(
                    "attachment reference",
                    "the index of a binary in the pool",
                    value.chars().take(16).collect::<String>(),
                )
            })?;
            escape_attribute(out, new);
        } else {
            escape_attribute(out, value);
        }
        out.push('"');
    }
    let protected =
        holds_protectable_value(&element.name, path) && is_protected_string(element, path);
    if writes_no_content(element, protected) {
        out.push_str("/>");
        return Ok(());
    }
    out.push('>');
    if protected {
        let mut bytes = Zeroizing::new(element.text().into_bytes());
        stream.apply(&mut bytes)?;
        out.push_str(&STANDARD.encode(&*bytes));
    } else {
        path.push(&element.name);
        for node in &element.children {
            match node {
                Node::Text(text) => escape_text(out, text),
                Node::Element(child) => write_element(out, child, path, stream, references)?,
            }
        }
        path.pop();
    }
    out.push_str("</");
    out.push_str(&element.name);
    out.push('>');
    Ok(())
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

fn escape_text(out: &mut String, text: &str) {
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

fn escape_attribute(out: &mut String, text: &str) {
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
    use super::*;
    use crate::crypto::InnerStreamKind;

    const KEY: &[u8] = b"tree test stream key";

    fn stream() -> InnerStream {
        InnerStream::new(InnerStreamKind::ChaCha20, KEY).unwrap()
    }

    fn parse(xml: &str) -> Result<Element, KdbxError> {
        parse_tree(xml, &mut stream(), 64, 10_000)
    }

    fn write(root: &Element) -> String {
        let references: HashMap<String, String> =
            (0..8).map(|index| (index.to_string(), index.to_string())).collect();
        write_tree(root, &mut stream(), &references).unwrap().to_string()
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
    fn an_attachment_stored_inside_the_entry_is_refused_by_name() {
        let xml = "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value>AAAA</Value>\
                   </Binary></Entry></Group></Root></KeePassFile>";
        let error = parse(xml).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(attachment of an entry): expected a reference to the attachment pool (KDBX 4) | \
             received: the attachment's bytes inside the entry"
        );
    }

    #[test]
    fn attachment_references_are_renumbered_on_write_and_an_unknown_one_is_named() {
        let xml = "<KeePassFile><Root><Group><Entry><Binary><Key>a</Key><Value Ref=\"5\"/>\
                   </Binary></Entry></Group></Root></KeePassFile>";
        let tree = parse(xml).unwrap();
        let mapping: HashMap<String, String> = [("5".to_owned(), "0".to_owned())].into();
        let written = write_tree(&tree, &mut stream(), &mapping).unwrap();
        assert!(written.contains("<Value Ref=\"0\"/>"), "{}", written.as_str());
        let error = write_tree(&tree, &mut stream(), &HashMap::new()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(attachment reference): expected the index of a binary in the pool | received: 5"
        );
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
