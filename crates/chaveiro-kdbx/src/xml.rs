// SPDX-License-Identifier: GPL-3.0-or-later

//! A minimal XML pull parser for the subset KDBX documents use.
//!
//! It reads elements, attributes and text; resolves the five predefined entities and numeric
//! character references; passes CDATA sections through as text; and skips the XML
//! declaration, processing instructions, comments and a `DOCTYPE` without an internal
//! subset. A `DOCTYPE` with an internal subset is refused outright, so entity definitions
//! cannot expand into anything (no billion-laughs, no external entities). Line endings in
//! text and attribute values are normalised to `\n` as the XML specification requires.
//!
//! The parser borrows the input and allocates only for a text or attribute value that
//! contains a reference or a carriage return, or comes in pieces, plus one name stack
//! bounded by the depth cap. Those copies are wiped on drop ([`XmlText`]).
//! It does not validate namespaces, name characters beyond rejecting markup characters, or
//! the document's encoding: the caller hands it valid UTF-8.

use std::ops::Deref;

use zeroize::Zeroizing;

use crate::error::KdbxError;
use crate::limits::MAX_XML_ATTRIBUTES;

/// Longest entity reference body accepted, `#x10FFFF` being the longest legal one.
const MAX_ENTITY_BODY: usize = 8;

/// An opening tag.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StartTag<'a> {
    pub(crate) name: &'a str,
    pub(crate) attributes: Vec<(&'a str, XmlText<'a>)>,
}

impl StartTag<'_> {
    /// The value of attribute `name`, if present.
    pub(crate) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.iter().find(|(key, _)| *key == name).map(|(_, value)| &**value)
    }

    /// True when attribute `name` is the text `True` in any case, as KeePass writes booleans.
    pub(crate) fn flag(&self, name: &str) -> bool {
        self.attribute(name).is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
    }
}

/// Character data or an attribute value: the input itself or, where it had to be rewritten,
/// a copy. The copy can hold a value the file does not protect, so it is wiped on drop.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum XmlText<'a> {
    Borrowed(&'a str),
    Rewritten(Zeroizing<String>),
}

impl XmlText<'_> {
    /// The text in a `String` of its own, which the caller wipes if it is a secret. A
    /// rewritten text moves there, leaving no copy behind.
    pub(crate) fn into_owned(self) -> String {
        match self {
            Self::Borrowed(text) => text.to_owned(),
            Self::Rewritten(mut text) => std::mem::take(&mut *text),
        }
    }
}

impl Deref for XmlText<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        match self {
            Self::Borrowed(text) => text,
            Self::Rewritten(text) => text,
        }
    }
}

/// One step of the document.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event<'a> {
    /// An opening tag. A self-closing tag yields `Start` then `End`.
    Start(StartTag<'a>),
    /// The closing tag of the innermost open element.
    End,
    /// Character data or a CDATA section. Adjacent pieces arrive as separate events.
    Text(XmlText<'a>),
}

/// Pulls [`Event`]s out of a document.
pub(crate) struct XmlReader<'a> {
    input: &'a str,
    position: usize,
    open: Vec<&'a str>,
    close_pending: bool,
    seen_root: bool,
    elements: usize,
    max_depth: usize,
    max_elements: usize,
}

impl<'a> XmlReader<'a> {
    /// A reader over `input` with the given caps on depth and element count.
    pub(crate) fn new(input: &'a str, max_depth: usize, max_elements: usize) -> Self {
        Self {
            input: input.strip_prefix('\u{feff}').unwrap_or(input),
            position: 0,
            open: Vec::new(),
            close_pending: false,
            seen_root: false,
            elements: 0,
            max_depth,
            max_elements,
        }
    }

    /// Current nesting depth: the number of open elements.
    #[cfg(test)]
    pub(crate) fn depth(&self) -> usize {
        self.open.len()
    }

    fn rest(&self) -> &'a str {
        self.input.get(self.position..).unwrap_or_default()
    }

    fn advance(&mut self, bytes: usize) {
        self.position += bytes;
    }

    /// The next event, or `None` at the end of a complete document.
    ///
    /// # Errors
    /// [`KdbxError::Corrupt`] for malformed markup; [`KdbxError::Unsupported`] for a
    /// `DOCTYPE` with an internal subset; [`KdbxError::LimitExceeded`] past the depth or
    /// element cap.
    pub(crate) fn next_event(&mut self) -> Result<Option<Event<'a>>, KdbxError> {
        if self.close_pending {
            self.close_pending = false;
            self.open.pop();
            return Ok(Some(Event::End));
        }
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                if let Some(name) = self.open.last() {
                    return Err(KdbxError::corrupt(
                        "XML document",
                        "every element closed before the end",
                        format!("<{name}> still open"),
                    ));
                }
                if !self.seen_root {
                    return Err(KdbxError::corrupt("XML document", "a root element", "none"));
                }
                return Ok(None);
            }
            let Some(markup) = rest.strip_prefix('<') else {
                let end = rest.find('<').unwrap_or(rest.len());
                let (raw, _) = rest.split_at(end);
                self.advance(end);
                if self.open.is_empty() {
                    if raw.trim().is_empty() {
                        continue;
                    }
                    return Err(KdbxError::corrupt(
                        "XML text",
                        "only whitespace outside the root element",
                        "character data",
                    ));
                }
                if raw.is_empty() {
                    continue;
                }
                return Ok(Some(Event::Text(decode(raw)?)));
            };
            if let Some(after) = markup.strip_prefix('?') {
                self.skip_past(after, "?>", "processing instruction")?;
            } else if let Some(after) = markup.strip_prefix("!--") {
                self.skip_past(after, "-->", "comment")?;
            } else if let Some(after) = markup.strip_prefix("![CDATA[") {
                let Some(end) = after.find("]]>") else {
                    return Err(KdbxError::corrupt("XML CDATA", "a closing ]]>", "end of input"));
                };
                let (text, _) = after.split_at(end);
                self.advance(1 + "![CDATA[".len() + end + "]]>".len());
                if self.open.is_empty() {
                    return Err(KdbxError::corrupt(
                        "XML CDATA",
                        "inside the root element",
                        "outside it",
                    ));
                }
                if !text.is_empty() {
                    return Ok(Some(Event::Text(normalise_newlines(text))));
                }
            } else if let Some(after) = markup.strip_prefix("!DOCTYPE") {
                self.skip_doctype(after)?;
            } else if markup.starts_with('!') {
                return Err(KdbxError::corrupt(
                    "XML markup",
                    "a comment, CDATA section or DOCTYPE after <!",
                    markup.chars().take(10).collect::<String>(),
                ));
            } else if let Some(after) = markup.strip_prefix('/') {
                return self.close_tag(after).map(Some);
            } else {
                return self.open_tag(markup).map(Some);
            }
        }
    }

    /// Like [`Self::next_event`], but the end of the document is an error: the caller is
    /// inside an element that has not closed.
    pub(crate) fn next_required(&mut self) -> Result<Event<'a>, KdbxError> {
        self.next_event()?.ok_or_else(|| {
            KdbxError::corrupt(
                "XML document",
                "more content inside an open element",
                "end of input",
            )
        })
    }

    /// Reads the text of the element just opened, through its closing tag. Child elements
    /// are skipped with their content.
    pub(crate) fn read_text(&mut self) -> Result<XmlText<'a>, KdbxError> {
        let mut pieces = Vec::new();
        loop {
            match self.next_required()? {
                Event::Text(piece) => pieces.push(piece),
                Event::Start(_) => self.skip_element()?,
                Event::End => return Ok(join_pieces(pieces)),
            }
        }
    }

    /// Skips the rest of the element just opened, through its closing tag.
    pub(crate) fn skip_element(&mut self) -> Result<(), KdbxError> {
        let mut nested = 0usize;
        loop {
            match self.next_required()? {
                Event::Start(_) => nested += 1,
                Event::End => {
                    if nested == 0 {
                        return Ok(());
                    }
                    nested -= 1;
                }
                Event::Text(_) => {}
            }
        }
    }

    /// Moves past the `terminator` that follows `after`, which starts just after the markup
    /// opener already seen.
    fn skip_past(
        &mut self,
        after: &str,
        terminator: &'static str,
        what: &'static str,
    ) -> Result<(), KdbxError> {
        let Some(end) = after.find(terminator) else {
            return Err(KdbxError::corrupt(
                what,
                format!("a closing {terminator}"),
                "end of input",
            ));
        };
        // `<` plus the opener already stripped by the caller is `rest.len() - after.len()`.
        let opener = self.rest().len() - after.len();
        self.advance(opener + end + terminator.len());
        Ok(())
    }

    fn skip_doctype(&mut self, after: &str) -> Result<(), KdbxError> {
        if !self.open.is_empty() || self.seen_root {
            return Err(KdbxError::corrupt("XML DOCTYPE", "before the root element", "after it"));
        }
        let mut quote: Option<char> = None;
        for (offset, character) in after.char_indices() {
            match (quote, character) {
                (Some(open), c) if c == open => quote = None,
                (Some(_), _) => {}
                (None, '"' | '\'') => quote = Some(character),
                (None, '[') => {
                    return Err(KdbxError::unsupported(
                        "XML DOCTYPE",
                        "no internal subset (entity definitions are not read)",
                        "an internal subset",
                    ));
                }
                (None, '>') => {
                    let opener = self.rest().len() - after.len();
                    self.advance(opener + offset + 1);
                    return Ok(());
                }
                (None, _) => {}
            }
        }
        Err(KdbxError::corrupt("XML DOCTYPE", "a closing >", "end of input"))
    }

    fn close_tag(&mut self, after: &'a str) -> Result<Event<'a>, KdbxError> {
        let Some(end) = after.find('>') else {
            return Err(KdbxError::corrupt("XML closing tag", "a closing >", "end of input"));
        };
        let (name, _) = after.split_at(end);
        let name = name.trim_end();
        match self.open.last() {
            Some(open) if *open == name => {}
            Some(open) => {
                return Err(KdbxError::corrupt(
                    "XML closing tag",
                    format!("</{open}>"),
                    format!("</{}>", name.chars().take(32).collect::<String>()),
                ));
            }
            None => {
                return Err(KdbxError::corrupt("XML closing tag", "an open element", "none open"));
            }
        }
        self.open.pop();
        self.advance(2 + end + 1);
        Ok(Event::End)
    }

    fn open_tag(&mut self, markup: &'a str) -> Result<Event<'a>, KdbxError> {
        let name_end = markup
            .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
            .unwrap_or(markup.len());
        let (name, mut rest) = markup.split_at(name_end);
        check_name("XML element name", name)?;
        let mut attributes = Vec::new();
        let self_closing = loop {
            rest = rest.trim_start();
            if let Some(tail) = rest.strip_prefix("/>") {
                rest = tail;
                break true;
            }
            if let Some(tail) = rest.strip_prefix('>') {
                rest = tail;
                break false;
            }
            if attributes.len() >= MAX_XML_ATTRIBUTES {
                return Err(KdbxError::limit(
                    "XML attributes per element",
                    MAX_XML_ATTRIBUTES as u64,
                    format!("more on <{name}>"),
                ));
            }
            let (attribute, tail) = parse_attribute(rest)?;
            attributes.push(attribute);
            rest = tail;
        };
        if self.open.is_empty() && self.seen_root {
            return Err(KdbxError::corrupt("XML document", "one root element", "a second one"));
        }
        if self.open.len() >= self.max_depth {
            return Err(KdbxError::limit(
                "XML element depth",
                self.max_depth as u64,
                format!("<{name}> nested deeper"),
            ));
        }
        self.elements += 1;
        if self.elements > self.max_elements {
            return Err(KdbxError::limit(
                "XML elements",
                self.max_elements as u64,
                "more elements",
            ));
        }
        self.seen_root = true;
        let consumed = self.rest().len() - rest.len();
        self.advance(consumed);
        self.open.push(name);
        self.close_pending = self_closing;
        Ok(Event::Start(StartTag { name, attributes }))
    }
}

fn check_name(what: &'static str, name: &str) -> Result<(), KdbxError> {
    let bad = |c: char| matches!(c, '<' | '>' | '&' | '"' | '\'' | '=' | '/') || c.is_control();
    if name.is_empty() || name.chars().any(bad) {
        return Err(KdbxError::corrupt(
            what,
            "a non-empty name without markup characters",
            format!("{:?}", name.chars().take(32).collect::<String>()),
        ));
    }
    Ok(())
}

/// Parses `name = "value"` at the start of `text`, returning the pair and what follows.
fn parse_attribute(text: &str) -> Result<((&str, XmlText<'_>), &str), KdbxError> {
    let name_end = text.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(text.len());
    let (name, after_name) = text.split_at(name_end);
    check_name("XML attribute name", name)?;
    let Some(after_equals) = after_name.trim_start().strip_prefix('=') else {
        return Err(KdbxError::corrupt(
            "XML attribute",
            "name=\"value\"",
            format!("{name} without a value"),
        ));
    };
    let after_equals = after_equals.trim_start();
    let Some(quote) = after_equals.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return Err(KdbxError::corrupt(
            "XML attribute",
            "a quoted value",
            format!("{name} unquoted"),
        ));
    };
    let body = after_equals.get(1..).unwrap_or_default();
    let Some(end) = body.find(quote) else {
        return Err(KdbxError::corrupt(
            "XML attribute",
            "a closing quote",
            format!("{name} unterminated"),
        ));
    };
    let (raw, tail) = body.split_at(end);
    if raw.contains('<') {
        return Err(KdbxError::corrupt(
            "XML attribute value",
            "no < character",
            format!("{name} has one"),
        ));
    }
    Ok(((name, decode(raw)?), tail.get(1..).unwrap_or_default()))
}

/// Resolves references and line endings in character data or an attribute value.
///
/// An error never quotes the text: it reaches the log, and the text may be a note or a
/// password the database does not protect.
fn decode(raw: &str) -> Result<XmlText<'_>, KdbxError> {
    if !raw.contains(['&', '\r']) {
        return Ok(XmlText::Borrowed(raw));
    }
    // No reference is longer than what it stands for, so this does not grow.
    let mut decoded = Zeroizing::new(String::with_capacity(raw.len()));
    let mut rest = raw;
    while let Some(index) = rest.find(['&', '\r']) {
        let (before, tail) = rest.split_at(index);
        decoded.push_str(before);
        if let Some(after_return) = tail.strip_prefix('\r') {
            decoded.push('\n');
            rest = after_return.strip_prefix('\n').unwrap_or(after_return);
            continue;
        }
        let body_and_rest = tail.get(1..).unwrap_or_default();
        let Some(semicolon) = body_and_rest.find(';').filter(|at| *at <= MAX_ENTITY_BODY) else {
            return Err(KdbxError::corrupt(
                "XML reference",
                "&name; or &#number; with a closing ;",
                format!("an & with no ; in the next {} bytes", MAX_ENTITY_BODY + 1),
            ));
        };
        let (body, after) = body_and_rest.split_at(semicolon);
        decoded.push(resolve_reference(body)?);
        rest = after.get(1..).unwrap_or_default();
    }
    decoded.push_str(rest);
    Ok(XmlText::Rewritten(decoded))
}

/// The pieces of a text as one. Several are joined into a buffer made at its final size: one
/// that grew would free the smaller ones unwiped.
fn join_pieces(mut pieces: Vec<XmlText<'_>>) -> XmlText<'_> {
    if pieces.len() <= 1 {
        return pieces.pop().unwrap_or(XmlText::Borrowed(""));
    }
    let length = pieces.iter().map(|piece| piece.len()).sum();
    let mut joined = Zeroizing::new(String::with_capacity(length));
    for piece in &pieces {
        joined.push_str(piece);
    }
    XmlText::Rewritten(joined)
}

fn resolve_reference(body: &str) -> Result<char, KdbxError> {
    let resolved = match body {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => body.strip_prefix('#').and_then(|number| {
            let code = match number.strip_prefix('x') {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse::<u32>().ok()?,
            };
            char::from_u32(code).filter(|c| *c != '\0')
        }),
    };
    resolved.ok_or_else(|| {
        KdbxError::corrupt(
            "XML reference",
            "lt, gt, amp, quot, apos or a valid character number",
            "another reference",
        )
    })
}

/// Line-ending normalisation for CDATA, which is otherwise taken literally.
fn normalise_newlines(text: &str) -> XmlText<'_> {
    if !text.contains('\r') {
        return XmlText::Borrowed(text);
    }
    // Never longer than the text it comes from, so it does not grow, which `str::replace`
    // would, freeing what it held unwiped.
    let mut normalised = Zeroizing::new(String::with_capacity(text.len()));
    let mut lines = text.split('\r');
    normalised.push_str(lines.next().unwrap_or_default());
    for line in lines {
        normalised.push('\n');
        normalised.push_str(line.strip_prefix('\n').unwrap_or(line));
    }
    XmlText::Rewritten(normalised)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(input: &str) -> Result<Vec<String>, KdbxError> {
        events_with_caps(input, 16, 1000)
    }

    fn events_with_caps(
        input: &str,
        max_depth: usize,
        max_elements: usize,
    ) -> Result<Vec<String>, KdbxError> {
        let mut reader = XmlReader::new(input, max_depth, max_elements);
        let mut out = Vec::new();
        while let Some(event) = reader.next_event()? {
            out.push(match event {
                Event::Start(tag) => {
                    let attributes: Vec<String> =
                        tag.attributes.iter().map(|(k, v)| format!("{k}={}", &**v)).collect();
                    format!("<{} {}>", tag.name, attributes.join(" ")).replace(" >", ">")
                }
                Event::End => "</>".to_owned(),
                Event::Text(text) => format!("'{}'", &*text),
            });
        }
        Ok(out)
    }

    #[test]
    fn reads_elements_attributes_and_text() {
        let events = events(r#"<a x="1" y='two'><b>hi</b><c/></a>"#).unwrap();
        assert_eq!(events, ["<a x=1 y=two>", "<b>", "'hi'", "</>", "<c>", "</>", "</>"]);
    }

    #[test]
    fn the_text_of_an_element_is_its_pieces_in_a_buffer_of_their_size() {
        let mut reader = XmlReader::new("<a> x<!---->y<b>z</b><![CDATA[ w]]></a>", 16, 100);
        reader.next_required().unwrap();
        let text = reader.read_text().unwrap().into_owned();
        assert_eq!((text.as_str(), text.capacity()), (" xy w", 5));

        let mut reader = XmlReader::new("<a><b/></a>", 16, 100);
        reader.next_required().unwrap();
        assert_eq!(&*reader.read_text().unwrap(), "");
    }

    #[test]
    fn a_rewritten_text_moves_into_its_owner_without_a_copy() {
        let rewritten = decode("a &amp; b").unwrap();
        let block = rewritten.as_ptr();
        let owned = rewritten.into_owned();
        assert_eq!(owned, "a & b");
        assert_eq!(owned.as_ptr(), block, "(rewritten text): expected its own buffer");
        assert_eq!(decode("plain").unwrap().into_owned(), "plain");
    }

    #[test]
    fn every_line_end_becomes_a_line_feed() {
        for (from, to) in [
            ("a\r\nb\rc\nd", "a\nb\nc\nd"),
            ("\r\r\n\n\r", "\n\n\n\n"),
            ("", ""),
            ("no line end", "no line end"),
        ] {
            let normalised = normalise_newlines(from);
            assert_eq!(&*normalised, to, "({from:?}): expected {to:?}");
            if let XmlText::Rewritten(text) = normalised {
                assert_eq!(text.capacity(), from.len(), "({from:?}): expected one buffer");
            }
        }
    }

    #[test]
    fn resolves_the_five_entities_and_numeric_references() {
        let events = events("<a>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#x1F600;</a>").unwrap();
        assert_eq!(events[1], "'<>&\"'ABvv'".replace("vv", "\u{1F600}"));
    }

    #[test]
    fn resolves_references_in_attribute_values() {
        let events = events(r#"<a k="a&amp;b&#10;c"/>"#).unwrap();
        assert_eq!(events[0], "<a k=a&b\nc>");
    }

    #[test]
    fn normalises_carriage_returns_in_text() {
        let events = events("<a>one\r\ntwo\rthree</a>").unwrap();
        assert_eq!(events[1], "'one\ntwo\nthree'");
    }

    #[test]
    fn cdata_is_text_and_is_not_decoded() {
        let events = events("<a>x<![CDATA[<&>]]>y</a>").unwrap();
        assert_eq!(events, ["<a>", "'x'", "'<&>'", "'y'", "</>"]);
    }

    #[test]
    fn declaration_comments_instructions_and_a_plain_doctype_are_skipped() {
        let doc = "\u{feff}<?xml version=\"1.0\"?>\n<!-- c -->\n<!DOCTYPE a SYSTEM \"a>b.dtd\">\n<a><!-- x --><?pi y?>t</a>\n<!-- end -->";
        assert_eq!(events(doc).unwrap(), ["<a>", "'t'", "</>"]);
    }

    #[test]
    fn a_doctype_with_an_internal_subset_is_refused() {
        let doc = "<!DOCTYPE a [<!ENTITY x \"boom\">]><a>&x;</a>";
        let error = events(doc).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(XML DOCTYPE): expected no internal subset (entity definitions are not read) | received: an internal subset"
        );
    }

    #[test]
    fn an_undefined_entity_is_refused() {
        let error = events("<a>&x;</a>").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(XML reference): expected lt, gt, amp, quot, apos or a valid character number | received: another reference"
        );
        assert!(events("<a>&#0;</a>").is_err(), "NUL is not a character");
        assert!(events("<a>&#xD800;</a>").is_err(), "a surrogate is not a character");
        assert!(events("<a>&amp</a>").is_err(), "a reference needs its semicolon");
    }

    #[test]
    fn a_malformed_reference_does_not_put_the_text_around_it_in_the_error() {
        for text in ["hunter2&s3cr3t-tail", "hunter2&s3cr3t;tail", "hunter2&#s3cr3;tail"] {
            for doc in [format!("<a>{text}</a>"), format!("<a b=\"{text}\"/>")] {
                let error = events(&doc).unwrap_err().to_string();
                assert!(
                    error.starts_with("(XML reference): "),
                    "({doc}): expected the reference refused | received: {error}"
                );
                for part in ["hunter2", "s3cr3", "tail"] {
                    assert!(
                        !error.contains(part),
                        "({doc}): expected no {part:?} in the error | received: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn mismatched_unclosed_and_stray_markup_is_corrupt() {
        assert_eq!(
            events("<a><b></a>").unwrap_err().to_string(),
            "(XML closing tag): expected </b> | received: </a>"
        );
        assert!(events("<a><b>").is_err());
        assert!(events("</a>").is_err());
        assert!(events("").is_err());
        assert!(events("<a></a><b></b>").is_err());
        assert!(events("text<a></a>").is_err());
        assert!(events("<a x=1></a>").is_err());
        assert!(events("<a x=\"1></a>").is_err());
        assert!(events("<a x></a>").is_err());
        assert!(events("<a><!-- open</a>").is_err());
        assert!(events("<a><![CDATA[open</a>").is_err());
        assert!(events("<a><!X></a>").is_err());
        assert!(events("<>").is_err());
    }

    #[test]
    fn depth_and_element_caps_stop_the_parse() {
        let nested = "<a>".repeat(17);
        let error = events(&nested).unwrap_err();
        assert_eq!(
            error,
            KdbxError::LimitExceeded {
                what: "XML element depth",
                limit: 16,
                received: "<a> nested deeper".to_owned()
            }
        );
        // Four elements against a cap of three.
        let error = events_with_caps("<a><b/><b/><b/></a>", 16, 3).unwrap_err();
        assert_eq!(
            error,
            KdbxError::LimitExceeded {
                what: "XML elements",
                limit: 3,
                received: "more elements".to_owned()
            }
        );
        assert!(events_with_caps("<a><b/><b/></a>", 16, 3).is_ok());
    }

    #[test]
    fn attribute_count_is_capped() {
        let attributes: String = (0..=MAX_XML_ATTRIBUTES).map(|n| format!(" a{n}=\"v\"")).collect();
        let error = events(&format!("<a{attributes}/>")).unwrap_err();
        assert!(matches!(
            error,
            KdbxError::LimitExceeded { what: "XML attributes per element", .. }
        ));
    }

    #[test]
    fn read_text_joins_pieces_and_skips_children() {
        let mut reader =
            XmlReader::new("<r><t>a<![CDATA[b]]>&amp;<x>skipped</x>c</t></r>", 16, 100);
        reader.next_required().unwrap();
        reader.next_required().unwrap();
        assert_eq!(&*reader.read_text().unwrap(), "ab&c");
        assert_eq!(reader.next_required().unwrap(), Event::End);
    }

    #[test]
    fn skip_element_leaves_the_reader_after_the_closing_tag() {
        let mut reader = XmlReader::new("<r><s><s/>text</s><k/></r>", 16, 100);
        reader.next_required().unwrap();
        reader.next_required().unwrap();
        reader.skip_element().unwrap();
        assert!(matches!(reader.next_required().unwrap(), Event::Start(tag) if tag.name == "k"));
        assert_eq!(reader.depth(), 2);
    }

    #[test]
    fn start_tag_flag_reads_true_in_any_case() {
        let mut reader = XmlReader::new(r#"<a p="True" q="false" r=" true "/>"#, 4, 4);
        let Event::Start(tag) = reader.next_required().unwrap() else {
            panic!("expected a start tag")
        };
        assert!(tag.flag("p"));
        assert!(!tag.flag("q"));
        assert!(tag.flag("r"));
        assert!(!tag.flag("missing"));
        assert_eq!(tag.attribute("q"), Some("false"));
    }
}
