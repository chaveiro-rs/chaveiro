// SPDX-License-Identifier: GPL-3.0-or-later

//! The SSH key settings that the KeeAgent plugin and KeePassXC's "SSH Agent" tab keep in an
//! entry's `KeeAgent.settings` attachment.
//!
//! The layout was read from KeePassXC's `KeeAgentSettings::fromXml` and `toXml`
//! (src/sshagent/KeeAgentSettings.cpp, `develop` branch) and checked against files
//! KeePassXC wrote (see the fixtures README):
//!
//! ```xml
//! <EntrySettings xmlns:xsd="..." xmlns:xsi="...">
//!   <AllowUseOfSshKey>true</AllowUseOfSshKey>
//!   <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
//!   <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
//!   <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>
//!   <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>
//!   <LifetimeConstraintDuration>600</LifetimeConstraintDuration>
//!   <Location>
//!     <SelectedType>attachment</SelectedType>
//!     <AttachmentName>id_ed25519</AttachmentName>
//!     <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
//!     <FileName/>
//!   </Location>
//! </EntrySettings>
//! ```
//!
//! `SelectedType` is `attachment` (the key is the attachment `AttachmentName` of the same
//! entry) or `file` (the key is the file `FileName`, relative paths resolved against the
//! database's directory by the client). KeePassXC reads booleans as true when the text
//! starts with `t` in any case. The KeeAgent plugin may write the document in UTF-16 with a
//! byte order mark.

use crate::error::KdbxError;
use crate::xml::{Event, XmlReader};

const MAX_SETTINGS_BYTES: usize = 1 << 20;
const SETTINGS_XML_DEPTH: usize = 8;
const SETTINGS_XML_ELEMENTS: usize = 64;

/// Where the private key of an entry is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeeAgentLocation {
    /// An attachment of the same entry.
    Attachment {
        /// The attachment name.
        name: String,
    },
    /// A file outside the database, as the settings spell the path (it may be relative to
    /// the database, or hold environment variables the client expands).
    File {
        /// The path.
        path: String,
    },
}

/// The SSH agent settings of one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeeAgentSettings {
    /// `AllowUseOfSshKey`: the key may be loaded into an agent.
    pub allow_use: bool,
    /// `AddAtDatabaseOpen`: load the key when the database opens.
    pub add_at_database_open: bool,
    /// `RemoveAtDatabaseClose`: remove the key when the database closes.
    pub remove_at_database_close: bool,
    /// `UseConfirmConstraintWhenAdding`: ask before each use of the key.
    pub use_confirm_constraint: bool,
    /// `UseLifetimeConstraintWhenAdding`: remove the key after
    /// [`Self::lifetime_constraint_seconds`].
    pub use_lifetime_constraint: bool,
    /// `LifetimeConstraintDuration`, in seconds (600 when the file does not say).
    pub lifetime_constraint_seconds: u32,
    /// Where the private key is, or `None` when the selected location names nothing.
    pub location: Option<KeeAgentLocation>,
    /// `UseDestinationConstraintWhenAdding`: restrict the key to the hosts of
    /// [`Self::destination_constraints`].
    pub use_destination_constraint: bool,
    /// How many `Constraint` elements `DestinationConstraints` holds.
    pub destination_constraints: usize,
    /// `Location/SaveAttachmentToTempFile`: KeeAgent writes the key to a temporary file.
    pub save_attachment_to_temp_file: bool,
    /// The elements this parser does not read, by name (`Location/<name>` inside the
    /// location), in document order: settings of a newer KeeAgent.
    pub unread: Vec<String>,
}

impl KeeAgentSettings {
    /// Parses the content of a `KeeAgent.settings` attachment (UTF-8, or UTF-16 with a
    /// byte order mark).
    ///
    /// # Errors
    /// [`KdbxError::Corrupt`] for text that is not the settings XML;
    /// [`KdbxError::Unsupported`] for a `SelectedType` other than `attachment` and `file`.
    pub fn parse(bytes: &[u8]) -> Result<Self, KdbxError> {
        if bytes.len() > MAX_SETTINGS_BYTES {
            return Err(KdbxError::limit(
                "KeeAgent settings bytes",
                MAX_SETTINGS_BYTES as u64,
                bytes.len().to_string(),
            ));
        }
        let text = decode_text(bytes)?;
        let mut reader = XmlReader::new(&text, SETTINGS_XML_DEPTH, SETTINGS_XML_ELEMENTS);
        match reader.next_required()? {
            Event::Start(root) if root.name == "EntrySettings" => {}
            other => {
                return Err(KdbxError::corrupt(
                    "KeeAgent settings",
                    "an EntrySettings root element",
                    describe(&other),
                ));
            }
        }
        let mut settings = Self {
            allow_use: false,
            add_at_database_open: false,
            remove_at_database_close: false,
            use_confirm_constraint: false,
            use_lifetime_constraint: false,
            lifetime_constraint_seconds: 600,
            location: None,
            use_destination_constraint: false,
            destination_constraints: 0,
            save_attachment_to_temp_file: false,
            unread: Vec::new(),
        };
        let mut location =
            RawLocation { selected_type: "file".to_owned(), ..RawLocation::default() };
        loop {
            match reader.next_required()? {
                Event::Start(tag) => match tag.name {
                    "AllowUseOfSshKey" => settings.allow_use = read_bool(&mut reader)?,
                    "AddAtDatabaseOpen" => settings.add_at_database_open = read_bool(&mut reader)?,
                    "RemoveAtDatabaseClose" => {
                        settings.remove_at_database_close = read_bool(&mut reader)?;
                    }
                    "UseConfirmConstraintWhenAdding" => {
                        settings.use_confirm_constraint = read_bool(&mut reader)?;
                    }
                    "UseLifetimeConstraintWhenAdding" => {
                        settings.use_lifetime_constraint = read_bool(&mut reader)?;
                    }
                    "LifetimeConstraintDuration" => {
                        let text = reader.read_text()?;
                        settings.lifetime_constraint_seconds =
                            text.trim().parse().map_err(|_| {
                                KdbxError::corrupt(
                                    "LifetimeConstraintDuration",
                                    "a whole number of seconds",
                                    text.trim().chars().take(16).collect::<String>(),
                                )
                            })?;
                    }
                    "UseDestinationConstraintWhenAdding" => {
                        settings.use_destination_constraint = read_bool(&mut reader)?;
                    }
                    "DestinationConstraints" => {
                        settings.destination_constraints = count_children(&mut reader)?;
                    }
                    "Location" => read_location(&mut reader, &mut location, &mut settings)?,
                    other => {
                        settings.unread.push(other.to_owned());
                        reader.skip_element()?;
                    }
                },
                Event::End => break,
                Event::Text(_) => {}
            }
        }
        settings.location = location.resolve()?;
        Ok(settings)
    }
}

#[derive(Default)]
struct RawLocation {
    selected_type: String,
    attachment_name: String,
    file_name: String,
}

impl RawLocation {
    fn resolve(self) -> Result<Option<KeeAgentLocation>, KdbxError> {
        match self.selected_type.trim() {
            "attachment" if !self.attachment_name.is_empty() => {
                Ok(Some(KeeAgentLocation::Attachment { name: self.attachment_name }))
            }
            "file" if !self.file_name.is_empty() => {
                Ok(Some(KeeAgentLocation::File { path: self.file_name }))
            }
            "attachment" | "file" => Ok(None),
            other => Err(KdbxError::unsupported(
                "KeeAgent SelectedType",
                "attachment or file",
                other.chars().take(32).collect::<String>(),
            )),
        }
    }
}

fn read_location(
    reader: &mut XmlReader<'_>,
    location: &mut RawLocation,
    settings: &mut KeeAgentSettings,
) -> Result<(), KdbxError> {
    loop {
        match reader.next_required()? {
            Event::Start(tag) => match tag.name {
                "SelectedType" => location.selected_type = reader.read_text()?.into_owned(),
                "AttachmentName" => location.attachment_name = reader.read_text()?.into_owned(),
                "FileName" => location.file_name = reader.read_text()?.into_owned(),
                "SaveAttachmentToTempFile" => {
                    settings.save_attachment_to_temp_file = read_bool(reader)?;
                }
                other => {
                    settings.unread.push(format!("Location/{other}"));
                    reader.skip_element()?;
                }
            },
            Event::End => return Ok(()),
            Event::Text(_) => {}
        }
    }
}

/// How many elements the element just opened holds, each skipped whole.
fn count_children(reader: &mut XmlReader<'_>) -> Result<usize, KdbxError> {
    let mut count = 0;
    loop {
        match reader.next_required()? {
            Event::Start(_) => {
                count += 1;
                reader.skip_element()?;
            }
            Event::End => return Ok(count),
            Event::Text(_) => {}
        }
    }
}

fn read_bool(reader: &mut XmlReader<'_>) -> Result<bool, KdbxError> {
    Ok(reader
        .read_text()?
        .trim_start()
        .get(..1)
        .is_some_and(|first| first.eq_ignore_ascii_case("t")))
}

fn describe(event: &Event<'_>) -> String {
    match event {
        Event::Start(tag) => format!("<{}>", tag.name.chars().take(32).collect::<String>()),
        Event::End => "a closing tag".to_owned(),
        Event::Text(_) => "text".to_owned(),
    }
}

/// UTF-8 (with or without a BOM) or UTF-16 with a BOM, and UTF-16LE without one when the
/// document visibly starts `<\0`.
fn decode_text(bytes: &[u8]) -> Result<String, KdbxError> {
    let utf16 = |payload: &[u8], little_endian: bool| -> Result<String, KdbxError> {
        if !payload.len().is_multiple_of(2) {
            return Err(KdbxError::corrupt(
                "KeeAgent settings",
                "whole UTF-16 code units",
                "an odd byte count",
            ));
        }
        let units = payload.as_chunks::<2>().0.iter().map(|pair| {
            if little_endian { u16::from_le_bytes(*pair) } else { u16::from_be_bytes(*pair) }
        });
        char::decode_utf16(units).collect::<Result<String, _>>().map_err(|_| {
            KdbxError::corrupt("KeeAgent settings", "valid UTF-16", "an unpaired surrogate")
        })
    };
    if let Some(payload) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        utf16(payload, true)
    } else if let Some(payload) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        utf16(payload, false)
    } else if bytes.starts_with(&[b'<', 0]) {
        utf16(bytes, true)
    } else {
        let payload = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        std::str::from_utf8(payload).map(str::to_owned).map_err(|_| {
            KdbxError::corrupt("KeeAgent settings", "UTF-8 or UTF-16 text", "other bytes")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `KeeAgentSettings::toXml` writes (src/sshagent/KeeAgentSettings.cpp).
    const KEEPASSXC_ATTACHMENT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>false</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>true</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>true</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>300</LifetimeConstraintDuration>
  <Location>
    <SelectedType>attachment</SelectedType>
    <AttachmentName>id_ed25519</AttachmentName>
    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
    <FileName/>
  </Location>
</EntrySettings>
"#;

    #[test]
    fn reads_the_attachment_layout_keepassxc_writes() {
        let settings = KeeAgentSettings::parse(KEEPASSXC_ATTACHMENT.as_bytes()).unwrap();
        assert_eq!(
            settings,
            KeeAgentSettings {
                allow_use: true,
                add_at_database_open: true,
                remove_at_database_close: false,
                use_confirm_constraint: true,
                use_lifetime_constraint: true,
                lifetime_constraint_seconds: 300,
                location: Some(KeeAgentLocation::Attachment { name: "id_ed25519".to_owned() }),
                use_destination_constraint: false,
                destination_constraints: 0,
                save_attachment_to_temp_file: false,
                unread: Vec::new(),
            }
        );
    }

    #[test]
    fn destination_constraints_the_temp_file_and_unknown_elements_are_recorded() {
        let xml = KEEPASSXC_ATTACHMENT
            .replace(
                "<SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>",
                "<SaveAttachmentToTempFile>true</SaveAttachmentToTempFile><Pinned>x</Pinned>",
            )
            .replace(
                "  <Location>",
                "  <UseDestinationConstraintWhenAdding>true</UseDestinationConstraintWhenAdding>\n  \
                 <DestinationConstraints><Constraint><ToHost>git.example</ToHost></Constraint>\
                 <Constraint><ToUser>deploy</ToUser></Constraint></DestinationConstraints>\n  \
                 <FutureSetting>on</FutureSetting>\n  <Location>",
            );
        let settings = KeeAgentSettings::parse(xml.as_bytes()).unwrap();
        assert!(settings.use_destination_constraint, "(UseDestinationConstraintWhenAdding)");
        assert_eq!(settings.destination_constraints, 2, "(two Constraint elements)");
        assert!(settings.save_attachment_to_temp_file, "(SaveAttachmentToTempFile)");
        assert_eq!(settings.unread, ["FutureSetting", "Location/Pinned"]);
        assert_eq!(
            settings.location,
            Some(KeeAgentLocation::Attachment { name: "id_ed25519".to_owned() }),
            "(the location still reads)"
        );
    }

    #[test]
    fn reads_the_file_layout() {
        let xml = KEEPASSXC_ATTACHMENT
            .replace("attachment</Selected", "file</Selected")
            .replace("<FileName/>", "<FileName>keys/id_ed25519</FileName>");
        let settings = KeeAgentSettings::parse(xml.as_bytes()).unwrap();
        assert_eq!(
            settings.location,
            Some(KeeAgentLocation::File { path: "keys/id_ed25519".to_owned() })
        );
    }

    #[test]
    fn defaults_match_keepassxc_when_elements_are_absent() {
        let settings = KeeAgentSettings::parse(b"<EntrySettings/>").unwrap();
        assert!(!settings.allow_use && !settings.add_at_database_open);
        assert_eq!(settings.lifetime_constraint_seconds, 600);
        assert_eq!(settings.location, None, "type defaults to file and the file name is empty");
    }

    #[test]
    fn booleans_are_true_when_the_text_starts_with_t_in_any_case() {
        for (text, expected) in [
            ("True", true),
            ("true", true),
            ("T", true),
            ("false", false),
            ("", false),
            ("yes", false),
        ] {
            let xml = format!(
                "<EntrySettings><AllowUseOfSshKey>{text}</AllowUseOfSshKey></EntrySettings>"
            );
            assert_eq!(
                KeeAgentSettings::parse(xml.as_bytes()).unwrap().allow_use,
                expected,
                "{text:?}"
            );
        }
    }

    #[test]
    fn an_attachment_location_without_a_name_names_nothing() {
        let xml = KEEPASSXC_ATTACHMENT
            .replace("<AttachmentName>id_ed25519</AttachmentName>", "<AttachmentName/>");
        assert_eq!(KeeAgentSettings::parse(xml.as_bytes()).unwrap().location, None);
    }

    #[test]
    fn reads_utf16_with_a_byte_order_mark_in_either_order() {
        let mut little = vec![0xFF, 0xFE];
        little.extend(KEEPASSXC_ATTACHMENT.encode_utf16().flat_map(u16::to_le_bytes));
        let mut big = vec![0xFE, 0xFF];
        big.extend(KEEPASSXC_ATTACHMENT.encode_utf16().flat_map(u16::to_be_bytes));
        let expected = KeeAgentSettings::parse(KEEPASSXC_ATTACHMENT.as_bytes()).unwrap();
        assert_eq!(KeeAgentSettings::parse(&little).unwrap(), expected);
        assert_eq!(KeeAgentSettings::parse(&big).unwrap(), expected);
        let mut bom_less = Vec::new();
        bom_less.extend("<EntrySettings/>".encode_utf16().flat_map(u16::to_le_bytes));
        assert!(KeeAgentSettings::parse(&bom_less).is_ok());
    }

    #[test]
    fn reads_utf8_with_a_byte_order_mark() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(KEEPASSXC_ATTACHMENT.as_bytes());
        assert!(KeeAgentSettings::parse(&bytes).is_ok());
    }

    #[test]
    fn rejects_other_roots_unknown_types_bad_numbers_and_bad_text() {
        assert_eq!(
            KeeAgentSettings::parse(b"<Other/>").unwrap_err().to_string(),
            "(KeeAgent settings): expected an EntrySettings root element | received: <Other>"
        );
        let unknown = KEEPASSXC_ATTACHMENT.replace(">attachment<", ">agent<");
        assert_eq!(
            KeeAgentSettings::parse(unknown.as_bytes()).unwrap_err().to_string(),
            "(KeeAgent SelectedType): expected attachment or file | received: agent"
        );
        let number = KEEPASSXC_ATTACHMENT.replace(">300<", ">soon<");
        assert_eq!(
            KeeAgentSettings::parse(number.as_bytes()).unwrap_err().to_string(),
            "(LifetimeConstraintDuration): expected a whole number of seconds | received: soon"
        );
        assert!(KeeAgentSettings::parse(&[0xC3, 0x28]).is_err());
        assert!(KeeAgentSettings::parse(&[0xFF, 0xFE, 0x3C]).is_err());
        assert!(KeeAgentSettings::parse(&[0xFF, 0xFE, 0x00, 0xD8]).is_err(), "lone surrogate");
        assert!(KeeAgentSettings::parse(b"").is_err());
        assert!(KeeAgentSettings::parse(b"<EntrySettings>").is_err());
        assert!(matches!(
            KeeAgentSettings::parse(&vec![b' '; MAX_SETTINGS_BYTES + 1]),
            Err(KdbxError::LimitExceeded { .. })
        ));
    }

    #[test]
    fn unknown_elements_are_skipped() {
        let xml = KEEPASSXC_ATTACHMENT.replace(
            "<Location>",
            "<FutureOption><Nested>1</Nested></FutureOption><Location><Extra/>",
        );
        assert!(KeeAgentSettings::parse(xml.as_bytes()).unwrap().allow_use);
    }
}
