// SPDX-License-Identifier: GPL-3.0-or-later

//! What a move carries of a KeePass entry, part by part.
//!
//! A move copies the item an edit reads (`mapping`, `typed`). Each string and each element
//! of the entry is classified here against that read, for the entry's type:
//!
//! - **carried**: the read takes it;
//! - **left behind**: a setting the copy goes without, named in the dialog;
//! - **not carried**: anything else that holds a value, which refuses the move.
//!
//! What this table does not know falls in the last group, so a part no reader takes is
//! never lost unseen. The attachments, the tags, the times, the auto-type and the history
//! are counted elsewhere in [`ItemExtras`](crate::vault::ItemExtras).

use chaveiro_core::vault_item::ItemType;
use chaveiro_kdbx::Entry;
use chaveiro_prompt_proto::LeftBehind;

use super::entries::{KeyFacts, custom_fields, field_references, is_extra_url};
use super::entry_totp::carried_strings;
use super::typed::is_typed_string;

/// The strings of KeeAgent's passkeys, as KeePassXC names them: `KPEX_PASSKEY_*`.
const PASSKEY_PREFIX: &str = "KPEX_PASSKEY";

/// The parts of an entry a move does not carry: [`entry_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct EntryParts {
    /// Parts that would be lost, named; any one refuses the move.
    pub(super) uncarried: Vec<String>,
    /// Settings the copy goes without, for the dialog to name.
    pub(super) left_behind: Vec<LeftBehind>,
}

/// Whether string `key` holds one of the entry's passkeys.
pub(super) fn is_passkey_string(key: &str) -> bool {
    key.get(..PASSKEY_PREFIX.len()).is_some_and(|start| start.eq_ignore_ascii_case(PASSKEY_PREFIX))
}

/// Classifies every string of `entry`, an item of `item_type`, and its `elements`, as
/// [`Editor::customized_elements`](chaveiro_kdbx::Editor::customized_elements) names them.
/// `key` is what the listing knows of its SSH key, for an SSH key item.
pub(super) fn entry_parts(
    entry: &Entry,
    item_type: ItemType,
    elements: &[String],
    key: Option<&KeyFacts>,
) -> EntryParts {
    let mut parts = EntryParts::default();
    let custom: Vec<&str> = custom_fields(entry)
        .map(|field| field.key.as_str())
        .filter(|key| !is_passkey_string(key))
        .collect();
    // Only a login's read takes a TOTP; what it takes of the entry's is worked out once.
    let totp_strings =
        if item_type == ItemType::Login { carried_strings(entry) } else { Vec::new() };
    let carried = Carried { custom: &custom, totp: &totp_strings };
    for (index, field) in entry.fields.iter().enumerate() {
        let name = field.key.as_str();
        // The read takes the first string of a name: a second one would be lost.
        let repeated = entry.fields.iter().take(index).any(|earlier| earlier.key == field.key);
        if repeated && !parts.uncarried.iter().any(|part| part.contains(&format!("{name:?} twice")))
        {
            parts.uncarried.push(format!("the string {name:?} twice"));
            continue;
        }
        if field.value.is_empty() {
            // Nothing to lose; a protected flag on an empty string protects nothing.
            continue;
        }
        if !string_carried(entry, item_type, name, &carried, key) {
            parts.uncarried.push(if item_type == ItemType::SshKey && name == "Password" {
                "the password, which is no passphrase: the key has none".to_owned()
            } else {
                format!("the string {name:?}")
            });
        } else if field_references(field.value.expose()).next().is_some() {
            // The copy would keep the text of a reference that points into this database,
            // or at nothing in the other vault.
            parts.uncarried.push(format!("a field reference in the string {name:?}"));
        } else if field.protected && matches!(name, "Title" | "UserName" | "URL" | "Notes") {
            // A new entry writes these unprotected.
            parts.left_behind.push(LeftBehind::Protection { string: name.to_owned() });
        }
    }
    for element in elements {
        let setting = match element.as_str() {
            "IconID" | "CustomIconUUID" => LeftBehind::Icon,
            "ForegroundColor" | "BackgroundColor" => LeftBehind::Colours,
            "CustomData" => LeftBehind::PluginData,
            "QualityCheck" => LeftBehind::QualityCheckOff,
            other => {
                parts.uncarried.push(format!("the KeePass setting {other}"));
                continue;
            }
        };
        // Named once, though an icon and a custom icon are two elements.
        if !parts.left_behind.contains(&setting) {
            parts.left_behind.push(setting);
        }
    }
    for setting in key.map(|key| key.settings.as_slice()).unwrap_or_default() {
        parts.uncarried.push(format!("the KeeAgent setting {setting}"));
    }
    parts
}

/// The strings of an entry that the read for an edit takes as more than their own name.
struct Carried<'a> {
    /// The custom fields.
    custom: &'a [&'a str],
    /// The strings of a login's TOTP the read stands for (see [`carried_strings`]).
    totp: &'a [&'a str],
}

/// Whether the read for an edit of an `item_type` takes string `key` of `entry`.
fn string_carried(
    entry: &Entry,
    item_type: ItemType,
    key: &str,
    carried: &Carried<'_>,
    facts: Option<&KeyFacts>,
) -> bool {
    if matches!(key, "Title" | "Notes") || carried.custom.contains(&key) {
        return true;
    }
    match item_type {
        ItemType::Login => {
            matches!(key, "UserName" | "Password" | "URL")
                || carried.totp.contains(&key)
                || is_extra_url(key)
        }
        ItemType::Card => is_typed_string(entry, key),
        ItemType::Identity => key == "UserName" || is_typed_string(entry, key),
        // The password of a key with a passphrase is that passphrase, which the move does
        // not need: it carries the key decrypted, and the dialog names it as left behind.
        ItemType::SshKey => key == "Password" && facts.is_some_and(|facts| facts.encrypted),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_kdbx::{Field, SecretString, Times, Uuid};

    use super::*;

    fn string(key: &str, value: &str, protected: bool) -> Field {
        Field { key: key.to_owned(), value: SecretString::new(value.to_owned()), protected }
    }

    fn entry(fields: Vec<Field>) -> Entry {
        // Title and Notes, unless `fields` has its own Notes.
        let mut all = vec![string("Title", "Item", false)];
        if !fields.iter().any(|field| field.key == "Notes") {
            all.push(string("Notes", "a note", false));
        }
        all.extend(fields);
        Entry {
            uuid: Uuid::from_bytes([7; 16]),
            group: 0,
            group_path: Vec::new(),
            in_recycle_bin: false,
            fields: all,
            tags: Vec::new(),
            times: Times::default(),
            attachments: Vec::new(),
        }
    }

    fn typed(marker: &str, mut fields: Vec<Field>) -> Entry {
        fields.push(string("chaveiro.type", marker, false));
        entry(fields)
    }

    fn uncarried(entry: &Entry, item_type: ItemType, key: Option<&KeyFacts>) -> Vec<String> {
        entry_parts(entry, item_type, &[], key).uncarried
    }

    fn encrypted_key() -> KeyFacts {
        KeyFacts { encrypted: true, settings: Vec::new() }
    }

    #[test]
    fn what_each_type_reads_is_carried() {
        let login = entry(vec![
            string("UserName", "me", false),
            string("Password", "pw", true),
            string("URL", "https://a.example", false),
            string("KP2A_URL_1", "https://b.example", false),
            string("otp", "otpauth://totp/x?secret=AAAA", true),
            string("Recovery", "words", true),
        ]);
        assert_eq!(entry_parts(&login, ItemType::Login, &[], None), EntryParts::default());
        let card =
            typed("card", vec![string("Card number", "4111", true), string("Extra", "x", false)]);
        assert_eq!(uncarried(&card, ItemType::Card, None), Vec::<String>::new());
        let identity =
            typed("identity", vec![string("UserName", "me", false), string("Email", "a@b", false)]);
        assert_eq!(uncarried(&identity, ItemType::Identity, None), Vec::<String>::new());
        let note = entry(vec![string("Extra", "x", false)]);
        assert_eq!(uncarried(&note, ItemType::SecureNote, None), Vec::<String>::new());
        let key = entry(vec![
            string("Password", "passphrase", true),
            string("chaveiro.gate", "none", false),
        ]);
        assert_eq!(uncarried(&key, ItemType::SshKey, Some(&encrypted_key())), Vec::<String>::new());
    }

    #[test]
    fn a_string_the_read_of_each_type_skips_is_not_carried() {
        // Each item type with a string its read leaves out.
        let cases: [(&str, ItemType, Entry, Option<KeyFacts>, &str); 9] = [
            (
                "login, KeePass 2 TOTP that differs from otp",
                ItemType::Login,
                entry(vec![
                    string("otp", "otpauth://totp/x?secret=AAAA", true),
                    string("TimeOtp-Secret-Base32", "BBBB", true),
                ]),
                None,
                "the string \"TimeOtp-Secret-Base32\"",
            ),
            (
                "login, a passkey",
                ItemType::Login,
                entry(vec![string("KPEX_PASSKEY_PRIVATE_KEY_PEM", "pem", true)]),
                None,
                "the string \"KPEX_PASSKEY_PRIVATE_KEY_PEM\"",
            ),
            (
                "card, a PIN in Password",
                ItemType::Card,
                typed("card", vec![string("Password", "1234", true)]),
                None,
                "the string \"Password\"",
            ),
            (
                "card, a URL",
                ItemType::Card,
                typed("card", vec![string("URL", "https://bank.example", false)]),
                None,
                "the string \"URL\"",
            ),
            (
                "card, a TOTP",
                ItemType::Card,
                typed("card", vec![string("otp", "otpauth://totp/x?secret=AAAA", true)]),
                None,
                "the string \"otp\"",
            ),
            (
                "identity, a URL",
                ItemType::Identity,
                typed("identity", vec![string("URL", "https://gov.example", false)]),
                None,
                "the string \"URL\"",
            ),
            (
                "note, a user name",
                ItemType::SecureNote,
                entry(vec![string("UserName", "me", false)]),
                None,
                "the string \"UserName\"",
            ),
            (
                "SSH key, a stray type marker",
                ItemType::SshKey,
                entry(vec![string("chaveiro.type", "card", false)]),
                Some(encrypted_key()),
                "the string \"chaveiro.type\"",
            ),
            (
                "SSH key, a password and no passphrase",
                ItemType::SshKey,
                entry(vec![string("Password", "secret", true)]),
                Some(KeyFacts::default()),
                "the password, which is no passphrase: the key has none",
            ),
        ];
        for (case, item_type, entry, key, expected) in cases {
            let found = uncarried(&entry, item_type, key.as_ref());
            assert_eq!(found, [expected], "({case}): expected exactly {expected:?} not carried");
        }
    }

    #[test]
    fn settings_are_named_and_what_the_table_does_not_know_is_not_carried() {
        let note = entry(vec![string("Notes", "a note", true)]);
        let elements: Vec<String> = [
            "IconID",
            "CustomIconUUID",
            "ForegroundColor",
            "BackgroundColor",
            "CustomData",
            "QualityCheck",
            "OverrideURL",
            "Unknown",
        ]
        .map(str::to_owned)
        .to_vec();
        let key = KeyFacts {
            encrypted: true,
            settings: vec!["UseConfirmConstraintWhenAdding".to_owned()],
        };
        let parts = entry_parts(&note, ItemType::SshKey, &elements, Some(&key));
        assert_eq!(
            parts.left_behind,
            [
                LeftBehind::Protection { string: "Notes".into() },
                LeftBehind::Icon,
                LeftBehind::Colours,
                LeftBehind::PluginData,
                LeftBehind::QualityCheckOff,
            ]
        );
        assert_eq!(
            parts.uncarried,
            [
                "the KeePass setting OverrideURL",
                "the KeePass setting Unknown",
                "the KeeAgent setting UseConfirmConstraintWhenAdding",
            ]
        );
    }

    #[test]
    fn a_field_reference_or_a_repeated_string_is_not_carried() {
        let reference =
            entry(vec![string("Recovery", "{ref:p@i:0123456789ABCDEF0123456789ABCDEF}", true)]);
        assert_eq!(
            uncarried(&reference, ItemType::SecureNote, None),
            ["a field reference in the string \"Recovery\""]
        );
        // Two filled Notes: the read takes the first.
        let repeated =
            entry(vec![string("Notes", "a note", false), string("Notes", "the second", false)]);
        assert_eq!(
            uncarried(&repeated, ItemType::SecureNote, None),
            ["the string \"Notes\" twice"]
        );
    }

    #[test]
    fn a_totp_in_the_strings_of_another_program_is_carried_when_the_read_stands_for_it() {
        // One generator spelled in each program's strings: the read gives the same codes.
        let seed = "JBSWY3DPEHPK3PXP";
        let uri = format!("otpauth://totp/x?secret={seed}&digits=8&period=60");
        let layouts: [(&str, Vec<Field>); 9] = [
            (
                "KeePass 2 alone",
                vec![
                    string("TimeOtp-Secret-Base32", seed, true),
                    string("TimeOtp-Length", "8", false),
                    string("TimeOtp-Period", "60", false),
                ],
            ),
            // `JBSWY3DPEHPK3PXP` is the ten bytes `Hello!` and DE AD BE EF.
            (
                "KeePass 2 hex seed",
                vec![
                    string("TimeOtp-Secret-Hex", "48656c6c6f21deadbeef", true),
                    string("TimeOtp-Length", "8", false),
                    string("TimeOtp-Period", "60", false),
                ],
            ),
            (
                "KeePass 2 base64 seed",
                vec![
                    string("TimeOtp-Secret-Base64", "SGVsbG8h3q2+7w==", true),
                    string("TimeOtp-Length", "8", false),
                    string("TimeOtp-Period", "60", false),
                ],
            ),
            (
                "KeePass 2 UTF-8 seed with otp that agrees",
                vec![
                    // `Hello!`, as the base32 `JBSWY3DPEE`.
                    string("otp", "otpauth://totp/x?secret=JBSWY3DPEE&digits=8&period=60", true),
                    string("TimeOtp-Secret", "Hello!", true),
                    string("TimeOtp-Length", "8", false),
                    string("TimeOtp-Period", "60", false),
                ],
            ),
            (
                "KeePass 2 hex and base32 seeds that agree",
                vec![
                    string("TimeOtp-Secret-Hex", "48656c6c6f21deadbeef", true),
                    string("TimeOtp-Secret-Base32", seed, true),
                    string("TimeOtp-Length", "8", false),
                    string("TimeOtp-Period", "60", false),
                ],
            ),
            (
                "older plugins",
                vec![string("TOTP Seed", seed, true), string("TOTP Settings", "60;8", false)],
            ),
            ("KeeOtp", vec![string("otp", &format!("key={seed}&size=8&step=60"), true)]),
            (
                "otp with KeePass 2's strings that agree",
                vec![
                    string("otp", &uri, true),
                    string("TimeOtp-Secret-Base32", "jbswy3dpehpk3pxp======", true),
                    string("TimeOtp-Length", "8", false),
                    string("TimeOtp-Period", "60", false),
                ],
            ),
            (
                "a URI in the settings beside the same otp",
                vec![string("otp", &uri, true), string("TOTP Settings", &uri, true)],
            ),
        ];
        for (case, strings) in layouts {
            let found = uncarried(&entry(strings), ItemType::Login, None);
            assert_eq!(found, Vec::<String>::new(), "({case}): expected every string carried");
        }
    }

    #[test]
    fn a_totp_string_that_the_read_does_not_stand_for_is_not_carried() {
        let seed = "JBSWY3DPEHPK3PXP";
        let cases: [(&str, Vec<Field>, Vec<&str>); 7] = [
            (
                "another seed in KeePass 2's strings",
                vec![
                    string("otp", &format!("otpauth://totp/x?secret={seed}"), true),
                    string("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQ", true),
                ],
                vec!["the string \"TimeOtp-Secret-Base32\""],
            ),
            (
                "another period in the settings",
                vec![
                    string("TOTP Seed", seed, true),
                    string("TOTP Settings", "60;6", false),
                    string("TimeOtp-Secret-Base32", seed, true),
                ],
                vec!["the string \"TimeOtp-Secret-Base32\""],
            ),
            (
                // KeePass 2 reads the hex seed first: the base32 one would be lost.
                "KeePass 2's seed in another encoding",
                vec![
                    string("TimeOtp-Secret-Base32", seed, true),
                    string("TimeOtp-Secret-Hex", "48656c6c6f", true),
                ],
                vec!["the string \"TimeOtp-Secret-Base32\""],
            ),
            (
                "KeePass 2's seed that cannot be decoded",
                vec![string("TimeOtp-Secret-Hex", "48656c6c6", true)],
                vec!["the string \"TimeOtp-Secret-Hex\""],
            ),
            (
                "a step KeePassXC would cut short",
                vec![string("otp", &format!("otpauth://totp/x?secret={seed}&period=86401"), true)],
                vec!["the string \"otp\""],
            ),
            (
                "a TOTP the read cannot generate",
                vec![string("otp", &format!("key={seed}&type=Hotp"), true)],
                vec!["the string \"otp\""],
            ),
            (
                "settings and no seed",
                vec![string("TOTP Settings", "30;6", false)],
                vec!["the string \"TOTP Settings\""],
            ),
        ];
        for (case, strings, expected) in cases {
            let found = uncarried(&entry(strings), ItemType::Login, None);
            assert_eq!(found, expected, "({case}): expected exactly these strings not carried");
        }
    }

    #[test]
    fn passkey_strings_are_known_in_any_case() {
        assert!(is_passkey_string("KPEX_PASSKEY_CREDENTIAL_ID"));
        assert!(is_passkey_string("kpex_passkey_username"));
        assert!(!is_passkey_string("KPEX"));
        assert!(!is_passkey_string("Passkey"));
    }
}
