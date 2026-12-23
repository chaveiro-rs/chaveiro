// SPDX-License-Identifier: GPL-3.0-or-later

//! What the items the daemon writes are as strings of a KeePass entry, and back.
//!
//! | Item                               | Entry                                                  |
//! |------------------------------------|--------------------------------------------------------|
//! | name, user name, password, notes   | `Title`, `UserName`, `Password`, `Notes`               |
//! | the first URI                      | `URL`                                                  |
//! | the other URIs                     | `KP2A_URL`, `KP2A_URL_1`, ... as KeePassXC keeps them  |
//! | the one-time password              | `otp`, protected, an `otpauth://` URI (see `otp`);     |
//! |                                    | other strings of it are kept in step (`entry_totp`)    |
//! | a shown or hidden custom field     | a string, unprotected or protected                     |
//! | an SSH key                         | the private key and `KeeAgent.settings` attachments    |
//! | a card or an identity              | named strings and a `chaveiro.type` marker (`typed`)   |
//!
//! The folder is the entry's group, by its path below the root group (`Work/Servers`); the
//! write module looks it up and makes the groups it lacks. What KeePass has no place for is
//! refused, not dropped: a favorite, a checkbox or linked custom field. A write that said it
//! stored something and did not would lose it.
//!
//! An edit is the difference between the item as it was read and as the user changed it, so
//! it names only what the user touched. That is what lets it be applied to a file another
//! program saved meanwhile without undoing that program's changes.

use chaveiro_kdbx::{
    Entry, EntryEdit, KEEAGENT_SETTINGS_ATTACHMENT, NewAttachment, NewEntry, NewField, Uuid,
};
use chaveiro_vault::model::{CustomField, CustomValue, LoginItem, LoginUri, NoteItem, SshKeyItem};
use zeroize::Zeroizing;

use super::entries::{OTP_FIELD, STANDARD_FIELDS, custom_fields, is_extra_url, is_totp_field};
use super::entry_totp::{keep_one_definition, login_totp_value, remove_definitions};
use super::otp::checked_otp_of;
use crate::vault::WriteError;

/// The string a login's one-time password is kept in.
const OTP: &str = OTP_FIELD;

/// The item id of an entry, as the listing names it: the UUID in 32 lowercase hex digits.
pub(super) fn id_of_uuid(uuid: Uuid) -> String {
    use std::fmt::Write as _;
    uuid.as_bytes().iter().fold(String::with_capacity(32), |mut id, byte| {
        let _ = write!(id, "{byte:02x}");
        id
    })
}

/// The UUID an item id names.
pub(super) fn uuid_of_id(id: &str) -> Result<Uuid, WriteError> {
    let digits = id.as_bytes();
    // Each byte is checked: `from_str_radix` takes a sign, so `+f` would read as a byte.
    let bytes = if digits.len() == 32 && digits.iter().all(u8::is_ascii_hexdigit) {
        digits
            .chunks(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).ok()?;
                u8::from_str_radix(text, 16).ok()
            })
            .collect::<Option<Vec<u8>>>()
    } else {
        None
    };
    bytes.and_then(|bytes| <[u8; 16]>::try_from(bytes).ok()).map(Uuid::from_bytes).ok_or_else(
        || {
            WriteError::ItemMissing(format!(
                "(vault item {id}): expected 32 hexadecimal digits, the UUID of an entry | \
                 received: another id"
            ))
        },
    )
}

pub(super) fn refused(what: &str, expected: &str, received: &str) -> WriteError {
    WriteError::Refused(format!("({what}): expected {expected} | received: {received}"))
}

fn non_empty(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

pub(super) fn secret_of(entry: &Entry, key: &str) -> Option<Zeroizing<String>> {
    entry
        .field(key)
        .map(|field| field.value.expose())
        .and_then(non_empty)
        .map(|text| Zeroizing::new(text.to_owned()))
}

/// The addresses of an entry: `URL`, then the extra ones in document order.
fn uris_of(entry: &Entry) -> Vec<LoginUri> {
    entry
        .field("URL")
        .into_iter()
        .chain(entry.fields.iter().filter(|field| is_extra_url(&field.key)))
        .map(|field| field.value.expose())
        .filter(|value| !value.is_empty())
        .map(LoginUri::new)
        .collect()
}

/// The custom fields of an entry as an item holds them.
pub(super) fn fields_of(entry: &Entry) -> Vec<CustomField> {
    custom_fields(entry)
        .map(|field| {
            if field.protected {
                CustomField::hidden(&field.key, Zeroizing::new(field.value.expose().to_owned()))
            } else {
                CustomField::text(&field.key, field.value.expose())
            }
        })
        .collect()
}

/// The folder of `entry`: its group path below the root group, joined with `/`, as the
/// item list names it and a write's folder id holds it. `None` in the root group.
pub(super) fn folder_of(entry: &Entry) -> Option<String> {
    (!entry.group_path.is_empty()).then(|| entry.group_path.join("/"))
}

/// The login `entry` is, as an edit starts from it.
pub(super) fn login_of(entry: &Entry) -> LoginItem {
    LoginItem {
        name: entry.title().unwrap_or_default().to_owned(),
        notes: secret_of(entry, "Notes"),
        username: entry.username().and_then(non_empty).map(str::to_owned),
        password: secret_of(entry, "Password"),
        totp: login_totp_value(entry),
        uris: uris_of(entry),
        fields: fields_of(entry),
        favorite: false,
        folder_id: folder_of(entry),
    }
}

/// The secure note `entry` is, as an edit starts from it.
pub(super) fn note_of(entry: &Entry) -> NoteItem {
    NoteItem {
        name: entry.title().unwrap_or_default().to_owned(),
        notes: secret_of(entry, "Notes"),
        fields: fields_of(entry),
        favorite: false,
        folder_id: folder_of(entry),
    }
}

/// Refuses what an entry cannot hold: a favorite. The folder is the entry's group, which
/// the write places it in.
pub(super) fn check_favorite(favorite: bool) -> Result<(), WriteError> {
    if favorite {
        return Err(refused(
            "favorite",
            "an item without the favorite mark, which KeePass has no place for",
            "a favorite",
        ));
    }
    Ok(())
}

/// Whether KeePass uses the string `name` for something other than a custom field.
fn is_reserved(name: &str) -> bool {
    STANDARD_FIELDS.contains(&name)
        || is_totp_field(name)
        || is_extra_url(name)
        || name == super::typed::TYPE_FIELD
}

/// The custom fields as strings: shown text is unprotected, hidden text protected. Refuses
/// a field without a name or with one KeePass uses for something else, a name twice, and a
/// field that is not text.
pub(super) fn strings_of_fields(fields: &[CustomField]) -> Result<Vec<NewField>, WriteError> {
    let mut strings: Vec<NewField> = Vec::with_capacity(fields.len());
    for field in fields {
        let name = field.name.as_deref().unwrap_or_default();
        if name.trim().is_empty() {
            return Err(refused("custom field", "a name", "an empty one"));
        }
        if is_reserved(name) {
            return Err(refused(
                &format!("custom field {name:?}"),
                "a name KeePass does not use for the entry's own strings (Title, UserName, \
                 Password, URL, Notes, otp, KP2A_URL..., chaveiro.type)",
                "one of them",
            ));
        }
        if strings.iter().any(|string| string.key == name) {
            return Err(refused(
                &format!("custom field {name:?}"),
                "each name once, since an entry keeps one string per name",
                "the name twice",
            ));
        }
        let string = match &field.value {
            CustomValue::Text(text) => {
                NewField::new(name, text.as_deref().unwrap_or_default()).protected(false)
            }
            CustomValue::Hidden(text) => {
                NewField::new(name, text.as_deref().map_or("", String::as_str)).protected(true)
            }
            CustomValue::Boolean(_) | CustomValue::Linked(_) => {
                return Err(refused(
                    &format!("custom field {name:?}"),
                    "a text or hidden field, the kinds a KeePass entry holds",
                    "a checkbox or linked field",
                ));
            }
        };
        strings.push(string);
    }
    Ok(strings)
}

/// The string that holds address number `index` after the first: KeePassXC's `KP2A_URL`,
/// then `KP2A_URL_1`, `KP2A_URL_2`.
fn extra_url_key(index: usize) -> String {
    if index == 0 { "KP2A_URL".to_owned() } else { format!("KP2A_URL_{index}") }
}

/// The strings of the addresses of an item: `URL` first, always, then the extra ones.
fn url_strings(uris: &[LoginUri]) -> Vec<NewField> {
    let mut addresses = uris.iter().filter_map(|uri| uri.uri.as_deref());
    let mut strings = vec![NewField::new("URL", addresses.next().unwrap_or_default())];
    strings.extend(
        addresses.enumerate().map(|(index, address)| NewField::new(extra_url_key(index), address)),
    );
    strings
}

pub(super) fn entry_of(
    uuid: Uuid,
    fields: Vec<NewField>,
    attachments: Vec<NewAttachment>,
) -> NewEntry {
    NewEntry { uuid, group: None, fields, tags: Vec::new(), attachments, history: Vec::new() }
}

/// The entry that holds `item`; the write puts it in its folder's group.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn new_login(uuid: Uuid, item: &LoginItem) -> Result<NewEntry, WriteError> {
    check_favorite(item.favorite)?;
    let custom = strings_of_fields(&item.fields)?;
    let mut fields = vec![
        NewField::new("Title", &item.name),
        NewField::new("UserName", item.username.as_deref().unwrap_or_default()),
        NewField::new("Password", item.password.as_deref().map_or("", String::as_str)),
    ];
    fields.extend(url_strings(&item.uris));
    fields.push(NewField::new("Notes", item.notes.as_deref().map_or("", String::as_str)));
    if let Some(totp) = item.totp.as_deref().filter(|totp| !totp.is_empty()) {
        let otp = checked_otp_of(totp, &item.name).map_err(WriteError::Refused)?;
        fields.push(NewField::new(OTP, otp.as_str()).protected(true));
    }
    fields.extend(custom);
    Ok(entry_of(uuid, fields, Vec::new()))
}

/// The entry that holds the secure note `item`; the write puts it in its folder's group.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn new_note(uuid: Uuid, item: &NoteItem) -> Result<NewEntry, WriteError> {
    check_favorite(item.favorite)?;
    let custom = strings_of_fields(&item.fields)?;
    let mut fields = vec![
        NewField::new("Title", &item.name),
        NewField::new("UserName", ""),
        NewField::new("Password", ""),
        NewField::new("URL", ""),
        NewField::new("Notes", item.notes.as_deref().map_or("", String::as_str)),
    ];
    fields.extend(custom);
    Ok(entry_of(uuid, fields, Vec::new()))
}

/// The name of the attachment a key of `public_key`'s algorithm is kept under, as OpenSSH
/// names the file.
fn key_attachment_name(public_key: &str) -> &'static str {
    match public_key.split_whitespace().next().unwrap_or_default() {
        "ssh-ed25519" => "id_ed25519",
        "ssh-rsa" => "id_rsa",
        "ssh-dss" => "id_dsa",
        algorithm if algorithm.starts_with("ecdsa-sha2-") => "id_ecdsa",
        algorithm if algorithm.starts_with("sk-ssh-ed25519") => "id_ed25519_sk",
        algorithm if algorithm.starts_with("sk-ecdsa") => "id_ecdsa_sk",
        _ => "id_key",
    }
}

/// The `KeeAgent.settings` document of an entry whose key is the attachment `attachment`,
/// as KeePassXC writes it: the key may be used, and is neither loaded when the database
/// opens nor removed when it closes, since the daemon serves it while unlocked.
fn keeagent_settings(attachment: &str) -> String {
    let name = attachment.replace('&', "&amp;").replace('<', "&lt;");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <EntrySettings xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n\
         <AllowUseOfSshKey>true</AllowUseOfSshKey>\n\
         <AddAtDatabaseOpen>false</AddAtDatabaseOpen>\n\
         <RemoveAtDatabaseClose>false</RemoveAtDatabaseClose>\n\
         <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>\n\
         <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\n\
         <LifetimeConstraintDuration>600</LifetimeConstraintDuration>\n\
         <Location>\n\
         <SelectedType>attachment</SelectedType>\n\
         <AttachmentName>{name}</AttachmentName>\n\
         <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>\n\
         <FileName></FileName>\n\
         </Location>\n\
         </EntrySettings>\n"
    )
}

/// The entry that holds the SSH key `item`, in the root group: the unencrypted OpenSSH key
/// as an attachment, with KeeAgent settings that allow its use, and the policy as strings.
/// The entry has no password, so the key needs no passphrase.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn new_ssh_key(uuid: Uuid, item: &SshKeyItem) -> Result<NewEntry, WriteError> {
    check_favorite(item.favorite)?;
    let custom = strings_of_fields(&item.fields)?;
    let attachment = key_attachment_name(&item.public_key);
    let mut fields = vec![
        NewField::new("Title", &item.name),
        NewField::new("UserName", ""),
        NewField::new("Password", ""),
        NewField::new("URL", ""),
        NewField::new("Notes", item.notes.as_deref().map_or("", String::as_str)),
    ];
    fields.extend(custom);
    let attachments = vec![
        NewAttachment {
            name: attachment.to_owned(),
            data: Zeroizing::new(item.private_key.as_bytes().to_vec()),
        },
        NewAttachment {
            name: KEEAGENT_SETTINGS_ATTACHMENT.to_owned(),
            data: Zeroizing::new(keeagent_settings(attachment).into_bytes()),
        },
    ];
    Ok(entry_of(uuid, fields, attachments))
}

/// A standard string set to `text` (empty when there is none), when it differs.
pub(super) fn set_standard(edit: &mut EntryEdit, key: &str, old: Option<&str>, new: Option<&str>) {
    if old.unwrap_or_default() != new.unwrap_or_default() {
        edit.set_fields.push(NewField::new(key, new.unwrap_or_default()));
    }
}

fn secret_text(secret: Option<&Zeroizing<String>>) -> Option<&str> {
    secret.map(|text| text.as_str())
}

/// The edit that makes the custom fields `old` the fields `new`: only what differs.
pub(super) fn fields_edit(
    edit: &mut EntryEdit,
    old: &[CustomField],
    new: &[CustomField],
) -> Result<(), WriteError> {
    let wanted = strings_of_fields(new)?;
    let was = strings_of_fields(old).unwrap_or_default();
    for string in &wanted {
        let unchanged = was.iter().any(|before| {
            before.key == string.key
                && before.value.as_str() == string.value.as_str()
                && before.protected == string.protected
        });
        if !unchanged {
            edit.set_fields.push(string.clone());
        }
    }
    for before in &was {
        if !wanted.iter().any(|string| string.key == before.key) {
            edit.remove_fields.push(before.key.clone());
        }
    }
    Ok(())
}

/// The edit that turns the login `old` into `new`.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn login_edit(
    entry: &Entry,
    old: &LoginItem,
    new: &LoginItem,
) -> Result<EntryEdit, WriteError> {
    check_favorite(new.favorite)?;
    let mut edit = EntryEdit::default();
    set_standard(&mut edit, "Title", Some(old.name.as_str()), Some(new.name.as_str()));
    set_standard(&mut edit, "UserName", old.username.as_deref(), new.username.as_deref());
    set_standard(
        &mut edit,
        "Password",
        secret_text(old.password.as_ref()),
        secret_text(new.password.as_ref()),
    );
    set_standard(
        &mut edit,
        "Notes",
        secret_text(old.notes.as_ref()),
        secret_text(new.notes.as_ref()),
    );
    if old.uris != new.uris {
        let wanted = url_strings(&new.uris);
        for string in &wanted {
            let held = entry.field(&string.key).map(|field| field.value.expose());
            if held != Some(string.value.as_str()) {
                edit.set_fields.push(string.clone());
            }
        }
        // Extra addresses the new list no longer has.
        for field in entry.fields.iter().filter(|field| is_extra_url(&field.key)) {
            if !wanted.iter().any(|string| string.key == field.key) {
                edit.remove_fields.push(field.key.clone());
            }
        }
    }
    match (secret_text(old.totp.as_ref()), secret_text(new.totp.as_ref())) {
        (before, after) if before == after => {}
        (_, Some(after)) if !after.is_empty() => {
            let otp = checked_otp_of(after, &new.name).map_err(WriteError::Refused)?;
            edit.set_fields.push(NewField::new(OTP, otp.as_str()).protected(true));
            // The strings of other programs would give the old code, or win over `otp`.
            keep_one_definition(entry, after, &mut edit);
        }
        _ => remove_definitions(entry, &mut edit),
    }
    fields_edit(&mut edit, &old.fields, &new.fields)?;
    Ok(edit)
}

/// The edit that turns the secure note `old` into `new`.
///
/// # Errors
/// [`WriteError::Refused`] for what an entry cannot hold.
pub(super) fn note_edit(old: &NoteItem, new: &NoteItem) -> Result<EntryEdit, WriteError> {
    check_favorite(new.favorite)?;
    let mut edit = EntryEdit::default();
    set_standard(&mut edit, "Title", Some(old.name.as_str()), Some(new.name.as_str()));
    set_standard(
        &mut edit,
        "Notes",
        secret_text(old.notes.as_ref()),
        secret_text(new.notes.as_ref()),
    );
    fields_edit(&mut edit, &old.fields, &new.fields)?;
    Ok(edit)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use chaveiro_kdbx::{KeeAgentLocation, KeeAgentSettings};

    use super::*;

    fn login(name: &str) -> LoginItem {
        LoginItem {
            name: name.to_owned(),
            notes: None,
            username: Some("u".to_owned()),
            password: Some(Zeroizing::new("p".to_owned())),
            totp: None,
            uris: Vec::new(),
            fields: Vec::new(),
            favorite: false,
            folder_id: None,
        }
    }

    fn keys(strings: &[NewField]) -> Vec<&str> {
        strings.iter().map(|string| string.key.as_str()).collect()
    }

    #[test]
    fn an_item_id_is_the_uuid_in_32_lowercase_hex_digits_and_reads_back() {
        let uuid = Uuid::from_bytes([0xab, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff]);
        let id = id_of_uuid(uuid);
        assert_eq!(id, "ab010000000000000000000000".to_owned() + "0000ff");
        assert_eq!(uuid_of_id(&id).unwrap(), uuid);
        // A sign is no hexadecimal digit, though a number of this base may start with one.
        for wrong in ["", "ab01", &"zz".repeat(16), &"ab".repeat(17), &"+f".repeat(16)] {
            match uuid_of_id(wrong) {
                Err(WriteError::ItemMissing(reason)) => assert!(
                    reason.contains("expected 32 hexadecimal digits"),
                    "({wrong:?}): received {reason}"
                ),
                other => panic!("({wrong:?}): expected a refusal | received: {other:?}"),
            }
        }
    }

    #[test]
    fn addresses_after_the_first_are_kept_the_way_keepassxc_names_them() {
        let uris: Vec<LoginUri> = ["https://a", "https://b", "https://c", "https://d"]
            .into_iter()
            .map(LoginUri::new)
            .collect();
        let strings = url_strings(&uris);
        assert_eq!(keys(&strings), ["URL", "KP2A_URL", "KP2A_URL_1", "KP2A_URL_2"]);
        assert_eq!(strings[3].value.as_str(), "https://d");
        assert_eq!(keys(&url_strings(&[])), ["URL"], "(no address): expected an empty URL");
        assert_eq!(extra_url_key(0), "KP2A_URL");
        assert_eq!(extra_url_key(7), "KP2A_URL_7");
    }

    #[test]
    fn a_login_becomes_strings_with_the_password_and_the_code_protected_by_name() {
        let mut item = login("site");
        item.totp = Some(Zeroizing::new("JBSWY3DPEHPK3PXP".to_owned()));
        item.fields = vec![
            CustomField::text("Shown", "a"),
            CustomField::hidden("Secret", Zeroizing::new("b".to_owned())),
        ];
        let entry = new_login(Uuid::from_bytes([1; 16]), &item).unwrap();
        assert_eq!(
            keys(&entry.fields),
            ["Title", "UserName", "Password", "URL", "Notes", "otp", "Shown", "Secret"]
        );
        let protected = |key: &str| entry.fields.iter().find(|f| f.key == key).unwrap().protected;
        assert_eq!(protected("Password"), None, "(password): expected the database's own setting");
        assert_eq!(protected("otp"), Some(true));
        assert_eq!(protected("Shown"), Some(false));
        assert_eq!(protected("Secret"), Some(true));
    }

    #[test]
    fn an_ssh_key_entry_names_its_attachment_by_the_algorithm_and_its_settings_parse() {
        for (line, name) in [
            ("ssh-ed25519 AAAA", "id_ed25519"),
            ("ssh-rsa AAAA", "id_rsa"),
            ("ecdsa-sha2-nistp256 AAAA", "id_ecdsa"),
            ("sk-ssh-ed25519@openssh.com AAAA", "id_ed25519_sk"),
            ("something-new AAAA", "id_key"),
        ] {
            assert_eq!(key_attachment_name(line), name, "({line})");
        }
        let settings = keeagent_settings("id_ed25519");
        let parsed = KeeAgentSettings::parse(settings.as_bytes()).unwrap();
        assert!(parsed.allow_use && !parsed.add_at_database_open);
        assert_eq!(
            parsed.location,
            Some(KeeAgentLocation::Attachment { name: "id_ed25519".to_owned() })
        );
        // A name with markup is escaped, not injected.
        let odd = keeagent_settings("a<b&c");
        let parsed = KeeAgentSettings::parse(odd.as_bytes()).unwrap();
        assert_eq!(
            parsed.location,
            Some(KeeAgentLocation::Attachment { name: "a<b&c".to_owned() })
        );
    }

    #[test]
    fn an_edit_lists_only_the_strings_that_differ_and_removes_the_ones_that_went() {
        let old = login("site");
        let mut new = login("site");
        assert!(
            note_edit(&note_of_login(&old), &note_of_login(&new)).unwrap().set_fields.is_empty(),
            "(edit with no change): expected nothing to set"
        );

        new.name = "renamed".to_owned();
        new.password = None;
        new.fields = vec![CustomField::text("Added", "x")];
        let mut old_with_field = old.clone();
        old_with_field.fields =
            vec![CustomField::text("Gone", "y"), CustomField::text("Kept", "k")];
        new.fields.push(CustomField::text("Kept", "k"));
        let edit = login_edit_without_addresses(&old_with_field, &new);
        assert_eq!(keys(&edit.set_fields), ["Title", "Password", "Added"]);
        assert_eq!(
            edit.set_fields[1].value.as_str(),
            "",
            "(removed password): expected it emptied"
        );
        assert_eq!(edit.remove_fields, ["Gone"]);
    }

    fn note_of_login(item: &LoginItem) -> NoteItem {
        NoteItem {
            name: item.name.clone(),
            notes: item.notes.clone(),
            fields: item.fields.clone(),
            favorite: false,
            folder_id: None,
        }
    }

    /// `login_edit` for logins with no addresses, which needs no entry to compare with.
    fn login_edit_without_addresses(old: &LoginItem, new: &LoginItem) -> EntryEdit {
        let entry = entry_with_no_strings();
        login_edit(&entry, old, new).unwrap()
    }

    fn entry_with_no_strings() -> Entry {
        // The reader builds entries from a file; an empty one is made by reading one.
        use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestGroup, database_xml};
        let writer = Kdbx4Writer::new();
        let root = TestGroup {
            uuid: [1; 16],
            name: "Root".into(),
            entries: vec![TestEntry::login(1, "x", "", "")],
            groups: Vec::new(),
        };
        let xml = database_xml("n", None, &root, &mut writer.protector());
        let key = chaveiro_kdbx::CompositeKey::new(Some("k"), None).unwrap();
        let bytes = writer.write(&key, &xml);
        let header = Header::parse(&bytes).unwrap();
        let transformed = header.transform(&key, &chaveiro_kdbx::TransformLimits::HARD).unwrap();
        let database = chaveiro_kdbx::Database::open(&bytes, &header, &transformed).unwrap();
        database.entries()[0].clone()
    }

    use chaveiro_kdbx::Header;
}
