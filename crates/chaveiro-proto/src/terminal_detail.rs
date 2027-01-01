// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines a [`TerminalAsk`](crate::TerminalAsk) asks its client to show, as messages.
//!
//! The daemon has no message catalog and speaks no language of its own to a client. Each
//! line of [`TerminalAsk::details`](crate::TerminalAsk::details) is therefore also sent as a
//! [`TerminalDetail`]: a kind with the values it names, which the client words in its
//! language. [`TerminalDetail::english`] is the line a client that does not read the
//! messages shows, and the source text of the catalog of one that does.
//!
//! Nothing here holds a secret: the values are names, counts and the words a dialog shows
//! for the same action.
//!
//! What a merge changes, leaves out or replaces is named by an [`ItemPart`] beside the English
//! name, so the client words it too. A custom field's name is the user's own text: the part
//! carries it as written and the client quotes it.

use chaveiro_prompt_proto::ItemPart;
use serde::{Deserialize, Serialize};

/// One setting of the policy of an SSH key, as the configuration writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalPolicySetting {
    /// The setting: `gate`, `retain`, `origins` and so on.
    pub setting: String,
    /// Its value.
    pub value: String,
    /// The value asks for less or answers more places than the default does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub caution: bool,
}

/// Something of an item that a move to another vault leaves with the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TerminalNotMoved {
    /// Earlier versions of the item.
    History {
        /// How many.
        count: u32,
        /// The original goes to the trash, so they stay with it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        kept: bool,
    },
    /// Tags of the item.
    Tags {
        /// How many.
        count: u32,
        /// The original goes to the trash, so they stay with it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        kept: bool,
    },
    /// The folder of an SSH key item.
    Folder {
        /// The folder.
        folder: String,
    },
    /// The passphrase of an SSH key entry.
    Passphrase,
    /// The date an entry expires on.
    Expiry,
    /// The auto-type settings of an entry.
    AutoType,
    /// Autofill on page load of a login.
    AutofillOnPageLoad,
    /// When the password of a login last changed.
    PasswordDate,
    /// The icon of an entry.
    Icon,
    /// Entries that refer to this one.
    References {
        /// How many.
        count: u32,
    },
    /// The colours of an entry.
    Colours,
    /// The data plugins keep on an entry.
    PluginData,
    /// The password quality check of an entry, turned off.
    QualityCheckOff,
    /// The protected flag of a standard string of an entry.
    Protection {
        /// The string: `Title`, `UserName`, `URL` or `Notes`.
        string: String,
    },
    /// A value a merge leaves out because the user kept the one already there.
    LeftOut {
        /// What it is, by name, in English.
        what: String,
        /// The same as a value the client words in its language. Absent from a daemon older
        /// than the field, and for a part it has no value for: `what` is then shown.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
    /// A secret of the item a merge goes into that the user's pick overwrites, in a vault
    /// that keeps no earlier version of it. Worded `Replaced: ...`, not `Not moved`.
    Replaced {
        /// What it is, by name, in English.
        what: String,
        /// The same as for [`TerminalNotMoved::LeftOut::part`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
    /// A part from a newer daemon.
    #[serde(other)]
    Other,
}

/// One line of the details of a [`TerminalAsk`](crate::TerminalAsk), as a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "detail", rename_all = "kebab-case")]
pub enum TerminalDetail {
    /// The policy a new SSH key is served with.
    Policy {
        /// Each setting, in the order the configuration writes them.
        settings: Vec<TerminalPolicySetting>,
    },
    /// The folder a new SSH key goes in.
    Folder {
        /// The folder.
        folder: String,
    },
    /// The key a restored SSH key item holds.
    Key {
        /// The algorithm in words.
        algorithm: String,
        /// The `SHA256:...` fingerprint.
        fingerprint: String,
    },
    /// The key file a database needs.
    KeyFile {
        /// Where it is.
        path: String,
        /// The agent makes it now.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        made_now: bool,
    },
    /// The key derivation of a new database.
    KeyDerivation {
        /// In words.
        key_derivation: String,
    },
    /// A change of the master key keeps the master password.
    MasterPasswordStays,
    /// A change of the master key drops the key file.
    NoKeyFileNeeded,
    /// What approving vault sources does.
    ApprovalTrusts,
    /// A vault and the source it would read.
    VaultWouldRead {
        /// The name the configuration gives the vault.
        vault: String,
        /// What it reads.
        identity: String,
    },
    /// What the approved baseline names for the vault above.
    BaselineNames {
        /// What it names.
        approved: String,
    },
    /// The approved baseline does not name the vault above.
    BaselineLacksVault,
    /// Which master password approves, and when to type it.
    ApprovalPassword,
    /// The two vaults of a move.
    MoveBetween {
        /// The vault the item leaves.
        from: String,
        /// The vault it goes to.
        to: String,
    },
    /// A move that merges into an item already there.
    MergedInto {
        /// The item.
        item: String,
    },
    /// What a merge changes in that item, by name.
    MergeChanges {
        /// The names, in English.
        changes: Vec<String>,
        /// The same as values the client words in its language, one for each of `changes`
        /// and in the same order. Empty from a daemon older than the field. A part that
        /// the client does not know reads as [`ItemPart::Other`], and its English name in
        /// `changes` is shown in its place; a name the daemon has no part for is `None`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        parts: Vec<Option<ItemPart>>,
    },
    /// The vault whose master password approves a move.
    MasterPasswordOf {
        /// The vault.
        vault: String,
    },
    /// The vault an item goes to asks less than the one it leaves.
    LooserVault {
        /// The vault the item leaves.
        from: String,
        /// The vault it goes to.
        to: String,
    },
    /// Something a move leaves behind.
    NotMoved {
        /// What.
        part: TerminalNotMoved,
    },
    /// The vault an item leaves has no trash: the original is deleted.
    NoTrash {
        /// The vault.
        vault: String,
    },
    /// The new name of a folder.
    NewName {
        /// The name.
        name: String,
    },
    /// The folder a folder moves into.
    IntoFolder {
        /// The folder.
        folder: String,
    },
    /// A folder moves to the top level.
    ToTopLevel,
    /// How many items a folder holds.
    FolderHolds {
        /// How many.
        items: u32,
    },
    /// A folder and what is in it are deleted for good.
    FolderDeletedForGood,
    /// The folder alone is deleted: its items stay, in no folder.
    FolderItemsStay,
    /// What the recycle bin holds.
    RecycleBinHolds {
        /// Items.
        items: u32,
        /// Folders.
        folders: u32,
    },
    /// Emptying the recycle bin deletes for good.
    RecycleBinDeletedForGood,
    /// The version of an item that comes back.
    VersionRestored {
        /// Its number.
        number: u32,
        /// When it was saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved: Option<String>,
        /// What changes, by name.
        fields: Vec<String>,
    },
    /// A restored version leaves the current item in its history.
    CurrentGoesToHistory,
    /// One setting of a database that changes.
    SettingChanged {
        /// The setting.
        setting: String,
        /// Its value before.
        from: String,
        /// Its value after.
        to: String,
        /// The change makes the master password cheaper to guess.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        loosens: bool,
    },
    /// The one earlier version that goes.
    VersionRemoved {
        /// Its number.
        number: u32,
        /// When it was saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved: Option<String>,
    },
    /// Every earlier version goes.
    VersionsRemoved {
        /// How many.
        versions: u32,
    },
    /// Removed versions cannot come back.
    VersionsDeletedForGood,
    /// The vault reads another source than the one last approved.
    SourceChanged {
        /// What it reads now.
        source: String,
        /// What it read.
        approved: String,
    },
    /// The configuration names the vault, and the agent has not checked it.
    SourceUnverified {
        /// What it reads.
        source: String,
    },
    /// No approved configuration names the vault.
    SourceUnapproved {
        /// What it reads.
        source: String,
    },
    /// Advice after a [`TerminalDetail::SourceChanged`].
    TypeIfYouChangedIt,
    /// Advice after a [`TerminalDetail::SourceUnverified`].
    TypeIfExpected,
    /// Advice after a [`TerminalDetail::SourceUnapproved`].
    TypeIfYouAddedIt,
    /// The file an import reads.
    ImportFile {
        /// Its path.
        file: String,
    },
    /// What an import creates.
    ImportCreates {
        /// The counts.
        counts: chaveiro_prompt_proto::TransferCounts,
    },
    /// The file an export writes.
    ExportFile {
        /// The file.
        file: String,
        /// Whether it is not encrypted.
        #[serde(default)]
        unencrypted: bool,
    },
    /// What an export writes.
    ExportHolds {
        /// The counts.
        counts: chaveiro_prompt_proto::TransferCounts,
    },
    /// The words a search of notes and text fields looks for.
    SearchWords {
        /// The words, separated by spaces.
        words: String,
    },
    /// Something an import or an export does not carry.
    TransferLeftOut {
        /// What, and how much of it.
        left: chaveiro_prompt_proto::TransferLeft,
    },
    /// A line from a newer daemon; its text is in the same place of
    /// [`TerminalAsk::details`](crate::TerminalAsk::details).
    #[serde(other)]
    Other,
}

/// `text` as a quoted literal, escaping what a terminal would act on.
fn quoted(text: &str) -> String {
    format!("{text:?}")
}

/// What `counts` holds, by kind, in English; `folders` names what `new_folders` counts.
fn counted(counts: &chaveiro_prompt_proto::TransferCounts, folders: &str) -> String {
    [
        ("logins", counts.logins),
        ("secure notes", counts.notes),
        ("cards", counts.cards),
        ("identities", counts.identities),
        ("SSH keys", counts.ssh_keys),
        (folders, counts.new_folders),
        ("left out as already there", counts.duplicates),
    ]
    .into_iter()
    .filter(|(_, count)| *count > 0)
    .map(|(what, count)| format!("{what}: {count}"))
    .collect::<Vec<_>>()
    .join(", ")
}

/// What an import or an export does not carry, in English.
#[must_use]
pub(crate) const fn loss_english(what: chaveiro_prompt_proto::TransferLoss) -> &'static str {
    use chaveiro_prompt_proto::TransferLoss as Loss;
    match what {
        Loss::Attachments => "attachments",
        Loss::Passkeys => "passkeys",
        Loss::PasswordHistory => "password history",
        Loss::Reprompt => "the master password re-prompt",
        Loss::LinkedField => "linked custom fields",
        Loss::CheckboxAsText => "checkbox fields, kept as text",
        Loss::Favorite => "the favorite mark",
        Loss::UriMatch => "URI match types",
        Loss::Organization => "organization ownership",
        Loss::Trashed => "items in the trash",
        Loss::UnsupportedType => "items of an unsupported type",
        Loss::Column => "CSV columns",
        Loss::FieldReference => "items holding a field reference",
        Loss::Refused => "items the vault does not take",
        Loss::LooserPolicy => "SSH key settings looser than the default",
        Loss::OrganizationItem => "items of an organization",
        Loss::SharedId => "items with the id of another item",
        Loss::Other => "something a newer agent names",
    }
}

impl TerminalNotMoved {
    /// The line in English: `Not moved: ...`.
    #[must_use]
    pub fn english(&self) -> String {
        let kept = |kept: &bool| if *kept { ", kept with the original" } else { "" };
        match self {
            Self::History { count, kept: kept_with_original } => {
                format!("Not moved: {count} earlier version(s){}.", kept(kept_with_original))
            }
            Self::Tags { count, kept: kept_with_original } => {
                format!("Not moved: {count} tag(s){}.", kept(kept_with_original))
            }
            Self::Folder { folder } => {
                format!("Not moved: the folder {}; the new item is in none.", quoted(folder))
            }
            Self::Passphrase => {
                "Not moved: the key's passphrase; the key arrives without one.".to_owned()
            }
            Self::Expiry => "Not moved: the expiry date.".to_owned(),
            Self::AutoType => "Not moved: the auto-type settings.".to_owned(),
            Self::AutofillOnPageLoad => "Not moved: autofill on page load.".to_owned(),
            Self::PasswordDate => {
                "Not moved: when the password last changed; the new item dates none.".to_owned()
            }
            Self::Icon => "Not moved: the icon.".to_owned(),
            Self::References { count } => format!(
                "Not moved: {count} entr(ies) that refer to this one, which will point at the \
                 original in the trash."
            ),
            Self::Colours => "Not moved: the colours.".to_owned(),
            Self::PluginData => "Not moved: the data plugins keep on the entry.".to_owned(),
            Self::QualityCheckOff => {
                "Not moved: the password quality check, turned off; the new entry has it on."
                    .to_owned()
            }
            Self::Protection { string } => {
                format!(
                    "Not moved: the protection of {string}; the new entry keeps it unprotected."
                )
            }
            Self::LeftOut { what, .. } => {
                format!("Not moved: the {what}; the item it merges into keeps its own.")
            }
            Self::Replaced { what, .. } => {
                format!(
                    "Replaced in the item it merges into: {what}; the old value is not kept anywhere."
                )
            }
            Self::Other => String::new(),
        }
    }
}

impl TerminalDetail {
    /// The line in English, as a client that reads no messages shows it. Empty for
    /// [`TerminalDetail::Other`], which the daemon never sends: it stands for a kind this
    /// crate does not know.
    #[must_use]
    pub fn english(&self) -> String {
        match self {
            Self::Policy { settings } => {
                let settings: Vec<String> = settings
                    .iter()
                    .map(|setting| {
                        let mark = if setting.caution { " (looser than the default)" } else { "" };
                        format!("{} {}{mark}", setting.setting, setting.value)
                    })
                    .collect();
                format!("Policy: {}", settings.join("; "))
            }
            Self::Folder { folder } => format!("Folder: {}.", quoted(folder)),
            Self::Key { algorithm, fingerprint } => format!("Key: {algorithm} {fingerprint}"),
            Self::KeyFile { path, made_now: true } => {
                format!("Key file: {path} (made now: keep a copy, the database opens only with it)")
            }
            Self::KeyFile { path, made_now: false } => format!("Key file: {path}"),
            Self::KeyDerivation { key_derivation } => format!("Key derivation: {key_derivation}"),
            Self::MasterPasswordStays => "The master password stays.".to_owned(),
            Self::NoKeyFileNeeded => "The database will need no key file.".to_owned(),
            Self::ApprovalTrusts => "Approving these makes the agent trust them, and send them \
                 the secrets of the vault that reads them."
                .to_owned(),
            Self::VaultWouldRead { vault, identity } => {
                format!("Vault {vault} would read {identity}")
            }
            Self::BaselineNames { approved } => {
                format!("  the baseline you approved names {approved}")
            }
            Self::BaselineLacksVault => {
                "  the baseline you approved does not name this vault".to_owned()
            }
            Self::ApprovalPassword => "Type the master password of the vault that checks the \
                 baseline, only if you made this change yourself."
                .to_owned(),
            Self::MoveBetween { from, to } => {
                format!("From vault {} to vault {}.", quoted(from), quoted(to))
            }
            Self::ImportFile { file } => format!("File: {file}"),
            Self::ImportCreates { counts } => {
                format!("Creates: {}.", counted(counts, "new folders"))
            }
            Self::ExportFile { file, unencrypted: false } => format!("File: {file} (encrypted)"),
            Self::ExportFile { file, unencrypted: true } => format!(
                "File: {file} (NOT ENCRYPTED: anyone who reads it reads every secret in it)"
            ),
            Self::ExportHolds { counts } => format!("Writes: {}.", counted(counts, "folders")),
            Self::SearchWords { words } => format!("Searching for: {words}"),
            Self::TransferLeftOut { left } => {
                format!("Not carried: {} ({}).", loss_english(left.what), left.count)
            }
            Self::MergedInto { item } => format!("Merged into the item {}.", quoted(item)),
            Self::MergeChanges { changes, .. } => {
                format!("Changes in it: {}.", changes.join(", "))
            }
            Self::MasterPasswordOf { vault } => {
                format!("The master password of vault {} approves it.", quoted(vault))
            }
            Self::LooserVault { from, to } => format!(
                "Vault {} asks less before it releases a secret than {}.",
                quoted(to),
                quoted(from)
            ),
            Self::NotMoved { part } => part.english(),
            Self::NoTrash { vault } => format!(
                "Vault {} has no trash: the original is deleted for good once the copy reads \
                 back.",
                quoted(vault)
            ),
            Self::NewName { name } => format!("New name: {}.", quoted(name)),
            Self::IntoFolder { folder } => format!("Into the folder {}.", quoted(folder)),
            Self::ToTopLevel => "To the top level.".to_owned(),
            Self::FolderHolds { items } => format!("The folder holds {items} item(s)."),
            Self::FolderItemsStay => {
                "The folder cannot be brought back. Its items stay, in no folder.".to_owned()
            }
            Self::FolderDeletedForGood => "The database has no recycle bin turned on: the folder \
                 and everything in it are deleted for good."
                .to_owned(),
            Self::RecycleBinHolds { items, folders } => {
                format!("The recycle bin holds {items} item(s) and {folders} folder(s).")
            }
            Self::RecycleBinDeletedForGood => {
                "All of it is deleted for good: nothing can restore it afterwards.".to_owned()
            }
            Self::VersionRestored { number, saved, fields } => {
                let saved = saved.as_ref().map(|saved| format!(", saved {saved}"));
                format!(
                    "Version {number}{}, changes: {}.",
                    saved.as_deref().unwrap_or_default(),
                    fields.join(", ")
                )
            }
            Self::CurrentGoesToHistory => "The item as it is now goes into its history.".to_owned(),
            Self::SettingChanged { setting, from, to, loosens } => {
                let marker = if *loosens { " (loosens)" } else { "" };
                format!("{setting}: {from} -> {to}{marker}")
            }
            Self::VersionRemoved { number, saved: Some(saved) } => {
                format!("Version {number}, saved {saved}.")
            }
            Self::VersionRemoved { number, saved: None } => format!("Version {number}."),
            Self::VersionsRemoved { versions } => format!("All {versions} earlier version(s)."),
            Self::VersionsDeletedForGood => {
                "Deleted for good, with the passwords in them: nothing can restore them.".to_owned()
            }
            Self::SourceChanged { source, approved } => format!(
                "Warning: this vault now reads {source}. The configuration you last approved had \
                 it read {approved}."
            ),
            Self::SourceUnverified { source } => format!(
                "Warning: the configuration file names this vault, which reads {source}, but the \
                 agent has not yet checked that you approved it, and a program could have \
                 written it."
            ),
            Self::SourceUnapproved { source } => format!(
                "Warning: no configuration you approved names this vault, which reads {source}."
            ),
            Self::TypeIfYouChangedIt => {
                "Type the secret only if you made this change yourself.".to_owned()
            }
            Self::TypeIfExpected => {
                "Type the secret only if you expected to type it here.".to_owned()
            }
            Self::TypeIfYouAddedIt => {
                "Type the secret only if you added this vault yourself.".to_owned()
            }
            Self::Other => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(setting: &str, value: &str, caution: bool) -> TerminalPolicySetting {
        TerminalPolicySetting { setting: setting.into(), value: value.into(), caution }
    }

    /// One of every kind with the English line it has always had on the wire.
    fn every_kind() -> Vec<(TerminalDetail, &'static str)> {
        let own = |text: &str| text.to_owned();
        let not_moved = |part| TerminalDetail::NotMoved { part };
        vec![
            (
                TerminalDetail::Policy {
                    settings: vec![
                        setting("gate", "none", true),
                        setting("retain", "never", false),
                    ],
                },
                "Policy: gate none (looser than the default); retain never",
            ),
            (TerminalDetail::Folder { folder: own("Work/Servers") }, "Folder: \"Work/Servers\"."),
            (
                TerminalDetail::Key { algorithm: own("ED25519"), fingerprint: own("SHA256:abc") },
                "Key: ED25519 SHA256:abc",
            ),
            (
                TerminalDetail::KeyFile { path: own("/k.keyx"), made_now: true },
                "Key file: /k.keyx (made now: keep a copy, the database opens only with it)",
            ),
            (
                TerminalDetail::KeyFile { path: own("/k.keyx"), made_now: false },
                "Key file: /k.keyx",
            ),
            (
                TerminalDetail::KeyDerivation { key_derivation: own("Argon2id") },
                "Key derivation: Argon2id",
            ),
            (TerminalDetail::SearchWords { words: "pin 90".to_owned() }, "Searching for: pin 90"),
            (TerminalDetail::ImportFile { file: "/e.json".to_owned() }, "File: /e.json"),
            (
                TerminalDetail::ExportFile { file: "/o.json".to_owned(), unencrypted: false },
                "File: /o.json (encrypted)",
            ),
            (
                TerminalDetail::ExportFile { file: "/o.json".to_owned(), unencrypted: true },
                "File: /o.json (NOT ENCRYPTED: anyone who reads it reads every secret in it)",
            ),
            (
                TerminalDetail::ExportHolds {
                    counts: chaveiro_prompt_proto::TransferCounts {
                        notes: 1,
                        new_folders: 2,
                        ..chaveiro_prompt_proto::TransferCounts::default()
                    },
                },
                "Writes: secure notes: 1, folders: 2.",
            ),
            (
                TerminalDetail::ImportCreates {
                    counts: chaveiro_prompt_proto::TransferCounts {
                        logins: 2,
                        duplicates: 1,
                        ..chaveiro_prompt_proto::TransferCounts::default()
                    },
                },
                "Creates: logins: 2, left out as already there: 1.",
            ),
            (
                TerminalDetail::TransferLeftOut {
                    left: chaveiro_prompt_proto::TransferLeft {
                        what: chaveiro_prompt_proto::TransferLoss::Passkeys,
                        count: 3,
                    },
                },
                "Not carried: passkeys (3).",
            ),
            (TerminalDetail::MasterPasswordStays, "The master password stays."),
            (TerminalDetail::NoKeyFileNeeded, "The database will need no key file."),
            (
                TerminalDetail::ApprovalTrusts,
                "Approving these makes the agent trust them, and send them the secrets of the \
                 vault that reads them.",
            ),
            (
                TerminalDetail::VaultWouldRead { vault: own("work"), identity: own("~/w.kdbx") },
                "Vault work would read ~/w.kdbx",
            ),
            (
                TerminalDetail::BaselineNames { approved: own("~/old.kdbx") },
                "  the baseline you approved names ~/old.kdbx",
            ),
            (
                TerminalDetail::BaselineLacksVault,
                "  the baseline you approved does not name this vault",
            ),
            (
                TerminalDetail::ApprovalPassword,
                "Type the master password of the vault that checks the baseline, only if you \
                 made this change yourself.",
            ),
            (
                TerminalDetail::MoveBetween { from: own("home"), to: own("work") },
                "From vault \"home\" to vault \"work\".",
            ),
            (
                TerminalDetail::MergedInto { item: own("GitHub (work)") },
                "Merged into the item \"GitHub (work)\".",
            ),
            (
                TerminalDetail::MergeChanges {
                    changes: vec![own("password"), own("notes")],
                    parts: Vec::new(),
                },
                "Changes in it: password, notes.",
            ),
            (
                TerminalDetail::MasterPasswordOf { vault: own("home") },
                "The master password of vault \"home\" approves it.",
            ),
            (
                TerminalDetail::LooserVault { from: own("home"), to: own("work") },
                "Vault \"work\" asks less before it releases a secret than \"home\".",
            ),
            (
                not_moved(TerminalNotMoved::History { count: 2, kept: true }),
                "Not moved: 2 earlier version(s), kept with the original.",
            ),
            (
                not_moved(TerminalNotMoved::History { count: 2, kept: false }),
                "Not moved: 2 earlier version(s).",
            ),
            (
                not_moved(TerminalNotMoved::Tags { count: 1, kept: true }),
                "Not moved: 1 tag(s), kept with the original.",
            ),
            (not_moved(TerminalNotMoved::Tags { count: 1, kept: false }), "Not moved: 1 tag(s)."),
            (
                not_moved(TerminalNotMoved::Folder { folder: own("Servers") }),
                "Not moved: the folder \"Servers\"; the new item is in none.",
            ),
            (
                not_moved(TerminalNotMoved::Passphrase),
                "Not moved: the key's passphrase; the key arrives without one.",
            ),
            (not_moved(TerminalNotMoved::Expiry), "Not moved: the expiry date."),
            (not_moved(TerminalNotMoved::AutoType), "Not moved: the auto-type settings."),
            (not_moved(TerminalNotMoved::AutofillOnPageLoad), "Not moved: autofill on page load."),
            (
                not_moved(TerminalNotMoved::PasswordDate),
                "Not moved: when the password last changed; the new item dates none.",
            ),
            (not_moved(TerminalNotMoved::Icon), "Not moved: the icon."),
            (
                not_moved(TerminalNotMoved::References { count: 3 }),
                "Not moved: 3 entr(ies) that refer to this one, which will point at the original \
                 in the trash.",
            ),
            (not_moved(TerminalNotMoved::Colours), "Not moved: the colours."),
            (
                not_moved(TerminalNotMoved::PluginData),
                "Not moved: the data plugins keep on the entry.",
            ),
            (
                not_moved(TerminalNotMoved::QualityCheckOff),
                "Not moved: the password quality check, turned off; the new entry has it on.",
            ),
            (
                not_moved(TerminalNotMoved::Protection { string: own("Notes") }),
                "Not moved: the protection of Notes; the new entry keeps it unprotected.",
            ),
            (
                not_moved(TerminalNotMoved::LeftOut { what: own("notes"), part: None }),
                "Not moved: the notes; the item it merges into keeps its own.",
            ),
            (
                not_moved(TerminalNotMoved::Replaced { what: own("card number"), part: None }),
                "Replaced in the item it merges into: card number; the old value is not kept \
                 anywhere.",
            ),
            (
                TerminalDetail::NoTrash { vault: own("home") },
                "Vault \"home\" has no trash: the original is deleted for good once the copy \
                 reads back.",
            ),
            (TerminalDetail::NewName { name: own("Money") }, "New name: \"Money\"."),
            (TerminalDetail::IntoFolder { folder: own("Home") }, "Into the folder \"Home\"."),
            (TerminalDetail::ToTopLevel, "To the top level."),
            (TerminalDetail::FolderHolds { items: 3 }, "The folder holds 3 item(s)."),
            (
                TerminalDetail::FolderItemsStay,
                "The folder cannot be brought back. Its items stay, in no folder.",
            ),
            (
                TerminalDetail::FolderDeletedForGood,
                "The database has no recycle bin turned on: the folder and everything in it are \
                 deleted for good.",
            ),
            (
                TerminalDetail::RecycleBinHolds { items: 4, folders: 1 },
                "The recycle bin holds 4 item(s) and 1 folder(s).",
            ),
            (
                TerminalDetail::RecycleBinDeletedForGood,
                "All of it is deleted for good: nothing can restore it afterwards.",
            ),
            (
                TerminalDetail::VersionRestored {
                    number: 2,
                    saved: Some(own("2026-12-01 10:00:00 UTC")),
                    fields: vec![own("password"), own("notes")],
                },
                "Version 2, saved 2026-12-01 10:00:00 UTC, changes: password, notes.",
            ),
            (
                TerminalDetail::VersionRestored {
                    number: 2,
                    saved: None,
                    fields: vec![own("password")],
                },
                "Version 2, changes: password.",
            ),
            (TerminalDetail::CurrentGoesToHistory, "The item as it is now goes into its history."),
            (
                TerminalDetail::SettingChanged {
                    setting: own("key-derivation"),
                    from: own("Argon2id, 64 MiB"),
                    to: own("Argon2id, 16 MiB"),
                    loosens: true,
                },
                "key-derivation: Argon2id, 64 MiB -> Argon2id, 16 MiB (loosens)",
            ),
            (
                TerminalDetail::SettingChanged {
                    setting: own("name"),
                    from: own("Home"),
                    to: own("Work"),
                    loosens: false,
                },
                "name: Home -> Work",
            ),
            (
                TerminalDetail::VersionRemoved {
                    number: 2,
                    saved: Some(own("2026-12-01 10:00:00 UTC")),
                },
                "Version 2, saved 2026-12-01 10:00:00 UTC.",
            ),
            (TerminalDetail::VersionRemoved { number: 2, saved: None }, "Version 2."),
            (TerminalDetail::VersionsRemoved { versions: 5 }, "All 5 earlier version(s)."),
            (
                TerminalDetail::VersionsDeletedForGood,
                "Deleted for good, with the passwords in them: nothing can restore them.",
            ),
            (
                TerminalDetail::SourceChanged { source: own("/b.kdbx"), approved: own("/a.kdbx") },
                "Warning: this vault now reads /b.kdbx. The configuration you last approved had \
                 it read /a.kdbx.",
            ),
            (
                TerminalDetail::SourceUnverified { source: own("https://v") },
                "Warning: the configuration file names this vault, which reads https://v, but \
                 the agent has not yet checked that you approved it, and a program could have \
                 written it.",
            ),
            (
                TerminalDetail::SourceUnapproved { source: own("https://v") },
                "Warning: no configuration you approved names this vault, which reads \
                 https://v.",
            ),
            (
                TerminalDetail::TypeIfYouChangedIt,
                "Type the secret only if you made this change yourself.",
            ),
            (
                TerminalDetail::TypeIfExpected,
                "Type the secret only if you expected to type it here.",
            ),
            (
                TerminalDetail::TypeIfYouAddedIt,
                "Type the secret only if you added this vault yourself.",
            ),
        ]
    }

    #[test]
    fn every_kind_has_the_english_line_it_has_always_had() {
        for (detail, line) in every_kind() {
            assert_eq!(detail.english(), line, "(english of {detail:?})");
        }
    }

    #[test]
    fn every_kind_survives_the_wire() {
        for (detail, _) in every_kind() {
            let json = serde_json::to_string(&detail).unwrap();
            assert_eq!(
                serde_json::from_str::<TerminalDetail>(&json).unwrap(),
                detail,
                "(round trip of {json})"
            );
        }
    }

    #[test]
    fn a_kind_has_a_stable_wire_form_and_leaves_out_what_is_false() {
        let json = |detail: &TerminalDetail| serde_json::to_string(detail).unwrap();
        assert_eq!(
            json(&TerminalDetail::KeyFile { path: "/k".into(), made_now: false }),
            r#"{"detail":"key-file","path":"/k"}"#
        );
        assert_eq!(
            json(&TerminalDetail::NotMoved {
                part: TerminalNotMoved::History { count: 2, kept: true }
            }),
            r#"{"detail":"not-moved","part":{"kind":"history","count":2,"kept":true}}"#
        );
        assert_eq!(json(&TerminalDetail::ToTopLevel), r#"{"detail":"to-top-level"}"#);
    }

    #[test]
    fn a_kind_or_part_from_a_newer_daemon_reads_as_other() {
        let newer = r#"{"detail":"folder-shared-with","folder":"x"}"#;
        assert_eq!(serde_json::from_str::<TerminalDetail>(newer).unwrap(), TerminalDetail::Other);
        let newer_part = r#"{"detail":"not-moved","part":{"kind":"attachments","count":1}}"#;
        assert_eq!(
            serde_json::from_str::<TerminalDetail>(newer_part).unwrap(),
            TerminalDetail::NotMoved { part: TerminalNotMoved::Other }
        );
        assert_eq!(TerminalDetail::Other.english(), "");
    }

    /// #397: the parts of a merge travel beside the English names, and only when there are
    /// any; a name without a part (a save of an edit) leaves them out of the wire.
    #[test]
    fn the_parts_of_a_merge_travel_beside_the_english_names_and_only_when_there_are_any() {
        let json = |detail: &TerminalDetail| serde_json::to_string(detail).unwrap();
        let plain =
            TerminalDetail::MergeChanges { changes: vec!["notes".into()], parts: Vec::new() };
        assert_eq!(json(&plain), r#"{"detail":"merge-changes","changes":["notes"]}"#);

        let with_parts = TerminalDetail::MergeChanges {
            changes: vec!["notes".into(), "field x".into(), "other".into()],
            parts: vec![Some(ItemPart::Notes), Some(ItemPart::Field { name: "x".into() }), None],
        };
        let line = json(&with_parts);
        assert_eq!(
            line,
            r#"{"detail":"merge-changes","changes":["notes","field x","other"],"parts":[{"part":"notes"},{"part":"field","name":"x"},null]}"#
        );
        assert_eq!(serde_json::from_str::<TerminalDetail>(&line).unwrap(), with_parts);
        let TerminalDetail::MergeChanges { changes, .. } = &with_parts else { unreachable!() };
        assert_eq!(
            with_parts.english(),
            TerminalDetail::MergeChanges { changes: changes.clone(), parts: Vec::new() }.english(),
            "(english): expected the parts to change nothing of the sentence"
        );
    }

    /// #397: what a merge leaves out or replaces carries its part, and a daemon older than
    /// the parts sends none.
    #[test]
    fn what_a_merge_leaves_out_or_replaces_has_a_part_on_the_wire_when_it_has_one() {
        let json = |part: &TerminalNotMoved| serde_json::to_string(part).unwrap();
        let left_out =
            TerminalNotMoved::LeftOut { what: "notes".into(), part: Some(ItemPart::Notes) };
        let replaced =
            TerminalNotMoved::Replaced { what: "TOTP code".into(), part: Some(ItemPart::Totp) };
        for (kind, not_moved) in [("left-out", &left_out), ("replaced", &replaced)] {
            let line = json(not_moved);
            assert!(
                line.contains(&format!(r#""kind":"{kind}""#))
                    && line.contains(r#""part":{"part":"#),
                "(wire form of {kind}): expected the part beside the name | received: {line}"
            );
            assert_eq!(&serde_json::from_str::<TerminalNotMoved>(&line).unwrap(), not_moved);
        }
        let older = r#"{"kind":"left-out","what":"notes"}"#;
        assert_eq!(
            serde_json::from_str::<TerminalNotMoved>(older).unwrap(),
            TerminalNotMoved::LeftOut { what: "notes".into(), part: None },
            "(left out by an older daemon): expected no part"
        );
        assert_eq!(
            json(&TerminalNotMoved::LeftOut { what: "notes".into(), part: None }),
            older,
            "(left out without a part): expected the form older clients read"
        );
    }

    /// #397: a part this client lacks reads as `Other` and a merge keeps its English name.
    #[test]
    fn a_part_from_a_newer_daemon_reads_as_other_in_a_merge() {
        let newer =
            r#"{"detail":"merge-changes","changes":["x"],"parts":[{"part":"passkey","rp":"a"}]}"#;
        assert_eq!(
            serde_json::from_str::<TerminalDetail>(newer).unwrap(),
            TerminalDetail::MergeChanges {
                changes: vec!["x".into()],
                parts: vec![Some(ItemPart::Other)]
            }
        );
    }
}
