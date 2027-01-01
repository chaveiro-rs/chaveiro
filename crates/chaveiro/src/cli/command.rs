// SPDX-License-Identifier: GPL-3.0-or-later

//! The commands and what each one carries, as the parser hands them on.

use std::ffi::OsString;

use chaveiro_core::config::UpdateChannel;
use chaveiro_i18n::tr;
use chaveiro_proto::{
    KeepassSettingsChanges, PasswordRules, SecretText, SshEnclaveAccess, VaultCard,
    VaultCardChanges, VaultExportFormat, VaultIdentity, VaultIdentityChanges, VaultIdentityFields,
    VaultImportColumn, VaultImportFormat, VaultLogin, VaultLoginChanges, VaultMergePick,
    VaultNewSshKey, VaultNote, VaultNoteChanges, VaultSshKeyChanges, VaultSshKeyPolicy,
};

/// How many log entries `chaveiro log` shows unless told otherwise.
pub const DEFAULT_LOG_LINES: u32 = 20;

/// The field `chaveiro vault get` prints unless told otherwise.
pub const DEFAULT_VAULT_FIELD: &str = "password";

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print the usage text.
    Help,
    /// Print the version.
    Version,
    /// `chaveiro status`.
    Status,
    /// `chaveiro ssh keys`.
    SshKeys {
        /// How to print the keys.
        format: KeysFormat,
    },
    /// `chaveiro ssh lock [<key>]`.
    SshLock {
        /// The key to lock. `None` locks all.
        key: Option<String>,
    },
    /// `chaveiro ssh unlock <key> [--for <time>]`.
    SshUnlock {
        /// The key to unlock.
        key: String,
        /// How long to keep it at most, as the configuration writes it. `None` keeps it
        /// as its policy says.
        keep_for: Option<String>,
    },
    /// `chaveiro ssh new <name> [--folder <path>]`.
    SshNew {
        /// The key to make, with its name and policy.
        key: VaultNewSshKey,
    },
    /// `chaveiro ssh import <file>`. The file is read when the command runs.
    SshImport {
        /// The private key file, as given.
        file: String,
        /// The item's name. `None` takes the key's comment, else the file's name.
        name: Option<String>,
        /// The item's notes.
        notes: Option<SecretText>,
        /// Mark the item as a favorite.
        favorite: bool,
        /// The key's policy.
        policy: VaultSshKeyPolicy,
        /// The folder the item goes in; `None` for no folder.
        folder: Option<String>,
    },
    /// `chaveiro ssh new <name> --source tpm [--pin]`: an ECDSA P-256 key made in the TPM.
    SshTpmNew {
        /// The configuration name of the key.
        name: String,
        /// Protect the key with a PIN, typed in the agent's dialog.
        pin: bool,
    },
    /// `chaveiro ssh new <name> --source secure-enclave [--access <access>]`: an ECDSA P-256
    /// key made in this Mac's Secure Enclave.
    SshEnclaveNew {
        /// The configuration name of the key.
        name: String,
        /// What each signature asks of the person.
        access: SshEnclaveAccess,
    },
    /// `chaveiro ssh add <file>`: serves a key file by writing its entry into the
    /// configuration.
    SshAdd(KeyFileToAdd),
    /// `chaveiro ssh rm <name>`: deletes a TPM key from the TPM, or removes a Secure Enclave
    /// key's or a key file's entry, and the configuration's entry.
    SshTpmRemove {
        /// The configuration name of the key.
        name: String,
    },
    /// `chaveiro browser list`: the browser profiles paired with the vault.
    BrowserList,
    /// `chaveiro browser revoke <name>`: ends the pairing of a browser profile.
    BrowserRevoke {
        /// What the user calls the profile.
        profile: String,
    },
    /// `chaveiro browser setup`.
    BrowserSetup,
    /// `chaveiro browser setup --apply`.
    BrowserSetupApply {
        /// Change the settings without asking here.
        yes: bool,
    },
    /// `chaveiro browser setup --undo`.
    BrowserSetupUndo {
        /// Change the settings without asking here.
        yes: bool,
    },
    /// `chaveiro ssh setup`.
    SshSetup,
    /// `chaveiro ssh setup --apply`.
    SshSetupApply {
        /// Do not ask.
        yes: bool,
        /// `--signing-key`: the served key git signs with.
        signing_key: Option<String>,
    },
    /// `chaveiro ssh setup --undo`.
    SshSetupUndo {
        /// Do not ask.
        yes: bool,
    },
    /// `chaveiro vault`.
    VaultStatus,
    /// `chaveiro vault unlock`.
    VaultUnlock,
    /// `chaveiro vault lock`.
    VaultLock,
    /// `chaveiro vault login [<email>]`.
    VaultLogin {
        /// The account. `None` leaves the choice to the agent.
        email: Option<String>,
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault login --api-key`. The key is read when the command runs, never
    /// from the arguments.
    VaultLoginApiKey {
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault login --sso [<identifier>]`.
    VaultLoginSso {
        /// The organization's SSO identifier.
        organization: Option<String>,
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault logout`.
    VaultLogout,
    /// `chaveiro vault sync`.
    VaultSync,
    /// `chaveiro vault approve [<vault>]`: approve at this terminal the vault sources the
    /// baseline of the configuration does not name, on a device with no dialog. The vault
    /// is the invocation's, as for every command that acts on one.
    VaultApproveSource,
    /// `chaveiro vault quick-unlock [status | enable [--yes] | disable]`.
    VaultQuickUnlock(QuickUnlockAction),
    /// `chaveiro vault list [<search>] [--in-notes] [--trash] [--folder <path> |
    /// --no-folder]`.
    VaultList {
        /// Words the name, the subtitle or the URIs have to hold.
        search: Option<String>,
        /// `--in-notes`: the words may be in the notes and text fields too.
        in_notes: bool,
        /// List the items in the trash instead.
        trash: bool,
        /// The folder whose items to list, its subfolders' included; empty for the items in
        /// no folder.
        folder: Option<String>,
    },
    /// `chaveiro vault get <item> [<field>]`.
    VaultGet {
        /// The item's id or name.
        item: String,
        /// The field to print.
        field: String,
        /// `--copy`: put the value on the clipboard instead of printing it.
        copy: bool,
        /// `--show`: print a secret field although standard output is a terminal.
        show: bool,
        /// `chaveiro vault history show <item> <number>`: the entry of the password
        /// history to release instead of the field.
        previous: Option<u32>,
    },
    /// `chaveiro run --env NAME=<item>/<field> -- <program> [args]`.
    Run {
        /// Each `--env`, as typed; checked already.
        env: Vec<String>,
        /// Each `--env-file`.
        env_files: Vec<String>,
        /// The program to start, then its arguments; never empty.
        program: Vec<OsString>,
    },
    /// `chaveiro git-credential <operation>`, as Git runs a credential helper.
    GitCredential {
        /// `get`, `store`, `erase`, or an operation of a later Git, which does nothing.
        operation: String,
    },
    /// `chaveiro vault attachment get <item> <name> --output <file> [--force]`.
    VaultAttachmentGet {
        /// The item's id or name.
        item: String,
        /// The attachment's name or id.
        attachment: String,
        /// `--output`: the file to write.
        output: String,
        /// `--force`: overwrite a file that is there.
        force: bool,
    },
    /// `chaveiro vault add <name>`.
    VaultAdd {
        /// The new login, without its password.
        login: VaultLogin,
        /// Where the password comes from.
        password: PasswordSource,
        /// The other secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
        /// `--organization` and `--collection`; `None` for the user's own item.
        place: Option<ItemPlace>,
    },
    /// `chaveiro vault edit <item>`.
    VaultEdit {
        /// The item's id or name.
        item: String,
        /// What changes, without the password.
        changes: VaultLoginChanges,
        /// Where a new password comes from; `None` keeps the password.
        password: Option<PasswordSource>,
        /// The other secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
    },
    /// `chaveiro vault add <name> --type note | card | identity`.
    VaultAddItem {
        /// The new item, without the secrets to type.
        item: NewItem,
        /// The secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
        /// `--organization` and `--collection`; `None` for the user's own item.
        place: Option<ItemPlace>,
    },
    /// `chaveiro vault edit <item> --type note | card | identity`.
    VaultEditItem {
        /// The item's id or name.
        item: String,
        /// What changes, without the secrets to type.
        changes: ItemChanges,
        /// The secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
    },
    /// `chaveiro vault rm <item>`.
    VaultRm {
        /// The item's id or name.
        item: String,
    },
    /// `chaveiro vault move <item> --to <vault> [--into <item> [--keep field=source|target|both]...]`:
    /// the item goes to another vault as a new item, or merged into an item there, and the
    /// original to its vault's trash.
    VaultMove {
        /// The item's id or name, in the vault `--vault` names.
        item: String,
        /// The vault it goes to.
        to: String,
        /// `--into`: the item of that vault it merges into; `None` for a new item.
        into: Option<String>,
        /// `--keep`: what to keep of each field the two items hold differently.
        keep: Vec<VaultMergePick>,
    },
    /// `chaveiro vault import <file> [--format bitwarden-json|csv] [--column field=header]...
    /// [--duplicates] [--dry-run]`.
    VaultImport {
        /// The file, as given.
        file: String,
        /// How to read it.
        format: VaultImportFormat,
        /// `--column`: the CSV column each field comes from.
        columns: Vec<VaultImportColumn>,
        /// `--duplicates`: create what the vault has already, too.
        duplicates: bool,
        /// `--dry-run`: report and write nothing.
        dry_run: bool,
    },
    /// `chaveiro vault export <file> [--format bitwarden-json|keepass] [--unencrypted]`.
    VaultExport {
        /// The file, as given.
        file: String,
        /// What to write.
        format: VaultExportFormat,
        /// `--unencrypted`: a Bitwarden JSON export that anyone can read.
        unencrypted: bool,
    },
    /// `chaveiro vault restore <item>`.
    VaultRestore {
        /// The id or name of an item in the trash.
        item: String,
    },
    /// `chaveiro vault folder list [--trash]`.
    VaultFolderList {
        /// `--trash`: the folders in the recycle bin instead of the others.
        trash: bool,
    },
    /// `chaveiro vault folder create <name> [--into <folder>]`.
    VaultFolderCreate {
        /// The new folder's name.
        name: String,
        /// The folder it goes into; `None` for the top level.
        into: Option<String>,
    },
    /// `chaveiro vault folder rename <folder> <name>`.
    VaultFolderRename {
        /// The folder's path or id.
        folder: String,
        /// Its new name, a single path segment.
        name: String,
    },
    /// `chaveiro vault folder move <folder> --into <parent> | --top-level`.
    VaultFolderMove {
        /// The folder's path or id.
        folder: String,
        /// The folder it goes into; `None` for the top level.
        into: Option<String>,
    },
    /// `chaveiro vault folder remove <folder>`.
    VaultFolderRemove {
        /// The folder's path or id.
        folder: String,
    },
    /// `chaveiro vault folder restore <folder>`.
    VaultFolderRestore {
        /// The folder's path below the recycle bin, or its id.
        folder: String,
    },
    /// `chaveiro vault trash empty`.
    VaultTrashEmpty,
    /// `chaveiro vault trash delete <item>`.
    VaultTrashDelete {
        /// The trashed item, named as `vault get` names one.
        item: String,
    },
    /// `chaveiro vault history <item>`.
    VaultHistory {
        /// The id or name of the item.
        item: String,
    },
    /// `chaveiro vault history restore <item> <number>`.
    VaultHistoryRestore {
        /// The id or name of the item.
        item: String,
        /// The version to bring back, 1 for the oldest.
        number: u32,
    },
    /// `chaveiro vault history remove <item> [<number>]`.
    VaultHistoryRemove {
        /// The id or name of the item.
        item: String,
        /// The version to delete, 1 for the oldest; `None` for every version.
        number: Option<u32>,
    },
    /// `chaveiro vault keepass create <file> [--key-file <file>] [--save]`.
    VaultKeepassCreate {
        /// The new database's file, as given.
        path: String,
        /// The key file, as given: used when it exists, made when it does not.
        key_file: Option<String>,
        /// Add the database to a configuration that names no vault: `--save`.
        save: bool,
    },
    /// `chaveiro vault keepass change-key [--key-file <file> | --no-key-file]
    /// [--keep-password]`.
    VaultKeepassChangeKey {
        /// The key file from now on, as given: used when it exists, made when it does not.
        key_file: Option<String>,
        /// Open with the password alone from now on: `--no-key-file`.
        remove_key_file: bool,
        /// Keep the master password: `--keep-password`.
        keep_password: bool,
    },
    /// `chaveiro vault keepass settings`: show the database's settings.
    VaultKeepassSettings,
    /// `chaveiro vault keepass settings <option>...`: change them.
    VaultKeepassSettingsSet {
        /// What to change, as the options gave it.
        changes: KeepassSettingsChanges,
    },
    /// `chaveiro vault generate`.
    VaultGenerate {
        /// What the password is made of.
        rules: PasswordRules,
    },
    /// `chaveiro gui`.
    Gui,
    /// `chaveiro log`.
    Log {
        /// How many entries.
        lines: u32,
    },
    /// `chaveiro reload`.
    Reload,
    /// `chaveiro stop`.
    Stop,
    /// `chaveiro stop --force`.
    ForceStop {
        /// Write the text in the system's ANSI code page instead of UTF-8, for the reader of
        /// a pipe that decodes it so: the MSI's install log (`--ansi-code-page`).
        ansi_code_page: bool,
    },
    /// `chaveiro autostart [enable | disable]`.
    Autostart(AutostartAction),
    /// `chaveiro wsl install | status | uninstall [<distribution>]`.
    Wsl(WslAction),
    /// `chaveiro update check`, `update stage` and `update apply`.
    Update {
        /// What to do.
        action: UpdateAction,
    },
}

/// What `chaveiro update` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateAction {
    /// Look at the feed and say whether a newer release is out.
    Check {
        /// The channel to look at in place of the configuration file's `[update]` table, as
        /// the agent gives the one it has in effect (`--channel`).
        channel: Option<UpdateChannel>,
    },
    /// Check, and download the newer release for this install, checked against the signed
    /// manifest, without installing it.
    Stage,
    /// Install the staged release: checked again, the agent stopped, the programs replaced,
    /// the agent started again. Asks first unless `yes`.
    Apply {
        /// Ask nothing at the terminal first: `--yes`.
        yes: bool,
    },
}

/// What `chaveiro autostart` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartAction {
    /// Say whether the agent starts at login.
    Status,
    /// Start the agent at login, and now.
    Enable,
    /// Stop starting the agent at login.
    Disable,
}

/// What `chaveiro wsl` does, in the distribution named or in the default one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslAction {
    /// Put the listener there and start it.
    Install {
        /// The distribution, as `wsl --list` names it.
        distribution: Option<String>,
    },
    /// Say how it is doing.
    Status {
        /// See [`WslAction::Install`].
        distribution: Option<String>,
    },
    /// Stop and remove it.
    Uninstall {
        /// See [`WslAction::Install`].
        distribution: Option<String>,
    },
}

/// What `chaveiro vault quick-unlock` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickUnlockAction {
    /// Say whether quick unlock is on, and whether it can run here.
    Status,
    /// Turn it on.
    Enable {
        /// Ask nothing at the terminal first: `--yes`.
        yes: bool,
    },
    /// Turn it off.
    Disable,
}

impl Command {
    /// Under `--secrets-stdin`, the name of each line standard input holds: `password` for
    /// a password that would be typed, then each secret asked for, by
    /// [`AskedSecret::stdin_name`]. `None` without `--secrets-stdin`.
    #[must_use]
    pub fn secrets_stdin_names(&self) -> Option<Vec<String>> {
        let (password, asked) = match self {
            Self::VaultAdd { password, asked, secrets_stdin: true, .. } => (Some(*password), asked),
            Self::VaultEdit { password, asked, secrets_stdin: true, .. } => (*password, asked),
            Self::VaultAddItem { asked, secrets_stdin: true, .. }
            | Self::VaultEditItem { asked, secrets_stdin: true, .. } => (None, asked),
            _ => return None,
        };
        let typed_password = (password == Some(PasswordSource::Prompt)).then(|| "password".into());
        Some(typed_password.into_iter().chain(asked.iter().map(AskedSecret::stdin_name)).collect())
    }
}

/// Where `vault add` puts an organization's item, as given: names or ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemPlace {
    /// `--organization`.
    pub organization: String,
    /// Each `--collection`, at least one.
    pub collections: Vec<String>,
}

/// Where the password of a login written to the vault comes from. Never an argument:
/// other users can read those in the process list, and the shell keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSource {
    /// Typed at the terminal without echo.
    Prompt,
    /// The first line of standard input.
    Stdin,
    /// Made here, to these rules.
    Generate(PasswordRules),
}

/// A secret option given without its value, typed without echo when the command runs, so
/// that it stays out of the process list and the shell's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskedSecret {
    /// `--totp`: the TOTP secret.
    Totp,
    /// `--hidden-field <name>`: the value of the custom field at `index` of the fields
    /// the command sets, which waits with an empty value.
    HiddenField {
        /// The field's name.
        name: String,
        /// Its place among the fields.
        index: usize,
    },
    /// `--number`: the card number.
    CardNumber,
    /// `--code`: the card's security code.
    CardCode,
    /// `--identity <field>`, for a field of the identity that is a secret.
    IdentityField(IdentitySecret),
    /// `--notes`: the item's notes, which for a secure note are its secret.
    Notes,
}

impl AskedSecret {
    /// The option that asked for it.
    #[must_use]
    pub const fn option(&self) -> &'static str {
        match self {
            Self::Totp => "--totp",
            Self::HiddenField { .. } => "--hidden-field",
            Self::CardNumber => "--number",
            Self::CardCode => "--code",
            Self::IdentityField(_) => "--identity",
            Self::Notes => "--notes",
        }
    }

    /// How it is given bare, to be typed: `--identity ssn`.
    #[must_use]
    pub fn bare_form(&self) -> String {
        match self {
            Self::HiddenField { name, .. } => format!("--hidden-field {name}"),
            Self::IdentityField(field) => format!("--identity {}", field.name()),
            other => other.option().to_owned(),
        }
    }

    /// The name of its line under `--secrets-stdin`: the bare form without its dashes,
    /// such as `identity ssn`.
    #[must_use]
    pub fn stdin_name(&self) -> String {
        self.bare_form().trim_start_matches('-').to_owned()
    }

    /// How a script gives it: `--secrets-stdin` and a line `totp=<value>`.
    #[must_use]
    pub fn stdin_form(&self) -> String {
        format!("--secrets-stdin with a line {}=<value>", self.stdin_name())
    }

    /// What it is, for a hint: `a card number`.
    pub(super) fn what(&self) -> String {
        match self {
            Self::Totp => "a TOTP secret".to_owned(),
            Self::HiddenField { .. } => "a hidden field".to_owned(),
            Self::CardNumber => "a card number".to_owned(),
            Self::CardCode => "a security code".to_owned(),
            Self::IdentityField(field) => format!("a {}", field.label().to_lowercase()),
            Self::Notes => "the notes".to_owned(),
        }
    }
}

/// A secure note, card or identity that `vault add` saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewItem {
    /// `--type note`.
    Note(VaultNote),
    /// `--type card`.
    Card(VaultCard),
    /// `--type identity`. Boxed: its eighteen fields dwarf the other kinds.
    Identity(Box<VaultIdentity>),
}

impl NewItem {
    /// The item's name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Note(note) => &note.name,
            Self::Card(card) => &card.name,
            Self::Identity(identity) => &identity.name,
        }
    }

    /// The folder `--folder` puts the item in.
    #[must_use]
    pub fn folder(&self) -> Option<&str> {
        match self {
            Self::Note(note) => note.folder.as_deref(),
            Self::Card(card) => card.folder.as_deref(),
            Self::Identity(identity) => identity.folder.as_deref(),
        }
    }
}

/// What `vault edit` changes in a secure note, card or identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemChanges {
    /// `--type note`.
    Note(VaultNoteChanges),
    /// `--type card`.
    Card(VaultCardChanges),
    /// `--type identity`.
    Identity(Box<VaultIdentityChanges>),
    /// `--type ssh-key`: the name, notes, folder and policy of an SSH key item.
    SshKey(VaultSshKeyChanges),
}

impl ItemChanges {
    /// The new order of the custom fields, if `--field-order` gave one.
    #[must_use]
    pub fn field_order(&self) -> Option<&[String]> {
        match self {
            Self::Note(changes) => changes.field_order.as_deref(),
            Self::Card(changes) => changes.field_order.as_deref(),
            Self::Identity(changes) => changes.field_order.as_deref(),
            Self::SshKey(_) => None,
        }
    }

    /// The folder `--folder` or `--no-folder` moves the item to: empty for none.
    #[must_use]
    pub fn folder(&self) -> Option<&str> {
        match self {
            Self::Note(changes) => changes.folder.as_deref(),
            Self::Card(changes) => changes.folder.as_deref(),
            Self::Identity(changes) => changes.folder.as_deref(),
            Self::SshKey(changes) => changes.folder.as_deref(),
        }
    }
}

/// The fields of an identity that are secrets: typed without echo when named alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySecret {
    /// `ssn`.
    Ssn,
    /// `passport-number`.
    PassportNumber,
    /// `license-number`.
    LicenseNumber,
}

impl IdentitySecret {
    /// The secret field `--identity` names `name`, if it is one.
    pub(super) fn named(name: &str) -> Option<Self> {
        match name {
            "ssn" => Some(Self::Ssn),
            "passport-number" => Some(Self::PassportNumber),
            "license-number" => Some(Self::LicenseNumber),
            _ => None,
        }
    }

    /// The field's name as `--identity` takes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssn => "ssn",
            Self::PassportNumber => "passport-number",
            Self::LicenseNumber => "license-number",
        }
    }

    /// What the field holds, in English, as an error message names it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ssn => "Social security number",
            Self::PassportNumber => "Passport number",
            Self::LicenseNumber => "License number",
        }
    }

    /// The question that asks for the value of the field of the item named `item`, in the
    /// language of the process.
    #[must_use]
    pub fn prompt(self, item: &str) -> String {
        match self {
            Self::Ssn => tr!("Social security number for {item}: ", item = item),
            Self::PassportNumber => tr!("Passport number for {item}: ", item = item),
            Self::LicenseNumber => tr!("License number for {item}: ", item = item),
        }
    }

    /// Where the value of the field goes in `fields`.
    pub const fn slot(self, fields: &mut VaultIdentityFields) -> &mut Option<SecretText> {
        match self {
            Self::Ssn => &mut fields.ssn,
            Self::PassportNumber => &mut fields.passport_number,
            Self::LicenseNumber => &mut fields.license_number,
        }
    }
}

/// How `chaveiro ssh keys` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysFormat {
    /// A table for people.
    Table,
    /// JSON.
    Json,
    /// `authorized_keys` lines.
    Public,
}

/// What `ssh add` adds, as typed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyFileToAdd {
    /// The key file.
    pub file: String,
    /// `--name`; from the file's name without it.
    pub name: Option<String>,
    /// `--gate`.
    pub gate: Option<String>,
    /// `--retain`.
    pub retain: Option<String>,
    /// `--origins`.
    pub origins: Vec<String>,
    /// `--allow-unencrypted`: serve a file without a passphrase.
    pub allow_unencrypted: bool,
}

#[cfg(test)]
mod tests;
