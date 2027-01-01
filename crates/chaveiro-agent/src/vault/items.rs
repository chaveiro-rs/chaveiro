// SPDX-License-Identifier: GPL-3.0-or-later

//! The vault's items over the control channel: a list without secrets, and one field at
//! a time.
//!
//! A field that is not secret (a user name, a URI, an SSH public key) is answered as a
//! list would show it. A secret field is released as `[vault].cli_gate` says: `none` as
//! it is, `confirm` after one click in the dialog, `master` after the master password. A
//! locked vault asks for the master password first, about the field asked for, and typing
//! it is the approval. Every answer to `vault-get`, released or not, is one audit record;
//! the value never is.
//!
//! The private key of an SSH key item is never released: it is used through `ssh`, under
//! the key's own gate, and reading it out would go around that gate.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::Gate;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, SHORT_ITEM_ID_LENGTH, SecretText, VaultCredential,
    VaultCredentialQuery, VaultFieldKind, VaultFieldSummary, VaultFieldValue, VaultItemType,
    VaultKind,
};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use chaveiro_vault::model::{FieldKind, ItemType, SecretField};
use zeroize::Zeroizing;

pub(crate) mod browser;
mod login_match;
mod program;
mod search;

pub(crate) use program::run;
pub(crate) use search::search;

use super::commands::{
    audit_outcome_of, judge_master_password, logged_out, not_answered, open_vault, unlock,
    vault_event,
};
use super::{PRIVATE_KEY_REFUSAL, RevealedSecret, VaultItem, VaultState};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault, RevealedField};
use crate::unix_now;

/// The name the private key of an SSH key item would be asked for by. It is refused
/// whatever the item, before any dialog opens.
const PRIVATE_KEY_FIELD: &str = "private-key";

/// A field of an item, as `vault-get` reads it, or one of its files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemField {
    /// A login's user name.
    Username,
    /// A login's URIs, one per line.
    Uris,
    /// An SSH key's public key line.
    PublicKey,
    /// An SSH key's fingerprint.
    Fingerprint,
    /// The names and sizes of the item's files, one per line. Not their content.
    AttachmentList,
    /// A secret the vault decrypts when it is asked for.
    Secret(SecretField),
    /// An attached file, behind the gate a secret is behind.
    Attachment,
}

impl ItemField {
    const fn is_secret(self) -> bool {
        matches!(self, Self::Secret(_) | Self::Attachment)
    }
}

/// A field `vault-get` knows by name.
struct NamedField {
    /// The name a client asks for it by.
    name: &'static str,
    /// The words the dialog uses for it.
    label: &'static str,
    field: ItemField,
}

const fn named(name: &'static str, label: &'static str, field: ItemField) -> NamedField {
    NamedField { name, label, field }
}

/// Every field known by name, in the order an error lists them.
const NAMED_FIELDS: [NamedField; 15] = [
    named("username", "user name", ItemField::Username),
    named("uri", "URIs", ItemField::Uris),
    named("password", "password", ItemField::Secret(SecretField::Password)),
    named("totp", "TOTP code", ItemField::Secret(SecretField::Totp)),
    named("card-number", "card number", ItemField::Secret(SecretField::CardNumber)),
    named("card-code", "card security code", ItemField::Secret(SecretField::CardCode)),
    named("ssn", "social security number", ItemField::Secret(SecretField::Ssn)),
    named("passport-number", "passport number", ItemField::Secret(SecretField::PassportNumber)),
    named("license-number", "licence number", ItemField::Secret(SecretField::LicenseNumber)),
    named("account-number", "account number", ItemField::Secret(SecretField::AccountNumber)),
    named("pin", "PIN", ItemField::Secret(SecretField::Pin)),
    named("public-key", "public key", ItemField::PublicKey),
    named("fingerprint", "fingerprint", ItemField::Fingerprint),
    named("notes", "notes", ItemField::Secret(SecretField::Notes)),
    named("attachments", "attachment names", ItemField::AttachmentList),
];

/// Whether an item of `item_type` can hold `field`.
fn holds(item_type: ItemType, field: ItemField) -> bool {
    match field {
        ItemField::Secret(SecretField::Notes) | ItemField::AttachmentList => true,
        ItemField::Username
        | ItemField::Uris
        | ItemField::Secret(SecretField::Password | SecretField::Totp) => {
            item_type == ItemType::Login
        }
        ItemField::Secret(SecretField::CardNumber | SecretField::CardCode) => {
            item_type == ItemType::Card
        }
        ItemField::Secret(SecretField::Ssn) => item_type == ItemType::Identity,
        ItemField::Secret(SecretField::PassportNumber) => {
            matches!(item_type, ItemType::Identity | ItemType::Passport)
        }
        ItemField::Secret(SecretField::LicenseNumber) => {
            matches!(item_type, ItemType::Identity | ItemType::DriversLicense)
        }
        ItemField::Secret(SecretField::AccountNumber | SecretField::Pin) => {
            item_type == ItemType::BankAccount
        }
        ItemField::PublicKey | ItemField::Fingerprint => item_type == ItemType::SshKey,
        // Custom fields are found by their own names, and the private key never.
        ItemField::Secret(SecretField::SshPrivateKey | SecretField::CustomField(_))
        | ItemField::Attachment => false,
    }
}

/// A field of one item, found by the name it was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FoundField {
    /// The name the answer and the audit log give it.
    name: String,
    /// The words the dialog uses for it.
    label: String,
    field: ItemField,
}

/// How the dialog names a custom field.
fn custom_field_label(name: &str) -> String {
    format!("field \u{201c}{name}\u{201d}")
}

/// How the dialog of a locked vault names the field asked for, which it cannot look up.
fn label_of_asked_field(asked: &str) -> String {
    NAMED_FIELDS
        .iter()
        .find(|named| named.name.eq_ignore_ascii_case(asked))
        .map_or_else(|| custom_field_label(asked), |named| named.label.to_owned())
}

/// A request `vault-get`, or a write, turns down before anything is revealed or sent.
#[derive(Debug)]
pub(super) struct Refusal {
    /// Why, as the audit log names it.
    pub(super) reason: &'static str,
    /// What the client is told.
    pub(super) error: ControlError,
}

impl Refusal {
    pub(super) fn new(reason: &'static str, message: String) -> Self {
        Self { reason, error: ControlError::new(ErrorCode::Failed, message) }
    }

    /// The client's error, carrying the reason.
    pub(super) fn into_error(self) -> ControlError {
        self.error.with_reason(self.reason)
    }
}

/// The name an item is shown by: its own, or its id when the name did not decrypt.
pub(super) fn shown_name(item: &VaultItem) -> &str {
    if item.name.is_empty() { &item.id } else { &item.name }
}

/// Takes the items [`find_item`] could pick for `asked`, or list as one of several, by id
/// and name, so that a caller looking for one builds no others.
pub(super) fn may_be_named(asked: &str) -> impl Fn(&str, &str) -> bool {
    let wanted = asked.to_lowercase();
    move |id, name| {
        id.eq_ignore_ascii_case(asked)
            || name.to_lowercase() == wanted
            || (asked.len() >= SHORT_ITEM_ID_LENGTH && starts_the_id(asked, id))
    }
}

/// Whether `id` starts with `asked`, in either case.
fn starts_the_id(asked: &str, id: &str) -> bool {
    id.get(..asked.len()).is_some_and(|start| start.eq_ignore_ascii_case(asked))
}

/// The item `asked` names: its id, the start of its id, or its name in any case. One that
/// nothing can be read from is refused with the reason, before any dialog asks about it.
pub(super) fn find_item<'a>(items: &'a [VaultItem], asked: &str) -> Result<&'a VaultItem, Refusal> {
    let item = named_item(items, asked)?;
    match &item.unreadable {
        Some(reason) => Err(Refusal::new(
            "unreadable-item",
            format!("(vault item {:?}): {reason}", shown_name(item)),
        )),
        None => Ok(item),
    }
}

fn named_item<'a>(items: &'a [VaultItem], asked: &str) -> Result<&'a VaultItem, Refusal> {
    if let Some(item) = items.iter().find(|item| item.id.eq_ignore_ascii_case(asked)) {
        return Ok(item);
    }
    let wanted = asked.to_lowercase();
    let mut candidates: Vec<&VaultItem> =
        items.iter().filter(|item| item.name.to_lowercase() == wanted).collect();
    if candidates.is_empty() && asked.len() >= SHORT_ITEM_ID_LENGTH {
        candidates = items.iter().filter(|item| starts_the_id(asked, &item.id)).collect();
    }
    match candidates.as_slice() {
        [item] => Ok(item),
        // Several entries have the id asked for, which starts the one each is listed under.
        // None can be chosen: the caller gives the reason.
        [item, ..] if candidates.iter().all(|item| item.unreadable.is_some()) => Ok(item),
        [] => Err(Refusal::new(
            "unknown-item",
            format!(
                "(vault item): expected the id or the name of an item | received: {asked:?}; \
                 `chaveiro vault list` shows them"
            ),
        )),
        several => {
            let lines: String = several
                .iter()
                .map(|item| match &item.subtitle {
                    Some(subtitle) => format!("\n  {}  {subtitle}  {}", item.name, item.id),
                    None => format!("\n  {}  {}", item.name, item.id),
                })
                .collect();
            Err(Refusal::new(
                "ambiguous-item",
                format!(
                    "(vault item {asked:?}): expected one item | received: {} of them; name one by its id:{lines}",
                    several.len()
                ),
            ))
        }
    }
}

/// The field `asked` names on `item`: a field its kind holds, else one of its custom
/// fields, by exact name or else in any case.
fn find_field(item: &VaultItem, asked: &str) -> Result<FoundField, Refusal> {
    let named = NAMED_FIELDS
        .iter()
        .find(|named| named.name.eq_ignore_ascii_case(asked) && holds(item.item_type, named.field))
        // On an item with no file, a custom field of that name keeps it.
        .filter(|named| named.field != ItemField::AttachmentList || !item.attachments.is_empty());
    if let Some(named) = named {
        return Ok(FoundField {
            name: named.name.to_owned(),
            label: named.label.to_owned(),
            field: named.field,
        });
    }
    // A linked field has no value of its own: it points at another field of the item.
    let custom: Vec<(usize, &str)> = item
        .custom_fields
        .iter()
        .enumerate()
        .filter(|(_, custom)| custom.kind != FieldKind::Linked)
        .map(|(index, custom)| (index, custom.name.as_str()))
        .collect();
    let mut matching: Vec<&(usize, &str)> =
        custom.iter().filter(|(_, name)| *name == asked).collect();
    if matching.is_empty() {
        let wanted = asked.to_lowercase();
        matching = custom.iter().filter(|(_, name)| name.to_lowercase() == wanted).collect();
    }
    match matching.as_slice() {
        [(index, name)] => Ok(FoundField {
            name: (*name).to_owned(),
            label: custom_field_label(name),
            field: ItemField::Secret(SecretField::CustomField(*index)),
        }),
        [] => {
            let fields: Vec<String> = NAMED_FIELDS
                .iter()
                .filter(|named| holds(item.item_type, named.field))
                .filter(|named| {
                    named.field != ItemField::AttachmentList || !item.attachments.is_empty()
                })
                .map(|named| named.name.to_owned())
                .chain(custom.iter().map(|(_, name)| format!("{name:?}")))
                .collect();
            Err(Refusal::new(
                "unknown-field",
                format!(
                    "(vault item {:?}): expected a field of {} | received: {asked:?}",
                    shown_name(item),
                    fields.join(" | ")
                ),
            ))
        }
        several => Err(Refusal::new(
            "ambiguous-field",
            format!(
                "(vault item {:?}): expected one field named {asked:?} | received: {} of them",
                shown_name(item),
                several.len()
            ),
        )),
    }
}

/// Why `field` of `item` is not released: its organization hides it from this account.
/// Everything that releases a value asks this first.
fn hidden_field(item: &VaultItem, field: &FoundField) -> Option<Refusal> {
    (item.password_hidden && is_hidden_by_organization(item, field.field)).then(|| {
        Refusal::new(
            "password-hidden",
            format!(
                "(vault item {:?}): expected {} this account may view | received: one its \
                 organization hides from members of this collection",
                shown_name(item),
                field.name
            ),
        )
    })
}

/// Whether `field` of `item` is one a `viewPassword: false` item keeps from the member, as
/// the official clients do: the password, whose entry stands for the password history too,
/// and hidden custom fields. A one-time code is not the secret it is made from and stays.
fn is_hidden_by_organization(item: &VaultItem, field: ItemField) -> bool {
    match field {
        ItemField::Secret(SecretField::Password) => true,
        ItemField::Secret(SecretField::CustomField(index)) => {
            item.custom_fields.get(index).is_some_and(|custom| custom.kind == FieldKind::Hidden)
        }
        _ => false,
    }
}

/// What `gate` asks before a secret field leaves the daemon, and the approval the audit
/// log records for it. No question when the gate asks nothing.
const fn gate_question(gate: Gate) -> (Option<prompt::Ask>, &'static str) {
    match gate {
        Gate::None => (None, "none"),
        Gate::Confirm => (Some(prompt::Ask::Confirm), "confirm"),
        // The configuration refuses `passphrase` as `cli_gate`: the vault has no secret
        // to ask for but the master password.
        Gate::Master | Gate::Passphrase => (Some(prompt::Ask::MasterPassword), "master-password"),
    }
}

/// `[agent] burst` in the whole seconds the dialog offers.
fn burst_seconds(state: &DaemonState) -> u32 {
    u32::try_from(state.agent.settings().burst.as_secs()).unwrap_or(u32::MAX)
}

/// Asks the user, in the dialog, to let field `field_label` of `item` go to `caller`.
/// A master password is checked against the vault, and unlocks a locked one. With `offer`,
/// the dialog also offers to allow it again for that many seconds; the second value says
/// whether the user chose that.
fn ask_about_reveal(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    (item, field_label): (&str, &str),
    ask: prompt::Ask,
    action: prompt::Action,
    offer: Option<u32>,
) -> (QuestionOutcome, bool) {
    let mut remember = false;
    let question = Question {
        burst_seconds: offer,
        ask,
        subject: prompt::Subject::VaultField {
            item: item.to_owned(),
            field: field_label.to_owned(),
        },
        action,
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: state.vault_name_for_dialog(vault),
        // A master password asked here unlocks a locked vault.
        unapproved_source: vault
            .service
            .unapproved_source_for_unlock()
            .filter(|_| ask == prompt::Ask::MasterPassword),
    };
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            match ask {
                prompt::Ask::MasterPassword => judge_master_password(vault, response),
                _ => {
                    remember = response.burst && offer.is_some();
                    Judgement::Accept
                }
            }
        });
    (outcome, remember)
}

/// A record of a reveal of `field` of `item` (its id when it is known) for `caller`.
fn reveal_event(
    caller: &Caller<'_>,
    outcome: AuditOutcome,
    item: &str,
    item_id: Option<&str>,
    field: &str,
) -> AuditEvent {
    AuditEvent {
        subject_id: item_id.map(str::to_owned),
        purpose: Some(field.to_owned()),
        ..vault_event(AuditAction::Reveal, outcome, item, caller)
    }
}

/// A value that is no secret, as a reveal returns it; an empty one counts as none.
fn plain_value(value: Option<String>) -> Option<RevealedSecret> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| RevealedSecret { value: Zeroizing::new(value), seconds_remaining: None })
}

/// The refusal of field `field` of item `item`, which holds no value.
fn absent_field(item: &str, field: &str) -> Refusal {
    Refusal::new(
        "field-absent",
        format!("(vault item {item:?}): expected a value in {field} | received: none stored"),
    )
}

/// The audit reason, and the error reason, of a `vault-get` that would have had to ask
/// and was told not to.
const NOT_ASKED: &str = "not-asked";

/// What a release is asked for.
#[derive(Clone, Copy)]
enum Asked<'a> {
    /// A field of the item named so.
    Field { item: &'a str, field: &'a str },
    /// An entry of the password history of the item named so, 1 for the oldest.
    Previous { item: &'a str, number: u32 },
    /// The password of the login that matches an address.
    Login(&'a VaultCredentialQuery),
    /// An attached file of the item named so, by its name or id.
    Attachment { item: &'a str, name: &'a str },
}

/// Answers `vault-get`: field `asked_field` of the item `asked_item` names, once whatever
/// the gate asks for was given. With `prompt` false nothing is asked: what would need a
/// dialog is refused instead.
pub(crate) fn get(
    state: &DaemonState,
    caller: &Caller<'_>,
    asked_item: &str,
    asked_field: &str,
    prompt: bool,
) -> Result<VaultFieldValue, ControlError> {
    let asked = Asked::Field { item: asked_item, field: asked_field };
    release(state, caller, asked, prompt).map(|(value, _)| value)
}

/// Answers `vault-history-password`: entry `number` of the password history of the item
/// `asked_item` names, behind the gate its password is behind.
pub(crate) fn get_previous(
    state: &DaemonState,
    caller: &Caller<'_>,
    asked_item: &str,
    number: u32,
    prompt: bool,
) -> Result<VaultFieldValue, ControlError> {
    let asked = Asked::Previous { item: asked_item, number };
    release(state, caller, asked, prompt).map(|(value, _)| value)
}

/// Answers `vault-attachment-get`: the file `attachment` of the item `asked_item` names, in
/// base64, behind the gate a password is behind.
pub(crate) fn get_attachment(
    state: &DaemonState,
    caller: &Caller<'_>,
    asked_item: &str,
    attachment: &str,
    prompt: bool,
) -> Result<VaultFieldValue, ControlError> {
    let asked = Asked::Attachment { item: asked_item, name: attachment };
    release(state, caller, asked, prompt).map(|(value, _)| value)
}

/// What the `attachments` field says: a line per file, its name and its size.
fn attachment_lines(item: &VaultItem) -> String {
    let line = |file: &chaveiro_proto::VaultAttachment| {
        let name = one_line(&file.name);
        match file.size {
            Some(size) => format!("{name} ({size} bytes)"),
            None => name,
        }
    };
    item.attachments.iter().map(line).collect::<Vec<_>>().join("\n")
}

/// A file's name, which is the server's or the database's, without what would break the
/// line it is shown on.
fn one_line(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).collect()
}

/// How the dialog and the audit log name an attachment.
fn attachment_label(name: &str) -> String {
    format!("attachment \u{201c}{}\u{201d}", one_line(name))
}

/// The attachment `asked` names on `item`: by id, by exact name, or else in any case.
fn find_attachment<'a>(
    item: &'a VaultItem,
    asked: &str,
) -> Result<&'a chaveiro_proto::VaultAttachment, Refusal> {
    let files = &item.attachments;
    let mut matching: Vec<_> =
        files.iter().filter(|file| file.id == asked || file.name == asked).collect();
    if matching.is_empty() {
        let wanted = asked.to_lowercase();
        matching = files.iter().filter(|file| file.name.to_lowercase() == wanted).collect();
    }
    match matching.as_slice() {
        [file] => Ok(file),
        [] => Err(Refusal::new(
            "unknown-attachment",
            format!(
                "(vault item {:?}): expected one of its {} attachments, by name or id | \
                 received: {asked:?}",
                shown_name(item),
                files.len()
            ),
        )),
        several => Err(Refusal::new(
            "ambiguous-attachment",
            format!(
                "(vault item {:?}): expected one attachment {asked:?} | received: {} of them; \
                 name one by its id",
                shown_name(item),
                several.len()
            ),
        )),
    }
}

/// Answers `vault-credential`: the user name and password of the login `query` matches,
/// the password released as [`get`] releases one.
pub(crate) fn credential(
    state: &DaemonState,
    caller: &Caller<'_>,
    query: &VaultCredentialQuery,
) -> Result<VaultCredential, ControlError> {
    let (value, username) = release(state, caller, Asked::Login(query), true)?;
    Ok(VaultCredential {
        item: value.item,
        item_id: value.item_id,
        username,
        password: value.value,
    })
}

/// What the dialog is told the field is wanted for.
fn reveal_action(asked: Asked<'_>) -> Result<prompt::Action, ControlError> {
    Ok(match asked {
        Asked::Login(query) => {
            prompt::Action::RevealForGit { address: login_match::shown_address(query)? }
        }
        Asked::Field { .. } | Asked::Previous { .. } | Asked::Attachment { .. } => {
            prompt::Action::Reveal
        }
    })
}

/// The value asked for, and the user name of its item.
fn release(
    state: &DaemonState,
    caller: &Caller<'_>,
    asked: Asked<'_>,
    prompt: bool,
) -> Result<(VaultFieldValue, Option<String>), ControlError> {
    let (address, previous, attachment);
    let (asked_item, asked_field, command) = match asked {
        Asked::Field { item, field } => (item, field, "vault get"),
        Asked::Previous { item, number } => {
            previous = format!("previous password {number}");
            (item, previous.as_str(), "vault history show")
        }
        Asked::Attachment { item, name } => {
            attachment = attachment_label(name);
            (item, attachment.as_str(), "vault attachment get")
        }
        Asked::Login(query) => {
            address = login_match::shown_address(query)?;
            (address.as_str(), "password", "git-credential")
        }
    };
    let vault = open_vault(state, caller)?;
    let refuse = |item: &str, item_id: Option<&str>, field: &str, refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..reveal_event(caller, AuditOutcome::Refused, item, item_id, field)
        });
        refusal.error.with_reason(refusal.reason)
    };
    if asked_field.eq_ignore_ascii_case(PRIVATE_KEY_FIELD) {
        let refusal = Refusal::new("ssh-private-key", PRIVATE_KEY_REFUSAL.to_owned());
        return Err(refuse(asked_item, None, PRIVATE_KEY_FIELD, refusal));
    }

    if matches!(asked, Asked::Previous { .. }) && vault.kind == VaultKind::Keepass {
        let refusal = Refusal::new(
            "unsupported-source",
            "(vault history show): expected a vault on a server | received: a KeePass \
             database, whose history holds whole versions: restore one to read it"
                .to_owned(),
        );
        return Err(refuse(asked_item, None, asked_field, refusal));
    }

    // Set when the master password was typed already: it is the approval.
    let mut approved_with = None;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => {
            let refusal =
                Refusal { reason: "logged-out", error: logged_out(vault, "read its items") };
            return Err(refuse(asked_item, None, asked_field, refusal));
        }
        VaultState::Locked { .. } if !prompt => {
            let refusal = Refusal {
                reason: NOT_ASKED,
                error: ControlError::new(
                    ErrorCode::VaultLocked,
                    format!(
                        "(vault {}): expected an unlocked vault to read a field without asking \
                         | received: locked",
                        vault.source
                    ),
                ),
            };
            return Err(refuse(asked_item, None, asked_field, refusal));
        }
        VaultState::Locked { .. } => {
            // Nothing in the vault can be read yet, so the dialog shows the item and the
            // field as they were asked for. They are looked up once the password opened
            // the vault, and the dialog of one request is all it takes.
            let (outcome, _) = ask_about_reveal(
                state,
                vault,
                caller,
                (
                    asked_item,
                    &match asked {
                        Asked::Previous { .. } | Asked::Attachment { .. } => asked_field.to_owned(),
                        Asked::Field { .. } | Asked::Login(_) => label_of_asked_field(asked_field),
                    },
                ),
                prompt::Ask::MasterPassword,
                reveal_action(asked)?,
                None,
            );
            if outcome != QuestionOutcome::Accepted {
                if outcome.is_worth_recording() {
                    state.audit.record(AuditEvent {
                        reason: outcome.audit_reason().map(str::to_owned),
                        ..reveal_event(
                            caller,
                            audit_outcome_of(&outcome),
                            asked_item,
                            None,
                            asked_field,
                        )
                    });
                }
                let asker = state.agent.prompter_with(caller.terminal);
                return Err(not_answered(command, "the master password", outcome, asker));
            }
            approved_with = Some("master-password");
        }
        VaultState::Unlocked { .. } => {}
    }

    let items = match asked {
        Asked::Login(_) => vault.service.items(),
        Asked::Field { .. } | Asked::Previous { .. } | Asked::Attachment { .. } => {
            vault.service.items_matching(false, &may_be_named(asked_item))
        }
    }
    .map_err(|error| {
        let refusal = Refusal::new("unavailable", error.to_string());
        refuse(asked_item, None, asked_field, refusal)
    })?;
    let item = match asked {
        Asked::Field { .. } | Asked::Previous { .. } | Asked::Attachment { .. } => {
            find_item(&items, asked_item)
        }
        Asked::Login(query) => login_match::find_login(&items, query),
    }
    .map_err(|refusal| refuse(asked_item, None, asked_field, refusal))?;
    let name = shown_name(item);
    let mut attachment_id = String::new();
    let field = match asked {
        Asked::Attachment { name: wanted, .. } => {
            let file = find_attachment(item, wanted)
                .map_err(|refusal| refuse(name, Some(&item.id), asked_field, refusal))?;
            attachment_id.clone_from(&file.id);
            let label = attachment_label(&file.name);
            FoundField { field: ItemField::Attachment, name: label.clone(), label }
        }
        Asked::Field { .. } | Asked::Login(_) => {
            let field = find_field(item, asked_field)
                .map_err(|refusal| refuse(name, Some(&item.id), asked_field, refusal))?;
            // A field that holds nothing is refused before the gate asks: a dialog that
            // leads to "none stored" asks the user for nothing. The list says as much
            // already.
            if !is_filled(item, field.field) {
                let refusal = absent_field(name, &field.name);
                return Err(refuse(name, Some(&item.id), &field.name, refusal));
            }
            field
        }
        Asked::Previous { number, .. } => {
            let kept = vault.service.password_history(&item.id).map_err(|error| {
                let refusal = Refusal::new("unavailable", error.to_string());
                refuse(name, Some(&item.id), asked_field, refusal)
            })?;
            let entry = usize::try_from(number).unwrap_or(usize::MAX);
            if number == 0 || entry > kept.len() {
                let refusal = Refusal::new(
                    "unknown-version",
                    format!(
                        "(vault item {name:?}): expected a history entry from 1 to {} | \
                         received: {number}",
                        kept.len()
                    ),
                );
                return Err(refuse(name, Some(&item.id), asked_field, refusal));
            }
            // Gated and recorded as the password is.
            FoundField {
                field: ItemField::Secret(SecretField::Password),
                name: asked_field.to_owned(),
                label: asked_field.to_owned(),
            }
        }
    };
    // Before the gate: no dialog asks for what will not be given. The password history
    // passes here too.
    if let Some(refusal) = hidden_field(item, &field) {
        return Err(refuse(name, Some(&item.id), &field.name, refusal));
    }
    let event = |outcome| reveal_event(caller, outcome, name, Some(&item.id), &field.name);

    let approval = match approved_with {
        Some(approval) => approval,
        None if !field.field.is_secret() => "none",
        None => {
            // An item with the master password re-prompt asks for the password itself,
            // whatever the gate says and whoever asks: no click and no quick unlock
            // stands in for it.
            let gate = if item.reprompt { Gate::Master } else { state.vault_cli_gate(&vault.name) };
            let (mut ask, mut approval) = gate_question(gate);
            // In the daemon's own window the click on Show or Copy is the confirmation:
            // a dialog would ask the same person the same question again. A gate that
            // wants the master password still asks for it. See docs/security.md.
            if caller.window && ask == Some(prompt::Ask::Confirm) {
                (ask, approval) = (None, "window");
            }
            // A terminal never answers yes or no: there, the master password stands in
            // for the approval, as a passphrase does for a key's.
            if ask == Some(prompt::Ask::Confirm)
                && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
            {
                (ask, approval) = (Some(prompt::Ask::MasterPassword), "master-password");
            }
            // Taken before any dialog, so a lock while it is open ends what it grants.
            let remembered = RevealedField {
                vault: vault.name.clone(),
                times_closed: vault.service.times_closed(),
                item_id: item.id.clone(),
                field: field.name.clone(),
            };
            // Not for an entry of the history, whose number moves when the password changes,
            // nor for a file: two can share a name, and a custom field can be named as one's
            // label is, so an approval of one would release the other.
            let lineage =
                caller.requester.lineage.as_ref().filter(|_| {
                    !matches!(asked, Asked::Previous { .. } | Asked::Attachment { .. })
                });
            // Only a click is remembered: a gate that wants the master password, and an
            // item with the re-prompt, ask every time.
            if ask == Some(prompt::Ask::Confirm)
                && lineage.is_some_and(|lineage| state.may_read_again(&remembered, lineage))
            {
                (ask, approval) = (None, "burst");
            }
            if ask.is_some() && !prompt {
                state.audit.record(AuditEvent {
                    reason: Some(NOT_ASKED.to_owned()),
                    ..event(AuditOutcome::Refused)
                });
                let released = if item.reprompt {
                    "of an item without the master password re-prompt".to_owned()
                } else {
                    format!("`cli_gate = \"{gate}\"` releases")
                };
                return Err(ControlError::new(
                    ErrorCode::NotApproved,
                    format!(
                        "(vault get): expected a field {released} without a dialog | received: \
                         a request that may not open one"
                    ),
                )
                .with_reason(NOT_ASKED));
            }
            if let Some(ask) = ask {
                // No allowance is offered for Git: it runs the helper in a shell that ends
                // with this request, and one bound to the shell above Git would reach past
                // what a grant covers. See docs/security.md.
                let lineage = lineage.filter(|_| !matches!(asked, Asked::Login(_)));
                let action = reveal_action(asked)?;
                let offer =
                    lineage.filter(|_| ask == prompt::Ask::Confirm).map(|_| burst_seconds(state));
                let (outcome, remember) = ask_about_reveal(
                    state,
                    vault,
                    caller,
                    (name, &field.label),
                    ask,
                    action,
                    offer,
                );
                if let (true, Some(lineage)) = (remember, lineage) {
                    state.remember_reveal(remembered, lineage.clone());
                }
                if outcome != QuestionOutcome::Accepted {
                    if outcome.is_worth_recording() {
                        state.audit.record(AuditEvent {
                            reason: outcome.audit_reason().map(str::to_owned),
                            ..event(audit_outcome_of(&outcome))
                        });
                    }
                    let wanted = if ask == prompt::Ask::Confirm {
                        "an approval"
                    } else {
                        "the master password"
                    };
                    let asker = state.agent.prompter_with(caller.terminal);
                    return Err(not_answered(command, wanted, outcome, asker));
                }
            }
            approval
        }
    };

    let revealed = match field.field {
        ItemField::Username => Ok(plain_value(item.username.clone())),
        ItemField::Uris => Ok(plain_value(Some(item.uris.join("\n")))),
        ItemField::PublicKey => Ok(plain_value(item.public_key.clone())),
        ItemField::Fingerprint => Ok(plain_value(item.fingerprint.clone())),
        ItemField::AttachmentList => Ok(plain_value(Some(attachment_lines(item)))),
        ItemField::Secret(secret) => match asked {
            Asked::Previous { number, .. } => {
                vault.service.previous_password(&item.id, number).map(Some)
            }
            Asked::Field { .. } | Asked::Login(_) | Asked::Attachment { .. } => {
                vault.service.reveal(&item.id, secret, unix_now())
            }
        },
        ItemField::Attachment => {
            vault.service.attachment(&item.id, &attachment_id).map(|content| {
                let value = Zeroizing::new(BASE64.encode(content.as_slice()));
                Some(RevealedSecret { value, seconds_remaining: None })
            })
        }
    };
    let revealed = match revealed {
        Ok(Some(revealed)) => revealed,
        // A value stored empty decrypts to nothing: the list could not tell.
        Ok(None) => {
            let absent = absent_field(name, &field.name);
            state.audit.record(AuditEvent {
                reason: Some(absent.reason.to_owned()),
                approval: Some(approval.to_owned()),
                ..event(AuditOutcome::Failed)
            });
            return Err(absent.error.with_reason(absent.reason));
        }
        Err(error) => {
            state.audit.record(AuditEvent {
                reason: Some("unavailable".to_owned()),
                approval: Some(approval.to_owned()),
                ..event(AuditOutcome::Failed)
            });
            return Err(
                ControlError::new(ErrorCode::Failed, error.to_string()).with_reason("unavailable")
            );
        }
    };
    // A secret marked the vault as used when it was decrypted; the rest counts too.
    if !field.field.is_secret() {
        vault.service.mark_used();
    }
    state
        .audit
        .record(AuditEvent { approval: Some(approval.to_owned()), ..event(AuditOutcome::Allowed) });
    let value = VaultFieldValue {
        item: name.to_owned(),
        item_id: item.id.clone(),
        field: field.name,
        value: SecretText::new(String::from(revealed.value.as_str())),
        seconds_remaining: revealed.seconds_remaining,
    };
    Ok((value, item.username.clone().filter(|username| !username.is_empty())))
}

/// Answers `vault-items`: the items whose name, subtitle or URIs hold every word of
/// `search`, in any order and any case, all of them without one, by name. A locked vault is unlocked first, as
/// `vault-unlock` does, when `prompt` allows a dialog; otherwise it is refused as locked.
pub(crate) fn list(
    state: &DaemonState,
    caller: &Caller<'_>,
    search: Option<&str>,
    prompt: bool,
) -> Result<Vec<chaveiro_proto::VaultItem>, ControlError> {
    list_from(state, caller, search, prompt, Listing::Active)
}

/// Answers `vault-trashed`: the items in the trash, as [`list`] lists the others.
pub(crate) fn list_trashed(
    state: &DaemonState,
    caller: &Caller<'_>,
    search: Option<&str>,
    prompt: bool,
) -> Result<Vec<chaveiro_proto::VaultItem>, ControlError> {
    list_from(state, caller, search, prompt, Listing::Trash)
}

/// Which items a listing shows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Listing {
    /// The ones outside the trash.
    Active,
    /// The ones in it.
    Trash,
}

fn list_from(
    state: &DaemonState,
    caller: &Caller<'_>,
    search: Option<&str>,
    prompt: bool,
    listing: Listing,
) -> Result<Vec<chaveiro_proto::VaultItem>, ControlError> {
    let vault = open_vault(state, caller)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "list its items")),
        VaultState::Locked { .. } if !prompt => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to list its items without asking \
                     | received: locked",
                    vault.source
                ),
            ));
        }
        VaultState::Locked { .. } => {
            unlock(state, caller)?;
        }
        VaultState::Unlocked { .. } => {}
    }
    let items = match listing {
        Listing::Active => vault.service.items(),
        Listing::Trash => vault.service.trashed_items(),
    };
    let mut items =
        items.map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    if let Some(words) = search.map(search_words) {
        items.retain(|item| matches_search(item, &words));
    }
    items.sort_by_cached_key(|item| (item.name.to_lowercase(), item.id.clone()));
    Ok(items.into_iter().map(|item| listed(item, vault.kind)).collect())
}

/// The words of a search, lowercase.
fn search_words(search: &str) -> Vec<String> {
    search.split_whitespace().map(str::to_lowercase).collect()
}

/// The words of `words` that are in none of `item`'s name, subtitle and URIs.
fn missing_words<'words>(item: &VaultItem, words: &'words [String]) -> Vec<&'words String> {
    let texts: Vec<String> = std::iter::once(&item.name)
        .chain(&item.subtitle)
        .chain(&item.uris)
        .map(|text| text.to_lowercase())
        .collect();
    words.iter().filter(|word| !texts.iter().any(|text| text.contains(word.as_str()))).collect()
}

/// Whether what the list shows of `item` holds every word of `words`, which are lowercase.
fn matches_search(item: &VaultItem, words: &[String]) -> bool {
    missing_words(item, words).is_empty()
}

/// Whether `field` of `item` holds a value, from what the list knows: the plain fields
/// themselves, and for a secret whether one is stored. Nothing is decrypted.
fn is_filled(item: &VaultItem, field: ItemField) -> bool {
    let filled = |value: Option<&String>| value.is_some_and(|value| !value.is_empty());
    match field {
        ItemField::Username => filled(item.username.as_ref()),
        ItemField::Uris => item.uris.iter().any(|uri| !uri.is_empty()),
        ItemField::PublicKey => filled(item.public_key.as_ref()),
        ItemField::Fingerprint => filled(item.fingerprint.as_ref()),
        ItemField::Secret(secret) => item.stored_secrets.contains(&secret),
        ItemField::AttachmentList | ItemField::Attachment => !item.attachments.is_empty(),
    }
}

/// The names `vault-get` takes for the fields of `item` that hold a value: the named
/// fields its kind holds, then its custom fields. A linked custom field has no value of
/// its own, and the private key is never read, so neither is listed.
fn filled_fields(item: &VaultItem) -> Vec<String> {
    let named = NAMED_FIELDS
        .iter()
        .filter(|named| holds(item.item_type, named.field) && is_filled(item, named.field))
        .map(|named| named.name.to_owned());
    let custom = item
        .custom_fields
        .iter()
        .enumerate()
        .filter(|(index, custom)| {
            custom.kind != FieldKind::Linked
                && item.stored_secrets.contains(&SecretField::CustomField(*index))
        })
        .map(|(_, custom)| custom.name.clone());
    named.chain(custom).collect()
}

/// An item as the control channel lists it.
fn listed(item: VaultItem, kind: VaultKind) -> chaveiro_proto::VaultItem {
    let filled_fields = Some(filled_fields(&item));
    // The same checks a write makes before its dialog, so the listing and the refusal agree.
    let (edit_refusal, trash_refusal) = super::write::listed_refusals(&item, kind);
    let custom_fields = Some(
        item.custom_fields
            .iter()
            .map(|field| VaultFieldSummary {
                name: field.name.clone(),
                kind: field_kind_on_the_wire(field.kind),
            })
            .collect(),
    );
    chaveiro_proto::VaultItem {
        id: item.id,
        name: item.name,
        item_type: item_type_on_the_wire(item.item_type),
        subtitle: item.subtitle,
        uris: item.uris,
        favorite: item.favorite,
        folder: item.folder,
        filled_fields,
        custom_fields,
        edit_refusal,
        trash_refusal,
        card: item.card,
        identity: item.identity,
        reprompt: item.reprompt,
        password_hidden: item.password_hidden,
        attachments: item.attachments,
    }
}

const fn field_kind_on_the_wire(kind: FieldKind) -> VaultFieldKind {
    match kind {
        FieldKind::Text => VaultFieldKind::Text,
        FieldKind::Hidden => VaultFieldKind::Hidden,
        FieldKind::Boolean => VaultFieldKind::Boolean,
        FieldKind::Linked => VaultFieldKind::Linked,
        FieldKind::Unknown(_) => VaultFieldKind::Other,
    }
}

const fn item_type_on_the_wire(item_type: ItemType) -> VaultItemType {
    match item_type {
        ItemType::Login => VaultItemType::Login,
        ItemType::SecureNote => VaultItemType::SecureNote,
        ItemType::Card => VaultItemType::Card,
        ItemType::Identity => VaultItemType::Identity,
        ItemType::SshKey => VaultItemType::SshKey,
        ItemType::BankAccount => VaultItemType::BankAccount,
        ItemType::DriversLicense => VaultItemType::DriversLicense,
        ItemType::Passport => VaultItemType::Passport,
        ItemType::Unknown(_) => VaultItemType::Other,
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_vault::model::FieldSummary;

    use super::*;
    use crate::vault::tests::login_item;

    fn item_of(item_type: ItemType, id: &str, name: &str) -> VaultItem {
        VaultItem {
            item_type,
            subtitle: None,
            username: None,
            uris: Vec::new(),
            ..login_item(id, name)
        }
    }

    fn custom(name: &str, kind: FieldKind) -> FieldSummary {
        FieldSummary { name: name.into(), kind }
    }

    fn message(refusal: Refusal) -> (&'static str, String) {
        (refusal.reason, refusal.error.message)
    }

    #[test]
    fn an_item_is_found_by_id_by_the_start_of_its_id_or_by_name_in_any_case() {
        let items = [
            login_item("0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10", "GitHub"),
            login_item("7f1e2d3c-0000-4000-8000-000000000001", "Mail"),
        ];
        for asked in [
            "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10",
            "0B9C1A6E-5F43-4D0A-9C1E-2A7F3B8D4E10",
            "0b9c1a6e",
            "0b9c1a6e-5f",
            "github",
            "GITHUB",
        ] {
            let found = find_item(&items, asked).map(|item| item.name.as_str());
            assert_eq!(found.ok(), Some("GitHub"), "(asked {asked:?}): expected GitHub");
        }
        // Shorter than a listed id is too likely to begin several.
        let (reason, text) = message(find_item(&items, "0b9c1a6").unwrap_err());
        assert_eq!(reason, "unknown-item");
        assert_eq!(
            text,
            "(vault item): expected the id or the name of an item | received: \"0b9c1a6\"; \
             `chaveiro vault list` shows them"
        );
    }

    #[test]
    fn an_item_that_cannot_be_read_is_refused_with_its_reason_by_id_and_by_name() {
        let reason = "expected an id of its own | received: another's";
        let items = ["shared-id-0", "shared-id-1"]
            .map(|id| VaultItem { unreadable: Some(reason.into()), ..login_item(id, "GitHub") });
        for asked in ["shared-id-1", "shared-id", "GitHub"] {
            assert_eq!(
                message(find_item(&items, asked).unwrap_err()),
                ("unreadable-item", format!("(vault item \"GitHub\"): {reason}")),
                "(asked {asked:?})"
            );
        }
    }

    #[test]
    fn a_name_several_items_share_is_refused_with_each_of_them() {
        let mut work = login_item("item-2", "github");
        work.subtitle = Some("ana@work.example".into());
        let items = [
            login_item("item-1", "GitHub"),
            work,
            item_of(ItemType::SecureNote, "item-3", "Github"),
        ];

        let (reason, text) = message(find_item(&items, "GitHub").unwrap_err());

        assert_eq!(reason, "ambiguous-item");
        assert_eq!(
            text,
            "(vault item \"GitHub\"): expected one item | received: 3 of them; name one by its id:\n  \
             GitHub  ana  item-1\n  github  ana@work.example  item-2\n  Github  item-3"
        );
        // An id is never ambiguous.
        assert_eq!(
            find_item(&items, "item-3").map(|item| item.item_type).ok(),
            Some(ItemType::SecureNote)
        );
    }

    #[test]
    fn the_items_that_may_be_named_answer_as_the_whole_list_does() {
        let items = [
            login_item("0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10", "GitHub"),
            login_item("0b9c1a6e-ffff-4000-8000-000000000001", "github"),
            login_item("7f1e2d3c-0000-4000-8000-000000000002", "Mail"),
            login_item("7f1e2d3c-0000-4000-8000-000000000003", "0b9c1a6e"),
        ];
        let outcome = |items: &[VaultItem], asked: &str| {
            find_item(items, asked)
                .map(|item| item.id.clone())
                .map_err(|refusal| (refusal.reason, refusal.error.message))
        };
        for asked in [
            "0B9C1A6E-5F43-4D0A-9C1E-2A7F3B8D4E10",
            "0b9c1a6e",
            "0b9c1a6e-5f",
            "7f1e2d3c",
            "GITHUB",
            "mail",
            "0b9c1a6",
            "nothing",
        ] {
            let taken = may_be_named(asked);
            let kept: Vec<VaultItem> =
                items.iter().filter(|item| taken(&item.id, &item.name)).cloned().collect();
            assert!(kept.len() < items.len(), "(asked {asked:?}): expected others left out");
            assert_eq!(outcome(&kept, asked), outcome(&items, asked), "(asked {asked:?})");
        }
    }

    #[test]
    fn each_kind_of_item_has_its_named_fields_and_notes() {
        let cases = [
            (ItemType::Login, "username | uri | password | totp | notes"),
            (ItemType::SecureNote, "notes"),
            (ItemType::Card, "card-number | card-code | notes"),
            (ItemType::Identity, "ssn | passport-number | license-number | notes"),
            (ItemType::SshKey, "public-key | fingerprint | notes"),
            (ItemType::BankAccount, "account-number | pin | notes"),
            (ItemType::DriversLicense, "license-number | notes"),
            (ItemType::Passport, "passport-number | notes"),
            (ItemType::Unknown(42), "notes"),
        ];
        for (item_type, fields) in cases {
            let item = item_of(item_type, "item-1", "Thing");
            let (reason, text) = message(find_field(&item, "pasword").unwrap_err());
            assert_eq!(reason, "unknown-field");
            assert_eq!(
                text,
                format!(
                    "(vault item \"Thing\"): expected a field of {fields} | received: \"pasword\""
                ),
                "(item type {item_type:?})"
            );
        }
    }

    #[test]
    fn a_named_field_is_found_in_any_case_and_only_on_a_kind_that_holds_it() {
        let login = login_item("item-1", "GitHub");
        assert_eq!(
            find_field(&login, "TOTP").unwrap(),
            FoundField {
                name: "totp".into(),
                label: "TOTP code".into(),
                field: ItemField::Secret(SecretField::Totp)
            }
        );
        assert_eq!(find_field(&login, "uri").unwrap().field, ItemField::Uris);

        let card = item_of(ItemType::Card, "item-2", "Visa");
        assert_eq!(
            find_field(&card, "card-code").unwrap().field,
            ItemField::Secret(SecretField::CardCode)
        );
        assert_eq!(find_field(&card, "password").unwrap_err().reason, "unknown-field");
    }

    #[test]
    fn a_custom_field_is_found_by_its_own_name_and_a_linked_one_never() {
        let mut note = item_of(ItemType::SecureNote, "item-1", "Server");
        note.custom_fields = vec![
            custom("password", FieldKind::Hidden),
            custom("Recovery", FieldKind::Text),
            custom("recovery", FieldKind::Text),
            custom("Linked", FieldKind::Linked),
            custom("Twice", FieldKind::Text),
            custom("twice", FieldKind::Hidden),
            custom("twice", FieldKind::Boolean),
        ];

        // The kind holds no password, so the custom field of that name is the one.
        assert_eq!(
            find_field(&note, "password").unwrap(),
            FoundField {
                name: "password".into(),
                label: "field \u{201c}password\u{201d}".into(),
                field: ItemField::Secret(SecretField::CustomField(0))
            }
        );
        // The exact name first, then any case.
        assert_eq!(
            find_field(&note, "recovery").unwrap().field,
            ItemField::Secret(SecretField::CustomField(2))
        );
        assert_eq!(
            find_field(&note, "RECOVERY").map_err(message).unwrap_err(),
            (
                "ambiguous-field",
                "(vault item \"Server\"): expected one field named \"RECOVERY\" | received: 2 of them"
                    .into()
            )
        );
        assert_eq!(
            find_field(&note, "Twice").unwrap().field,
            ItemField::Secret(SecretField::CustomField(4))
        );
        let (reason, text) = message(find_field(&note, "Linked").unwrap_err());
        assert_eq!(reason, "unknown-field");
        assert_eq!(
            text,
            "(vault item \"Server\"): expected a field of notes | \"password\" | \"Recovery\" | \
             \"recovery\" | \"Twice\" | \"twice\" | \"twice\" | received: \"Linked\""
        );
    }

    #[test]
    fn an_item_without_a_name_is_shown_by_its_id() {
        let unnamed = item_of(ItemType::Login, "item-9", "");
        assert_eq!(shown_name(&unnamed), "item-9");
        let (_, text) = message(find_field(&unnamed, "nope").unwrap_err());
        assert!(text.starts_with("(vault item \"item-9\"): "), "received: {text}");
    }

    #[test]
    fn the_dialog_of_a_locked_vault_names_the_field_as_it_was_asked_for() {
        assert_eq!(label_of_asked_field("Password"), "password");
        assert_eq!(label_of_asked_field("card-number"), "card number");
        assert_eq!(label_of_asked_field("Recovery"), "field \u{201c}Recovery\u{201d}");
    }

    #[test]
    fn each_gate_asks_its_question_and_names_its_approval() {
        assert_eq!(gate_question(Gate::None), (None, "none"));
        assert_eq!(gate_question(Gate::Confirm), (Some(prompt::Ask::Confirm), "confirm"));
        assert_eq!(
            gate_question(Gate::Master),
            (Some(prompt::Ask::MasterPassword), "master-password")
        );
    }

    #[test]
    fn a_search_looks_at_the_name_the_subtitle_and_the_uris() {
        let matches = |item: &VaultItem, search| matches_search(item, &search_words(search));
        let item = login_item("item-1", "GitHub");
        for search in ["github", "hub", "ana", "github.example.com"] {
            assert!(matches(&item, search), "(search {search:?}): expected a match");
        }
        assert!(!matches(&item, "gitlab"));
        // Several words, in any order and from any of the texts.
        assert!(matches(&item, "ana GitHub"), "(search \"ana GitHub\"): expected a match");
        assert!(!matches(&item, "ana gitlab"));
        // The id is not text a person searches for.
        assert!(!matches(&item, "item-1"));
    }

    #[test]
    fn a_listed_item_keeps_what_a_list_shows_and_nothing_else() {
        let mut github = login_item("item-1", "GitHub");
        github.favorite = true;
        github.folder = Some("Work".into());
        github.stored_secrets = vec![SecretField::Password];
        let listed = listed(github, VaultKind::Bitwarden);
        assert_eq!(
            listed,
            chaveiro_proto::VaultItem {
                id: "item-1".into(),
                name: "GitHub".into(),
                item_type: VaultItemType::Login,
                subtitle: Some("ana".into()),
                uris: vec!["https://github.example.com".into()],
                favorite: true,
                folder: Some("Work".into()),
                filled_fields: Some(vec!["username".into(), "uri".into(), "password".into()]),
                custom_fields: Some(Vec::new()),
                edit_refusal: None,
                trash_refusal: None,
                card: None,
                identity: None,
                reprompt: false,
                password_hidden: false,
                attachments: Vec::new(),
            }
        );
        let kinds = [
            (ItemType::SecureNote, VaultItemType::SecureNote),
            (ItemType::Card, VaultItemType::Card),
            (ItemType::Identity, VaultItemType::Identity),
            (ItemType::SshKey, VaultItemType::SshKey),
            (ItemType::BankAccount, VaultItemType::BankAccount),
            (ItemType::DriversLicense, VaultItemType::DriversLicense),
            (ItemType::Passport, VaultItemType::Passport),
            (ItemType::Unknown(9), VaultItemType::Other),
        ];
        for (item_type, wire) in kinds {
            assert_eq!(item_type_on_the_wire(item_type), wire);
        }
    }

    #[test]
    fn filled_fields_are_the_named_ones_with_a_value_then_the_custom_ones() {
        let mut note = item_of(ItemType::SecureNote, "item-1", "Server");
        note.custom_fields = vec![
            custom("PIN", FieldKind::Hidden),
            custom("Unset", FieldKind::Text),
            custom("Linked", FieldKind::Linked),
        ];
        // A linked field may look stored to the vault; it has no value of its own.
        note.stored_secrets = vec![
            SecretField::Notes,
            SecretField::CustomField(0),
            SecretField::CustomField(2),
            // A secret its kind does not hold is never listed.
            SecretField::Password,
        ];
        assert_eq!(filled_fields(&note), ["notes", "PIN"]);

        let mut key = item_of(ItemType::SshKey, "item-2", "deploy");
        key.public_key = Some("ssh-ed25519 AAAA".into());
        key.fingerprint = Some(String::new());
        key.stored_secrets = vec![SecretField::SshPrivateKey];
        assert_eq!(filled_fields(&key), ["public-key"], "(empty fingerprint, private key)");

        let mut login = login_item("item-3", "Mail");
        login.username = Some(String::new());
        login.uris = vec![String::new()];
        assert!(filled_fields(&login).is_empty(), "received: {:?}", filled_fields(&login));
    }

    #[test]
    fn a_listed_item_names_every_custom_field_with_its_kind_filled_or_not() {
        let mut login = login_item("item-1", "GitHub");
        login.custom_fields = vec![
            custom("team", FieldKind::Text),
            custom("PIN", FieldKind::Hidden),
            custom("admin", FieldKind::Boolean),
            custom("user", FieldKind::Linked),
            custom("later", FieldKind::Unknown(7)),
        ];
        login.stored_secrets = vec![SecretField::CustomField(1)];
        let summary = |name: &str, kind| VaultFieldSummary { name: name.into(), kind };
        assert_eq!(
            listed(login, VaultKind::Bitwarden).custom_fields,
            Some(vec![
                summary("team", VaultFieldKind::Text),
                summary("PIN", VaultFieldKind::Hidden),
                summary("admin", VaultFieldKind::Boolean),
                summary("user", VaultFieldKind::Linked),
                summary("later", VaultFieldKind::Other),
            ]),
            "(custom fields): expected each one, empty ones included, by name and kind"
        );
    }

    #[test]
    fn a_plain_value_that_is_empty_counts_as_none() {
        assert!(plain_value(None).is_none());
        assert!(plain_value(Some(String::new())).is_none());
        let value = plain_value(Some("ana".into())).unwrap();
        assert_eq!((value.value.as_str(), value.seconds_remaining), ("ana", None));
    }
}
