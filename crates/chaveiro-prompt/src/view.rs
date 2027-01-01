// SPDX-License-Identifier: GPL-3.0-or-later

//! The words of the dialog.
//!
//! [`describe`] turns a request into everything the window shows. It is the only place
//! that decides wording, so the text can be read and tested without opening a window.

use chaveiro_i18n::tr;
use chaveiro_platform::local_time::SystemUtcOffsets;
use chaveiro_prompt_proto::{
    Action, Ask, CodeSource, EnclaveAccess, LoginChange, Origin, PromptRequest, QuickUnlockMode,
    Rejection, Subject,
};

mod changes;
mod controls;
mod headline;
mod item_facts;
mod origin;
mod warnings;

use changes::{
    collections_fact, database_setting_fact, field_words, login_change_facts, policy_change_fact,
    quoted, reloaded_key_fact, ssh_key_facts,
};
pub use controls::{COUNTDOWN_SECONDS, deny_label, label_changes_in, retention_label};
use controls::{
    burst_hello_label, burst_label, burst_starts_hello, decline_label, retention_options,
    secret_label, session_label, unlock_check_mode,
};
use headline::{headline, subject_line};
use item_facts::{
    database_facts, empty_trash_facts, export_facts, folder_facts, history_version_fact,
    import_facts, move_facts,
};
use origin::{
    certificate_fact, certificate_source_label, folder_fact, origin_fact, process_fact, unix_now,
};
pub(crate) use origin::{elide_end, elide_keeping_end, program_name, width_of};
use warnings::{
    unapproved_source_facts, warning, with_organization_warning, with_source_warning,
    with_unsure_device_warning,
};

/// The picture next to the headline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emblem {
    /// An SSH key, in an ordinary request.
    Key,
    /// The vault or one of its items.
    Vault,
    /// A request the user should stop and read.
    Caution,
}

/// One labelled line under the headline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// Short name of the fact, such as `From`.
    pub label: &'static str,
    /// The fact itself.
    pub value: String,
    /// True when the value deserves the user's attention.
    pub caution: bool,
}

/// One retention the user may pick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionOption {
    /// The value sent back to the daemon, such as `15m`.
    pub value: String,
    /// What the user reads, such as `15 min`.
    pub label: String,
}

/// Everything the window shows for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptView {
    /// The question, as one sentence.
    pub headline: String,
    /// The secret the request is about.
    pub subject: String,
    /// True when the subject names a vault's server: it wraps whole rather than losing its
    /// end, which tells one server from another. A database's path, kept to one line, can
    /// lose its file name at the end; a database whose source the user has not approved
    /// shows the path in the list too, where it wraps.
    pub subject_wraps: bool,
    /// The picture next to the headline.
    pub emblem: Emblem,
    /// Where the request comes from and who made it.
    pub facts: Vec<Fact>,
    /// A sentence for a request that is out of the ordinary; empty otherwise.
    pub warning: String,
    /// Label of the password field, when the request asks for a secret.
    pub secret_label: Option<String>,
    /// Label of the second field a new password is typed again in; `None` for any other
    /// secret. The dialog sends the password only once both fields match.
    pub confirm_label: Option<String>,
    /// True when what is typed in that field is shown instead of dots: a one-time code is
    /// read off another screen and is worthless a minute later.
    pub secret_shown: bool,
    /// The retentions on offer, shortest first; empty when the user has no choice.
    pub retention: Vec<RetentionOption>,
    /// Index of the retention selected when the window opens.
    pub retention_default: usize,
    /// Text of the button that approves.
    pub approve_label: &'static str,
    /// Text of the button that refuses: `Deny` for a request somebody else made, `Cancel`
    /// for something the user set out to do.
    pub decline_label: &'static str,
    /// Text of the "allow this process for a while" button, when the request offers it.
    pub burst_label: Option<String>,
    /// The button of a signing session; `None` when the request offers none.
    pub session_label: Option<String>,
    /// Text of the same button while pressing it starts Windows Hello: in the dialog of a
    /// key whose vault is locked, with the password field empty. `None` when it never does.
    pub burst_hello_label: Option<String>,
    /// One line about quick unlock shown above the password field, such as why it just
    /// turned off; empty when the request carries none or asks for no secret.
    pub quick_unlock_notice: String,
    /// True when the dialog offers Windows Hello in place of the password: an unlock that
    /// carries a quick unlock check. See [`PromptView::opens_on_hello`] for when it starts.
    pub offers_hello: bool,
    /// True when that check is the daemon's own, Touch ID: the button says so, nothing
    /// starts without a press, and the press only tells the daemon to ask. Only with
    /// `offers_hello`.
    pub offers_touch_id: bool,
    /// True when the request asks for the unlock alone, so Windows Hello may start without
    /// a press. A signature whose key unlocks the vault asks for the use of the key too:
    /// its Windows Hello waits for the button, whose press is the approval a click on
    /// Sign would give.
    pub hello_starts_unpressed: bool,
    /// True when the request is about a vault whose source the user has not approved (see
    /// [`PromptRequest::unapproved_source`]): the password field does not take the keyboard
    /// as the dialog opens, so typing it is a step of its own.
    pub source_unapproved: bool,
}

impl PromptView {
    /// True when the keyboard should start on the deny button instead of the approve one.
    ///
    /// Enter approves a routine request, because that is what the user does many times a
    /// day. A request marked for caution has to be read first, so there Enter denies. With
    /// a password field the keyboard starts in the field, unless the vault's source is not
    /// one the user approved: a password typed out of habit would go to it, so the user
    /// moves to the field once they read where it goes.
    #[must_use]
    pub fn starts_on_deny(&self) -> bool {
        self.emblem == Emblem::Caution && (self.secret_label.is_none() || self.source_unapproved)
    }

    /// True when the approving buttons stay disabled until the end of the list of facts has
    /// been on screen, should the list be too long to show whole.
    ///
    /// A request marked for caution may carry its reason anywhere in the list: a reload
    /// lists each key before its changes, so the loosening lines cannot all be moved to the
    /// top without losing which key they belong to. A routine request has nothing to hide
    /// below the fold, so it is never held back.
    #[must_use]
    pub fn must_read_to_end(&self) -> bool {
        self.emblem == Emblem::Caution
    }

    /// True when the keyboard should start on the list of facts: the list scrolls in its own
    /// box (`list_scrolls`) and must be read to the end, and there is no password field to
    /// type in. The arrow and page keys then scroll it, and Tab moves on to the buttons.
    ///
    /// Not when the region above the buttons scrolls too (`region_scrolls`, on a very short
    /// screen): the focus would scroll the question and the warning out of view before they
    /// are read. The keyboard starts on deny then, and Tab or Page Down still reach the list.
    #[must_use]
    pub fn starts_on_list(&self, list_scrolls: bool, region_scrolls: bool) -> bool {
        list_scrolls && !region_scrolls && self.must_read_to_end() && self.secret_label.is_none()
    }

    /// True when the dialog opens on Windows Hello and starts it at once, with the password
    /// field behind a button. Only in a window that opened active (`opened_active`): with
    /// face recognition, starting it in a window the user is not looking at would unlock
    /// with no deliberate act, and a PIN typed for it could land in another program. A
    /// window opened inactive starts on the password field and offers Windows Hello on a
    /// button instead.
    ///
    /// Never for a signature, a login or another use of a key: the dialog approves that
    /// use, and the key's gate may want a deliberate click for it. There Windows Hello
    /// waits for its button, held as the approving buttons are (see
    /// [`PromptView::hello_starts_unpressed`]).
    #[must_use]
    pub fn opens_on_hello(&self, opened_active: bool) -> bool {
        self.offers_hello && self.hello_starts_unpressed && opened_active
    }

    /// True when the dialog shows the button that starts Windows Hello: it offers it, and
    /// did not start it as it opened.
    #[must_use]
    pub fn offers_hello_button(&self, opened_active: bool) -> bool {
        self.offers_hello && !self.opens_on_hello(opened_active)
    }

    /// The line under a list that must still be read, saying why the approving button is
    /// disabled.
    #[must_use]
    pub fn read_to_end_hint(&self) -> String {
        tr!("Scroll to the end of the list to enable {button}.", button = self.approve_label)
    }

    /// The muted line under the buttons that says what the keys do where the keyboard
    /// starts: on the list (`on_list`, see [`PromptView::starts_on_list`]), on the deny
    /// button, or on the approving button or the password field.
    #[must_use]
    pub fn keyboard_hint(&self, on_list: bool) -> String {
        // The button words are verbs in the infinitive in every language of the catalog, so
        // lowercased they read after "to" ("para").
        let decline = self.decline_label.to_lowercase();
        if on_list {
            tr!("End shows the rest \u{b7} Esc to {decline}", decline = decline)
        } else if self.starts_on_deny() {
            // Enter presses the deny button the keyboard starts on.
            tr!("Enter or Esc to {decline}", decline = decline)
        } else {
            tr!(
                "Enter to {approve} \u{b7} Esc to {decline}",
                approve = self.approve_label.to_lowercase(),
                decline = decline
            )
        }
    }
}

/// What the line under the buttons says while approving input is held back; see
/// [`crate::grace`].
#[must_use]
pub fn hold_hint() -> &'static str {
    tr!("Held for a moment, so a stray key or click can\u{2019}t answer")
}

/// What it says while only keys are held, after the window is activated again or while
/// someone is typing: a click answers at once then.
#[must_use]
pub fn key_hold_hint() -> &'static str {
    tr!("Keys held for a moment, so a stray key can\u{2019}t answer")
}

/// The tallest the dialog may be, in logical pixels, when the system does not say how much
/// room the screen has. It fits a 1366 x 768 screen with a taskbar.
pub const FALLBACK_HEIGHT_LIMIT: f32 = 640.0;

/// Room left on the screen by a dialog that fills it, in logical pixels: its title bar,
/// which the system adds outside the content, and a gap above and below so it still reads
/// as a window and not as a screen of its own.
const SCREEN_MARGIN: f32 = 96.0;

/// The dialog never gets shorter than this, in logical pixels, however small the screen
/// claims to be. When the question, the warning and the list at its smallest do not fit
/// above the buttons, they scroll together and the buttons stay in the window.
const SMALLEST_HEIGHT_LIMIT: f32 = 320.0;

/// The tallest the dialog may be, given the height of the work area of its screen in
/// logical pixels, when the system reports one. Past it the list of facts scrolls.
#[must_use]
pub fn dialog_height_limit(work_area_height: Option<f32>) -> f32 {
    work_area_height
        .map_or(FALLBACK_HEIGHT_LIMIT, |height| (height - SCREEN_MARGIN).max(SMALLEST_HEIGHT_LIMIT))
}

/// How far the user has read down the list of facts.
///
/// It remembers that the end of the list has been on screen, so scrolling back up does not
/// take the approval away again.
#[derive(Debug, Default)]
pub struct ListReading {
    reached_end: bool,
}

/// Distance from the end, in logical pixels, that counts as the end: scrolling stops on
/// fractional pixels at some scales.
const END_SLACK: f32 = 2.0;

impl ListReading {
    /// Records that the list shows `visible` pixels starting `offset` pixels below its top,
    /// out of `total`, and returns whether its end has been on screen at any point. A list
    /// that fits its box has been read to the end as soon as it is shown.
    pub fn observe(&mut self, offset: f32, visible: f32, total: f32) -> bool {
        if offset + visible >= total - END_SLACK {
            self.reached_end = true;
        }
        self.reached_end
    }
}

/// Describes `request` in the words the window shows.
#[must_use]
pub fn describe(request: &PromptRequest) -> PromptView {
    describe_for_home(request, std::env::home_dir().as_deref().and_then(|home| home.to_str()))
}

/// Like [`describe`], with the home folder of the user whose dialog this is given, so that
/// a folder under it can be shown as `~`.
#[must_use]
pub fn describe_for_home(request: &PromptRequest, home: Option<&str>) -> PromptView {
    let unusual_origin = matches!(
        request.origin,
        Origin::Container { .. } | Origin::Forwarded { .. } | Origin::Unknown
    );
    let unrecognized = matches!(request.action, Action::SshUnrecognized);
    let loosening = match &request.action {
        Action::ChangePolicy { changes } | Action::ChangeDatabaseSettings { changes } => {
            changes.iter().any(|change| change.loosens)
        }
        // The daemon asks about a reload only when it loosens something.
        Action::ReloadConfiguration { .. } => true,
        // Quick unlock trades some of the vault's protection for convenience.
        Action::EnableQuickUnlock { .. } => true,
        // A source the baseline does not name goes on to receive the vault's secrets.
        Action::ApproveVaultSources { .. } => true,
        Action::SaveSshKey { policy, .. } | Action::RestoreSshKey { policy, .. } => {
            policy.iter().any(|setting| setting.caution)
        }
        // An SSH key item's edit that loosens the policy it carries.
        Action::SaveItem { changes, .. } => {
            changes.iter().any(|change| matches!(change, LoginChange::Policy { loosens: true, .. }))
        }
        // The item ends up in a vault that guards it less.
        Action::MoveItem { looser, .. } => *looser,
        _ => false,
    };
    // Nothing brings a deleted item back: the dialog is read first, as one that loosens.
    let deletes_for_good = matches!(
        request.action,
        Action::DeleteItem
            | Action::DeleteFolder { .. }
            // The folder does not come back, and its items lose their place.
            | Action::DeleteFolderKeepingItems { .. }
            | Action::EmptyTrash { .. }
            | Action::RemoveHistory { .. }
            | Action::DeleteTpmKey { key_stays: false }
            // The blob in the entry is the only way back to the key.
            | Action::DeleteEnclaveKey
            | Action::MoveItem { deletes_for_good: true, .. }
    );
    // Every secret in a file that anyone can read.
    let unencrypted = matches!(request.action, Action::ExportItems { unencrypted: true, .. });
    // A password typed for a source the user did not approve may go to whoever chose it.
    // The approval of a source is the same hazard turned around: the password typed in it
    // is what approves, so the keyboard starts on Cancel too.
    let source_unapproved = request.unapproved_source.is_some()
        || matches!(request.action, Action::ApproveVaultSources { .. });
    let emblem = if unusual_origin
        || unrecognized
        || loosening
        || deletes_for_good
        || source_unapproved
        || unencrypted
    {
        Emblem::Caution
    } else if matches!(request.subject, Subject::SshKey { .. }) {
        Emblem::Key
    } else {
        Emblem::Vault
    };

    // A policy edit is read change by change, before anything about who asked; a reload
    // key by key, each followed by its changes.
    let mut facts: Vec<Fact> = match &request.action {
        Action::ChangePolicy { changes } => changes.iter().map(policy_change_fact).collect(),
        Action::ChangeDatabaseSettings { changes } => {
            changes.iter().map(database_setting_fact).collect()
        }
        Action::ReloadConfiguration { keys, settings, .. } => keys
            .iter()
            .flat_map(|key| {
                std::iter::once(reloaded_key_fact(key))
                    .chain(key.changes.iter().map(policy_change_fact))
            })
            // After a key's changes, settings would read as that key's: a line of their
            // own opens them. Alone, the headline already says what they are.
            .chain((!keys.is_empty() && !settings.is_empty()).then_some(Fact {
                label: tr!("Settings"),
                value: tr!("the agent and the vault").into(),
                caution: false,
            }))
            .chain(settings.iter().map(policy_change_fact))
            .collect(),
        // Each vault with the source it would read, whole: the user approves what the
        // line says.
        Action::ApproveVaultSources { sources } => sources
            .iter()
            .map(|source| Fact {
                label: tr!("Vault"),
                value: tr!(
                    "{vault} reads {identity}",
                    vault = source.vault,
                    identity = source.identity
                ),
                caution: true,
            })
            .collect(),
        Action::SaveLogin { changes, .. } | Action::SaveItem { changes, .. } => {
            login_change_facts(changes)
        }
        Action::SaveSshKey { algorithm, fingerprint, policy, folder } => {
            let mut facts = ssh_key_facts(algorithm, fingerprint.as_deref(), policy);
            // After the key's own lines and before its policy, as the type and fingerprint
            // say what it is and the folder where it goes.
            if let Some(folder) = folder {
                facts.insert(
                    2,
                    Fact { label: tr!("Folder"), value: quoted(folder), caution: false },
                );
            }
            facts
        }
        Action::FillInBrowser { profile, until_locked, .. } => {
            let mut lines =
                vec![Fact { label: tr!("Browser"), value: quoted(profile), caution: false }];
            if *until_locked {
                lines.push(Fact {
                    label: tr!("Allowed"),
                    value: tr!("on this site until the vault locks").into(),
                    caution: false,
                });
            }
            lines
        }
        Action::PairBrowser { fingerprint, .. } => {
            vec![Fact { label: tr!("Key"), value: fingerprint.clone(), caution: false }]
        }
        // Each field, and the variable its value arrives in.
        Action::RunProgram { fields } => fields
            .iter()
            .map(|field| Fact {
                label: tr!("Value"),
                value: tr!(
                    "{field} of \u{201c}{item}\u{201d} as {variable}",
                    field = field_words(&field.field).bare,
                    item = field.item,
                    variable = field.variable
                ),
                caution: false,
            })
            .collect(),
        Action::RestoreSshKey { algorithm, fingerprint, policy } => {
            ssh_key_facts(algorithm, Some(fingerprint), policy)
        }
        Action::CreateDatabase { .. } | Action::ChangeMasterKey { .. } => {
            database_facts(&request.action)
        }
        Action::MoveItem { from, to, into, changes, left_behind, looser, .. } => {
            move_facts(from, to, into.as_deref(), *looser, changes, left_behind)
        }
        Action::RenameFolder { .. }
        | Action::MoveFolder { .. }
        | Action::TrashFolder { .. }
        | Action::DeleteFolder { .. }
        | Action::DeleteFolderKeepingItems { .. }
        | Action::CreateFolder
        | Action::RestoreFolder { .. } => folder_facts(&request.action, &request.subject),
        Action::EmptyTrash { items, folders } => empty_trash_facts(*items, *folders),
        // The words are the program's choice, and what the answer tells depends on them.
        Action::SearchSecrets { words } => {
            vec![Fact { label: tr!("Searching for"), value: quoted(words), caution: false }]
        }
        Action::ImportItems { file, counts, left_out } => import_facts(file, counts, left_out),
        Action::ExportItems { file, unencrypted, counts, left_out } => {
            export_facts(file, *unencrypted, counts, left_out)
        }
        Action::RestoreHistory { number, saved, fields } => {
            let mut lines = vec![history_version_fact(*number, saved.as_deref())];
            if !fields.is_empty() {
                lines.push(Fact {
                    label: tr!("Changes"),
                    value: fields.join(", "),
                    caution: false,
                });
            }
            lines
        }
        Action::RemoveHistory { number, versions, saved } => match number {
            // What goes is the cost of the write: it reads as one.
            Some(number) => {
                vec![Fact { caution: true, ..history_version_fact(*number, saved.as_deref()) }]
            }
            None => vec![Fact {
                label: tr!("Versions deleted"),
                value: versions.to_string(),
                caution: true,
            }],
        },
        Action::CreateTpmKey { pin, .. } => vec![
            Fact {
                label: tr!("Type"),
                value: tr!("ECDSA P-256, made in the TPM").into(),
                caution: false,
            },
            Fact {
                label: tr!("PIN"),
                value: if *pin {
                    tr!("asked for at each signature").into()
                } else {
                    tr!("none").into()
                },
                caution: false,
            },
        ],
        Action::CreateEnclaveKey { access } => vec![
            Fact {
                label: tr!("Type"),
                value: tr!("ECDSA P-256, made in the Secure Enclave").into(),
                caution: false,
            },
            Fact {
                label: tr!("Each signature asks for"),
                value: match access {
                    EnclaveAccess::Presence => tr!("Touch ID or the login password").into(),
                    EnclaveAccess::Biometry => tr!("Touch ID only").into(),
                },
                caution: false,
            },
        ],
        // Which key goes: its name is in the subject line, its fingerprint is what a server
        // lists.
        Action::DeleteEnclaveKey => match &request.subject {
            Subject::SshKey { fingerprint, .. } => {
                vec![Fact { label: tr!("Fingerprint"), value: fingerprint.clone(), caution: true }]
            }
            _ => Vec::new(),
        },
        Action::DeleteTpmKey { key_stays } => match &request.subject {
            // The key stays when the TPM's is another one: the fingerprint is only a name then.
            Subject::SshKey { fingerprint, .. } => vec![Fact {
                label: tr!("Fingerprint"),
                value: fingerprint.clone(),
                caution: !key_stays,
            }],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    if let Some(CodeSource::SecurityKey { relying_party }) = &request.code_source {
        facts.push(Fact {
            label: tr!("Security key"),
            value: tr!(
                "after Log in, touch it: it signs in to {relying_party}",
                relying_party = relying_party
            ),
            caution: false,
        });
    }
    // Where a new item of an organization goes decides who sees it: before what it holds.
    if let Subject::NewOrganizationItem { collections, .. } = &request.subject {
        facts.insert(0, collections_fact(collections));
    }
    // Beside several vaults the daemon names the one meant: first, since the rest of the
    // dialog is about something in it.
    if let Some(vault) = &request.vault {
        facts.insert(0, Fact { label: tr!("Vault"), value: vault.clone(), caution: false });
    }
    // Where the secret goes comes before anything else in the list, the vault included.
    if let Some(unapproved) = &request.unapproved_source {
        facts.splice(0..0, unapproved_source_facts(unapproved));
    }
    facts.push(origin_fact(&request.origin));
    if let Some(process) = &request.process {
        facts.push(process_fact(process, &request.origin));
        facts.extend(folder_fact(process, &request.origin, home));
    }
    if let Action::SshLogin { certificate: Some(certificate), .. } = &request.action {
        facts.push(certificate_fact(certificate, unix_now(), &SystemUtcOffsets));
        if certificate.client_presented {
            facts.push(Fact {
                label: certificate_source_label(),
                value: tr!("the client, not chaveiro").to_owned(),
                caution: true,
            });
        }
    }
    if let Action::SshLogin { host: None, host_key_fingerprint: Some(fingerprint), .. } =
        &request.action
    {
        facts.push(Fact { label: tr!("Server key"), value: fingerprint.clone(), caution: false });
    }

    let (retention, retention_default) = retention_options(request);
    let secret_label = secret_label(request);
    // The line sits above the password field; with none, there is nowhere to put it.
    let quick_unlock_notice = request
        .quick_unlock_notice
        .as_deref()
        .filter(|_| secret_label.is_some())
        .unwrap_or_default()
        .trim()
        .to_owned();
    PromptView {
        headline: headline(&request.action, &request.subject),
        subject: subject_line(&request.subject),
        subject_wraps: matches!(request.subject, Subject::Vault { .. }),
        emblem,
        facts,
        warning: with_source_warning(
            request.unapproved_source.as_ref(),
            with_organization_warning(
                &request.subject,
                with_unsure_device_warning(
                    request,
                    warning(&request.origin, &request.action, unrecognized, loosening),
                ),
            ),
        ),
        secret_label,
        confirm_label: (request.ask == Ask::NewPassword).then(|| {
            if request.action == Action::ExportPassword {
                tr!("The same password again").to_owned()
            } else {
                tr!("The new master password again").to_owned()
            }
        }),
        quick_unlock_notice,
        secret_shown: request.ask == Ask::Code,
        retention,
        retention_default,
        // The verb of the headline, so the button answers the question it asks. No
        // catch-all: a new kind of request names its own.
        approve_label: match request.action {
            Action::SshLogin { .. } => tr!("Log in"),
            Action::SshSignature { .. } | Action::SshUnrecognized => tr!("Sign"),
            Action::Unlock => tr!("Unlock"),
            Action::Login => tr!("Log in"),
            Action::Reveal => tr!("Reveal"),
            Action::SearchSecrets { .. } => tr!("Search"),
            Action::RunProgram { .. } | Action::RevealForGit { .. } => tr!("Allow"),
            Action::FillInBrowser { .. } => tr!("Fill"),
            Action::PairBrowser { .. } => tr!("Pair"),
            Action::ChangePolicy { .. } | Action::ChangeDatabaseSettings { .. } => tr!("Save"),
            Action::ReloadConfiguration { first_vault: true, .. } => tr!("Set up"),
            Action::ReloadConfiguration { .. } => tr!("Load"),
            Action::ApproveVaultSources { .. } => tr!("Approve"),
            Action::SaveLogin { .. } | Action::SaveSshKey { .. } | Action::SaveItem { .. } => {
                tr!("Save")
            }
            Action::TrashItem | Action::TrashFolder { .. } => tr!("Move to trash"),
            Action::DeleteFolderKeepingItems { .. } => tr!("Delete folder"),
            Action::DeleteItem
            | Action::DeleteFolder { .. }
            | Action::RemoveHistory { .. }
            | Action::DeleteEnclaveKey
            | Action::DeleteTpmKey { key_stays: false } => tr!("Delete for good"),
            Action::DeleteTpmKey { key_stays: true } => tr!("Remove the entry"),
            Action::EmptyTrash { .. } => tr!("Empty for good"),
            Action::RestoreItem
            | Action::RestoreSshKey { .. }
            | Action::RestoreFolder { .. }
            | Action::RestoreHistory { .. } => tr!("Restore"),
            Action::RenameFolder { .. } => tr!("Rename"),
            Action::EnableQuickUnlock { .. } => tr!("Turn on"),
            Action::CreateDatabase { .. } => tr!("Create"),
            Action::CreateTpmKey { confirming_pin: true, .. }
            | Action::ChooseQuickUnlockPin { confirming: true } => tr!("Confirm"),
            Action::ChooseQuickUnlockPin { confirming: false } => tr!("Continue"),
            Action::UnlockWithPin => tr!("Unlock"),
            Action::CreateTpmKey { confirming_pin: false, .. }
            | Action::CreateEnclaveKey { .. }
            | Action::CreateFolder => tr!("Create"),
            Action::ChangeMasterKey { .. } => tr!("Change key"),
            Action::MoveItem { into: Some(_), .. } => tr!("Merge"),
            Action::MoveItem { .. } | Action::MoveFolder { .. } => tr!("Move"),
            Action::OpenImport => tr!("Open"),
            Action::ImportItems { .. } => tr!("Import"),
            Action::ExportItems { .. } | Action::ExportPassword => tr!("Export"),
        },
        decline_label: decline_label(&request.action),
        offers_hello: unlock_check_mode(request).is_some(),
        offers_touch_id: unlock_check_mode(request) == Some(QuickUnlockMode::UnlockInDaemon),
        // Windows Hello would unlock what the user has not read about yet: it waits for its
        // button, as the password waits for its field. Touch ID's sheet does not say who
        // asked, so it always waits.
        hello_starts_unpressed: matches!(request.action, Action::Unlock)
            && !source_unapproved
            && unlock_check_mode(request) == Some(QuickUnlockMode::Unlock),
        source_unapproved,
        session_label: session_label(request),
        burst_label: burst_label(request),
        burst_hello_label: burst_hello_label(request).filter(|_| burst_starts_hello(request)),
    }
}

/// What the error line says while the two fields of a new password differ.
#[must_use]
pub fn new_passwords_differ() -> &'static str {
    tr!("The two passwords differ. Type the same password in both fields.")
}

/// What the error line says after the daemon refused an answer: `message` in the language of
/// the dialog when it is the English of a reason the daemon names, else as it came (a
/// sentence with a number in it, the line of a check, a sentence of a newer daemon).
///
/// The reason is not on the wire of a prompter, so it is found by the English words: a
/// prompter that read a field it did not know would fail the verdict, and a retry would end
/// as a denial.
#[must_use]
pub fn rejection_words(message: &str) -> String {
    Rejection::from_english(message)
        .and_then(|reason| crate::rejection::rejection_words(&reason))
        .unwrap_or_else(|| message.to_owned())
}

#[cfg(test)]
mod tests;
