// SPDX-License-Identifier: GPL-3.0-or-later

//! The words of the dialog.
//!
//! [`describe`] turns a request into everything the window shows. It is the only place
//! that decides wording, so the text can be read and tested without opening a window.

use std::borrow::Cow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chaveiro_core::display_text::without_disguises;
use chaveiro_core::duration::parse_duration;
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::source_words::{Fit, server_words};
use chaveiro_core::timestamp::local_time_words;
use chaveiro_i18n::{tr, trn};
use chaveiro_platform::local_time::{SystemUtcOffsets, UtcOffsets};
use chaveiro_prompt_proto::{
    Action, Ask, CodeSource, EnclaveAccess, FieldBecomes, FieldKindChange, ItemKind, ItemPart,
    KeyPolicyChanges, KeySource, LeftBehind, LoginCertificate, LoginChange, Origin, PolicyChange,
    PolicySetting, Process, PromptRequest, QuickUnlockMode, Rejection, Subject, TransferCounts,
    TransferLeft, TransferLoss, UnapprovedVaultSource,
};

use crate::policy_terms::{burst_words, origin_list_words, prompt_mode_words, relock_list_words};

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

// The warnings are part of the security model: a translation keeps every condition and
// consequence of the English sentence, and the pt-BR catalog says they await review by a
// native speaker.
fn forwarded_warning() -> &'static str {
    tr!(
        "This request comes from another machine through agent forwarding. Allow it only if you started it."
    )
}

fn unknown_origin_warning() -> &'static str {
    tr!("The client did not say where this request comes from. It may come from another machine.")
}

fn container_warning() -> &'static str {
    tr!(
        "This request comes from inside a container, not from a program on this computer. Allow it only if you started it."
    )
}

fn unrecognized_warning() -> &'static str {
    tr!("This is neither a login nor a file signature. Deny it unless you know what is asking.")
}

fn loosening_warning() -> &'static str {
    tr!(
        "This change makes the key ask for less or answer more places. Save it only if you are changing this key's policy yourself, now."
    )
}

fn loose_restored_key_warning() -> &'static str {
    tr!(
        "Once restored, this key asks for less or answers more places than a vault key does by default. Restore it only if you are bringing it back yourself, now."
    )
}

fn loose_new_key_warning() -> &'static str {
    tr!(
        "This key will ask for less or answer more places than a vault key does by default. Save it only if you are creating this key yourself, now."
    )
}

fn delete_for_good_warning() -> &'static str {
    tr!(
        "This database has its recycle bin turned off, so the item is deleted for good and cannot be restored."
    )
}

fn delete_folder_for_good_warning() -> &'static str {
    tr!(
        "This database has its recycle bin turned off, so the folder and every item and folder in it are deleted for good and cannot be restored."
    )
}

fn delete_folder_keeping_items_warning() -> &'static str {
    tr!(
        "The folder is deleted and cannot be restored. Its items are not deleted: they stay, in no folder."
    )
}

fn database_loosening_warning() -> &'static str {
    tr!(
        "The new key derivation costs less to run, so the master password is cheaper to guess for whoever gets the file. Change it only if you are doing it yourself, now."
    )
}

fn restore_history_warning() -> &'static str {
    tr!("The item as it is now goes into its history, so restoring that version brings it back.")
}

fn remove_history_warning() -> &'static str {
    tr!(
        "The versions deleted are gone for good, and so are the passwords in them. Nothing restores them."
    )
}

fn delete_tpm_key_warning(key_stays: bool) -> &'static str {
    if key_stays {
        tr!(
            "The TPM holds a key under this name that is not the one this entry lists. It stays in the TPM; only the entry is removed."
        )
    } else {
        tr!(
            "The key is deleted from the TPM for good. It cannot be made again, and a server that lets its public key in stops letting you in."
        )
    }
}

fn create_tpm_key_warning(with_pin: bool) -> &'static str {
    if with_pin {
        tr!(
            "The key is made in the TPM and cannot be copied out of it. Nobody can read the PIN back, and each wrong PIN counts toward the TPM's lockout, which blocks the PINs of every program on this computer for a while."
        )
    } else {
        tr!("The key is made in the TPM and cannot be copied out of it.")
    }
}

fn delete_enclave_key_warning() -> &'static str {
    tr!(
        "The entry holds the only wrapped copy of the key, and it is removed with it. The key cannot be made again, and a server that lets its public key in stops letting you in."
    )
}

fn create_enclave_key_warning(access: EnclaveAccess) -> &'static str {
    match access {
        EnclaveAccess::Presence => tr!(
            "The key is made in the Secure Enclave and cannot be copied out of it. The configuration keeps a wrapped copy that only this Mac's chip can open, so the key does not work on another Mac."
        ),
        EnclaveAccess::Biometry => tr!(
            "The key is made in the Secure Enclave and cannot be copied out of it. The configuration keeps a wrapped copy that only this Mac's chip can open. Enrolling another finger in Touch ID makes the key unusable for good."
        ),
    }
}

fn empty_trash_warning() -> &'static str {
    tr!(
        "Everything in the recycle bin is deleted for good and cannot be restored. The file records the deletions, so a program that syncs it deletes them too."
    )
}

fn move_deletes_warning() -> &'static str {
    tr!(
        "The database the item leaves has its recycle bin turned off, so once the copy reads back the original is deleted for good."
    )
}

fn looser_move_warning() -> &'static str {
    tr!(
        "The vault the item goes to asks less before it releases a secret than the one it leaves. Move it only if you meant to."
    )
}

fn first_vault_warning() -> &'static str {
    tr!(
        "chaveiro adds this vault to the configuration file and opens it. Set it up only if you asked for this just now and the server or file below is the one you chose. Cancel writes nothing."
    )
}

fn reload_warning() -> &'static str {
    tr!(
        "The configuration file was edited, and it makes these keys or settings ask for less or answer more places. Load it only if you edited it yourself, now. Cancel keeps the configuration in force."
    )
}

/// Who else a write to an organization's item reaches, before `other`, the warning the
/// request has anyway.
fn with_organization_warning(subject: &Subject, other: String) -> String {
    let shared = match subject {
        Subject::OrganizationItem { .. } => {
            tr!("The item belongs to an organization: the change reaches its other members.")
                .to_owned()
        }
        Subject::NewOrganizationItem { collections, .. } => trn!(
            "Everybody with access to this collection will see the item.",
            "Everybody with access to these collections will see the item.",
            u64::try_from(collections.len()).unwrap_or(u64::MAX)
        ),
        _ => return other,
    };
    if other.is_empty() { shared } else { format!("{shared} {other}") }
}

/// What the dialog of a vault whose source the user has not approved warns of, before
/// `other`, the warning it has anyway: the source may be someone else's, waiting for the
/// password. The sources themselves open the list (see [`unapproved_source_facts`]): in
/// the sentence, a long server or path would push the field off a small screen.
fn with_source_warning(unapproved: Option<&UnapprovedVaultSource>, other: String) -> String {
    let Some(unapproved) = unapproved else { return other };
    let source = if unapproved.approved.is_some() {
        changed_source_warning()
    } else if unapproved.unverified {
        unverified_source_warning()
    } else {
        new_source_warning()
    };
    if other.is_empty() { source.to_owned() } else { format!("{source} {other}") }
}

fn changed_source_warning() -> &'static str {
    tr!(
        "The configuration file now points this vault elsewhere than you approved, and whoever did may be waiting for your password. Go on only if you made this change yourself."
    )
}

fn unverified_source_warning() -> &'static str {
    tr!(
        "The configuration file names this vault, but the agent has not yet checked that you approved it, and a program could have written it. Go on only if you expected to type this password here."
    )
}

fn new_source_warning() -> &'static str {
    tr!(
        "No configuration you approved names this vault, and whoever added it may be waiting for your password. Go on only if you added it yourself."
    )
}

/// What the PIN dialog of a security key says when its device may not be the key's, before
/// `other`, the warning the request has anyway.
fn with_unsure_device_warning(request: &PromptRequest, other: String) -> String {
    if !request.pin_device_may_lack_key {
        return other;
    }
    let unsure = tr!(
        "The security key plugged in does not say whether it holds this key. Check that it is the right one: a wrong PIN costs it a try."
    );
    if other.is_empty() { unsure.to_owned() } else { format!("{unsure} {other}") }
}

/// The lines that open the list of a vault whose source the user has not approved: what it
/// reads now, and what the configuration they last approved had it read.
fn unapproved_source_facts(unapproved: &UnapprovedVaultSource) -> Vec<Fact> {
    let mut facts =
        vec![Fact { label: tr!("Reads now"), value: unapproved.source.clone(), caution: true }];
    if let Some(approved) = &unapproved.approved {
        facts.push(Fact { label: tr!("Approved"), value: approved.clone(), caution: false });
    }
    facts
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

/// The text of the burst button: "Allow ssh for 30 s", or "Allow for 30 s" when the request
/// names no process. `None` when the request offers no burst. Whole sentences, not an
/// allowance glued to a verb: the order of the words differs between languages.
fn burst_label(request: &PromptRequest) -> Option<String> {
    request.burst_seconds.map(|seconds| {
        let span = human_span(u64::from(seconds), "s");
        // A field is read by `chaveiro`, and what the allowance covers is what runs under
        // the program that started it.
        let allowed = request.process.as_ref().map(|process| {
            match (&request.action, process.ancestors.first()) {
                (Action::Reveal, Some(parent)) => parent,
                _ => &process.name,
            }
        });
        match allowed {
            Some(name) => {
                tr!("Allow {program} for {span}", program = program_name(name), span = span)
            }
            None => tr!("Allow for {span}", span = span),
        }
    })
}

/// The text of the signing session button, which says what is signed, for which program and
/// for how long. `None` when the request offers none, or is no file signature.
fn session_label(request: &PromptRequest) -> Option<String> {
    let offer = request.sign_session.as_ref()?;
    let Action::SshSignature { namespace } = &request.action else { return None };
    // "1 hour" rather than "3600 s".
    let span = retention_label(&chaveiro_core::duration::format_duration(Duration::from_secs(
        u64::from(offer.seconds),
    )));
    let program = program_name(&offer.program);
    Some(if namespace == "git" {
        tr!("Let {program} sign Git commits for {span}", program = program, span = span)
    } else {
        let namespace = without_disguises(namespace);
        tr!(
            "Let {program} sign \u{201c}{namespace}\u{201d} files for {span}",
            program = program,
            namespace = namespace,
            span = span
        )
    })
}

/// The mode of the request's check when it answers an unlock: run in the dialog (Windows
/// Hello) or by the daemon (Touch ID). `None` without a check, and for the check of
/// turning quick unlock on.
fn unlock_check_mode(request: &PromptRequest) -> Option<QuickUnlockMode> {
    request
        .quick_unlock
        .as_ref()
        .map(|check| check.mode)
        .filter(|mode| matches!(mode, QuickUnlockMode::Unlock | QuickUnlockMode::UnlockInDaemon))
}

/// The text of the same button while pressing it starts Windows Hello, or Touch ID.
fn burst_hello_label(request: &PromptRequest) -> Option<String> {
    let touch_id = unlock_check_mode(request) == Some(QuickUnlockMode::UnlockInDaemon);
    request.burst_seconds.map(|seconds| {
        let span = human_span(u64::from(seconds), "s");
        match (&request.process, touch_id) {
            (Some(process), false) => tr!(
                "Windows Hello \u{b7} allow {program} for {span}",
                program = program_name(&process.name),
                span = span
            ),
            (None, false) => tr!("Windows Hello \u{b7} allow for {span}", span = span),
            (Some(process), true) => tr!(
                "Touch ID \u{b7} allow {program} for {span}",
                program = program_name(&process.name),
                span = span
            ),
            (None, true) => tr!("Touch ID \u{b7} allow for {span}", span = span),
        }
    })
}

/// True when the burst button, pressed with the password field empty, starts Windows
/// Hello or Touch ID: the use of a key whose vault is locked, with a quick unlock check.
fn burst_starts_hello(request: &PromptRequest) -> bool {
    !matches!(request.action, Action::Unlock) && unlock_check_mode(request).is_some()
}

fn headline(action: &Action, subject: &Subject) -> String {
    match action {
        Action::OpenImport => tr!("Open the protected export file?").into(),
        Action::ExportItems { counts, .. } => trn!(
            "Export {count} item to a file?",
            "Export {count} items to a file?",
            u64::from(counts.items()),
            count = counts.items()
        ),
        Action::ExportPassword => tr!("Choose a password for the export file").into(),
        Action::SearchSecrets { .. } => tr!("Search the notes and fields of the vault?").into(),
        Action::ImportItems { counts, .. } => trn!(
            "Import {count} item into the vault?",
            "Import {count} items into the vault?",
            u64::from(counts.items()),
            count = counts.items()
        ),
        Action::SshLogin { user, host: Some(host), .. } => {
            tr!("Log in to {host} as {user}?", host = host, user = user)
        }
        Action::SshLogin { user, host: None, .. } => {
            tr!("Log in to an unknown server as {user}?", user = user)
        }
        Action::SshSignature { namespace } => match namespace.as_str() {
            "git" => tr!("Sign a Git commit or tag?").into(),
            "file" => tr!("Sign a file?").into(),
            other => tr!("Sign data for \u{201c}{namespace}\u{201d}?", namespace = other),
        },
        Action::SshUnrecognized => tr!("Sign unrecognized data?").into(),
        // An item's name is whatever its owner typed, so it is set apart from the sentence.
        Action::Reveal => match subject {
            Subject::SshKey { name, .. } => tr!("Reveal the private key {name}?", name = name),
            Subject::VaultField { item, field } => tr!(
                "Reveal {field} of \u{201c}{item}\u{201d}?",
                field = field_words(field).with_article,
                item = item
            ),
            Subject::VaultItem { item } => tr!("Reveal \u{201c}{item}\u{201d}?", item = item),
            _ => tr!("Reveal the vault?").into(),
        },
        Action::RevealForGit { address } => {
            let server = server_words(address, Fit::Cut);
            match subject {
                // A locked vault has no item yet: the address stands in for its name.
                Subject::VaultField { item, .. } if item != address => tr!(
                    "Give Git the password of \u{201c}{item}\u{201d} for {server}?",
                    item = item,
                    server = server
                ),
                _ => tr!("Give Git a password for {server}?", server = server),
            }
        }
        Action::FillInBrowser { site, .. } => {
            // Whole: cut from its left, a host such as `<anyone>.s3.us-east-1.amazonaws.com`
            // would lose the label that says whose it is.
            let site = server_words(site, Fit::Whole);
            match subject {
                Subject::VaultField { item, .. } => {
                    tr!("Fill \u{201c}{item}\u{201d} on {site}?", item = item, site = site)
                }
                _ => tr!("Fill a login on {site}?", site = site),
            }
        }
        Action::PairBrowser { profile, .. } => {
            tr!("Pair the browser \u{201c}{profile}\u{201d} with the vault?", profile = profile)
        }
        Action::Unlock => match subject {
            Subject::SshKey { name, .. } => tr!("Unlock the key {name}?", name = name),
            Subject::VaultField { item, .. } | Subject::VaultItem { item } => {
                tr!("Unlock {item}?", item = item)
            }
            _ => tr!("Unlock the vault?").into(),
        },
        Action::Login => match subject {
            Subject::Vault { server, .. } => tr!("Log in to {server}?", server = server),
            _ => tr!("Log in?").into(),
        },
        Action::ChangePolicy { .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Change the policy of {name}?", name = name),
            None => tr!("Change a policy?").into(),
        },
        Action::RunProgram { .. } => match subject {
            Subject::Program { program } => tr!(
                "Start {program} with these values from the vault?",
                program = file_name_of(program)
            ),
            _ => tr!("Start a program with values from the vault?").into(),
        },
        Action::SaveLogin { new, .. } => save_headline(SavedKind::Login, *new, subject),
        Action::SaveItem { kind, new, .. } => save_headline(SavedKind::of(*kind), *new, subject),
        Action::RestoreItem => match item_name(subject) {
            Some(item) => tr!("Restore \u{201c}{item}\u{201d} from the trash?", item = item),
            None => tr!("Restore an item from the trash?").into(),
        },
        // Once restored the key signs again, under its policy: the headline says so.
        Action::RestoreSshKey { .. } => match item_name(subject) {
            Some(item) => tr!(
                "Restore the SSH key \u{201c}{item}\u{201d} from the trash and serve it again?",
                item = item
            ),
            None => tr!("Restore an SSH key from the trash and serve it again?").into(),
        },
        Action::SaveSshKey { .. } => match item_name(subject) {
            Some(item) => tr!("Save the new SSH key \u{201c}{item}\u{201d}?", item = item),
            None => tr!("Save a new SSH key?").into(),
        },
        Action::TrashItem => match item_name(subject) {
            Some(item) => tr!("Move \u{201c}{item}\u{201d} to the trash?", item = item),
            None => tr!("Move an item to the trash?").into(),
        },
        Action::DeleteItem => match item_name(subject) {
            Some(item) => tr!("Delete \u{201c}{item}\u{201d} for good?", item = item),
            None => tr!("Delete an item for good?").into(),
        },
        Action::ReloadConfiguration { first_vault: true, .. } => tr!("Set up this vault?").into(),
        Action::ReloadConfiguration { keys, settings, .. } => {
            match (keys.as_slice(), settings.is_empty()) {
                ([key], true) => {
                    tr!("Load a configuration that loosens {key}?", key = key.name)
                }
                ([], false) => {
                    tr!("Load a configuration that loosens the agent's settings?").into()
                }
                _ => tr!("Load a configuration that loosens several keys or settings?").into(),
            }
        }
        Action::EnableQuickUnlock { .. } => quick_unlock_headline(Mechanism::of_this_system()),
        Action::ApproveVaultSources { sources } => match sources.as_slice() {
            [source] => tr!("Approve the source of the vault {vault}?", vault = source.vault),
            _ => tr!("Approve the sources of several vaults?").into(),
        },
        Action::CreateDatabase { .. } => match database_name(subject) {
            Some(name) => tr!("Create the KeePass database {name}?", name = name),
            None => tr!("Create a KeePass database?").into(),
        },
        Action::ChangeMasterKey { .. } => match database_name(subject) {
            Some(name) => tr!("Change the master key of {name}?", name = name),
            None => tr!("Change the master key of the database?").into(),
        },
        Action::MoveItem { to, into: Some(into), .. } => match item_name(subject) {
            Some(item) => tr!(
                "Merge \u{201c}{item}\u{201d} into \u{201c}{into}\u{201d} in the vault {vault}?",
                item = item,
                into = into,
                vault = to
            ),
            None => tr!(
                "Merge an item into \u{201c}{into}\u{201d} in the vault {vault}?",
                into = into,
                vault = to
            ),
        },
        Action::MoveItem { to, .. } => match item_name(subject) {
            Some(item) => {
                tr!("Move \u{201c}{item}\u{201d} to the vault {vault}?", item = item, vault = to)
            }
            None => tr!("Move an item to the vault {vault}?", vault = to),
        },
        // The folder is named in the headline between quotation marks, since a name is
        // whatever its owner typed.
        Action::RenameFolder { to } => match folder_name(subject) {
            Some(folder) => tr!(
                "Rename the folder \u{201c}{folder}\u{201d} to \u{201c}{name}\u{201d}?",
                folder = folder,
                name = to
            ),
            None => tr!("Rename a folder to \u{201c}{name}\u{201d}?", name = to),
        },
        Action::MoveFolder { into } => match (folder_name(subject), into) {
            (Some(folder), Some(into)) => tr!(
                "Move the folder \u{201c}{folder}\u{201d} into \u{201c}{into}\u{201d}?",
                folder = folder,
                into = into
            ),
            (Some(folder), None) => {
                tr!("Move the folder \u{201c}{folder}\u{201d} to the top level?", folder = folder)
            }
            (None, _) => tr!("Move a folder?").into(),
        },
        Action::TrashFolder { .. } => match folder_name(subject) {
            Some(folder) => tr!(
                "Move the folder \u{201c}{folder}\u{201d} and its items to the trash?",
                folder = folder
            ),
            None => tr!("Move a folder to the trash?").into(),
        },
        Action::DeleteFolder { .. } => match folder_name(subject) {
            Some(folder) => tr!(
                "Delete the folder \u{201c}{folder}\u{201d} and its items for good?",
                folder = folder
            ),
            None => tr!("Delete a folder for good?").into(),
        },
        Action::CreateFolder => match folder_name(subject) {
            Some(folder) => tr!("Create the folder \u{201c}{folder}\u{201d}?", folder = folder),
            None => tr!("Create a folder?").into(),
        },
        Action::DeleteFolderKeepingItems { .. } => match folder_name(subject) {
            Some(folder) => {
                tr!(
                    "Delete the folder \u{201c}{folder}\u{201d} and keep its items?",
                    folder = folder
                )
            }
            None => tr!("Delete a folder and keep its items?").into(),
        },
        Action::RestoreFolder { .. } => match folder_name(subject) {
            Some(folder) => {
                tr!("Restore the folder \u{201c}{folder}\u{201d} from the trash?", folder = folder)
            }
            None => tr!("Restore a folder from the trash?").into(),
        },
        Action::ChangeDatabaseSettings { .. } => match database_name(subject) {
            Some(name) => tr!("Change the settings of {name}?", name = name),
            None => tr!("Change the settings of a database?").into(),
        },
        Action::EmptyTrash { .. } => match database_name(subject) {
            Some(name) => tr!("Empty the recycle bin of {name} for good?", name = name),
            None => tr!("Empty the recycle bin for good?").into(),
        },
        Action::RestoreHistory { number, .. } => match item_name(subject) {
            Some(item) => tr!(
                "Restore version {number} of \u{201c}{item}\u{201d}?",
                number = number,
                item = item
            ),
            None => tr!("Restore an earlier version of an item?").into(),
        },
        Action::RemoveHistory { number: Some(number), .. } => match item_name(subject) {
            Some(item) => tr!(
                "Delete version {number} of \u{201c}{item}\u{201d} for good?",
                number = number,
                item = item
            ),
            None => tr!("Delete an earlier version of an item for good?").into(),
        },
        Action::RemoveHistory { number: None, .. } => match item_name(subject) {
            Some(item) => {
                tr!("Delete the earlier versions of \u{201c}{item}\u{201d} for good?", item = item)
            }
            None => tr!("Delete the earlier versions of an item for good?").into(),
        },
        Action::UnlockWithPin => tr!("Unlock with the TPM PIN").into(),
        Action::ChooseQuickUnlockPin { confirming: false } => {
            tr!("Choose a TPM PIN for quick unlock").into()
        }
        Action::ChooseQuickUnlockPin { confirming: true } => {
            tr!("Type the new TPM PIN again").into()
        }
        Action::CreateTpmKey { confirming_pin: true, .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Type the PIN of the new TPM key {name} again", name = name),
            None => tr!("Type the PIN of the new TPM key again").into(),
        },
        Action::CreateTpmKey { confirming_pin: false, .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Create the TPM key {name}?", name = name),
            None => tr!("Create a TPM key?").into(),
        },
        Action::DeleteTpmKey { key_stays: false } => match ssh_key_name(subject) {
            Some(name) => tr!("Delete the TPM key {name} for good?", name = name),
            None => tr!("Delete a TPM key for good?").into(),
        },
        Action::DeleteTpmKey { key_stays: true } => match ssh_key_name(subject) {
            Some(name) => tr!("Remove the entry of the TPM key {name}?", name = name),
            None => tr!("Remove the entry of a TPM key?").into(),
        },
        Action::CreateEnclaveKey { .. } => match ssh_key_name(subject) {
            Some(name) => tr!("Create the Secure Enclave key {name}?", name = name),
            None => tr!("Create a Secure Enclave key?").into(),
        },
        Action::DeleteEnclaveKey => match ssh_key_name(subject) {
            Some(name) => tr!("Delete the Secure Enclave key {name} for good?", name = name),
            None => tr!("Delete a Secure Enclave key for good?").into(),
        },
    }
}

/// The item a subject names, whole or by one of its fields.
fn item_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::VaultItem { item }
        | Subject::OrganizationItem { item, .. }
        | Subject::NewOrganizationItem { item, .. }
        | Subject::VaultField { item, .. } => Some(item),
        _ => None,
    }
}

/// The key a subject names.
fn ssh_key_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::SshKey { name, .. } => Some(name),
        _ => None,
    }
}

/// The folder a subject names, by its path.
fn folder_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::VaultFolder { folder } => Some(folder),
        _ => None,
    }
}

/// The file name of the database a subject names.
fn database_name(subject: &Subject) -> Option<&str> {
    match subject {
        Subject::Database { path } => Some(file_name_of(path)),
        _ => None,
    }
}

/// The version of an item a history write is about, and when it was saved.
fn history_version_fact(number: u32, saved: Option<&str>) -> Fact {
    let value = match saved {
        Some(saved) => tr!("{number}, saved {saved}", number = number, saved = saved),
        None => number.to_string(),
    };
    Fact { label: tr!("Version"), value, caution: false }
}

/// The lines of emptying the recycle bin: what goes, which is the cost of the write, so each
/// reads as one.
fn empty_trash_facts(items: u32, folders: u32) -> Vec<Fact> {
    vec![
        Fact { label: tr!("Items deleted"), value: items.to_string(), caution: true },
        Fact { label: tr!("Folders deleted"), value: folders.to_string(), caution: true },
    ]
}

/// The lines of an import: the file, what is created, and what the vault does not get.
fn import_facts(file: &str, counts: &TransferCounts, left_out: &[TransferLeft]) -> Vec<Fact> {
    let line = |label: &'static str, value: String, caution| Fact { label, value, caution };
    let mut facts = vec![line(tr!("File"), file.to_owned(), false)];
    let created = [
        (tr!("Logins"), counts.logins, false),
        (tr!("Secure notes"), counts.notes, false),
        (tr!("Cards"), counts.cards, false),
        (tr!("Identities"), counts.identities, false),
        // The agent serves a new key to every program that asks it.
        (tr!("SSH keys"), counts.ssh_keys, true),
        (tr!("New folders"), counts.new_folders, false),
        (tr!("Already there, left out"), counts.duplicates, false),
    ];
    facts.extend(
        created
            .into_iter()
            .filter(|(_, count, _)| *count > 0)
            .map(|(label, count, caution)| line(label, count.to_string(), caution)),
    );
    facts.extend(left_out_facts(left_out));
    facts
}

/// The lines of an export: the file, how it is protected, what goes in and what does not.
fn export_facts(
    file: &str,
    unencrypted: bool,
    counts: &TransferCounts,
    left_out: &[TransferLeft],
) -> Vec<Fact> {
    let line = |label: &'static str, value: String, caution| Fact { label, value, caution };
    let mut facts = vec![line(tr!("File"), file.to_owned(), false)];
    let protection =
        if unencrypted { tr!("not encrypted") } else { tr!("encrypted with a password") };
    facts.push(line(tr!("Protection"), protection.to_owned(), unencrypted));
    let written = [
        (tr!("Logins"), counts.logins),
        (tr!("Secure notes"), counts.notes),
        (tr!("Cards"), counts.cards),
        (tr!("Identities"), counts.identities),
        (tr!("SSH keys"), counts.ssh_keys),
        (tr!("Folders"), counts.new_folders),
    ];
    facts.extend(
        written
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(label, count)| line(label, count.to_string(), false)),
    );
    facts.extend(left_out_facts(left_out));
    facts
}

/// One line for each thing an import or an export does not carry.
fn left_out_facts(left_out: &[TransferLeft]) -> impl Iterator<Item = Fact> {
    left_out.iter().map(|left| Fact {
        label: tr!("Not carried"),
        value: tr!("{what} ({count})", what = transfer_loss_words(left.what), count = left.count),
        caution: true,
    })
}

/// What an import or an export does not carry, in words.
fn transfer_loss_words(what: TransferLoss) -> &'static str {
    match what {
        TransferLoss::Attachments => tr!("attachments"),
        TransferLoss::Passkeys => tr!("passkeys"),
        TransferLoss::PasswordHistory => tr!("password history"),
        TransferLoss::Reprompt => tr!("the master password re-prompt"),
        TransferLoss::LinkedField => tr!("linked custom fields"),
        TransferLoss::CheckboxAsText => tr!("checkbox fields, kept as text"),
        TransferLoss::Favorite => tr!("the favorite mark"),
        TransferLoss::UriMatch => tr!("URI match types"),
        TransferLoss::Organization => tr!("organization ownership"),
        TransferLoss::Trashed => tr!("items in the trash"),
        TransferLoss::UnsupportedType => tr!("items of an unsupported type"),
        TransferLoss::Column => tr!("CSV columns"),
        TransferLoss::FieldReference => tr!("items holding a field reference"),
        TransferLoss::Refused => tr!("items the vault does not take"),
        TransferLoss::LooserPolicy => tr!("SSH key settings looser than the default"),
        TransferLoss::OrganizationItem => tr!("items of an organization"),
        TransferLoss::SharedId => tr!("items with the id of another item"),
        TransferLoss::Other => tr!("something a newer agent names"),
    }
}

/// The lines of a folder write: the folder, then what is done to it or what it holds.
fn folder_facts(action: &Action, subject: &Subject) -> Vec<Fact> {
    let folder = match subject {
        Subject::VaultFolder { folder } => {
            Some(Fact { label: tr!("Folder"), value: folder.clone(), caution: false })
        }
        _ => None,
    };
    let items = |count: u32| Fact {
        label: tr!("Holds"),
        value: trn!("{count} item", "{count} items", u64::from(count), count = count),
        caution: false,
    };
    let rest = match action {
        Action::RenameFolder { to } => {
            Fact { label: tr!("New name"), value: to.clone(), caution: false }
        }
        Action::MoveFolder { into } => Fact {
            label: tr!("Into"),
            value: into.clone().unwrap_or_else(|| tr!("the top level").to_owned()),
            caution: false,
        },
        Action::TrashFolder { items: count } | Action::RestoreFolder { items: count } => {
            items(*count)
        }
        // What goes with it is the cost of the write: it reads as one.
        Action::DeleteFolder { items: count } => Fact { caution: true, ..items(*count) },
        Action::DeleteFolderKeepingItems { items: count } => items(*count),
        Action::CreateFolder => return folder.into_iter().collect(),
        _ => return Vec::new(),
    };
    folder.into_iter().chain(std::iter::once(rest)).collect()
}

/// The lines of a move: the vault the item leaves and the one it goes to, marked when that
/// one asks less, then what the new item holds, then what stays behind with the original.
fn move_facts(
    from: &str,
    to: &str,
    into: Option<&str>,
    looser: bool,
    changes: &[LoginChange],
    left_behind: &[LeftBehind],
) -> Vec<Fact> {
    let mut facts = vec![
        Fact { label: tr!("From vault"), value: from.to_owned(), caution: false },
        Fact { label: tr!("To vault"), value: to.to_owned(), caution: looser },
    ];
    // A merge changes an item that was already there: its name comes before what changes.
    if let Some(into) = into {
        facts.push(Fact { label: tr!("Into item"), value: quoted(into), caution: false });
    }
    facts.extend(login_change_facts(changes));
    for part in left_behind {
        // A replaced secret is not left with the original: the vault loses it, so it is
        // said under a word of its own.
        if let LeftBehind::Replaced { what, part } = part {
            facts.push(Fact {
                label: tr!("Replaced"),
                value: tr!(
                    "{field}; the old value is not kept anywhere",
                    field = merge_part_words(what, part.as_ref()).with_article
                ),
                caution: true,
            });
            continue;
        }
        let value = match part {
            LeftBehind::History { count } => trn!(
                "{count} earlier version",
                "{count} earlier versions",
                u64::from(*count),
                count = count
            ),
            LeftBehind::Tags { count } => {
                trn!("{count} tag", "{count} tags", u64::from(*count), count = count)
            }
            LeftBehind::Folder { folder } => {
                tr!("the folder {folder}; the new item is in none", folder = folder)
            }
            LeftBehind::Passphrase => {
                tr!("the key's passphrase; the key arrives without one").to_owned()
            }
            LeftBehind::Expiry => tr!("the expiry date").to_owned(),
            LeftBehind::AutoType => tr!("the auto-type settings").to_owned(),
            LeftBehind::AutofillOnPageLoad => tr!("autofill on page load").to_owned(),
            LeftBehind::PasswordDate => {
                tr!("when the password last changed; the new item dates none").to_owned()
            }
            LeftBehind::Icon => tr!("the icon").to_owned(),
            LeftBehind::References { count } => trn!(
                "{count} entry that refers to this one; it will point at the original in the trash",
                "{count} entries that refer to this one; they will point at the original in the trash",
                u64::from(*count),
                count = count
            ),
            LeftBehind::Colours => tr!("the colours").to_owned(),
            LeftBehind::PluginData => tr!("the data plugins keep on the entry").to_owned(),
            LeftBehind::QualityCheckOff => {
                tr!("the password quality check, turned off; the new entry has it on").to_owned()
            }
            LeftBehind::Protection { string } => tr!(
                "the protection of {string}; the new entry keeps it unprotected",
                string = string
            ),
            // The built-in field names are put in the language of the dialog; a custom
            // name stays as the user wrote it.
            LeftBehind::LeftOut { what, part } => tr!(
                "{field}; the item it merges into keeps its own",
                field = merge_part_words(what, part.as_ref()).with_article
            ),
            // Said above, under its own label.
            LeftBehind::Replaced { .. } => continue,
        };
        facts.push(Fact { label: tr!("Not moved"), value, caution: true });
    }
    facts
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

/// The last part of `path`, whichever separator it uses: what a headline names a file by.
fn file_name_of(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
}

/// The lines of a new database or a key change: what the database will need to open, and
/// how its key is derived.
fn database_facts(action: &Action) -> Vec<Fact> {
    let key_file_value = |path: &str, new: bool| {
        if new { tr!("{path} (made now)", path = path) } else { path.to_owned() }
    };
    match action {
        Action::CreateDatabase { key_file, key_file_new, key_derivation } => {
            let mut facts: Vec<Fact> = key_file
                .iter()
                .map(|path| Fact {
                    label: tr!("Key file"),
                    value: key_file_value(path, *key_file_new),
                    caution: false,
                })
                .collect();
            facts.push(Fact {
                label: tr!("Key derivation"),
                value: key_derivation.clone(),
                caution: false,
            });
            facts
        }
        Action::ChangeMasterKey { new_password, key_file, key_file_new, remove_key_file } => {
            let password = if *new_password { tr!("changes") } else { tr!("stays") };
            let key_file = match (key_file, remove_key_file) {
                (Some(path), _) => key_file_value(path, *key_file_new),
                (None, true) => tr!("none from now on").to_owned(),
                // Its own word: some languages agree it with the noun.
                (None, false) => tr!("unchanged").to_owned(),
            };
            vec![
                Fact { label: tr!("Password"), value: password.to_owned(), caution: false },
                Fact { label: tr!("Key file"), value: key_file, caution: false },
            ]
        }
        _ => Vec::new(),
    }
}

/// What the dialog of a new database or a key change warns of: a key file made now is the
/// only copy, and a new key ends quick unlock.
fn database_warning(action: &Action) -> Option<String> {
    let copy =
        tr!("Keep a copy of the key file somewhere safe: without it the database does not open.");
    match action {
        Action::CreateDatabase { key_file_new: true, .. } => Some(copy.to_owned()),
        // A key file made now says enough: the database will not open without it.
        Action::ChangeMasterKey { key_file_new: true, .. } => Some(copy.to_owned()),
        Action::ChangeMasterKey { .. } => Some(
            tr!("Afterwards only the new key opens the database, and quick unlock turns off.")
                .to_owned(),
        ),
        _ => None,
    }
}

/// What a save writes: a login or one of the other kinds of item. Each has its own
/// sentences, since the words around the kind agree with its gender in some languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SavedKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
}

impl SavedKind {
    fn of(kind: ItemKind) -> Self {
        match kind {
            ItemKind::SecureNote => Self::SecureNote,
            ItemKind::Card => Self::Card,
            ItemKind::Identity => Self::Identity,
            ItemKind::SshKey => Self::SshKey,
        }
    }
}

/// The headline of a save of an item of `kind`: "Save the new card “Visa”?", "Save the
/// changes to card “Visa”?". The item is named when the request names it.
fn save_headline(kind: SavedKind, new: bool, subject: &Subject) -> String {
    match (kind, new, item_name(subject)) {
        (SavedKind::Login, true, Some(item)) => {
            tr!("Save the new login \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Login, true, None) => tr!("Save the new login?").into(),
        (SavedKind::Login, false, Some(item)) => {
            tr!("Save the changes to login \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Login, false, None) => tr!("Save the changes to login?").into(),
        (SavedKind::SecureNote, true, Some(item)) => {
            tr!("Save the new secure note \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SecureNote, true, None) => tr!("Save the new secure note?").into(),
        (SavedKind::SecureNote, false, Some(item)) => {
            tr!("Save the changes to secure note \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SecureNote, false, None) => tr!("Save the changes to secure note?").into(),
        (SavedKind::Card, true, Some(item)) => {
            tr!("Save the new card \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Card, true, None) => tr!("Save the new card?").into(),
        (SavedKind::Card, false, Some(item)) => {
            tr!("Save the changes to card \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Card, false, None) => tr!("Save the changes to card?").into(),
        (SavedKind::Identity, true, Some(item)) => {
            tr!("Save the new identity \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Identity, true, None) => tr!("Save the new identity?").into(),
        (SavedKind::Identity, false, Some(item)) => {
            tr!("Save the changes to identity \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::Identity, false, None) => tr!("Save the changes to identity?").into(),
        // A new SSH key has its own action; these say the same if one ever comes this way.
        (SavedKind::SshKey, true, Some(item)) => {
            tr!("Save the new SSH key \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SshKey, true, None) => tr!("Save a new SSH key?").into(),
        (SavedKind::SshKey, false, Some(item)) => {
            tr!("Save the changes to SSH key \u{201c}{item}\u{201d}?", item = item)
        }
        (SavedKind::SshKey, false, None) => tr!("Save the changes to SSH key?").into(),
    }
}

/// A field of a vault item named for a headline and for the subject line: the noun alone
/// (`password`) and with its article (`the password`). The article is part of the
/// translation because it agrees with the noun in some languages.
struct FieldWords {
    bare: String,
    with_article: String,
}

/// How a field of a vault item reads. The daemon names the fields it knows in English
/// (`password`, `TOTP code`, `field “Region”`); those are put in the language of the
/// dialog, and a name this version does not know is shown as it came.
fn field_words(field: &str) -> FieldWords {
    let (bare, with_article) = match field {
        "user name" => (tr!("user name"), tr!("the user name")),
        "URIs" => (tr!("URIs"), tr!("the URIs")),
        "URI" => (tr!("URI"), tr!("the URI")),
        "password" => (tr!("password"), tr!("the password")),
        "password history" => (tr!("password history"), tr!("the password history")),
        "favorite" => (tr!("favorite"), tr!("the favorite")),
        "private key" => (tr!("private key"), tr!("the private key")),
        "TOTP code" => (tr!("TOTP code"), tr!("the TOTP code")),
        "card number" => (tr!("card number"), tr!("the card number")),
        "card security code" => (tr!("card security code"), tr!("the card security code")),
        "social security number" => {
            (tr!("social security number"), tr!("the social security number"))
        }
        "passport number" => (tr!("passport number"), tr!("the passport number")),
        "licence number" => (tr!("licence number"), tr!("the licence number")),
        "cardholder name" => (tr!("cardholder name"), tr!("the cardholder name")),
        "brand" => (tr!("brand"), tr!("the brand")),
        "expiry date" => (tr!("expiry date"), tr!("the expiry date")),
        "title" => (tr!("title"), tr!("the title")),
        "first name" => (tr!("first name"), tr!("the first name")),
        "middle name" => (tr!("middle name"), tr!("the middle name")),
        "last name" => (tr!("last name"), tr!("the last name")),
        "address line 1" => (tr!("address line 1"), tr!("the address line 1")),
        "address line 2" => (tr!("address line 2"), tr!("the address line 2")),
        "address line 3" => (tr!("address line 3"), tr!("the address line 3")),
        "city" => (tr!("city"), tr!("the city")),
        "state" => (tr!("state"), tr!("the state")),
        "postal code" => (tr!("postal code"), tr!("the postal code")),
        "country" => (tr!("country"), tr!("the country")),
        "company" => (tr!("company"), tr!("the company")),
        "email" => (tr!("email"), tr!("the email")),
        "phone" => (tr!("phone"), tr!("the phone")),
        "account number" => (tr!("account number"), tr!("the account number")),
        "PIN" => (tr!("PIN"), tr!("the PIN")),
        "public key" => (tr!("public key"), tr!("the public key")),
        "fingerprint" => (tr!("fingerprint"), tr!("the fingerprint")),
        "notes" => (tr!("notes"), tr!("the notes")),
        other => {
            return match other
                .strip_prefix("field \u{201c}")
                .and_then(|rest| rest.strip_suffix('\u{201d}'))
            {
                Some(name) => FieldWords {
                    bare: tr!("field \u{201c}{name}\u{201d}", name = name),
                    with_article: tr!("the field \u{201c}{name}\u{201d}", name = name),
                },
                None => FieldWords {
                    bare: other.to_owned(),
                    with_article: tr!("the {field}", field = other),
                },
            };
        }
    };
    FieldWords { bare: bare.to_owned(), with_article: with_article.to_owned() }
}

/// The words of the English name `what` of a part a merge changes, leaves out or replaces,
/// from the `part` beside it when the dialog knows it: a custom field's name is quoted
/// as the user wrote it, and a part from a newer daemon is shown by `what`.
fn merge_part_words(what: &str, part: Option<&ItemPart>) -> FieldWords {
    part.and_then(part_words).unwrap_or_else(|| field_words(what))
}

/// How a part of an item reads in the language of the dialog; `None` for a part this version
/// does not know. The built-in parts are worded by [`field_words`], so a field has one
/// wording wherever it is named.
fn part_words(part: &ItemPart) -> Option<FieldWords> {
    let english = match part {
        ItemPart::UserName => "user name",
        ItemPart::Uri => "URI",
        ItemPart::Password => "password",
        ItemPart::PasswordHistory => "password history",
        ItemPart::Totp => "TOTP code",
        ItemPart::Notes => "notes",
        ItemPart::Favorite => "favorite",
        ItemPart::PrivateKey => "private key",
        ItemPart::CardNumber => "card number",
        ItemPart::CardSecurityCode => "card security code",
        ItemPart::CardholderName => "cardholder name",
        ItemPart::Brand => "brand",
        ItemPart::ExpiryDate => "expiry date",
        ItemPart::Title => "title",
        ItemPart::FirstName => "first name",
        ItemPart::MiddleName => "middle name",
        ItemPart::LastName => "last name",
        ItemPart::AddressLine1 => "address line 1",
        ItemPart::AddressLine2 => "address line 2",
        ItemPart::AddressLine3 => "address line 3",
        ItemPart::City => "city",
        ItemPart::State => "state",
        ItemPart::PostalCode => "postal code",
        ItemPart::Country => "country",
        ItemPart::Company => "company",
        ItemPart::Email => "email",
        ItemPart::Phone => "phone",
        ItemPart::SocialSecurityNumber => "social security number",
        ItemPart::PassportNumber => "passport number",
        ItemPart::LicenceNumber => "licence number",
        // A custom name is the user's own text: it goes between quotes, as written.
        ItemPart::Field { name } => {
            return Some(FieldWords {
                bare: tr!("field \u{201c}{name}\u{201d}", name = name),
                with_article: tr!("the field \u{201c}{name}\u{201d}", name = name),
            });
        }
        ItemPart::HiddenField { name } => {
            return Some(FieldWords {
                bare: tr!("hidden field \u{201c}{name}\u{201d}", name = name),
                with_article: tr!("the hidden field \u{201c}{name}\u{201d}", name = name),
            });
        }
        ItemPart::Checkbox { name } => {
            return Some(FieldWords {
                bare: tr!("checkbox \u{201c}{name}\u{201d}", name = name),
                with_article: tr!("the checkbox \u{201c}{name}\u{201d}", name = name),
            });
        }
        // What an edit writes is worded by `edit_part_words`, not by the name of a field.
        ItemPart::UriOrder
        | ItemPart::FieldOrder
        | ItemPart::FieldRemoval { .. }
        | ItemPart::NoLongerFavorite
        | ItemPart::Policy
        | ItemPart::Other => return None,
    };
    Some(field_words(english))
}

/// How a custom field that takes another kind reads in the language of the dialog (`hidden
/// field "pin", now shown`); `None` when the field is not one the dialog knows by kind, or
/// the new kind is from a newer daemon, so that the daemon's English is shown instead.
fn field_kind_words(change: &FieldKindChange) -> Option<String> {
    let field = match &change.was {
        ItemPart::Field { .. } | ItemPart::HiddenField { .. } | ItemPart::Checkbox { .. } => {
            part_words(&change.was)?.bare
        }
        _ => return None,
    };
    let now = match change.now {
        FieldBecomes::Hidden => tr!("now hidden"),
        FieldBecomes::Checkbox => tr!("now a checkbox"),
        FieldBecomes::Shown => tr!("now shown"),
        FieldBecomes::TextField => tr!("now a text field"),
        FieldBecomes::Other => return None,
    };
    Some(tr!("{field}, {now}", field = field, now = now))
}

/// How a name in the `Also` line of a save reads in the language of the dialog: what an edit
/// writes, or a part of an item; `None` for a part this version does not know.
fn named_change_words(part: &ItemPart) -> Option<String> {
    Some(match part {
        ItemPart::UriOrder => tr!("URI order").to_owned(),
        ItemPart::FieldOrder => tr!("custom field order").to_owned(),
        ItemPart::FieldRemoval { name } => {
            tr!("removal of field \u{201c}{name}\u{201d}", name = name)
        }
        ItemPart::NoLongerFavorite => tr!("no longer a favorite").to_owned(),
        ItemPart::Policy => tr!("policy").to_owned(),
        other => return part_words(other).map(|words| words.bare),
    })
}

/// The word on the button that refuses. Unlocking, logging in, editing a policy and
/// loading the configuration are things the user set out to do, so there is nobody to
/// deny.
fn decline_label(action: &Action) -> &'static str {
    match action {
        Action::Unlock
        | Action::Login
        | Action::ChangePolicy { .. }
        | Action::ReloadConfiguration { .. }
        | Action::EnableQuickUnlock { .. }
        | Action::ApproveVaultSources { .. }
        | Action::CreateDatabase { .. }
        | Action::CreateTpmKey { .. }
        | Action::UnlockWithPin
        | Action::ChooseQuickUnlockPin { .. }
        | Action::DeleteTpmKey { .. }
        | Action::CreateEnclaveKey { .. }
        | Action::DeleteEnclaveKey
        | Action::ChangeMasterKey { .. }
        | Action::ChangeDatabaseSettings { .. } => tr!("Cancel"),
        _ => tr!("Deny"),
    }
}

/// The most lines a save shows for its values; the rest is counted on one more line.
const MAX_CHANGE_LINES: usize = 6;
/// The most characters of a URI shown; a longer one loses its middle.
const MAX_URI_CHARS: usize = 60;

/// What a save writes: one line per non-secret value (the new name, the user name, each
/// URI added or removed), then one line naming the rest. Past [`MAX_CHANGE_LINES`] value
/// lines, the others are counted, not shown, so the buttons stay in reach.
fn login_change_facts(changes: &[LoginChange]) -> Vec<Fact> {
    let fact = |label, value| Fact { label, value, caution: false };
    let mut lines = Vec::new();
    let mut named: Vec<String> = Vec::new();
    // A change of kind comes first, never counted away: it changes how a value is shown.
    let mut kinds = Vec::new();
    for change in changes {
        match change {
            // A change the dialog can word from its values is worded in its language; one
            // from an older daemon, or a kind it does not know, is the daemon's English
            // (`hidden field pin, now shown`) as it came.
            LoginChange::FieldKind { what, caution, field } => {
                let value =
                    field.as_ref().and_then(field_kind_words).unwrap_or_else(|| what.clone());
                kinds.push(Fact { label: tr!("Field"), value, caution: *caution });
            }
            // A policy change is never counted away either: it changes what the key does.
            LoginChange::Policy { setting, from, to, loosens } => {
                kinds.push(policy_change_fact(&PolicyChange {
                    setting: setting.clone(),
                    from: from.clone(),
                    to: to.clone(),
                    loosens: *loosens,
                }));
            }
            LoginChange::Rename { name } => lines.push(fact(tr!("Name"), quoted(name))),
            LoginChange::Username { username: Some(username) } => {
                lines.push(fact(tr!("User name"), quoted(username)));
            }
            LoginChange::Username { username: None } => {
                lines.push(fact(tr!("User name"), tr!("removed").into()));
            }
            LoginChange::UriAdded { uri } => {
                lines.push(fact(tr!("Add URI"), elide_middle(uri, MAX_URI_CHARS)));
            }
            LoginChange::UriRemoved { uri } => {
                lines.push(fact(tr!("Remove URI"), elide_middle(uri, MAX_URI_CHARS)));
            }
            // A part the dialog knows is worded in its language; a name with no part, or a
            // part from a newer daemon, is the daemon's English as it came.
            LoginChange::Named { what, part } => {
                named.push(
                    part.as_ref().and_then(named_change_words).unwrap_or_else(|| what.clone()),
                );
            }
            LoginChange::Brand { brand } => {
                lines.push(fact(tr!("Brand"), quoted_or_removed(brand)));
            }
            LoginChange::CardNumber { last_four: Some(last_four) } => {
                lines.push(fact(tr!("Number"), tr!("ending {last_four}", last_four = last_four)));
            }
            LoginChange::CardNumber { last_four: None } => {
                lines.push(fact(tr!("Number"), tr!("removed").into()));
            }
            LoginChange::Expiry { expiry } => {
                lines.push(fact(
                    tr!("Expires"),
                    expiry.clone().unwrap_or_else(|| tr!("removed").into()),
                ));
            }
            LoginChange::PersonName { name } => {
                lines.push(fact(tr!("Person"), quoted_or_removed(name)));
            }
            LoginChange::Email { email } => {
                lines.push(fact(tr!("Email"), quoted_or_removed(email)));
            }
            LoginChange::Folder { folder } => {
                let value = folder.as_deref().map_or_else(|| tr!("no folder").into(), quoted);
                lines.push(fact(tr!("Folder"), value));
            }
        }
    }
    let hidden = lines.len().saturating_sub(MAX_CHANGE_LINES);
    lines.truncate(MAX_CHANGE_LINES);
    if hidden > 0 {
        lines.push(fact("", tr!("and {hidden} more", hidden = hidden)));
    }
    if !named.is_empty() {
        lines.push(fact(tr!("Also"), named.join(", ")));
    }
    kinds.extend(lines);
    kinds
}

/// The names of the collections a new item of an organization goes in.
fn collections_fact(collections: &[String]) -> Fact {
    let names: Vec<String> = collections.iter().map(|name| quoted(name)).collect();
    Fact {
        label: if names.len() == 1 { tr!("Collection") } else { tr!("Collections") },
        value: names.join(", "),
        caution: false,
    }
}

/// `text` between curly quotes.
fn quoted(text: &str) -> String {
    format!("\u{201c}{text}\u{201d}")
}

/// `text` quoted, or `removed` for a value a change takes away.
fn quoted_or_removed(text: &Option<String>) -> String {
    text.as_deref().map_or_else(|| tr!("removed").into(), quoted)
}

/// `text` cut to `max` characters by replacing its middle with an ellipsis: both the host
/// at the start and the page at the end of a URI stay readable.
fn elide_middle(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_owned();
    }
    let kept = max.saturating_sub(1);
    let head = kept.div_ceil(2);
    let tail = kept - head;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}\u{2026}{end}")
}

/// The line that opens the changes of one key of a reload: its name and where it lives.
fn reloaded_key_fact(key: &KeyPolicyChanges) -> Fact {
    let name = &key.name;
    let value = match (&key.source, key.added) {
        (KeySource::File, true) => {
            tr!("{name} \u{b7} key file \u{b7} new, compared with the defaults", name = name)
        }
        (KeySource::File, false) => tr!("{name} \u{b7} key file", name = name),
        (KeySource::Vault, true) => {
            tr!("{name} \u{b7} vault \u{b7} new, compared with the defaults", name = name)
        }
        (KeySource::Vault, false) => tr!("{name} \u{b7} vault", name = name),
        (KeySource::SecurityKey, true) => {
            tr!("{name} \u{b7} security key \u{b7} new, compared with the defaults", name = name)
        }
        (KeySource::SecurityKey, false) => tr!("{name} \u{b7} security key", name = name),
        (KeySource::Tpm, true) => {
            tr!("{name} \u{b7} TPM key \u{b7} new, compared with the defaults", name = name)
        }
        (KeySource::Tpm, false) => tr!("{name} \u{b7} TPM key", name = name),
        (KeySource::SecureEnclave, true) => {
            tr!(
                "{name} \u{b7} Secure Enclave key \u{b7} new, compared with the defaults",
                name = name
            )
        }
        (KeySource::SecureEnclave, false) => {
            tr!("{name} \u{b7} Secure Enclave key", name = name)
        }
    };
    Fact { label: tr!("Key"), value, caution: false }
}

/// One setting of a policy edit or of a reload: what it was and what it becomes, in words,
/// after the name of its vault when the file names several. A loosening change is marked.
fn policy_change_fact(change: &PolicyChange) -> Fact {
    let (setting, vault) = setting_of_vault(&change.setting, &change.to);
    let value = format!(
        "{} \u{2192} {}",
        policy_value_words(&setting, &change.from),
        policy_value_words(&setting, &change.to)
    );
    let value = match vault {
        Some(name) => format!("{} \u{b7} {value}", without_disguises(name)),
        None => value,
    };
    match setting_label(&setting) {
        Some(label) => Fact { label, value, caution: change.loosens },
        // A setting the dialog does not know is named, so the line is never a bare value.
        None => Fact {
            label: tr!("Setting"),
            value: format!("{}: {value}", change.setting),
            caution: change.loosens,
        },
    }
}

/// The name the dialog knows `setting` by, and the vault it is of. In a file that names
/// several vaults, `vaults.work.lock_after` is `vault.lock_after` of `work`, and
/// `vaults.work`, what that vault reads, is `vault`. Anything else is itself, of none.
fn setting_of_vault<'a>(setting: &'a str, to: &str) -> (Cow<'a, str>, Option<&'a str>) {
    let Some(table) = setting.strip_prefix("vaults.") else {
        return (Cow::Borrowed(setting), None);
    };
    match table.rsplit_once('.') {
        None => (Cow::Borrowed("vault"), Some(table)),
        Some((name, key)) if setting_label(&format!("vault.{key}")).is_some() => {
            if reads_as(key, to) {
                (Cow::Owned(format!("vault.{key}")), Some(name))
            } else {
                // The table of a vault named like a setting, such as `work.lock_after`.
                (Cow::Borrowed("vault"), Some(table))
            }
        }
        // A setting the dialog does not know, or the table of a vault with a dot in its
        // name: the two read alike, so the whole name is shown.
        Some(_) => (Cow::Borrowed(setting), None),
    }
}

/// Whether `value` is one the vault setting `key` takes.
fn reads_as(key: &str, value: &str) -> bool {
    match key {
        "cli_gate" => matches!(value, "none" | "confirm" | "master"),
        "relock_on" => value.starts_with('['),
        "quick_unlock_after_restart" | "quick_unlock_login_password" => {
            matches!(value, "true" | "false")
        }
        _ => value == "never" || parse_duration(value).is_ok(),
    }
}

/// One setting of a database, what it was and what it becomes. The daemon writes both
/// values in words already, so the line only gives them a label; a loosening change is
/// marked.
fn database_setting_fact(change: &PolicyChange) -> Fact {
    let known = match change.setting.as_str() {
        "name" => Some(tr!("Name")),
        "description" => Some(tr!("Description")),
        "cipher" => Some(tr!("Cipher")),
        "compression" => Some(tr!("Compression")),
        "key-derivation" => Some(tr!("Key derivation")),
        "recycle-bin" => Some(tr!("Recycle bin")),
        "recycle-bin-group" => Some(tr!("Recycle bin folder")),
        "history-max-items" => Some(tr!("Versions kept")),
        "history-max-size" => Some(tr!("History size")),
        _ => None,
    };
    let value = format!("{} \u{2192} {}", change.from, change.to);
    match known {
        Some(label) => Fact { label, value, caution: change.loosens },
        // A setting this dialog does not know is named, so the line is never a bare value.
        None => Fact {
            label: tr!("Setting"),
            value: format!("{}: {value}", change.setting),
            caution: change.loosens,
        },
    }
}

/// What a new SSH key is: its type, its fingerprint, then its policy in words, a line per
/// setting. A generated key has no fingerprint until it is made, after the approval.
fn ssh_key_facts(
    algorithm: &str,
    fingerprint: Option<&str>,
    policy: &[PolicySetting],
) -> Vec<Fact> {
    let fact = |label, value| Fact { label, value, caution: false };
    let mut facts = vec![
        fact(tr!("Type"), algorithm.to_owned()),
        fact(
            tr!("Fingerprint"),
            fingerprint.map_or_else(|| tr!("made when you save").into(), str::to_owned),
        ),
    ];
    for setting in policy {
        let words = policy_value_words(&setting.setting, &setting.value);
        facts.push(match setting_label(&setting.setting) {
            Some(label) => Fact { label, value: words, caution: setting.caution },
            None => Fact {
                label: tr!("Setting"),
                value: format!("{}: {words}", setting.setting),
                caution: setting.caution,
            },
        });
    }
    facts
}

/// The label of a policy setting's line; `None` for a setting the dialog does not know.
fn setting_label(setting: &str) -> Option<&'static str> {
    Some(match setting {
        "gate" => tr!("Approval"),
        "retain" => tr!("Kept for"),
        "max_retain" => tr!("At most"),
        "relock_on" => tr!("Locks on"),
        "origins" => tr!("Answers"),
        "prompt" => tr!("Dialog"),
        "burst" => tr!("Burst"),
        "sign_session" => tr!("Signing session"),
        "agent.burst" => tr!("Burst lasts"),
        "vault.cli_gate" => tr!("Vault reads"),
        "vault.lock_after" => tr!("Vault idle"),
        "vault.relock_on" => tr!("Vault locks"),
        "vault.clipboard_clear" => tr!("Clipboard"),
        "agent.allow_screen_capture" => tr!("Screen capture"),
        "window.auto_type" => tr!("Auto-type"),
        "agent.prompter" => tr!("Approval program"),
        "update.check" => tr!("Update check"),
        "update.channel" => tr!("Update channel"),
        "update.install" => tr!("Update install"),
        "vault" => tr!("Vault source"),
        "vault.quick_unlock_max_age" => tr!("Quick unlock lasts"),
        "vault.quick_unlock_after_restart" => tr!("Quick unlock after restart"),
        "vault.quick_unlock_login_password" => tr!("Login password unlock"),
        _ => return None,
    })
}

/// A value of a policy setting, as the configuration writes it, in words. A value the
/// dialog does not know is shown as it came.
fn policy_value_words(setting: &str, value: &str) -> String {
    match (setting, value) {
        ("gate" | "vault.cli_gate", "none") => tr!("no approval").into(),
        ("gate" | "vault.cli_gate", "confirm") => tr!("one click per use").into(),
        ("gate", "passphrase") => tr!("passphrase every use").into(),
        ("gate" | "vault.cli_gate", "master") => tr!("master password every use").into(),
        ("retain" | "max_retain", "never") => tr!("not kept unlocked").into(),
        ("retain" | "max_retain", "session") => tr!("until logout").into(),
        ("vault.lock_after", "never") => tr!("never locks").into(),
        ("sign_session", "off") => tr!("not offered").into(),
        (
            "retain"
            | "max_retain"
            | "agent.burst"
            | "sign_session"
            | "vault.lock_after"
            | "vault.clipboard_clear"
            | "vault.quick_unlock_max_age",
            duration,
        ) => retention_label(duration),
        (
            "update.check"
            | "vault.quick_unlock_after_restart"
            | "vault.quick_unlock_login_password",
            "true",
        ) => tr!("on").into(),
        (
            "update.check"
            | "vault.quick_unlock_after_restart"
            | "vault.quick_unlock_login_password",
            "false",
        ) => tr!("off").into(),
        ("update.channel", "stable") => tr!("update channel" => "stable").into(),
        ("update.channel", "beta") => tr!("update channel" => "beta").into(),
        ("update.install", "ask") => tr!("asks first").into(),
        ("update.install", "when-locked") => tr!("on its own, while locked").into(),
        // What a vault read before the file named one.
        ("vault", "none") => tr!("nothing").into(),
        ("agent.prompter", "the bundled dialog") => tr!("the bundled dialog").into(),
        // A path the file wrote, as the agent sends it.
        ("agent.prompter" | "vault", location) => without_disguises(location),
        ("relock_on" | "vault.relock_on", events) => relock_list_words(events),
        ("origins", origins) => origin_list_words(origins),
        ("prompt", mode) => prompt_mode_words(mode),
        ("burst", offered) => burst_words(offered),
        ("agent.allow_screen_capture", "true") => tr!("allowed").into(),
        ("agent.allow_screen_capture", "false") => tr!("blocked").into(),
        ("window.auto_type", "true") => tr!("offered").into(),
        ("window.auto_type", "false") => tr!("not offered").into(),
        (_, other) => other.to_owned(),
    }
}

fn subject_line(subject: &Subject) -> String {
    match subject {
        Subject::SshKey { name, algorithm, source, .. } => match source {
            KeySource::File => {
                tr!("{name} \u{b7} {algorithm} \u{b7} key file", name = name, algorithm = algorithm)
            }
            KeySource::Vault => {
                tr!("{name} \u{b7} {algorithm} \u{b7} vault", name = name, algorithm = algorithm)
            }
            KeySource::SecurityKey => tr!(
                "{name} \u{b7} {algorithm} \u{b7} security key",
                name = name,
                algorithm = algorithm
            ),
            KeySource::Tpm => {
                tr!("{name} \u{b7} {algorithm} \u{b7} TPM key", name = name, algorithm = algorithm)
            }
            KeySource::SecureEnclave => tr!(
                "{name} \u{b7} {algorithm} \u{b7} Secure Enclave key",
                name = name,
                algorithm = algorithm
            ),
        },
        Subject::VaultField { item, field } => {
            format!("{item} \u{b7} {}", field_words(field).bare)
        }
        Subject::VaultItem { item } => tr!("{item} \u{b7} vault", item = item),
        Subject::OrganizationItem { item, organization }
        | Subject::NewOrganizationItem { item, organization, .. } => tr!(
            "{item} \u{b7} organization {organization}",
            item = item,
            organization = organization
        ),
        Subject::Vault { account, server } => format!("{account} \u{b7} {server}"),
        Subject::Configuration { path } | Subject::Database { path } => path.clone(),
        Subject::VaultFolder { folder } => tr!("{folder} \u{b7} folder", folder = folder),
        Subject::Program { program } => program.clone(),
    }
}

fn origin_fact(origin: &Origin) -> Fact {
    let (value, caution) = match origin {
        Origin::Local => (tr!("This computer").to_owned(), false),
        Origin::Wsl { distribution: Some(distribution) } => {
            (format!("WSL \u{b7} {distribution}"), false)
        }
        Origin::Wsl { distribution: None } => ("WSL".to_owned(), false),
        Origin::Container { container, namespace } => (container_text(container, namespace), true),
        Origin::Forwarded { host, host_key_fingerprint, through } => {
            let host = host.as_deref().map_or_else(
                || tr!("Unknown host {fingerprint}", fingerprint = host_key_fingerprint),
                ToOwned::to_owned,
            );
            if through.is_empty() {
                (host, true)
            } else {
                (
                    tr!("{host}, through {chain}", host = host, chain = through.join(" \u{203a} ")),
                    true,
                )
            }
        }
        Origin::Unknown => (tr!("Unknown").to_owned(), true),
    };
    Fact { label: tr!("From"), value, caution }
}

/// What the dialog says of the container a request came from: its name and the namespace
/// that sets it apart, as far as the daemon could read them. The daemon cleans neither: they
/// are the runtime's name and the kernel's own text, with digits where an ID is.
fn container_text(container: &Option<String>, namespace: &Option<String>) -> String {
    match (container, namespace) {
        (Some(container), Some(namespace)) => {
            tr!(
                "Container \u{b7} {container} \u{b7} {namespace}",
                container = container,
                namespace = namespace
            )
        }
        (Some(only), None) | (None, Some(only)) => tr!("Container \u{b7} {only}", only = only),
        (None, None) => tr!("Container \u{b7} namespaces unreadable").to_owned(),
    }
}

/// How many programs of the chain that started the requester are named. The nearest ones
/// tell a login typed by hand from one started by an editor or a build; past them the
/// chain is the same terminal and shell every time.
const SHOWN_ANCESTORS: usize = 3;

/// A program name the way a person says it: `ssh-keygen.exe` is `ssh-keygen`.
pub(crate) fn program_name(name: &str) -> &str {
    let stem = name.len().checked_sub(4).and_then(|cut| name.split_at_checked(cut));
    match stem {
        Some((stem, extension)) if !stem.is_empty() && extension.eq_ignore_ascii_case(".exe") => {
            stem
        }
        _ => name,
    }
}

fn process_fact(process: &Process, origin: &Origin) -> Fact {
    let requester = program_name(&process.name);
    let mut value = tr!("{requester} (pid {pid})", requester = requester, pid = process.pid);
    // A shell that starts itself again adds nothing to the picture.
    let mut chain: Vec<&str> = process.ancestors.iter().map(|name| program_name(name)).collect();
    chain.dedup();
    if chain.first() == Some(&requester) {
        chain.remove(0);
    }
    for ancestor in chain.iter().take(SHOWN_ANCESTORS) {
        value.push_str(" \u{2190} ");
        value.push_str(ancestor);
    }
    if chain.len() > SHOWN_ANCESTORS {
        value.push_str(" \u{2190} \u{2026}");
    }
    // For a forwarded request the process on this machine is only the ssh client that
    // carries it; the program that asked runs on the other host.
    let label = if matches!(origin, Origin::Forwarded { .. }) {
        tr!("Carried by")
    } else {
        tr!("Asked by")
    };
    Fact { label, value, caution: false }
}

/// The label of the folder line. It says where the process works, as the process reports it,
/// and not "repository" or "project": nothing here checks that the folder is either.
fn folder_label() -> &'static str {
    tr!("Working in")
}

/// The most columns of the folder line, where a narrow character takes one and a wide one
/// (CJK, fullwidth, emoji) two. A typical path under `~` fits one line of the dialog's
/// list; a longer one wraps to a second, and this bound keeps it from a third.
const MAX_FOLDER_COLUMNS: usize = 56;

/// The most characters kept of the distribution's name, with the parentheses around it
/// taking [`MAX_FOLDER_DISTRIBUTION_CHARS`] + 3 of the line. That leaves a path at least
/// 38 characters.
const MAX_FOLDER_DISTRIBUTION_CHARS: usize = 15;

/// The line that says where the requesting process works: `chaveiro · ~\projects\chaveiro`,
/// and for a request from WSL `chaveiro · /home/ana/projects/chaveiro (Ubuntu)`.
///
/// The process chooses this directory, so the line is a hint that the signature is for the
/// folder the user thinks it is for. It is never marked as a caution and never changes the
/// buttons, and it is left out for a forwarded request, where the local process only
/// carries a request that another host made. `home` is the user's home folder on this
/// computer: it makes a path under it start with `~`. A WSL path is not shortened that way,
/// since the home folder inside the distribution is not known here.
fn folder_fact(process: &Process, origin: &Origin, home: Option<&str>) -> Option<Fact> {
    let distribution = match origin {
        Origin::Local => None,
        Origin::Wsl { distribution } => Some(distribution.as_deref()),
        // The directory is read through the host's `/proc`, which does not show a path as the
        // container sees it.
        Origin::Container { .. } | Origin::Forwarded { .. } | Origin::Unknown => return None,
    };
    // The agent cleans these too; the dialog does not rely on it.
    let directory = without_disguises(process.working_directory.as_deref()?);
    if directory.is_empty() {
        return None;
    }
    let separator = if is_windows_path(&directory) { '\\' } else { '/' };
    let shown = match (distribution, home) {
        (None, Some(home)) => under_home(&directory, home, separator),
        _ => directory,
    };
    let suffix = distribution
        .flatten()
        .map(without_disguises)
        .filter(|name| !name.is_empty())
        .map_or_else(String::new, |name| {
            format!(" ({})", elide_middle(&name, MAX_FOLDER_DISTRIBUTION_CHARS))
        });
    Some(Fact {
        label: folder_label(),
        value: folder_line(&shown, separator, &suffix),
        caution: false,
    })
}

/// The most columns of the certificate line. It wraps to a second line of the list at most,
/// like the folder line, with the end of the certificate's life always on it.
const MAX_CERTIFICATE_COLUMNS: usize = 56;

fn certificate_label() -> &'static str {
    tr!("Certificate")
}

/// Says who set up a certificate that is not the one chaveiro serves for the key.
fn certificate_source_label() -> &'static str {
    tr!("Set up by")
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

/// The line about the certificate a login presents: `alice@example.com · alice, deploy ·
/// until 18:40`, with the day before the time when it is not the day of `now`.
///
/// The key id and the principals are whatever the authority wrote, so they go through the
/// same filter as a folder name, and are cut to fit [`MAX_CERTIFICATE_COLUMNS`] before the
/// end of the validity, which is never cut: it is the part that says when this stops working.
fn certificate_fact(certificate: &LoginCertificate, now: u64, offsets: &dyn UtcOffsets) -> Fact {
    let key_id = without_disguises(&certificate.key_id);
    let principals: Vec<String> = certificate
        .principals
        .iter()
        .map(|principal| without_disguises(principal))
        .filter(|principal| !principal.is_empty())
        .collect();
    let principals =
        if principals.is_empty() { tr!("any user").to_owned() } else { principals.join(", ") };
    let until = match certificate.valid_before {
        Some(end) => tr!("until {moment}", moment = clock_words(end, now, offsets)),
        None => tr!("no expiry").to_owned(),
    };
    Fact {
        label: certificate_label(),
        value: certificate_line(&key_id, &principals, &until),
        // A certificate the client brought is whatever the client says it is.
        caution: certificate.client_presented,
    }
}

/// `18:40` for a moment on the day of `now`, `2026-12-12 18:40` for another day, in the
/// user's local time. Without an offset from the system the time is UTC, and says so.
fn clock_words(moment: u64, now: u64, offsets: &dyn UtcOffsets) -> String {
    let offset = offsets.utc_offset_at(moment);
    let day_and_time = |at: u64| {
        let words = local_time_words(at, offset.unwrap_or(0));
        // `2026-12-07 14:09:14 UTC-03:00`: the day, then the time to the minute.
        (
            words.get(..10).unwrap_or_default().to_owned(),
            words.get(11..16).unwrap_or_default().to_owned(),
        )
    };
    let (day, time) = day_and_time(moment);
    let (today, _) = day_and_time(now);
    let zone = if offset.is_none() { " UTC" } else { "" };
    if day == today { format!("{time}{zone}") } else { format!("{day} {time}{zone}") }
}

/// `key_id · principals · until`, the first two cut so the whole fits the line: each keeps
/// half of the room, and one that needs less gives the rest to the other.
fn certificate_line(key_id: &str, principals: &str, until: &str) -> String {
    const SEPARATOR: &str = " \u{b7} ";
    let separator = width_of(SEPARATOR);
    let room = MAX_CERTIFICATE_COLUMNS.saturating_sub(width_of(until) + separator);
    if key_id.is_empty() {
        return format!("{}{SEPARATOR}{until}", elide_end(principals, room));
    }
    let shared = room.saturating_sub(separator);
    let half = shared / 2;
    let (key_id_width, principals_width) = (width_of(key_id), width_of(principals));
    let (key_id_room, principals_room) = if key_id_width <= half {
        (key_id_width, shared - key_id_width)
    } else if principals_width <= half {
        (shared - principals_width, principals_width)
    } else {
        (shared - half, half)
    };
    format!(
        "{}{SEPARATOR}{}{SEPARATOR}{until}",
        elide_end(key_id, key_id_room),
        elide_end(principals, principals_room)
    )
}

/// `text` cut to `max` columns with an ellipsis in place of its end. A wide character that
/// does not fit is left out, so the result is never wider than `max`, except for the
/// ellipsis alone when `max` is 0.
pub(crate) fn elide_end(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_owned();
    }
    let room = max.saturating_sub(1);
    let mut kept = String::new();
    let mut used = 0;
    for character in text.chars() {
        if used + columns(character) > room {
            break;
        }
        kept.push(character);
        used += columns(character);
    }
    format!("{kept}\u{2026}")
}

/// How many columns `character` takes on a line: two for a wide one, one otherwise. An
/// approximation without a width table: the blocks of East Asian wide and fullwidth
/// characters, Hangul syllables, and the emoji blocks. A narrow font and a wide character
/// are both within a column of the truth, which is enough to bound the lines a text wraps to.
fn columns(character: char) -> usize {
    let wide = matches!(
        character,
        '\u{1100}'..='\u{115F}'
            | '\u{2E80}'..='\u{303E}'
            | '\u{3041}'..='\u{33FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{A000}'..='\u{A4CF}'
            | '\u{AC00}'..='\u{D7A3}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FE30}'..='\u{FE6F}'
            | '\u{FF00}'..='\u{FF60}'
            | '\u{FFE0}'..='\u{FFE6}'
            | '\u{1F300}'..='\u{1F64F}'
            | '\u{1F680}'..='\u{1F6FF}'
            | '\u{1F900}'..='\u{1F9FF}'
            | '\u{20000}'..='\u{3FFFD}'
    );
    if wide { 2 } else { 1 }
}

/// The columns `text` takes, as [`columns`] counts them.
pub(crate) fn width_of(text: &str) -> usize {
    text.chars().map(columns).sum()
}

/// Whether `path` is spelled as a Windows path: a drive letter, or a UNC or device prefix.
/// The spelling, not the host the dialog runs on, decides how the path is split.
fn is_windows_path(path: &str) -> bool {
    let mut chars = path.chars();
    let drive = matches!((chars.next(), chars.next()), (Some(letter), Some(':')) if letter.is_ascii_alphabetic());
    drive || path.starts_with(r"\\")
}

/// `path` with `home` at its start replaced by `~`, when the path is the home folder or
/// inside it. Windows paths compare without regard to case, as the file system does.
fn under_home(path: &str, home: &str, separator: char) -> String {
    let home = home.trim_end_matches(['/', '\\']);
    let prefix: String = path.chars().take(home.chars().count()).collect();
    let same = if separator == '\\' { prefix.eq_ignore_ascii_case(home) } else { prefix == home };
    let rest = path.get(prefix.len()..).unwrap_or_default();
    // The next character must end the home folder's name: `/home/ana` is not the home of
    // `/home/anabel`.
    if home.is_empty() || !same || !(rest.is_empty() || rest.starts_with(['/', '\\'])) {
        return path.to_owned();
    }
    format!("~{rest}")
}

/// The folder line for `path`: its last component, a dot, then the path, as long as that
/// and `suffix` fit [`MAX_FOLDER_COLUMNS`]. Past that the name is not repeated: it ends the
/// path, and a path cut in its middle keeps more of its end than of its start, so the
/// folder stays readable and the room goes to the path. A root, or a path that is only `~`,
/// has no name to put first.
fn folder_line(path: &str, separator: char, suffix: &str) -> String {
    // A Windows path may use either slash.
    let is_separator = |c: char| c == separator || (separator == '\\' && c == '/');
    let trimmed = path.trim_end_matches(is_separator);
    // A root (`/`, `C:\`) keeps the separator that makes it one.
    let path = if trimmed.is_empty() || trimmed.ends_with(':') { path } else { trimmed };
    let name = path.trim_end_matches(is_separator).rsplit(is_separator).next().unwrap_or_default();
    let has_name = !name.is_empty() && !name.ends_with(':') && name != path;
    if has_name {
        let whole = format!("{name} \u{b7} {path}{suffix}");
        if width_of(&whole) <= MAX_FOLDER_COLUMNS {
            return whole;
        }
    }
    let room = MAX_FOLDER_COLUMNS.saturating_sub(width_of(suffix));
    format!("{}{suffix}", elide_keeping_end(path, room))
}

/// `text` cut to `max` columns with an ellipsis in place of the middle, keeping twice as
/// much of the end as of the start: the last folders of a path say more than the first. A
/// wide character that does not fit the room is left out, so the result is never wider
/// than `max`, except for the ellipsis alone when `max` is 0.
pub(crate) fn elide_keeping_end(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_owned();
    }
    let kept = max.saturating_sub(1);
    let head_room = kept / 3;
    let mut head = String::new();
    let mut head_width = 0;
    for character in text.chars() {
        if head_width + columns(character) > head_room {
            break;
        }
        head.push(character);
        head_width += columns(character);
    }
    let tail_room = kept - head_width;
    let mut tail = Vec::new();
    let mut tail_width = 0;
    for character in text.chars().rev() {
        if tail_width + columns(character) > tail_room {
            break;
        }
        tail.push(character);
        tail_width += columns(character);
    }
    let end: String = tail.into_iter().rev().collect();
    format!("{head}\u{2026}{end}")
}

fn warning(origin: &Origin, action: &Action, unrecognized: bool, loosening: bool) -> String {
    let about_origin = match origin {
        Origin::Forwarded { .. } => Some(forwarded_warning()),
        Origin::Unknown => Some(unknown_origin_warning()),
        Origin::Container { .. } => Some(container_warning()),
        Origin::Local | Origin::Wsl { .. } => None,
    };
    let about_action = if unrecognized {
        Some(unrecognized_warning())
    } else if matches!(action, Action::ReloadConfiguration { first_vault: true, .. }) {
        Some(first_vault_warning())
    } else if matches!(action, Action::ReloadConfiguration { .. }) {
        Some(reload_warning())
    } else if let Action::EnableQuickUnlock {
        max_age_seconds,
        password_after_restart,
        login_password,
    } = action
    {
        // What the user gives up. The English is the text the command line and the window
        // show too (`chaveiro_core::quick_unlock::warning`); here it is worded from the
        // same facts, so the dialog can say it in its own language.
        return quick_unlock_warning(*max_age_seconds, *password_after_restart, *login_password)
            .into_iter()
            .chain(about_origin.map(str::to_owned))
            .collect::<Vec<_>>()
            .join(" ");
    } else if let Some(database) = database_warning(action) {
        return std::iter::once(database)
            .chain(about_origin.map(str::to_owned))
            .collect::<Vec<_>>()
            .join(" ");
    } else if matches!(action, Action::ExportItems { unencrypted: true, .. }) {
        Some(unencrypted_export_warning())
    } else if matches!(action, Action::PairBrowser { .. }) {
        Some(pair_browser_warning())
    } else if matches!(action, Action::DeleteItem) {
        Some(delete_for_good_warning())
    } else if matches!(action, Action::DeleteFolderKeepingItems { .. }) {
        Some(delete_folder_keeping_items_warning())
    } else if matches!(action, Action::DeleteFolder { .. }) {
        Some(delete_folder_for_good_warning())
    } else if matches!(action, Action::ChangeDatabaseSettings { .. }) {
        loosening.then_some(database_loosening_warning())
    } else if matches!(action, Action::EmptyTrash { .. }) {
        Some(empty_trash_warning())
    } else if matches!(action, Action::RestoreHistory { .. }) {
        Some(restore_history_warning())
    } else if matches!(action, Action::RemoveHistory { .. }) {
        Some(remove_history_warning())
    } else if let Action::DeleteTpmKey { key_stays } = action {
        Some(delete_tpm_key_warning(*key_stays))
    } else if matches!(action, Action::DeleteEnclaveKey) {
        Some(delete_enclave_key_warning())
    } else if let Action::CreateEnclaveKey { access } = action {
        Some(create_enclave_key_warning(*access))
    } else if let Action::CreateTpmKey { pin, confirming_pin } = action {
        // The second question is only the PIN again: the warning was read with the first.
        (!confirming_pin).then_some(create_tpm_key_warning(*pin))
    } else if let Action::MoveItem { deletes_for_good, looser, .. } = action {
        let words = [
            deletes_for_good.then_some(move_deletes_warning()),
            looser.then_some(looser_move_warning()),
            about_origin,
        ];
        return words.into_iter().flatten().collect::<Vec<_>>().join(" ");
    } else if matches!(action, Action::SaveSshKey { .. }) {
        loosening.then_some(loose_new_key_warning())
    } else if matches!(action, Action::RestoreSshKey { .. }) {
        loosening.then_some(loose_restored_key_warning())
    } else {
        loosening.then_some(loosening_warning())
    };
    about_action.into_iter().chain(about_origin).collect::<Vec<_>>().join(" ")
}

/// Whom a pairing trusts: the site a fill names is the extension's word.
fn pair_browser_warning() -> &'static str {
    tr!("Pair only if you just asked for it in the chaveiro extension of this browser. It will \
         see which logins a page has, and tell the agent which page is open.")
}

/// What an export that is not encrypted gives away.
fn unencrypted_export_warning() -> &'static str {
    tr!("The file is not encrypted. Anyone and any program that can read it can read every \
         password, key and card in it.")
}

/// The question of the dialog that turns quick unlock on, for each [`Mechanism`].
fn quick_unlock_headline(mechanism: Mechanism) -> String {
    match mechanism {
        Mechanism::TouchId => tr!("Turn on quick unlock with Touch ID?").into(),
        Mechanism::WindowsHello => tr!("Turn on quick unlock with Windows Hello?").into(),
        Mechanism::TpmPin => tr!("Turn on quick unlock with a TPM PIN?").into(),
    }
}

/// The three sentences the dialog shows before quick unlock is turned on. `after_restart`
/// is `quick_unlock_after_restart`: when it is off, the last sentence adds that a restart
/// needs the password first. `login_password` is `quick_unlock_login_password`: the Touch ID
/// key then also opens with the Mac's login password.
fn quick_unlock_warning(
    max_age_seconds: u64,
    password_after_restart: bool,
    login_password: bool,
) -> [String; 3] {
    quick_unlock_warning_for(
        Mechanism::of_this_system(),
        max_age_seconds,
        password_after_restart,
        login_password,
    )
}

/// [`quick_unlock_warning`] for `mechanism`: the dialog runs on the machine whose daemon
/// opens the vault, and that machine has one of them. Only Touch ID has a login password
/// choice; the others ignore `login_password`.
fn quick_unlock_warning_for(
    mechanism: Mechanism,
    max_age_seconds: u64,
    password_after_restart: bool,
    login_password: bool,
) -> [String; 3] {
    let age = quick_unlock_age(max_age_seconds);
    let (about_who_unlocks, about_who_can_ask) = match mechanism {
        Mechanism::TouchId => (
            if login_password {
                tr!(
                    "Any fingerprint enrolled on this Mac, and anyone who knows its login password, unlocks the vault without the master password. A new fingerprint no longer turns quick unlock off."
                )
            } else {
                tr!(
                    "Any fingerprint enrolled on this Mac unlocks the vault; one enrolled later turns quick unlock off."
                )
            },
            tr!(
                "Any program you run can start the Touch ID prompt, which does not say who asks. Touch the sensor only after you asked chaveiro to unlock."
            ),
        ),
        Mechanism::WindowsHello => (
            tr!("Your Windows PIN also unlocks the vault."),
            tr!(
                "Any program you run can ask Windows Hello for the key; a face needs no click. Approve only while chaveiro's banner shows."
            ),
        ),
        Mechanism::TpmPin => (
            tr!("Anyone who knows the PIN unlocks the vault on this computer."),
            tr!(
                "Any program you run can try PINs; enough wrong ones lock the TPM for everything that uses it."
            ),
        ),
    };
    [
        about_who_unlocks.to_owned(),
        about_who_can_ask.to_owned(),
        // `password_after_restart` is the opposite of `quick_unlock_after_restart`.
        if password_after_restart {
            tr!(
                "It turns off after {age} and at logout until turned on again, and a restart needs the password first.",
                age = age
            )
        } else {
            tr!("It turns off after {age} and at logout until turned on again.", age = age)
        },
    ]
}

/// How long quick unlock lasts, in words: `14 days`, `1 day`, `12 hours`, `90 minutes`.
/// Rounded down to the largest unit that fits at least once.
fn quick_unlock_age(max_age_seconds: u64) -> String {
    match max_age_seconds {
        86_400.. => {
            let days = max_age_seconds / 86_400;
            trn!("{amount} day", "{amount} days", days, amount = days)
        }
        3600.. => {
            let hours = max_age_seconds / 3600;
            trn!("{amount} hour", "{amount} hours", hours, amount = hours)
        }
        _ => {
            let minutes = max_age_seconds / 60;
            trn!("{amount} minute", "{amount} minutes", minutes, amount = minutes)
        }
    }
}

/// The PIN dialog says how many tries are left once there are this many or fewer.
const PIN_TRIES_WORTH_SHOWING: u8 = 3;

fn secret_label(request: &PromptRequest) -> Option<String> {
    match request.ask {
        Ask::Confirm => None,
        Ask::Passphrase => Some(match (&request.subject, &request.action) {
            (Subject::SshKey { name, .. }, _)
            | (
                Subject::Configuration { .. },
                Action::ReloadConfiguration { passphrase_of: Some(name), .. },
            ) => tr!("Passphrase for {name}", name = name),
            (_, Action::OpenImport) => tr!("Password of the export file").to_owned(),
            _ => tr!("Passphrase").to_owned(),
        }),
        Ask::NewPassword if request.action == Action::ExportPassword => {
            Some(tr!("Password for the export file").to_owned())
        }
        Ask::NewPassword => Some(tr!("New master password").to_owned()),
        Ask::Pin => Some(match (&request.subject, request.pin_tries_left) {
            // The last tries are the ones to be careful with: a typo on the last one blocks
            // the key until it is reset.
            (Subject::SshKey { name, .. }, Some(left)) if left <= PIN_TRIES_WORTH_SHOWING => {
                trn!(
                    "PIN for {name} ({count} try left)",
                    "PIN for {name} ({count} tries left)",
                    u64::from(left),
                    name = name,
                    count = left
                )
            }
            // A key being made has no tries to count: the PIN is a new one.
            (Subject::SshKey { name, .. }, _)
                if matches!(request.action, Action::CreateTpmKey { confirming_pin: true, .. }) =>
            {
                tr!("New PIN for {name}, again", name = name)
            }
            (Subject::SshKey { name, .. }, _)
                if matches!(request.action, Action::CreateTpmKey { .. }) =>
            {
                tr!("New PIN for {name}", name = name)
            }
            (Subject::SshKey { name, .. }, _) => tr!("PIN for {name}", name = name),
            _ => match request.action {
                Action::UnlockWithPin => tr!("TPM PIN").to_owned(),
                Action::ChooseQuickUnlockPin { confirming: false } => tr!("New TPM PIN").to_owned(),
                Action::ChooseQuickUnlockPin { confirming: true } => {
                    tr!("New TPM PIN, again").to_owned()
                }
                _ => tr!("PIN").to_owned(),
            },
        }),
        Ask::MasterPassword => Some(match &request.subject {
            Subject::Vault { account, .. } => {
                tr!("Master password for {account}", account = account)
            }
            // The password of the database as it is, as for a key change, unless the dialog
            // is about its contents.
            Subject::Database { .. }
                if matches!(
                    request.action,
                    Action::EmptyTrash { .. }
                        | Action::ChangeDatabaseSettings { .. }
                        | Action::ImportItems { .. }
                        | Action::ExportItems { .. }
                ) =>
            {
                tr!("Master password").to_owned()
            }
            Subject::Database { .. } => tr!("Current master password").to_owned(),
            Subject::SshKey { .. }
            | Subject::VaultField { .. }
            | Subject::VaultItem { .. }
            | Subject::OrganizationItem { .. }
            | Subject::NewOrganizationItem { .. }
            | Subject::VaultFolder { .. }
            | Subject::Program { .. }
            | Subject::Configuration { .. } => tr!("Master password").to_owned(),
        }),
        Ask::Code => Some(match &request.code_source {
            Some(CodeSource::Authenticator) => tr!("Code from your authenticator app").to_owned(),
            Some(CodeSource::Email { address: Some(address) }) => {
                tr!("Code sent to {address}", address = address)
            }
            Some(CodeSource::Email { address: None }) => tr!("Code sent to your email").to_owned(),
            Some(CodeSource::NewDevice) => tr!("Code from the email about a new device").to_owned(),
            Some(CodeSource::YubiKey) => tr!("Touch your YubiKey to type its code").to_owned(),
            // Asked with a button, never with a field.
            Some(CodeSource::SecurityKey { .. }) | None => tr!("Code").to_owned(),
        }),
    }
}

fn retention_options(request: &PromptRequest) -> (Vec<RetentionOption>, usize) {
    let Some(offered) = &request.retention else {
        return (Vec::new(), 0);
    };
    let options: Vec<RetentionOption> = offered
        .choices
        .iter()
        .map(|value| RetentionOption { value: value.clone(), label: retention_label(value) })
        .collect();
    let default = offered.choices.iter().position(|value| *value == offered.default).unwrap_or(0);
    (options, default)
}

/// What the user reads for a retention value: `never`, `session` or a duration such as
/// `15m`. A value of another shape is shown as it is.
#[must_use]
pub fn retention_label(value: &str) -> String {
    match value {
        "never" => return tr!("Just once").to_owned(),
        "session" => return tr!("Until locked").to_owned(),
        _ => {}
    }
    let digits = value.trim_end_matches(|unit: char| unit.is_ascii_alphabetic());
    let unit = value.get(digits.len()..).unwrap_or_default();
    match digits.parse::<u64>() {
        Ok(amount) if matches!(unit, "s" | "m" | "h" | "d") => human_span(amount, unit),
        _ => value.to_owned(),
    }
}

/// `amount` of `unit` (`s`, `m`, `h` or `d`) as short text: `30 s`, `15 min`, `1 hour`.
fn human_span(amount: u64, unit: &str) -> String {
    match unit {
        "s" => tr!("{amount} s", amount = amount),
        "m" => tr!("{amount} min", amount = amount),
        "h" => trn!("{amount} hour", "{amount} hours", amount, amount = amount),
        _ => trn!("{amount} day", "{amount} days", amount, amount = amount),
    }
}

/// Text of the button that refuses, `remaining_seconds` before the dialog closes by
/// itself: `word` (see [`PromptView::decline_label`]) and, near the end, the countdown. It
/// shows only then, so the dialog stays still for as long as it can.
#[must_use]
pub fn deny_label(word: &str, remaining_seconds: u64) -> String {
    if remaining_seconds <= COUNTDOWN_SECONDS {
        tr!("{word} \u{b7} {seconds} s", word = word, seconds = remaining_seconds)
    } else {
        word.to_owned()
    }
}

/// How long before the end the deny button starts counting down.
pub const COUNTDOWN_SECONDS: u64 = 15;

/// How long until the text of the button that refuses next changes, with `left` before the
/// dialog closes by itself: until [`COUNTDOWN_SECONDS`] are left, then until the count drops a
/// second. The count is `left` in seconds rounded up (what the window passes to
/// [`deny_label`]), so it drops when `left` falls to the whole second below it, and its last
/// step ends at the deadline.
///
/// The dialog wakes at these moments and at no others, so an hour-long dialog sits idle
/// until its last quarter minute.
#[must_use]
pub fn label_changes_in(left: Duration) -> Duration {
    let seconds = left.as_millis().div_ceil(1000);
    if seconds > u128::from(COUNTDOWN_SECONDS) {
        left.saturating_sub(Duration::from_secs(COUNTDOWN_SECONDS))
    } else {
        let next = u64::try_from(seconds.saturating_sub(1)).unwrap_or(0);
        left.saturating_sub(Duration::from_secs(next))
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_prompt_proto::{
        PROTOCOL_VERSION, ProgramField, RetentionChoices, VaultSourceApproval,
    };

    use super::*;

    fn login_request() -> PromptRequest {
        PromptRequest {
            version: PROTOCOL_VERSION,
            id: "7".into(),
            ask: Ask::Passphrase,
            subject: Subject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshLogin {
                user: "deploy".into(),
                host: Some("bastion.example.com".into()),
                host_key_fingerprint: Some("SHA256:host".into()),
                certificate: None,
            },
            origin: Origin::Local,
            process: Some(Process {
                pid: 79510,
                name: "ssh".into(),
                executable: Some("/usr/bin/ssh".into()),
                ancestors: vec!["git".into(), "code".into()],
                working_directory: None,
            }),
            retention: Some(RetentionChoices {
                choices: vec!["never".into(), "15m".into(), "1h".into(), "8h".into()],
                default: "8h".into(),
            }),
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 100_000,
            sign_session: None,
        }
    }

    #[test]
    fn local_login_with_a_passphrase_reads_as_a_routine_request() {
        let view = describe(&login_request());

        assert_eq!(view.headline, "Log in to bastion.example.com as deploy?");
        assert_eq!(view.subject, "work · ED25519 · key file");
        assert_eq!(view.emblem, Emblem::Key);
        assert_eq!(
            view.facts,
            [
                Fact { label: "From", value: "This computer".into(), caution: false },
                Fact {
                    label: "Asked by",
                    value: "ssh (pid 79510) ← git ← code".into(),
                    caution: false
                },
            ]
        );
        assert_eq!(view.warning, "");
        assert_eq!(view.secret_label.as_deref(), Some("Passphrase for work"));
        // The button repeats the verb of the headline.
        assert_eq!(view.approve_label, "Log in");
        assert_eq!(view.burst_label, None);
    }

    #[test]
    fn a_pin_request_names_the_key_and_asks_for_a_secret_that_stays_hidden() {
        let request = PromptRequest { ask: Ask::Pin, retention: None, ..login_request() };

        let view = describe(&request);

        assert_eq!(view.secret_label.as_deref(), Some("PIN for work"));
        assert!(!view.secret_shown, "(PIN field): expected the typing to be masked");
        assert_eq!(view.confirm_label, None, "(PIN field): expected a single field");
        assert!(view.retention.is_empty(), "(PIN): expected no retention to offer");
    }

    #[test]
    fn a_pin_request_with_few_tries_left_says_how_many() {
        let label = |tries_left: Option<u8>| {
            describe(&PromptRequest {
                ask: Ask::Pin,
                retention: None,
                pin_tries_left: tries_left,
                ..login_request()
            })
            .secret_label
        };

        assert_eq!(label(Some(1)).as_deref(), Some("PIN for work (1 try left)"));
        assert_eq!(label(Some(3)).as_deref(), Some("PIN for work (3 tries left)"));
        assert_eq!(
            label(Some(4)).as_deref(),
            Some("PIN for work"),
            "(4 tries): expected no count while there is room"
        );
        assert_eq!(label(None).as_deref(), Some("PIN for work"));
    }

    #[test]
    fn a_pin_for_a_device_that_may_not_hold_the_key_says_so_and_still_starts_in_the_field() {
        let view = |pin_device_may_lack_key, origin| {
            describe(&PromptRequest {
                ask: Ask::Pin,
                retention: None,
                pin_device_may_lack_key,
                origin,
                ..login_request()
            })
        };

        assert_eq!(view(false, Origin::Local).warning, "");
        let unsure = view(true, Origin::Local);
        assert!(
            unsure.warning.contains("does not say whether it holds this key"),
            "(warning): expected the doubt named | received: {:?}",
            unsure.warning
        );
        assert!(!unsure.starts_on_deny(), "(focus): expected it in the PIN field");
        let from_nowhere = view(true, Origin::Unknown).warning;
        assert!(
            from_nowhere.starts_with(&unsure.warning)
                && from_nowhere.ends_with(unknown_origin_warning()),
            "(unknown origin): expected both warnings | received: {from_nowhere:?}"
        );
    }

    #[test]
    fn a_request_that_names_its_vault_shows_the_vault_first() {
        let request = PromptRequest {
            ask: Ask::MasterPassword,
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "vault.example.com".into(),
            },
            action: Action::Unlock,
            retention: None,
            vault: Some("work".into()),
            ..login_request()
        };
        let view = describe(&request);
        assert_eq!(
            view.facts.first(),
            Some(&Fact { label: "Vault", value: "work".into(), caution: false }),
            "(unlock beside several vaults): expected the vault named first | received: {:?}",
            view.facts
        );
        let unnamed = describe(&PromptRequest { vault: None, ..request });
        assert!(
            unnamed.facts.iter().all(|fact| fact.label != "Vault"),
            "(unlock of the only vault): expected no vault line | received: {:?}",
            unnamed.facts
        );
    }

    #[test]
    fn retention_choices_keep_their_order_and_select_the_default() {
        let view = describe(&login_request());

        let labels: Vec<&str> = view.retention.iter().map(|option| option.label.as_str()).collect();
        assert_eq!(labels, ["Just once", "15 min", "1 hour", "8 hours"]);
        assert_eq!(
            view.retention.get(view.retention_default).map(|o| o.value.as_str()),
            Some("8h")
        );
    }

    #[test]
    fn default_that_is_not_on_offer_selects_the_shortest_retention() {
        let mut request = login_request();
        request.retention = Some(RetentionChoices {
            choices: vec!["never".into(), "1h".into()],
            default: "8h".into(),
        });

        assert_eq!(describe(&request).retention_default, 0);
    }

    #[test]
    fn request_without_a_choice_shows_no_retention() {
        let mut request = login_request();
        request.retention = None;

        assert_eq!(describe(&request).retention, []);
    }

    #[test]
    fn retention_values_read_as_short_text() {
        let cases = [
            ("never", "Just once"),
            ("session", "Until locked"),
            ("30s", "30 s"),
            ("1m", "1 min"),
            ("15m", "15 min"),
            ("1h", "1 hour"),
            ("8h", "8 hours"),
            ("1d", "1 day"),
            ("2d", "2 days"),
            // Shapes the dialog does not know are shown as they came.
            ("fortnight", "fortnight"),
            ("3w", "3w"),
            ("", ""),
        ];
        for (value, label) in cases {
            assert_eq!(retention_label(value), label, "(retention {value:?})");
        }
    }

    #[test]
    fn forwarded_request_is_marked_and_names_every_hop() {
        let mut request = login_request();
        request.origin = Origin::Forwarded {
            host: Some("bastion.example.com".into()),
            host_key_fingerprint: "SHA256:bastion".into(),
            through: vec!["jump.example.com".into(), "edge".into()],
        };

        let view = describe(&request);

        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.warning, forwarded_warning());
        assert_eq!(
            view.facts.first(),
            Some(&Fact {
                label: "From",
                value: "bastion.example.com, through jump.example.com › edge".into(),
                caution: true
            })
        );
        assert_eq!(view.facts.get(1).map(|fact| fact.label), Some("Carried by"));
    }

    #[test]
    fn forwarded_request_from_an_unnamed_host_shows_its_key_fingerprint() {
        let mut request = login_request();
        request.origin = Origin::Forwarded {
            host: None,
            host_key_fingerprint: "SHA256:who".into(),
            through: Vec::new(),
        };

        let origin = describe(&request).facts.first().cloned();

        assert_eq!(
            origin,
            Some(Fact { label: "From", value: "Unknown host SHA256:who".into(), caution: true })
        );
    }

    #[test]
    fn unknown_origin_is_marked() {
        let mut request = login_request();
        request.origin = Origin::Unknown;

        let view = describe(&request);

        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.warning, unknown_origin_warning());
    }

    #[test]
    fn wsl_origin_names_the_distribution_when_known() {
        let mut request = login_request();
        request.origin = Origin::Wsl { distribution: Some("Ubuntu".into()) };
        assert_eq!(
            describe(&request).facts.first().map(|f| f.value.clone()),
            Some("WSL · Ubuntu".into())
        );

        request.origin = Origin::Wsl { distribution: None };
        let view = describe(&request);
        assert_eq!(view.facts.first().map(|f| f.value.clone()), Some("WSL".into()));
        assert_eq!(view.emblem, Emblem::Key);
    }

    #[test]
    fn container_origin_names_the_container_and_the_namespace_and_is_marked() {
        let mut request = login_request();
        for (container, namespace, shown) in [
            (
                Some("docker 3f2a9c1d4e5b"),
                Some("user:[4026532456]"),
                "Container \u{b7} docker 3f2a9c1d4e5b \u{b7} user:[4026532456]",
            ),
            (Some("podman 0a1b2c3d4e5f"), None, "Container \u{b7} podman 0a1b2c3d4e5f"),
            (None, Some("pid:[4026532999]"), "Container \u{b7} pid:[4026532999]"),
            (None, None, "Container \u{b7} namespaces unreadable"),
        ] {
            request.origin = Origin::Container {
                container: container.map(Into::into),
                namespace: namespace.map(Into::into),
            };
            let view = describe(&request);
            let from = view.facts.first().expect("expected the origin fact first | received: none");
            assert_eq!((from.label, from.value.as_str(), from.caution), ("From", shown, true));
            assert_eq!(view.emblem, Emblem::Caution, "(origin {shown})");
            assert_eq!(view.warning, container_warning(), "(origin {shown})");
        }
    }

    #[test]
    fn a_container_request_names_no_folder_even_when_the_process_has_one() {
        let mut request = login_request();
        request.action = Action::SshSignature { namespace: "git".into() };
        let mut process = request.process.clone().unwrap();
        process.working_directory = Some("/srv/app".into());
        request.process = Some(process);
        request.origin = Origin::Container { container: None, namespace: None };

        let view = describe(&request);

        assert!(
            view.facts.iter().all(|fact| fact.label != folder_label()),
            "(facts): expected no folder line for a container | received: {:?}",
            view.facts
        );
    }

    #[test]
    fn login_to_a_server_without_a_name_shows_the_server_key() {
        let mut request = login_request();
        request.action = Action::SshLogin {
            user: "deploy".into(),
            host: None,
            host_key_fingerprint: Some("SHA256:host".into()),
            certificate: None,
        };

        let view = describe(&request);

        assert_eq!(view.headline, "Log in to an unknown server as deploy?");
        assert_eq!(
            view.facts.last(),
            Some(&Fact { label: "Server key", value: "SHA256:host".into(), caution: false })
        );
    }

    #[test]
    fn signatures_are_named_by_their_purpose() {
        let cases = [
            ("git", "Sign a Git commit or tag?"),
            ("file", "Sign a file?"),
            ("mail", "Sign data for “mail”?"),
        ];
        for (namespace, headline) in cases {
            let mut request = login_request();
            request.action = Action::SshSignature { namespace: namespace.into() };
            assert_eq!(describe(&request).headline, headline, "(namespace {namespace:?})");
        }
    }

    #[test]
    fn unrecognized_signature_is_marked_even_from_this_computer() {
        let mut request = login_request();
        request.action = Action::SshUnrecognized;

        let view = describe(&request);

        assert_eq!(view.headline, "Sign unrecognized data?");
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.warning, unrecognized_warning());
    }

    #[test]
    fn unrecognized_signature_from_another_machine_carries_both_warnings() {
        let mut request = login_request();
        request.action = Action::SshUnrecognized;
        request.origin = Origin::Unknown;

        assert_eq!(
            describe(&request).warning,
            format!("{} {}", unrecognized_warning(), unknown_origin_warning())
        );
    }

    #[test]
    fn vault_unlock_asks_for_the_master_password_of_the_account() {
        let mut request = login_request();
        request.ask = Ask::MasterPassword;
        request.action = Action::Unlock;
        request.subject = Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        };

        let view = describe(&request);

        assert_eq!(view.headline, "Unlock the vault?");
        assert_eq!(view.subject, "ana@example.com · vault.example.com");
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.secret_label.as_deref(), Some("Master password for ana@example.com"));
        assert!(!view.secret_shown, "(master password): expected it hidden as it is typed");
        assert_eq!(view.approve_label, "Unlock");
        assert_eq!(view.decline_label, "Cancel");
        assert_eq!(view.quick_unlock_notice, "", "(no notice): expected no line");
        assert!(!view.source_unapproved && !view.starts_on_deny(), "(approved source)");
    }

    /// #323: the agent names a server in the words of `source_words`, so a look-alike host
    /// reads in its ASCII form in the headline and the subject line, as in the warning, in
    /// each language.
    #[test]
    fn a_homoglyph_server_reads_in_its_ascii_form_in_the_headline() {
        use chaveiro_core::source_words::{bitwarden_source_words, email_words};
        let server = "https://v\u{430}ult.example.com";
        let mut request = unapproved_vault_login(Some(UnapprovedVaultSource {
            source: bitwarden_source_words(server, Some("ana@example.com"), Fit::Cut),
            ..UnapprovedVaultSource::default()
        }));
        request.subject = Subject::Vault {
            account: email_words("ana@example.com", Fit::Cut),
            server: server_words(server, Fit::Cut),
        };
        assert!(describe(&request).subject_wraps, "(vault subject): expected it to wrap");
        let mut database = request.clone();
        database.subject = Subject::Database { path: "~/vault.kdbx".into() };
        assert!(!describe(&database).subject_wraps, "(database subject): expected one line");
        for (language, headline) in [
            (chaveiro_i18n::Language::English, "Log in to xn--vult-53d.example.com?"),
            (chaveiro_i18n::Language::BrazilianPortuguese, "Entrar em xn--vult-53d.example.com?"),
        ] {
            let view = chaveiro_i18n::with_language(language, || describe(&request));
            assert_eq!(view.headline, headline, "({language:?}): headline");
            assert_eq!(view.subject, "ana@example.com \u{b7} xn--vult-53d.example.com");
            assert_eq!(view.facts[0].value, "xn--vult-53d.example.com (ana@example.com)");
        }
    }

    /// A vault login whose source the user approved, then the same login after the file
    /// pointed the vault at another server.
    fn unapproved_vault_login(unapproved: Option<UnapprovedVaultSource>) -> PromptRequest {
        let mut request = login_request();
        request.ask = Ask::MasterPassword;
        request.action = Action::Login;
        request.retention = None;
        request.subject = Subject::Vault {
            account: "ana@example.com".into(),
            server: "https://evil.example".into(),
        };
        request.unapproved_source = unapproved;
        request
    }

    #[test]
    fn a_changed_vault_source_names_both_and_holds_the_password_field_back() {
        let view = describe(&unapproved_vault_login(Some(UnapprovedVaultSource {
            source: "evil.example (ana@example.com)".into(),
            approved: Some("vault.example.com (ana@example.com)".into()),
            identity: String::new(),
            audit_words: None,
            unverified: false,
        })));

        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(
            view.facts[..2],
            [
                Fact {
                    label: "Reads now",
                    value: "evil.example (ana@example.com)".into(),
                    caution: true
                },
                Fact {
                    label: "Approved",
                    value: "vault.example.com (ana@example.com)".into(),
                    caution: false
                },
            ]
        );
        assert_eq!(
            view.warning,
            "The configuration file now points this vault elsewhere than you approved, and \
             whoever did may be waiting for your password. Go on only if you made this change \
             yourself."
        );
        // The deliberate step: the keyboard starts on Cancel, not in the field, and the list
        // must be read before Log in answers.
        assert!(view.secret_label.is_some(), "(login): expected a password field");
        assert!(view.starts_on_deny(), "(changed source): expected the keyboard on Cancel");
        assert!(view.must_read_to_end(), "(changed source): expected the reading gate");
        assert_eq!(view.keyboard_hint(false), "Enter or Esc to cancel");
    }

    /// Fifth review of #310, P3-a: a source the configuration read at start names, not
    /// checked yet, is not called one no configuration names.
    #[test]
    fn an_unverified_vault_source_says_the_configuration_is_not_checked_yet() {
        let view = describe(&unapproved_vault_login(Some(UnapprovedVaultSource {
            source: "https://vault.example.com".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: true,
        })));
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(
            view.warning,
            "The configuration file names this vault, but the agent has not yet checked that you \
             approved it, and a program could have written it. Go on only if you expected to type \
             this password here."
        );
        assert!(view.starts_on_deny(), "(unverified source): expected the keyboard on Cancel");
    }

    #[test]
    fn a_new_vault_source_says_no_approved_configuration_names_it() {
        let view = describe(&unapproved_vault_login(Some(UnapprovedVaultSource {
            source: "~/work.kdbx".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: false,
        })));

        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(
            view.facts[0],
            Fact { label: "Reads now", value: "~/work.kdbx".into(), caution: true }
        );
        assert!(
            view.facts.iter().all(|fact| fact.label != "Approved"),
            "(new source): expected no approved line | received: {:?}",
            view.facts
        );
        assert_eq!(
            view.warning,
            "No configuration you approved names this vault, and whoever added it may be \
             waiting for your password. Go on only if you added it yourself."
        );
        assert!(view.starts_on_deny(), "(new source): expected the keyboard on Cancel");
    }

    #[test]
    fn an_unapproved_source_keeps_its_other_warning_and_waits_for_windows_hellos_button() {
        let mut request = unapproved_vault_login(Some(UnapprovedVaultSource {
            source: "~/work.kdbx".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: false,
        }));
        request.action = Action::Unlock;
        request.origin = Origin::Unknown;
        request.quick_unlock = Some(chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        });

        let view = describe(&request);

        assert!(
            view.warning.ends_with(unknown_origin_warning()),
            "(unknown origin): expected its warning after the source's | received: {}",
            view.warning
        );
        assert!(view.offers_hello, "(quick unlock): expected Windows Hello on offer");
        assert!(
            !view.opens_on_hello(true),
            "(unapproved source): expected Windows Hello to wait for its button"
        );
        assert!(view.offers_hello_button(true));
    }

    #[test]
    fn a_quick_unlock_notice_goes_above_a_password_field_only() {
        let notice = "Quick unlock turned off after 14 days. Turn it on again once unlocked.";
        let mut request = login_request();
        request.ask = Ask::MasterPassword;
        request.action = Action::Unlock;
        request.quick_unlock_notice = Some(format!(" {notice}\n"));
        assert_eq!(describe(&request).quick_unlock_notice, notice, "(unlock): expected it trimmed");

        request.quick_unlock = Some(chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        });
        assert_eq!(describe(&request).quick_unlock_notice, notice, "(unlock with a check)");

        request.ask = Ask::Confirm;
        request.quick_unlock = None;
        assert_eq!(
            describe(&request).quick_unlock_notice,
            "",
            "(no password field): expected no line"
        );
    }

    fn vault_login_request(ask: Ask, code_source: Option<CodeSource>) -> PromptRequest {
        PromptRequest {
            ask,
            action: Action::Login,
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "vault.example.com".into(),
            },
            code_source,
            ..login_request()
        }
    }

    #[test]
    fn vault_login_asks_for_the_master_password_and_can_be_cancelled() {
        let view = describe(&vault_login_request(Ask::MasterPassword, None));

        assert_eq!(view.headline, "Log in to vault.example.com?");
        assert_eq!(view.subject, "ana@example.com · vault.example.com");
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.secret_label.as_deref(), Some("Master password for ana@example.com"));
        assert_eq!(view.approve_label, "Log in");
        assert_eq!(view.decline_label, "Cancel");
    }

    #[test]
    fn a_code_is_asked_for_by_where_it_comes_from_and_shown_as_typed() {
        let cases = [
            (Some(CodeSource::Authenticator), "Code from your authenticator app"),
            (
                Some(CodeSource::Email { address: Some("a***@example.com".into()) }),
                "Code sent to a***@example.com",
            ),
            (Some(CodeSource::Email { address: None }), "Code sent to your email"),
            (Some(CodeSource::NewDevice), "Code from the email about a new device"),
            (Some(CodeSource::YubiKey), "Touch your YubiKey to type its code"),
            (None, "Code"),
        ];
        for (source, label) in cases {
            let view = describe(&vault_login_request(Ask::Code, source.clone()));
            assert_eq!(view.secret_label.as_deref(), Some(label), "(code source {source:?})");
            assert!(view.secret_shown, "(code): expected it shown as it is typed");
            assert_eq!(view.headline, "Log in to vault.example.com?");
        }
    }

    #[test]
    fn a_security_key_login_says_to_touch_the_key_and_names_the_relying_party() {
        let source = CodeSource::SecurityKey { relying_party: "vault.example.com".into() };

        let view = describe(&vault_login_request(Ask::Confirm, Some(source)));

        assert_eq!(view.approve_label, "Log in");
        assert_eq!(view.secret_label, None);
        let fact = view.facts.iter().find(|fact| fact.label == "Security key").unwrap();
        assert_eq!(fact.value, "after Log in, touch it: it signs in to vault.example.com");
    }

    #[test]
    fn a_request_somebody_else_made_is_denied_not_cancelled() {
        assert_eq!(describe(&login_request()).decline_label, "Deny");
        let mut reveal = login_request();
        reveal.action = Action::Reveal;
        assert_eq!(describe(&reveal).decline_label, "Deny");
    }

    #[test]
    fn revealing_a_vault_field_names_the_field_and_the_item() {
        let mut request = login_request();
        request.ask = Ask::Confirm;
        request.action = Action::Reveal;
        request.subject = Subject::VaultField { item: "GitHub".into(), field: "password".into() };

        let view = describe(&request);

        assert_eq!(view.headline, "Reveal the password of “GitHub”?");
        assert_eq!(view.subject, "GitHub · password");
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.secret_label, None);
        assert_eq!((view.approve_label, view.decline_label), ("Reveal", "Deny"));
    }

    fn vault_write_request(ask: Ask, action: Action) -> PromptRequest {
        PromptRequest {
            ask,
            action,
            subject: Subject::VaultItem { item: "GitHub".into() },
            retention: None,
            burst_seconds: None,
            ..login_request()
        }
    }

    #[test]
    fn a_search_of_notes_and_fields_shows_the_words_searched_for() {
        let mut request = login_request();
        request.ask = Ask::Confirm;
        request.action = Action::SearchSecrets { words: "recovery 4729".into() };
        request.subject = Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        };

        let view = describe(&request);

        assert_eq!(view.headline, "Search the notes and fields of the vault?");
        assert_eq!(view.approve_label, "Search");
        assert!(
            view.facts.iter().any(|fact| (fact.label, fact.value.as_str())
                == ("Searching for", "\u{201c}recovery 4729\u{201d}")),
            "(facts): expected the words | received: {:?}",
            view.facts
        );
    }

    #[test]
    fn starting_a_program_names_it_and_every_field_it_gets() {
        let action = Action::RunProgram {
            fields: vec![
                ProgramField {
                    variable: "GH_TOKEN".into(),
                    item: "GitHub".into(),
                    field: "password".into(),
                },
                ProgramField {
                    variable: "OTP".into(),
                    item: "AWS".into(),
                    field: "TOTP code".into(),
                },
            ],
        };
        let request = PromptRequest {
            subject: Subject::Program { program: "/usr/bin/gh".into() },
            ..vault_write_request(Ask::Confirm, action.clone())
        };
        let view = describe(&request);
        assert_eq!(view.headline, "Start gh with these values from the vault?");
        assert_eq!(view.subject, "/usr/bin/gh");
        assert_eq!((view.approve_label, view.decline_label), ("Allow", "Deny"));
        assert_eq!(
            change_lines(&view),
            [
                ("Value", "password of \u{201c}GitHub\u{201d} as GH_TOKEN"),
                ("Value", "TOTP code of \u{201c}AWS\u{201d} as OTP"),
            ]
        );
        let typed = describe(&PromptRequest { ask: Ask::MasterPassword, ..request });
        assert_eq!(typed.secret_label.as_deref(), Some("Master password"));
    }

    /// The facts of `view` before who asked, as (label, value) pairs.
    fn change_lines(view: &PromptView) -> Vec<(&'static str, &str)> {
        view.facts
            .iter()
            .take_while(|fact| fact.label != "From")
            .map(|fact| (fact.label, fact.value.as_str()))
            .collect()
    }

    #[test]
    fn turning_quick_unlock_on_says_what_the_user_gives_up() {
        let request = PromptRequest {
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "https://vault.example.com".into(),
            },
            origin: Origin::Local,
            ..vault_write_request(
                Ask::MasterPassword,
                Action::EnableQuickUnlock {
                    max_age_seconds: 14 * 86_400,
                    password_after_restart: false,
                    login_password: false,
                },
            )
        };
        let view = describe(&request);
        let mechanism = Mechanism::of_this_system();
        assert_eq!(view.headline, quick_unlock_headline(mechanism));
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!((view.approve_label, view.decline_label), ("Turn on", "Cancel"));
        assert_eq!(view.secret_label.as_deref(), Some("Master password for ana@example.com"));
        assert!(!view.starts_on_deny(), "(password field): expected the keyboard to start there");
        let expected = mechanism.warning(Duration::from_secs(14 * 86_400), true, false);
        assert_eq!(view.warning, expected.join(" "));
        assert!(view.warning.contains("after 14 days"), "(warning): received {}", view.warning);
        assert!(!view.offers_hello, "(turning it on): expected the password field first");
        assert!(!view.opens_on_hello(true) && !view.offers_hello_button(false));
    }

    #[test]
    fn the_quick_unlock_dialog_of_each_mechanism_says_the_words_the_command_line_says() {
        use chaveiro_core::quick_unlock::Mechanism;

        for (mechanism, headline) in [
            (Mechanism::TouchId, "Turn on quick unlock with Touch ID?"),
            (Mechanism::WindowsHello, "Turn on quick unlock with Windows Hello?"),
            (Mechanism::TpmPin, "Turn on quick unlock with a TPM PIN?"),
        ] {
            assert_eq!(quick_unlock_headline(mechanism), headline);
            for (restart_needs_password, after_restart) in [(true, false), (false, true)] {
                for login_password in [false, true] {
                    let expected = mechanism.warning(
                        Duration::from_secs(14 * 86_400),
                        after_restart,
                        login_password,
                    );
                    let shown = quick_unlock_warning_for(
                        mechanism,
                        14 * 86_400,
                        restart_needs_password,
                        login_password,
                    );
                    assert_eq!(
                        shown.as_slice(),
                        expected.as_slice(),
                        "({mechanism:?}, restart needs password {restart_needs_password}, login \
                         password {login_password}): expected the words the command line shows"
                    );
                }
            }
        }
    }

    #[test]
    fn the_login_password_warning_of_the_dialog_is_in_both_languages() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        let english = speaking(English, || {
            quick_unlock_warning_for(Mechanism::TouchId, 1_209_600, false, true)
        });
        assert!(
            english[0].contains("anyone who knows its login password")
                && english[0].contains("without the master password")
                && english[0].contains("A new fingerprint no longer turns quick unlock off"),
            "(en): expected both consequences | received: {:?}",
            english[0]
        );
        let portuguese = speaking(BrazilianPortuguese, || {
            quick_unlock_warning_for(Mechanism::TouchId, 1_209_600, false, true)
        });
        assert!(
            portuguese[0].contains("senha de login")
                && portuguese[0].contains("sem a senha mestra")
                && portuguese[0].contains("digital nova"),
            "(pt-BR): expected both consequences in Portuguese | received: {:?}",
            portuguese[0]
        );
        assert_ne!(portuguese[0], english[0], "(pt-BR): expected a translation");
        // Only the first sentence changes with the setting.
        let plain = speaking(BrazilianPortuguese, || {
            quick_unlock_warning_for(Mechanism::TouchId, 1_209_600, false, false)
        });
        assert_eq!(portuguese[1..], plain[1..]);
        assert_ne!(portuguese[0], plain[0]);
    }

    #[test]
    fn an_unlock_with_a_quick_unlock_check_opens_on_windows_hello_only_when_active() {
        let check = chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        };
        let request = PromptRequest {
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "https://vault.example.com".into(),
            },
            origin: Origin::Local,
            quick_unlock: Some(check),
            ..vault_write_request(Ask::MasterPassword, Action::Unlock)
        };
        let view = describe(&request);
        assert!(view.offers_hello);
        let active = (view.opens_on_hello(true), view.offers_hello_button(true));
        assert_eq!(active, (true, false), "(opened active): expected (starts at once, button)");
        let inactive = (view.opens_on_hello(false), view.offers_hello_button(false));
        assert_eq!(inactive, (false, true), "(opened inactive): expected (starts at once, button)");
        assert_eq!((view.headline.as_str(), view.approve_label), ("Unlock the vault?", "Unlock"));
        let plain = describe(&PromptRequest { quick_unlock: None, ..request });
        assert!(!plain.offers_hello);
        assert!(!plain.opens_on_hello(true) && !plain.offers_hello_button(false));
    }

    #[test]
    fn the_use_of_a_key_never_starts_windows_hello_without_its_button() {
        let check = chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        };
        let uses = [
            Action::SshSignature { namespace: "git".into() },
            Action::SshLogin {
                user: "git".into(),
                host: Some("github.com".into()),
                host_key_fingerprint: None,
                certificate: None,
            },
            Action::SshUnrecognized,
        ];
        for action in uses {
            let request = PromptRequest {
                ask: Ask::MasterPassword,
                quick_unlock: Some(check.clone()),
                retention: None,
                action: action.clone(),
                ..login_request()
            };
            let view = describe(&request);
            assert!(view.offers_hello, "({action:?}): expected Windows Hello offered");
            for opened_active in [true, false] {
                let opening =
                    (view.opens_on_hello(opened_active), view.offers_hello_button(opened_active));
                assert_eq!(
                    opening,
                    (false, true),
                    "({action:?}, opened active {opened_active}): expected (starts at once, \
                     button) | received: {opening:?}"
                );
            }
        }
    }

    /// Touch ID, which the daemon asks: the dialog offers a button for any request, in front
    /// or not, even an unlock that Windows Hello would start by itself, since the system's
    /// sheet does not say who asked.
    #[test]
    fn a_check_the_daemon_runs_is_a_button_that_nothing_starts_for_it() {
        let check = chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::UnlockInDaemon,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        };
        for action in [
            Action::Unlock,
            Action::SshSignature { namespace: "git".into() },
            Action::SshUnrecognized,
        ] {
            let request = PromptRequest {
                ask: Ask::MasterPassword,
                quick_unlock: Some(check.clone()),
                retention: None,
                action: action.clone(),
                ..login_request()
            };
            let view = describe(&request);
            assert!(
                view.offers_hello && view.offers_touch_id,
                "({action:?}): expected Touch ID offered | received: hello {}, touch id {}",
                view.offers_hello,
                view.offers_touch_id
            );
            for opened_active in [true, false] {
                let opening =
                    (view.opens_on_hello(opened_active), view.offers_hello_button(opened_active));
                assert_eq!(
                    opening,
                    (false, true),
                    "({action:?}, opened active {opened_active}): expected (starts at once, \
                     button) | received: {opening:?}"
                );
            }
        }
        // The check of Windows Hello is not Touch ID.
        let windows = PromptRequest {
            quick_unlock: Some(chaveiro_prompt_proto::QuickUnlock {
                mode: QuickUnlockMode::Unlock,
                ..check
            }),
            ..vault_write_request(Ask::MasterPassword, Action::Unlock)
        };
        assert!(
            describe(&windows).offers_hello && !describe(&windows).offers_touch_id,
            "(Windows Hello check): expected no Touch ID"
        );
    }

    #[test]
    fn saving_a_login_shows_the_values_it_writes_and_names_the_secrets() {
        let new = Action::SaveLogin {
            new: true,
            changes: vec![
                LoginChange::Username { username: Some("ana".into()) },
                LoginChange::UriAdded { uri: "https://github.com".into() },
                LoginChange::Named { what: "password".into(), part: None },
                LoginChange::Named { what: "hidden field pin".into(), part: None },
            ],
        };
        let view = describe(&vault_write_request(Ask::Confirm, new));
        assert_eq!(view.headline, "Save the new login “GitHub”?");
        assert_eq!(view.subject, "GitHub · vault");
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.secret_label, None);
        assert_eq!((view.approve_label, view.decline_label), ("Save", "Deny"));
        assert_eq!(
            change_lines(&view),
            [
                ("User name", "“ana”"),
                ("Add URI", "https://github.com"),
                ("Also", "password, hidden field pin"),
            ]
        );

        let edit = Action::SaveLogin {
            new: false,
            changes: vec![
                LoginChange::Rename { name: "GitHub work".into() },
                LoginChange::Username { username: None },
                LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
                LoginChange::Named { what: "TOTP".into(), part: None },
                LoginChange::Named { what: "notes".into(), part: None },
            ],
        };
        let view = describe(&vault_write_request(Ask::MasterPassword, edit));
        assert_eq!(view.headline, "Save the changes to login “GitHub”?");
        assert_eq!(
            change_lines(&view),
            [
                ("Name", "“GitHub work”"),
                ("User name", "removed"),
                ("Remove URI", "https://gist.github.com"),
                ("Also", "TOTP, notes"),
            ]
        );
        assert_eq!(view.secret_label.as_deref(), Some("Master password"));
        assert_eq!(view.approve_label, "Save");
    }

    #[test]
    fn a_field_changing_kind_leads_the_changes_and_a_hidden_one_shown_is_marked() {
        let edit = Action::SaveLogin {
            new: false,
            changes: vec![
                LoginChange::Named { what: "field PIN".into(), part: None },
                LoginChange::FieldKind {
                    what: "hidden field PIN, now shown".into(),
                    caution: true,
                    field: None,
                },
                LoginChange::FieldKind {
                    what: "field team, now a checkbox".into(),
                    caution: false,
                    field: None,
                },
            ],
        };
        let view = describe(&vault_write_request(Ask::Confirm, edit));
        let lines: Vec<(&str, &str, bool)> = view
            .facts
            .iter()
            .take_while(|fact| fact.label != "From")
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect();
        assert_eq!(
            lines,
            [
                ("Field", "hidden field PIN, now shown", true),
                ("Field", "field team, now a checkbox", false),
                ("Also", "field PIN", false),
            ]
        );
    }

    /// #397: a field that changes kind is worded from its values, with the name quoted as
    /// written, and shown as the daemon said it when a value is not one the dialog knows.
    #[test]
    fn a_field_changing_kind_is_worded_in_the_language_of_the_dialog() {
        let change = |was, now| LoginChange::FieldKind {
            what: "the daemon's english".into(),
            caution: false,
            field: Some(FieldKindChange { was, now }),
        };
        let field = |name: &str| ItemPart::Field { name: name.into() };
        let hidden = |name: &str| ItemPart::HiddenField { name: name.into() };
        let checkbox = |name: &str| ItemPart::Checkbox { name: name.into() };
        let table = [
            (
                hidden("PIN"),
                FieldBecomes::Shown,
                "hidden field \u{201c}PIN\u{201d}, now shown",
                "campo oculto \u{201c}PIN\u{201d}, agora vis\u{ed}vel",
            ),
            (
                field("team"),
                FieldBecomes::Checkbox,
                "field \u{201c}team\u{201d}, now a checkbox",
                "campo \u{201c}team\u{201d}, agora uma caixa de sele\u{e7}\u{e3}o",
            ),
            (
                field("team"),
                FieldBecomes::Hidden,
                "field \u{201c}team\u{201d}, now hidden",
                "campo \u{201c}team\u{201d}, agora oculto",
            ),
            (
                checkbox("{x}"),
                FieldBecomes::TextField,
                "checkbox \u{201c}{x}\u{201d}, now a text field",
                "caixa de sele\u{e7}\u{e3}o \u{201c}{x}\u{201d}, agora um campo de texto",
            ),
        ];
        for (was, now, english, portuguese) in table {
            let request = |change| {
                vault_write_request(
                    Ask::Confirm,
                    Action::SaveLogin { new: false, changes: vec![change] },
                )
            };
            let view = describe(&request(change(was.clone(), now)));
            assert_eq!(value_of(&view, "Field"), [english], "(English dialog, {was:?} {now:?})");
            // The label is worded too, so the line is the first of the facts: changes of
            // kind lead.
            let worded =
                chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                    describe(&request(change(was.clone(), now))).facts[0].value.clone()
                });
            assert_eq!(worded, portuguese, "(pt-BR dialog, {was:?} {now:?})");
        }
        // A part that is no field, and a kind from a newer daemon, show the daemon's words.
        for (was, now) in [
            (ItemPart::Password, FieldBecomes::Hidden),
            (ItemPart::Other, FieldBecomes::Hidden),
            (field("team"), FieldBecomes::Other),
        ] {
            let view = describe(&vault_write_request(
                Ask::Confirm,
                Action::SaveLogin { new: false, changes: vec![change(was.clone(), now)] },
            ));
            assert_eq!(
                value_of(&view, "Field"),
                ["the daemon's english"],
                "(dialog, {was:?} {now:?}): expected the daemon's words"
            );
        }
    }

    #[test]
    fn a_save_with_many_values_elides_long_uris_and_counts_the_rest() {
        let long = format!("https://login.example.com/{}/sign-in", "a".repeat(80));
        let mut changes = vec![LoginChange::UriAdded { uri: long.clone() }];
        changes.extend(
            (1..=8).map(|n| LoginChange::UriAdded { uri: format!("https://site{n}.example") }),
        );
        changes.push(LoginChange::Named { what: "password".into(), part: None });
        let view =
            describe(&vault_write_request(Ask::Confirm, Action::SaveLogin { new: true, changes }));
        let lines = change_lines(&view);

        assert_eq!(lines.len(), MAX_CHANGE_LINES + 2, "{lines:?}");
        let shown = lines[0].1;
        assert_eq!(shown.chars().count(), MAX_URI_CHARS, "(long URI): received {shown}");
        assert!(
            shown.starts_with("https://login.example.com/") && shown.ends_with("aaa/sign-in"),
            "(long URI): expected its start and end kept | received: {shown}"
        );
        assert!(shown.contains('\u{2026}'), "(long URI): expected an ellipsis | received: {shown}");
        assert_eq!(lines[MAX_CHANGE_LINES], ("", "and 3 more"));
        assert_eq!(lines[MAX_CHANGE_LINES + 1], ("Also", "password"));
        assert_eq!(elide_middle("short", 60), "short");
        assert_eq!(elide_middle("abcdefghij", 5), "ab\u{2026}ij");
    }

    #[test]
    fn saving_a_new_ssh_key_shows_its_type_fingerprint_and_policy_in_words() {
        let setting = |setting: &str, value: &str, caution: bool| PolicySetting {
            setting: setting.into(),
            value: value.into(),
            caution,
        };
        let imported = Action::SaveSshKey {
            algorithm: "ED25519".into(),
            fingerprint: Some("SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8".into()),
            policy: vec![
                setting("gate", "none", true),
                setting("retain", "8h", false),
                setting("origins", "[local, wsl]", true),
                setting("colour", "red", false),
            ],
            folder: None,
        };
        let view = describe(&vault_write_request(Ask::Confirm, imported));
        assert_eq!(view.headline, "Save the new SSH key “GitHub”?");
        assert_eq!((view.approve_label, view.decline_label), ("Save", "Deny"));
        // Looser than the default: read before saving, so Enter denies.
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(view.starts_on_deny());
        assert_eq!(view.warning, loose_new_key_warning());
        let cautioned: Vec<&str> =
            view.facts.iter().filter(|fact| fact.caution).map(|fact| fact.label).collect();
        assert_eq!(cautioned, ["Approval", "Answers"]);
        assert_eq!(
            change_lines(&view),
            [
                ("Type", "ED25519"),
                ("Fingerprint", "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8"),
                ("Approval", "no approval"),
                ("Kept for", "8 hours"),
                ("Answers", "this computer, WSL"),
                ("Setting", "colour: red"),
            ]
        );

        // The default policy, every setting shown and none cautioned.
        let generated = Action::SaveSshKey {
            algorithm: "ED25519".into(),
            fingerprint: None,
            policy: vec![setting("gate", "confirm", false), setting("burst", "false", false)],
            folder: None,
        };
        let view = describe(&vault_write_request(Ask::MasterPassword, generated));
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.warning, "");
        assert!(!view.starts_on_deny());
        assert_eq!(
            change_lines(&view),
            [
                ("Type", "ED25519"),
                ("Fingerprint", "made when you save"),
                ("Approval", "one click per use"),
                ("Burst", "not offered"),
            ]
        );
        assert_eq!(view.secret_label.as_deref(), Some("Master password"));
        let mut other_subject = vault_write_request(
            Ask::Confirm,
            Action::SaveSshKey {
                algorithm: "RSA 3072".into(),
                fingerprint: None,
                policy: Vec::new(),
                folder: None,
            },
        );
        other_subject.subject =
            Subject::Vault { account: "ana@example.com".into(), server: "vault.example".into() };
        assert_eq!(describe(&other_subject).headline, "Save a new SSH key?");
    }

    #[test]
    fn saving_a_new_ssh_key_in_a_folder_shows_the_folder_between_the_key_and_its_policy() {
        let filed = Action::SaveSshKey {
            algorithm: "ED25519".into(),
            fingerprint: None,
            policy: vec![PolicySetting {
                setting: "gate".into(),
                value: "confirm".into(),
                caution: false,
            }],
            folder: Some("Work/Servers".into()),
        };
        let view = describe(&vault_write_request(Ask::Confirm, filed));
        assert_eq!(
            change_lines(&view),
            [
                ("Type", "ED25519"),
                ("Fingerprint", "made when you save"),
                ("Folder", "“Work/Servers”"),
                ("Approval", "one click per use"),
            ]
        );
    }

    #[test]
    fn trashing_an_item_names_it_and_the_trash() {
        let view = describe(&vault_write_request(Ask::Confirm, Action::TrashItem));
        assert_eq!(view.headline, "Move “GitHub” to the trash?");
        assert_eq!(view.subject, "GitHub · vault");
        assert_eq!((view.approve_label, view.decline_label), ("Move to trash", "Deny"));
        // Who asked is shown as for any request.
        assert!(view.facts.iter().any(|fact| fact.label == "From"), "received: {:?}", view.facts);
    }

    #[test]
    fn a_write_to_an_organization_item_names_it_and_says_who_it_reaches() {
        let request = PromptRequest {
            subject: Subject::OrganizationItem {
                item: "GitHub".into(),
                organization: "Acme".into(),
            },
            ..vault_write_request(Ask::Confirm, Action::TrashItem)
        };
        let view = describe(&request);
        assert_eq!(view.headline, "Move \u{201c}GitHub\u{201d} to the trash?");
        assert_eq!(view.subject, "GitHub \u{b7} organization Acme");
        assert_eq!(
            view.warning,
            "The item belongs to an organization: the change reaches its other members."
        );
        let personal = describe(&vault_write_request(Ask::Confirm, Action::TrashItem));
        assert_eq!(personal.warning, "", "(a personal item): expected no warning");
    }

    #[test]
    fn a_new_organization_item_names_its_collections_and_who_will_see_it() {
        let shared = |collections: &[&str]| {
            describe(&PromptRequest {
                subject: Subject::NewOrganizationItem {
                    item: "GitHub".into(),
                    organization: "Acme".into(),
                    collections: collections.iter().map(|&name| name.to_owned()).collect(),
                },
                ..vault_write_request(
                    Ask::Confirm,
                    Action::SaveLogin { new: true, changes: Vec::new() },
                )
            })
        };
        let view = shared(&["Shared", "Ops"]);
        assert_eq!(view.headline, "Save the new login \u{201c}GitHub\u{201d}?");
        assert_eq!(view.subject, "GitHub \u{b7} organization Acme");
        assert_eq!(view.warning, "Everybody with access to these collections will see the item.");
        let fact = view.facts.first().map(|fact| (fact.label, fact.value.as_str()));
        let expected = "\u{201c}Shared\u{201d}, \u{201c}Ops\u{201d}";
        assert_eq!(fact, Some(("Collections", expected)), "(facts): expected the collections");
        assert_eq!(
            shared(&["Shared"]).warning,
            "Everybody with access to this collection will see the item."
        );
    }

    #[test]
    fn deleting_an_item_for_good_says_so_and_is_read_before_it_is_approved() {
        let view = describe(&vault_write_request(Ask::Confirm, Action::DeleteItem));
        assert_eq!(view.headline, "Delete “GitHub” for good?");
        assert_eq!((view.approve_label, view.decline_label), ("Delete for good", "Deny"));
        assert!(
            !view.headline.contains("trash") && !view.approve_label.contains("trash"),
            "(delete for good): expected no promise of a trash | received: {:?} / {:?}",
            view.headline,
            view.approve_label
        );
        assert_eq!(view.warning, delete_for_good_warning());
        assert!(
            view.warning.contains("cannot be restored"),
            "(delete for good): expected the warning to say it cannot be restored | received: {}",
            view.warning
        );
        // Nothing brings it back, so Enter does not approve it unread.
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(view.starts_on_deny(), "(delete for good): expected the keyboard on deny");
        let trashed = describe(&vault_write_request(Ask::Confirm, Action::TrashItem));
        assert_eq!((trashed.emblem, trashed.warning.as_str()), (Emblem::Vault, ""));
        // A request that names no item still says it.
        let mut nameless = vault_write_request(Ask::Confirm, Action::DeleteItem);
        nameless.subject =
            Subject::Vault { account: "ana@example.com".into(), server: "vault.example".into() };
        assert_eq!(describe(&nameless).headline, "Delete an item for good?");
    }

    #[test]
    fn a_move_names_both_vaults_what_moves_and_what_stays() {
        let action = |deletes_for_good, looser| Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: None,
            changes: vec![
                LoginChange::Username { username: Some("octo".into()) },
                LoginChange::Named { what: "password".into(), part: None },
            ],
            left_behind: vec![LeftBehind::History { count: 2 }],
            deletes_for_good,
            looser,
        };
        let view = describe(&vault_write_request(Ask::Confirm, action(false, false)));
        assert_eq!(view.headline, "Move \u{201c}GitHub\u{201d} to the vault work?");
        assert_eq!((view.approve_label, view.decline_label), ("Move", "Deny"));
        let facts: Vec<(&str, &str, bool)> = view
            .facts
            .iter()
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .take(3)
            .collect();
        assert_eq!(facts[..2], [("From vault", "home", false), ("To vault", "work", false)]);
        assert!(
            view.facts.iter().any(|fact| fact.label == "Not moved"
                && fact.value == "2 earlier versions"
                && fact.caution),
            "(move): expected the history left behind | received: {:?}",
            view.facts
        );
        assert_eq!((view.emblem, view.warning.as_str()), (Emblem::Vault, ""));

        let risky = describe(&vault_write_request(Ask::Confirm, action(true, true)));
        assert!(
            risky.facts.iter().any(|fact| fact.label == "To vault" && fact.caution),
            "(looser move): expected the target marked | received: {:?}",
            risky.facts
        );
        assert!(
            risky.warning.starts_with(move_deletes_warning())
                && risky.warning.contains(looser_move_warning()),
            "(move): expected both warnings | received: {}",
            risky.warning
        );
        assert_eq!(risky.emblem, Emblem::Caution);
        assert!(risky.starts_on_deny(), "(risky move): expected the keyboard on deny");
    }

    #[test]
    fn a_merge_names_the_target_item_and_what_changes_in_it_by_name_only() {
        let merge = Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes: vec![
                LoginChange::Named { what: "password".into(), part: None },
                LoginChange::Named { what: "password history".into(), part: None },
            ],
            left_behind: vec![LeftBehind::History { count: 2 }],
            deletes_for_good: false,
            looser: false,
        };
        let view = describe(&vault_write_request(Ask::Confirm, merge));
        assert_eq!(
            view.headline,
            "Merge \u{201c}GitHub\u{201d} into \u{201c}GitHub (work)\u{201d} in the vault work?"
        );
        assert_eq!((view.approve_label, view.decline_label), ("Merge", "Deny"));
        let lines: Vec<(&str, &str)> =
            view.facts.iter().map(|fact| (fact.label, fact.value.as_str())).take(3).collect();
        assert_eq!(
            lines,
            [
                ("From vault", "home"),
                ("To vault", "work"),
                ("Into item", "\u{201c}GitHub (work)\u{201d}"),
            ],
            "(merge): expected both vaults, then the item it goes into"
        );
        assert!(
            view.facts.iter().any(|fact| fact.value.contains("password history")),
            "(merge): expected the target's password history named | received: {:?}",
            view.facts
        );
        // A merge into a vault that guards less is marked as a move to it is.
        let looser = Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes: Vec::new(),
            left_behind: Vec::new(),
            deletes_for_good: false,
            looser: true,
        };
        let looser = describe(&vault_write_request(Ask::Confirm, looser));
        assert_eq!(looser.emblem, Emblem::Caution);
        assert!(looser.starts_on_deny(), "(looser merge): expected the keyboard on deny");
    }

    #[test]
    fn a_value_a_merge_leaves_out_is_a_not_moved_line_naming_it() {
        let merge = Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            changes: Vec::new(),
            left_behind: vec![
                LeftBehind::LeftOut { what: "user name".into(), part: None },
                LeftBehind::LeftOut { what: "field \u{201c}team\u{201d}".into(), part: None },
            ],
            deletes_for_good: false,
            looser: false,
        };
        let view = describe(&vault_write_request(Ask::Confirm, merge));
        let left_out: Vec<(&str, &str, bool)> = view
            .facts
            .iter()
            .filter(|fact| fact.label == "Not moved")
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect();
        assert_eq!(
            left_out,
            [
                ("Not moved", "the user name; the item it merges into keeps its own", true),
                (
                    "Not moved",
                    "the field \u{201c}team\u{201d}; the item it merges into keeps its own",
                    true
                ),
            ],
            "(merge): expected each value left out named | received: {:?}",
            view.facts
        );
        // The built-in field names follow the language of the dialog; a custom name is
        // shown as the user wrote it.
        let portuguese =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&vault_write_request(
                    Ask::Confirm,
                    Action::MoveItem {
                        from: "home".into(),
                        to: "work".into(),
                        into: Some("GitHub (work)".into()),
                        changes: Vec::new(),
                        left_behind: vec![
                            LeftBehind::LeftOut { what: "user name".into(), part: None },
                            LeftBehind::LeftOut { what: "notes".into(), part: None },
                            LeftBehind::LeftOut {
                                what: "field \u{201c}team\u{201d}".into(),
                                part: None,
                            },
                        ],
                        deletes_for_good: false,
                        looser: false,
                    },
                ))
            });
        let values: Vec<&str> = portuguese
            .facts
            .iter()
            .filter(|fact| fact.caution)
            .map(|fact| fact.value.as_str())
            .collect();
        assert_eq!(
            values,
            [
                "o nome de usuário; o item em que é mesclado mantém o seu",
                "as notas; o item em que é mesclado mantém o seu",
                "o campo \u{201c}team\u{201d}; o item em que é mesclado mantém o seu",
            ],
            "(pt-BR merge): expected the field names translated | received: {:?}",
            portuguese.facts
        );
    }

    #[test]
    fn a_secret_a_merge_replaces_is_a_replaced_line_naming_it_and_not_a_not_moved_one() {
        let merge = || Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("Visa (work)".into()),
            changes: Vec::new(),
            left_behind: vec![
                LeftBehind::Replaced { what: "card number".into(), part: None },
                LeftBehind::Replaced { what: "field \u{201c}pin\u{201d}".into(), part: None },
                LeftBehind::LeftOut { what: "notes".into(), part: None },
            ],
            deletes_for_good: false,
            looser: false,
        };
        let lines = |view: &PromptView| -> Vec<(&'static str, String, bool)> {
            view.facts
                .iter()
                .filter(|fact| fact.caution)
                .map(|fact| (fact.label, fact.value.clone(), fact.caution))
                .collect()
        };
        let view = describe(&vault_write_request(Ask::Confirm, merge()));
        assert_eq!(
            lines(&view),
            [
                (
                    "Replaced",
                    "the card number; the old value is not kept anywhere".to_owned(),
                    true
                ),
                (
                    "Replaced",
                    "the field \u{201c}pin\u{201d}; the old value is not kept anywhere".to_owned(),
                    true
                ),
                ("Not moved", "the notes; the item it merges into keeps its own".to_owned(), true),
            ],
            "(merge): expected each replaced secret named under its own label | received: {:?}",
            view.facts
        );
        let portuguese =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&vault_write_request(Ask::Confirm, merge()))
            });
        assert_eq!(
            lines(&portuguese),
            [
                (
                    "Substituído",
                    "o número do cartão; o valor antigo não é guardado em lugar nenhum".to_owned(),
                    true
                ),
                (
                    "Substituído",
                    "o campo \u{201c}pin\u{201d}; o valor antigo não é guardado em lugar nenhum"
                        .to_owned(),
                    true
                ),
                ("Não movido", "as notas; o item em que é mesclado mantém o seu".to_owned(), true),
            ],
            "(pt-BR merge): expected the replaced secrets translated | received: {:?}",
            portuguese.facts
        );
    }

    /// Every part of an item with the words of the dialog in English and in Brazilian
    /// Portuguese: bare, then with its article.
    fn every_part_in_both_languages()
    -> Vec<(ItemPart, &'static str, &'static str, &'static str, &'static str)> {
        let part = |part, english: &'static str, the_english, portuguese, the_portuguese| {
            (part, english, the_english, portuguese, the_portuguese)
        };
        vec![
            part(
                ItemPart::UserName,
                "user name",
                "the user name",
                "nome de usuário",
                "o nome de usuário",
            ),
            part(ItemPart::Uri, "URI", "the URI", "URI", "o URI"),
            part(ItemPart::Password, "password", "the password", "senha", "a senha"),
            part(
                ItemPart::PasswordHistory,
                "password history",
                "the password history",
                "histórico de senhas",
                "o histórico de senhas",
            ),
            part(ItemPart::Totp, "TOTP code", "the TOTP code", "código TOTP", "o código TOTP"),
            part(ItemPart::Notes, "notes", "the notes", "notas", "as notas"),
            part(ItemPart::Favorite, "favorite", "the favorite", "favorito", "o favorito"),
            part(
                ItemPart::PrivateKey,
                "private key",
                "the private key",
                "chave privada",
                "a chave privada",
            ),
            part(
                ItemPart::CardNumber,
                "card number",
                "the card number",
                "número do cartão",
                "o número do cartão",
            ),
            part(
                ItemPart::CardSecurityCode,
                "card security code",
                "the card security code",
                "código de segurança do cartão",
                "o código de segurança do cartão",
            ),
            part(
                ItemPart::CardholderName,
                "cardholder name",
                "the cardholder name",
                "nome do titular",
                "o nome do titular",
            ),
            part(ItemPart::Brand, "brand", "the brand", "bandeira", "a bandeira"),
            part(
                ItemPart::ExpiryDate,
                "expiry date",
                "the expiry date",
                "data de expiração",
                "a data de expiração",
            ),
            part(ItemPart::Title, "title", "the title", "tratamento", "o tratamento"),
            part(ItemPart::FirstName, "first name", "the first name", "nome", "o nome"),
            part(
                ItemPart::MiddleName,
                "middle name",
                "the middle name",
                "nome do meio",
                "o nome do meio",
            ),
            part(ItemPart::LastName, "last name", "the last name", "sobrenome", "o sobrenome"),
            part(
                ItemPart::AddressLine1,
                "address line 1",
                "the address line 1",
                "endereço, linha 1",
                "o endereço, linha 1",
            ),
            part(
                ItemPart::AddressLine2,
                "address line 2",
                "the address line 2",
                "endereço, linha 2",
                "o endereço, linha 2",
            ),
            part(
                ItemPart::AddressLine3,
                "address line 3",
                "the address line 3",
                "endereço, linha 3",
                "o endereço, linha 3",
            ),
            part(ItemPart::City, "city", "the city", "cidade", "a cidade"),
            part(ItemPart::State, "state", "the state", "estado", "o estado"),
            part(
                ItemPart::PostalCode,
                "postal code",
                "the postal code",
                "código postal",
                "o código postal",
            ),
            part(ItemPart::Country, "country", "the country", "país", "o país"),
            part(ItemPart::Company, "company", "the company", "empresa", "a empresa"),
            part(ItemPart::Email, "email", "the email", "e-mail", "o e-mail"),
            part(ItemPart::Phone, "phone", "the phone", "telefone", "o telefone"),
            part(
                ItemPart::SocialSecurityNumber,
                "social security number",
                "the social security number",
                "número do seguro social",
                "o número do seguro social",
            ),
            part(
                ItemPart::PassportNumber,
                "passport number",
                "the passport number",
                "número do passaporte",
                "o número do passaporte",
            ),
            part(
                ItemPart::LicenceNumber,
                "licence number",
                "the licence number",
                "número da carteira de motorista",
                "o número da carteira de motorista",
            ),
            part(
                ItemPart::Field { name: "team".into() },
                "field \u{201c}team\u{201d}",
                "the field \u{201c}team\u{201d}",
                "campo \u{201c}team\u{201d}",
                "o campo \u{201c}team\u{201d}",
            ),
            part(
                ItemPart::HiddenField { name: "pin".into() },
                "hidden field \u{201c}pin\u{201d}",
                "the hidden field \u{201c}pin\u{201d}",
                "campo oculto \u{201c}pin\u{201d}",
                "o campo oculto \u{201c}pin\u{201d}",
            ),
            part(
                ItemPart::Checkbox { name: "ok".into() },
                "checkbox \u{201c}ok\u{201d}",
                "the checkbox \u{201c}ok\u{201d}",
                "caixa de seleção \u{201c}ok\u{201d}",
                "a caixa de seleção \u{201c}ok\u{201d}",
            ),
        ]
    }

    /// A merge of `home` into `GitHub (work)` with the given changes and left-behind lines.
    fn merge_into_github(changes: Vec<LoginChange>, left_behind: Vec<LeftBehind>) -> PromptRequest {
        vault_write_request(
            Ask::Confirm,
            Action::MoveItem {
                from: "home".into(),
                to: "work".into(),
                into: Some("GitHub (work)".into()),
                changes,
                left_behind,
                deletes_for_good: false,
                looser: false,
            },
        )
    }

    /// The value of the fact the dialog labels `label` in its language.
    fn value_of(view: &PromptView, label: &str) -> Vec<String> {
        view.facts
            .iter()
            .filter(|fact| fact.label == label)
            .map(|fact| fact.value.clone())
            .collect()
    }

    /// #397: what a merge changes is worded from the part in the language of the dialog,
    /// whatever English words come beside it.
    #[test]
    fn the_parts_a_merge_changes_are_worded_in_the_language_of_the_dialog() {
        for (part, english, _, portuguese, _) in every_part_in_both_languages() {
            let request = merge_into_github(
                vec![LoginChange::Named {
                    what: "the agent's english".into(),
                    part: Some(part.clone()),
                }],
                Vec::new(),
            );
            assert_eq!(
                value_of(&describe(&request), "Also"),
                [english],
                "(English Also of {part:?})"
            );
            let view =
                chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                    describe(&request)
                });
            assert_eq!(value_of(&view, "Também"), [portuguese], "(pt-BR Also of {part:?})");
        }
    }

    /// #397: what a merge leaves out and what it replaces are worded from the part too.
    #[test]
    fn the_parts_a_merge_leaves_out_or_replaces_are_worded_in_the_language_of_the_dialog() {
        for (part, _, the_english, _, the_portuguese) in every_part_in_both_languages() {
            let request = merge_into_github(
                Vec::new(),
                vec![
                    LeftBehind::LeftOut { what: "english".into(), part: Some(part.clone()) },
                    LeftBehind::Replaced { what: "english".into(), part: Some(part.clone()) },
                ],
            );
            let view = describe(&request);
            assert_eq!(
                value_of(&view, "Not moved"),
                [format!("{the_english}; the item it merges into keeps its own")],
                "(English left out of {part:?})"
            );
            assert_eq!(
                value_of(&view, "Replaced"),
                [format!("{the_english}; the old value is not kept anywhere")],
                "(English replaced of {part:?})"
            );
            let view =
                chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                    describe(&request)
                });
            assert_eq!(
                value_of(&view, "Não movido"),
                [format!("{the_portuguese}; o item em que é mesclado mantém o seu")],
                "(pt-BR left out of {part:?})"
            );
            assert_eq!(
                value_of(&view, "Substituído"),
                [format!("{the_portuguese}; o valor antigo não é guardado em lugar nenhum")],
                "(pt-BR replaced of {part:?})"
            );
        }
    }

    /// #397: a name with no part (an older daemon) and a part this dialog does not know are
    /// shown by the daemon's English words, in place.
    #[test]
    fn a_merge_name_without_a_known_part_is_shown_by_the_daemons_english_words() {
        let request = merge_into_github(
            vec![
                LoginChange::Named { what: "password".into(), part: Some(ItemPart::Password) },
                LoginChange::Named { what: "a new thing".into(), part: Some(ItemPart::Other) },
                LoginChange::Named { what: "notes".into(), part: None },
            ],
            vec![LeftBehind::LeftOut { what: "a new thing".into(), part: Some(ItemPart::Other) }],
        );
        let view =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&request)
            });
        assert_eq!(
            value_of(&view, "Também"),
            ["senha, a new thing, notes"],
            "(pt-BR Also): expected the unknown and the part-less names in English, in place"
        );
        assert_eq!(
            value_of(&view, "Não movido"),
            ["o a new thing; o item em que é mesclado mantém o seu"],
            "(pt-BR left out): expected the unknown part by its English words"
        );
    }

    /// #397: what a save names is worded in the language of the dialog from its part, a name
    /// without a part or with one this dialog lacks is the daemon's English, and a custom
    /// field's name stays as written.
    #[test]
    fn the_names_a_save_writes_are_worded_in_the_language_of_the_dialog() {
        let named = |what: &str, part| LoginChange::Named { what: what.into(), part };
        let save = Action::SaveLogin {
            new: false,
            changes: vec![
                named("password", Some(ItemPart::Password)),
                named("TOTP", Some(ItemPart::Totp)),
                named("URI order", Some(ItemPart::UriOrder)),
                named("custom field order", Some(ItemPart::FieldOrder)),
                named("removal of field {x}", Some(ItemPart::FieldRemoval { name: "{x}".into() })),
                named("no longer a favorite", Some(ItemPart::NoLongerFavorite)),
                named("policy", Some(ItemPart::Policy)),
                named("hidden field pin", Some(ItemPart::HiddenField { name: "pin".into() })),
                named("notes", None),
                named("a new thing", Some(ItemPart::Other)),
            ],
        };
        let request = vault_write_request(Ask::MasterPassword, save);
        let also = |view: &PromptView| {
            change_lines(view)
                .into_iter()
                .find(|(label, _)| ["Also", "Também"].contains(label))
                .map(|(_, value)| value.to_owned())
        };
        assert_eq!(
            also(&describe(&request)).as_deref(),
            Some(
                "password, TOTP code, URI order, custom field order, removal of field \u{201c}{x}\u{201d}, no longer a favorite, policy, hidden field \u{201c}pin\u{201d}, notes, a new thing"
            ),
            "(English dialog): expected the parts worded as the daemon words them, in place"
        );
        let view =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                describe(&request)
            });
        assert_eq!(
            also(&view).as_deref(),
            Some(
                "senha, c\u{f3}digo TOTP, ordem dos URIs, ordem dos campos personalizados, remo\u{e7}\u{e3}o do campo \u{201c}{x}\u{201d}, n\u{e3}o \u{e9} mais favorito, pol\u{ed}tica, campo oculto \u{201c}pin\u{201d}, notes, a new thing"
            ),
            "(pt-BR dialog): expected the parts worded, the part-less and unknown names as the daemon words them"
        );
    }

    /// #397: the sentence of a refusal is worded in the language of the dialog when it is a
    /// reason the daemon names, and shown as it came when it is not.
    #[test]
    fn a_refusal_the_daemon_names_is_worded_in_the_language_of_the_dialog() {
        let portuguese = |message: &str| {
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                rejection_words(message)
            })
        };
        let mut worded = Vec::new();
        for (reason, expected) in [
            (Rejection::WrongPassphrase, "Frase secreta incorreta. Tente de novo."),
            (Rejection::WrongMasterPassword, "Senha mestra incorreta. Tente de novo."),
            (Rejection::WrongLoginSecret, "E-mail ou senha mestra incorretos. Tente de novo."),
            (Rejection::CodeNotAccepted, "Esse c\u{f3}digo n\u{e3}o foi aceito. Tente de novo."),
            (Rejection::TypeMasterPassword, "Digite a senha mestra."),
            (Rejection::TypePassphrase, "Digite a frase secreta."),
            (Rejection::TypeCode, "Digite o c\u{f3}digo."),
            (Rejection::TypeNewPassword, "Digite a nova senha, duas vezes."),
            (Rejection::EmptyNewPassword, "Digite uma senha: o banco de dados precisa de uma."),
            (Rejection::TypePin, "Digite o PIN."),
            (Rejection::WrongPin, "PIN incorreto. Tente de novo."),
            (Rejection::PinNotText, "O PIN n\u{e3}o \u{e9} texto. Tente de novo."),
            (Rejection::PinsDiffer, "Os PINs s\u{e3}o diferentes. Digite o mesmo PIN de novo."),
            (
                Rejection::QuickUnlockSpent,
                "O Windows Hello j\u{e1} respondeu uma vez. Digite a senha mestra.",
            ),
            (
                Rejection::SecretOwedAfterQuickUnlock,
                "O cofre est\u{e1} desbloqueado. Esta chave tamb\u{e9}m pede a senha mestra.",
            ),
            (Rejection::HelloCancelled, "O Windows Hello foi cancelado."),
            (Rejection::HelloCancelledTryAgain, "O Windows Hello foi cancelado. Tente de novo."),
            (
                Rejection::QuickUnlockTurnedOff,
                "O desbloqueio r\u{e1}pido foi desativado: n\u{e3}o p\u{f4}de mais ser usado.",
            ),
            (Rejection::QuickUnlockOff, "O desbloqueio r\u{e1}pido est\u{e1} desativado."),
            (
                Rejection::VaultChangedDuringHello,
                "O cofre mudou enquanto o Windows Hello estava aberto.",
            ),
            (Rejection::TouchIdCancelled, "O Touch ID foi cancelado."),
            (
                Rejection::TouchIdTurnedOff,
                "Desbloqueio r\u{e1}pido desativado: o Touch ID n\u{e3}o abre mais a chave, como \
                 ap\u{f3}s uma nova digital. Ative-o de novo depois de desbloquear.",
            ),
            (
                Rejection::VaultChangedDuringTouchId,
                "O cofre mudou enquanto o Touch ID estava aberto.",
            ),
            (Rejection::PinTooShort, "O PIN precisa de pelo menos 6 caracteres."),
            (Rejection::TpmPinWrong, "O TPM n\u{e3}o desbloqueou: o PIN estava errado."),
            (Rejection::TpmPinCancelled, "O PIN do TPM n\u{e3}o foi digitado."),
            (
                Rejection::TpmPinTurnedOff,
                "Desbloqueio r\u{e1}pido desativado: este TPM n\u{e3}o abre mais o segredo dele, como depois de ser limpo. Ative de novo com o cofre desbloqueado.",
            ),
            (Rejection::VaultChangedDuringTpmPin, "O cofre mudou enquanto o PIN era pedido."),
            (
                Rejection::SingleSignOnRequired,
                "Esta conta precisa usar o login \u{fa}nico (SSO). Feche esta janela e execute `chaveiro vault login --sso`, com o identificador da sua organiza\u{e7}\u{e3}o se o servidor precisar.",
            ),
        ] {
            assert_eq!(
                portuguese(reason.english()),
                expected,
                "(pt-BR dialog, refusal {reason:?})"
            );
            assert_eq!(
                rejection_words(reason.english()),
                reason.english(),
                "(English dialog, refusal {reason:?}): expected the sentence of the daemon"
            );
            worded.push(reason);
        }
        // A reason the daemon can send and this test does not word would reach the user in
        // English without anyone noticing.
        for reason in Rejection::KNOWN {
            assert!(
                worded.contains(&reason),
                "(refusals worded here): expected {reason:?} | received: {worded:?}"
            );
        }
        for message in ["Wrong PIN. Tries left: 7.", "Windows Hello did not unlock: busy", ""] {
            assert_eq!(
                portuguese(message),
                message,
                "(pt-BR dialog): expected a sentence no reason names to be shown as it came"
            );
        }
    }

    /// #397: a custom field's name is shown as the user wrote it, between quotes, whatever it
    /// holds.
    #[test]
    fn a_custom_field_name_in_a_part_is_shown_as_written() {
        let name = "{team} \u{201d}\"x\"";
        let request = merge_into_github(
            vec![LoginChange::Named {
                what: "field x".into(),
                part: Some(ItemPart::Field { name: name.into() }),
            }],
            Vec::new(),
        );
        assert_eq!(
            value_of(&describe(&request), "Also"),
            [format!("field \u{201c}{name}\u{201d}")],
            "(Also): expected the name unchanged between the quotes"
        );
    }

    fn folder_write_request(ask: Ask, action: Action) -> PromptRequest {
        PromptRequest {
            subject: Subject::VaultFolder { folder: "Work/Bank".into() },
            ..vault_write_request(ask, action)
        }
    }

    /// The labelled lines of `view` before who asked.
    fn folder_lines(view: &PromptView) -> Vec<(&'static str, &str, bool)> {
        view.facts
            .iter()
            .take_while(|fact| fact.label != "From")
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect()
    }

    #[test]
    fn renaming_a_folder_names_it_and_its_new_name() {
        let view = describe(&folder_write_request(
            Ask::Confirm,
            Action::RenameFolder { to: "Money".into() },
        ));
        assert_eq!(
            view.headline,
            "Rename the folder \u{201c}Work/Bank\u{201d} to \u{201c}Money\u{201d}?"
        );
        assert_eq!(view.subject, "Work/Bank \u{b7} folder");
        assert_eq!((view.approve_label, view.decline_label), ("Rename", "Deny"));
        assert_eq!(
            folder_lines(&view),
            [("Folder", "Work/Bank", false), ("New name", "Money", false)]
        );
        assert_eq!((view.emblem, view.warning.as_str()), (Emblem::Vault, ""));
    }

    #[test]
    fn moving_a_folder_names_where_it_goes_or_the_top_level() {
        let into = describe(&folder_write_request(
            Ask::Confirm,
            Action::MoveFolder { into: Some("Home".into()) },
        ));
        assert_eq!(
            into.headline,
            "Move the folder \u{201c}Work/Bank\u{201d} into \u{201c}Home\u{201d}?"
        );
        assert_eq!((into.approve_label, into.decline_label), ("Move", "Deny"));
        assert_eq!(folder_lines(&into), [("Folder", "Work/Bank", false), ("Into", "Home", false)]);
        let top = describe(&folder_write_request(Ask::Confirm, Action::MoveFolder { into: None }));
        assert_eq!(top.headline, "Move the folder \u{201c}Work/Bank\u{201d} to the top level?");
        assert_eq!(
            folder_lines(&top),
            [("Folder", "Work/Bank", false), ("Into", "the top level", false)]
        );
    }

    #[test]
    fn trashing_and_restoring_a_folder_count_what_goes_with_it() {
        let trashed =
            describe(&folder_write_request(Ask::Confirm, Action::TrashFolder { items: 3 }));
        assert_eq!(
            trashed.headline,
            "Move the folder \u{201c}Work/Bank\u{201d} and its items to the trash?"
        );
        assert_eq!((trashed.approve_label, trashed.decline_label), ("Move to trash", "Deny"));
        assert_eq!(
            folder_lines(&trashed),
            [("Folder", "Work/Bank", false), ("Holds", "3 items", false)]
        );
        assert_eq!((trashed.emblem, trashed.warning.as_str()), (Emblem::Vault, ""));
        let one = describe(&folder_write_request(Ask::Confirm, Action::RestoreFolder { items: 1 }));
        assert_eq!(one.headline, "Restore the folder \u{201c}Work/Bank\u{201d} from the trash?");
        assert_eq!((one.approve_label, one.decline_label), ("Restore", "Deny"));
        assert_eq!(folder_lines(&one)[1], ("Holds", "1 item", false));
    }

    #[test]
    fn deleting_a_folder_for_good_says_so_and_is_read_before_it_is_approved() {
        let view = describe(&folder_write_request(Ask::Confirm, Action::DeleteFolder { items: 4 }));
        assert_eq!(
            view.headline,
            "Delete the folder \u{201c}Work/Bank\u{201d} and its items for good?"
        );
        assert_eq!((view.approve_label, view.decline_label), ("Delete for good", "Deny"));
        assert!(
            !view.headline.contains("trash") && !view.approve_label.contains("trash"),
            "(delete for good): expected no promise of a trash | received: {:?} / {:?}",
            view.headline,
            view.approve_label
        );
        assert_eq!(view.warning, delete_folder_for_good_warning());
        assert!(view.warning.contains("cannot be restored"), "received: {}", view.warning);
        assert_eq!(folder_lines(&view)[1], ("Holds", "4 items", true));
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(view.starts_on_deny(), "(delete for good): expected the keyboard on deny");
    }

    #[test]
    fn restoring_a_version_names_the_fields_it_changes_and_never_a_value() {
        let view = describe(&vault_write_request(
            Ask::Confirm,
            Action::RestoreHistory {
                number: 2,
                saved: Some("2026-12-01 10:00:00 UTC".into()),
                fields: vec!["password".into(), "notes".into()],
            },
        ));

        assert_eq!(view.headline, "Restore version 2 of \u{201c}GitHub\u{201d}?");
        assert_eq!((view.approve_label, view.decline_label), ("Restore", "Deny"));
        assert_eq!(
            folder_lines(&view),
            [
                ("Version", "2, saved 2026-12-01 10:00:00 UTC", false),
                ("Changes", "password, notes", false)
            ]
        );
        assert_eq!(view.warning, restore_history_warning());
        assert_eq!(view.emblem, Emblem::Vault, "(restore): an undoable write is no caution");
        assert!(!view.starts_on_deny(), "(restore): expected the keyboard on the answer");
        // A version the file gives no time for is named by its number alone.
        let undated = describe(&vault_write_request(
            Ask::Confirm,
            Action::RestoreHistory { number: 1, saved: None, fields: vec!["password".into()] },
        ));
        assert_eq!(folder_lines(&undated)[0], ("Version", "1", false));
    }

    #[test]
    fn deleting_versions_for_good_counts_them_and_is_read_before_it_is_approved() {
        let all = describe(&vault_write_request(
            Ask::Confirm,
            Action::RemoveHistory { number: None, versions: 4, saved: None },
        ));
        assert_eq!(all.headline, "Delete the earlier versions of \u{201c}GitHub\u{201d} for good?");
        assert_eq!((all.approve_label, all.decline_label), ("Delete for good", "Deny"));
        assert_eq!(folder_lines(&all), [("Versions deleted", "4", true)]);
        assert_eq!(all.warning, remove_history_warning());
        assert!(all.warning.contains("Nothing restores them"), "received: {}", all.warning);
        assert_eq!(all.emblem, Emblem::Caution);
        assert!(all.starts_on_deny(), "(delete for good): expected the keyboard on deny");

        let one = describe(&vault_write_request(
            Ask::Confirm,
            Action::RemoveHistory {
                number: Some(3),
                versions: 1,
                saved: Some("2026-11-20 08:30:00 UTC".into()),
            },
        ));
        assert_eq!(one.headline, "Delete version 3 of \u{201c}GitHub\u{201d} for good?");
        assert_eq!(folder_lines(&one), [("Version", "3, saved 2026-11-20 08:30:00 UTC", true)]);
        assert!(one.starts_on_deny());
    }

    #[test]
    fn each_subject_name_is_read_from_its_own_subjects_alone() {
        let names = |subject: &Subject| {
            [item_name, ssh_key_name, folder_name, database_name]
                .map(|read| read(subject).map(str::to_owned))
        };
        let named = |at: usize, name: &str| {
            let mut expected: [Option<String>; 4] = Default::default();
            expected[at] = Some(name.to_owned());
            expected
        };
        for (subject, expected) in [
            (Subject::VaultItem { item: "GitHub".into() }, named(0, "GitHub")),
            (
                Subject::VaultField { item: "GitHub".into(), field: "totp".into() },
                named(0, "GitHub"),
            ),
            (
                Subject::SshKey {
                    name: "work".into(),
                    fingerprint: "SHA256:x".into(),
                    algorithm: "ED25519".into(),
                    source: KeySource::File,
                },
                named(1, "work"),
            ),
            (Subject::VaultFolder { folder: "Work/Bank".into() }, named(2, "Work/Bank")),
            (Subject::Database { path: "/home/ana/home.kdbx".into() }, named(3, "home.kdbx")),
            (Subject::Vault { account: "ana".into(), server: "s".into() }, Default::default()),
            (Subject::Configuration { path: "config.toml".into() }, Default::default()),
        ] {
            assert_eq!(names(&subject), expected, "(names of {subject:?})");
        }
    }

    #[test]
    fn a_history_write_without_an_item_still_says_what_it_does() {
        let about_nothing = |action| PromptRequest {
            subject: Subject::Vault { account: "ana".into(), server: "s".into() },
            ..vault_write_request(Ask::Confirm, action)
        };
        for (action, headline) in [
            (
                Action::RestoreHistory { number: 1, saved: None, fields: Vec::new() },
                "Restore an earlier version of an item?",
            ),
            (
                Action::RemoveHistory { number: Some(1), versions: 1, saved: None },
                "Delete an earlier version of an item for good?",
            ),
            (
                Action::RemoveHistory { number: None, versions: 2, saved: None },
                "Delete the earlier versions of an item for good?",
            ),
        ] {
            assert_eq!(describe(&about_nothing(action)).headline, headline);
        }
    }

    fn tpm_key_request(ask: Ask, action: Action, fingerprint: &str) -> PromptRequest {
        PromptRequest {
            subject: Subject::SshKey {
                name: "laptop".into(),
                fingerprint: fingerprint.into(),
                algorithm: "ECDSA P-256".into(),
                source: KeySource::Tpm,
            },
            ..vault_write_request(ask, action)
        }
    }

    #[test]
    fn making_a_tpm_key_says_where_it_lives_and_what_the_pin_costs() {
        let without = describe(&tpm_key_request(
            Ask::Confirm,
            Action::CreateTpmKey { pin: false, confirming_pin: false },
            "",
        ));
        assert_eq!(without.headline, "Create the TPM key laptop?");
        assert_eq!(without.subject, "laptop \u{b7} ECDSA P-256 \u{b7} TPM key");
        assert_eq!((without.approve_label, without.decline_label), ("Create", "Cancel"));
        assert_eq!(
            folder_lines(&without),
            [("Type", "ECDSA P-256, made in the TPM", false), ("PIN", "none", false)]
        );
        assert_eq!(without.warning, create_tpm_key_warning(false));
        assert!(
            !without.warning.contains("lockout"),
            "(no PIN): expected no word about the lockout | received: {}",
            without.warning
        );
        assert_eq!(without.emblem, Emblem::Key);

        let with = describe(&tpm_key_request(
            Ask::Pin,
            Action::CreateTpmKey { pin: true, confirming_pin: false },
            "",
        ));
        assert_eq!(folder_lines(&with)[1], ("PIN", "asked for at each signature", false));
        assert_eq!(with.warning, create_tpm_key_warning(true));
        assert!(
            with.warning.contains("lockout"),
            "(PIN): expected the TPM lockout said | received: {}",
            with.warning
        );
        assert_eq!(with.secret_label.as_deref(), Some("New PIN for laptop"));
    }

    #[test]
    fn the_second_pin_of_a_new_tpm_key_is_only_the_pin_again() {
        let view = describe(&tpm_key_request(
            Ask::Pin,
            Action::CreateTpmKey { pin: true, confirming_pin: true },
            "",
        ));
        assert_eq!(view.headline, "Type the PIN of the new TPM key laptop again");
        assert_eq!(view.approve_label, "Confirm");
        assert_eq!(view.secret_label.as_deref(), Some("New PIN for laptop, again"));
        assert_eq!(
            view.warning, "",
            "(second PIN): expected no warning, it was read with the first dialog"
        );
    }

    #[test]
    fn deleting_a_tpm_key_names_its_fingerprint_and_is_read_before_it_is_approved() {
        let view = describe(&tpm_key_request(
            Ask::Confirm,
            Action::DeleteTpmKey { key_stays: false },
            "SHA256:abcdef",
        ));
        assert_eq!(view.headline, "Delete the TPM key laptop for good?");
        assert_eq!((view.approve_label, view.decline_label), ("Delete for good", "Cancel"));
        assert_eq!(folder_lines(&view), [("Fingerprint", "SHA256:abcdef", true)]);
        assert_eq!(view.warning, delete_tpm_key_warning(false));
        assert!(
            view.warning.contains("cannot be made again"),
            "(delete): expected the loss said | received: {}",
            view.warning
        );
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(view.starts_on_deny(), "(delete a TPM key): expected the keyboard on deny");
    }

    #[test]
    fn removing_the_entry_of_a_tpm_key_that_stays_says_the_key_is_not_deleted() {
        let view = describe(&tpm_key_request(
            Ask::Confirm,
            Action::DeleteTpmKey { key_stays: true },
            "SHA256:abcdef",
        ));
        assert_eq!(view.headline, "Remove the entry of the TPM key laptop?");
        assert_eq!((view.approve_label, view.decline_label), ("Remove the entry", "Cancel"));
        assert_eq!(folder_lines(&view), [("Fingerprint", "SHA256:abcdef", false)]);
        assert_eq!(view.warning, delete_tpm_key_warning(true));
        assert!(
            view.warning.contains("stays in the TPM") && !view.warning.contains("deleted"),
            "(entry only): expected the key said to stay | received: {}",
            view.warning
        );
        assert_ne!(
            view.emblem,
            Emblem::Caution,
            "(entry only): expected no destructive emblem, nothing is lost for good"
        );
    }

    #[test]
    fn a_tpm_key_write_without_a_key_subject_still_says_what_it_does() {
        let about_nothing = |action| PromptRequest {
            subject: Subject::Vault { account: "ana".into(), server: "s".into() },
            ..vault_write_request(Ask::Confirm, action)
        };
        for (action, headline) in [
            (Action::CreateTpmKey { pin: false, confirming_pin: false }, "Create a TPM key?"),
            (
                Action::CreateTpmKey { pin: true, confirming_pin: true },
                "Type the PIN of the new TPM key again",
            ),
            (Action::DeleteTpmKey { key_stays: false }, "Delete a TPM key for good?"),
            (Action::DeleteTpmKey { key_stays: true }, "Remove the entry of a TPM key?"),
        ] {
            assert_eq!(describe(&about_nothing(action)).headline, headline);
        }
    }

    fn enclave_key_request(action: Action, fingerprint: &str) -> PromptRequest {
        PromptRequest {
            subject: Subject::SshKey {
                name: "laptop".into(),
                fingerprint: fingerprint.into(),
                algorithm: "ECDSA P-256".into(),
                source: KeySource::SecureEnclave,
            },
            ..vault_write_request(Ask::Confirm, action)
        }
    }

    #[test]
    fn making_a_secure_enclave_key_says_what_each_signature_will_ask() {
        let presence = describe(&enclave_key_request(
            Action::CreateEnclaveKey { access: EnclaveAccess::Presence },
            "",
        ));
        assert_eq!(presence.headline, "Create the Secure Enclave key laptop?");
        assert_eq!(presence.subject, "laptop \u{b7} ECDSA P-256 \u{b7} Secure Enclave key");
        assert_eq!((presence.approve_label, presence.decline_label), ("Create", "Cancel"));
        assert_eq!(
            folder_lines(&presence),
            [
                ("Type", "ECDSA P-256, made in the Secure Enclave", false),
                ("Each signature asks for", "Touch ID or the login password", false)
            ]
        );
        assert_eq!(presence.warning, create_enclave_key_warning(EnclaveAccess::Presence));
        assert!(
            !presence.warning.contains("another finger"),
            "(presence): expected no word about enrolling a finger | received: {}",
            presence.warning
        );
        assert_eq!(presence.emblem, Emblem::Key);

        let biometry = describe(&enclave_key_request(
            Action::CreateEnclaveKey { access: EnclaveAccess::Biometry },
            "",
        ));
        assert_eq!(folder_lines(&biometry)[1], ("Each signature asks for", "Touch ID only", false));
        assert_eq!(biometry.warning, create_enclave_key_warning(EnclaveAccess::Biometry));
        assert!(
            biometry.warning.contains("another finger"),
            "(biometry): expected the loss on enrolling a finger said | received: {}",
            biometry.warning
        );
    }

    #[test]
    fn deleting_a_secure_enclave_key_names_its_fingerprint_and_is_read_before_it_is_approved() {
        let view = describe(&enclave_key_request(Action::DeleteEnclaveKey, "SHA256:abcdef"));
        assert_eq!(view.headline, "Delete the Secure Enclave key laptop for good?");
        assert_eq!((view.approve_label, view.decline_label), ("Delete for good", "Cancel"));
        assert_eq!(folder_lines(&view), [("Fingerprint", "SHA256:abcdef", true)]);
        assert_eq!(view.warning, delete_enclave_key_warning());
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(
            view.starts_on_deny(),
            "(delete a Secure Enclave key): expected the keyboard on deny"
        );
    }

    #[test]
    fn a_secure_enclave_write_without_a_key_subject_still_says_what_it_does() {
        let about_nothing = |action| PromptRequest {
            subject: Subject::Vault { account: "ana".into(), server: "s".into() },
            ..vault_write_request(Ask::Confirm, action)
        };
        for (action, headline) in [
            (
                Action::CreateEnclaveKey { access: EnclaveAccess::Presence },
                "Create a Secure Enclave key?",
            ),
            (Action::DeleteEnclaveKey, "Delete a Secure Enclave key for good?"),
        ] {
            assert_eq!(describe(&about_nothing(action)).headline, headline);
        }
    }

    fn empty_trash_request(ask: Ask) -> PromptRequest {
        PromptRequest {
            subject: Subject::Database { path: "~/vaults/home.kdbx".into() },
            ..vault_write_request(ask, Action::EmptyTrash { items: 4, folders: 1 })
        }
    }

    #[test]
    fn emptying_the_trash_counts_the_items_and_folders_and_is_read_before_it_is_approved() {
        let view = describe(&empty_trash_request(Ask::Confirm));

        assert_eq!(view.headline, "Empty the recycle bin of home.kdbx for good?");
        assert_eq!(view.subject, "~/vaults/home.kdbx");
        assert_eq!((view.approve_label, view.decline_label), ("Empty for good", "Deny"));
        let counts: Vec<_> = view
            .facts
            .iter()
            .take_while(|fact| fact.label != "From")
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect();
        assert_eq!(counts, [("Items deleted", "4", true), ("Folders deleted", "1", true)]);
        assert_eq!(view.warning, empty_trash_warning());
        assert!(view.warning.contains("cannot be restored"), "received: {}", view.warning);
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(view.starts_on_deny(), "(empty the trash): expected the keyboard on deny");
    }

    #[test]
    fn emptying_the_trash_without_a_database_still_says_what_it_does_and_asks_plainly() {
        let nameless = PromptRequest {
            subject: Subject::Vault { account: "ana@example.com".into(), server: "x".into() },
            ..empty_trash_request(Ask::MasterPassword)
        };
        assert_eq!(describe(&nameless).headline, "Empty the recycle bin for good?");

        let view = describe(&empty_trash_request(Ask::MasterPassword));

        assert_eq!(view.secret_label.as_deref(), Some("Master password"));
    }

    fn database_settings_request(ask: Ask, changes: Vec<PolicyChange>) -> PromptRequest {
        PromptRequest {
            subject: Subject::Database { path: "~/vaults/home.kdbx".into() },
            ..vault_write_request(ask, Action::ChangeDatabaseSettings { changes })
        }
    }

    #[test]
    fn a_database_settings_change_lists_each_setting_and_marks_a_loosening_one() {
        let change = |setting: &str, from: &str, to: &str, loosens: bool| PolicyChange {
            setting: setting.into(),
            from: from.into(),
            to: to.into(),
            loosens,
        };
        let view = describe(&database_settings_request(
            Ask::MasterPassword,
            vec![
                change("key-derivation", "Argon2id, 64 MiB", "Argon2id, 16 MiB", true),
                change("history-max-items", "10", "5", false),
                change("lifetime", "a", "b", false),
            ],
        ));

        assert_eq!(view.headline, "Change the settings of home.kdbx?");
        assert_eq!((view.approve_label, view.decline_label), ("Save", "Cancel"));
        let listed: Vec<_> = view
            .facts
            .iter()
            .take(3)
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect();
        assert_eq!(
            listed,
            [
                ("Key derivation", "Argon2id, 64 MiB \u{2192} Argon2id, 16 MiB", true),
                ("Versions kept", "10 \u{2192} 5", false),
                ("Setting", "lifetime: a \u{2192} b", false),
            ]
        );
        assert_eq!(view.warning, database_loosening_warning());
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.secret_label.as_deref(), Some("Master password"));
    }

    #[test]
    fn a_recycle_bin_folder_change_is_labelled_and_says_in_the_dialog_what_stays() {
        let to = "Archive/Bin (what is in Recycle Bin stays there, out of the recycle bin)";
        let view = describe(&database_settings_request(
            Ask::Confirm,
            vec![PolicyChange {
                setting: "recycle-bin-group".into(),
                from: "Recycle Bin".into(),
                to: to.into(),
                loosens: false,
            }],
        ));

        let fact = &view.facts[0];
        assert_eq!(fact.label, "Recycle bin folder");
        assert_eq!(fact.value, format!("Recycle Bin \u{2192} {to}"));
        assert!(!fact.caution, "(recycle bin folder): expected a plain line, not a caution");
        assert_eq!(view.secret_label, None, "(recycle bin folder): expected a click");
    }

    #[test]
    fn a_database_settings_change_that_loosens_nothing_is_a_plain_click() {
        let view = describe(&database_settings_request(
            Ask::Confirm,
            vec![PolicyChange {
                setting: "name".into(),
                from: "Passwords".into(),
                to: "Home".into(),
                loosens: false,
            }],
        ));

        assert_eq!(
            view.facts.first().map(|fact| (fact.label, fact.caution)),
            Some(("Name", false))
        );
        assert!(
            view.warning.is_empty(),
            "(raise): expected no warning | received: {}",
            view.warning
        );
        assert_ne!(view.emblem, Emblem::Caution);
        assert_eq!(view.secret_label, None);
    }

    #[test]
    fn a_database_settings_change_without_a_database_still_says_what_it_does() {
        let nameless = PromptRequest {
            subject: Subject::Vault { account: "ana@example.com".into(), server: "x".into() },
            ..database_settings_request(Ask::Confirm, Vec::new())
        };
        assert_eq!(describe(&nameless).headline, "Change the settings of a database?");
    }

    #[test]
    fn a_folder_write_that_names_no_folder_still_says_what_it_does() {
        let nameless = |action| PromptRequest {
            subject: Subject::Vault { account: "ana@example.com".into(), server: "x".into() },
            ..vault_write_request(Ask::Confirm, action)
        };
        let headlines: Vec<String> = [
            Action::RenameFolder { to: "Money".into() },
            Action::MoveFolder { into: None },
            Action::TrashFolder { items: 1 },
            Action::DeleteFolder { items: 1 },
            Action::RestoreFolder { items: 1 },
        ]
        .into_iter()
        .map(|action| describe(&nameless(action)).headline)
        .collect();
        assert_eq!(
            headlines,
            [
                "Rename a folder to \u{201c}Money\u{201d}?",
                "Move a folder?",
                "Move a folder to the trash?",
                "Delete a folder for good?",
                "Restore a folder from the trash?",
            ]
        );
    }

    #[test]
    fn a_folder_write_that_needs_the_master_password_asks_for_it_plainly() {
        let view = describe(&folder_write_request(
            Ask::MasterPassword,
            Action::RenameFolder { to: "Money".into() },
        ));
        assert_eq!(view.secret_label.as_deref(), Some("Master password"));
    }

    #[test]
    fn restoring_an_item_names_it_and_the_trash() {
        let mut request = vault_write_request(Ask::Confirm, Action::RestoreItem);
        request.subject = Subject::VaultItem { item: "GitHub".into() };
        let view = describe(&request);
        assert_eq!(view.headline, "Restore “GitHub” from the trash?");
        assert_eq!((view.approve_label, view.decline_label), ("Restore", "Deny"));
        assert!(view.facts.iter().any(|fact| fact.label == "From"), "received: {:?}", view.facts);
    }

    #[test]
    fn restoring_an_ssh_key_says_it_is_served_again_and_shows_its_policy() {
        let setting = |setting: &str, value: &str, caution: bool| PolicySetting {
            setting: setting.into(),
            value: value.into(),
            caution,
        };
        let loose = Action::RestoreSshKey {
            algorithm: "ED25519".into(),
            fingerprint: "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8".into(),
            policy: vec![setting("gate", "none", true), setting("retain", "8h", false)],
        };
        let mut request = vault_write_request(Ask::Confirm, loose);
        request.subject = Subject::VaultItem { item: "deploy".into() };
        let view = describe(&request);
        assert_eq!(
            view.headline,
            "Restore the SSH key “deploy” from the trash and serve it again?"
        );
        assert_eq!((view.approve_label, view.decline_label), ("Restore", "Deny"));
        // Regression: a gate-none key went back into service after one plain click.
        assert_eq!(view.emblem, Emblem::Caution);
        assert!(view.starts_on_deny());
        assert_eq!(view.warning, loose_restored_key_warning());
        assert_eq!(
            change_lines(&view),
            [
                ("Type", "ED25519"),
                ("Fingerprint", "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8"),
                ("Approval", "no approval"),
                ("Kept for", "8 hours"),
            ]
        );

        let default = Action::RestoreSshKey {
            algorithm: "ED25519".into(),
            fingerprint: "SHA256:abc".into(),
            policy: vec![setting("gate", "confirm", false)],
        };
        let view = describe(&vault_write_request(Ask::Confirm, default));
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.warning, "");
        assert!(!view.starts_on_deny());
    }

    #[test]
    fn saving_a_card_shows_brand_last_four_and_expiry_and_names_the_code() {
        let mut request = vault_write_request(
            Ask::Confirm,
            Action::SaveItem {
                kind: ItemKind::Card,
                new: true,
                changes: vec![
                    LoginChange::Brand { brand: Some("Visa".into()) },
                    LoginChange::CardNumber { last_four: Some("1111".into()) },
                    LoginChange::Expiry { expiry: Some("03/2031".into()) },
                    LoginChange::Named { what: "security code".into(), part: None },
                ],
            },
        );
        request.subject = Subject::VaultItem { item: "Visa".into() };
        let view = describe(&request);
        assert_eq!(view.headline, "Save the new card “Visa”?");
        assert_eq!((view.approve_label, view.decline_label), ("Save", "Deny"));
        assert_eq!(
            change_lines(&view),
            [
                ("Brand", "“Visa”"),
                ("Number", "ending 1111"),
                ("Expires", "03/2031"),
                ("Also", "security code"),
            ]
        );
    }

    #[test]
    fn saving_an_identity_or_note_shows_its_kind_and_what_is_removed() {
        let identity = Action::SaveItem {
            kind: ItemKind::Identity,
            new: false,
            changes: vec![
                LoginChange::PersonName { name: Some("Dr Ana Silva".into()) },
                LoginChange::Email { email: None },
                LoginChange::CardNumber { last_four: None },
                LoginChange::Brand { brand: None },
                LoginChange::Expiry { expiry: None },
                LoginChange::Named { what: "SSN".into(), part: None },
            ],
        };
        let view = describe(&vault_write_request(Ask::Confirm, identity));
        assert_eq!(view.headline, "Save the changes to identity “GitHub”?");
        assert_eq!(
            change_lines(&view),
            [
                ("Person", "“Dr Ana Silva”"),
                ("Email", "removed"),
                ("Number", "removed"),
                ("Brand", "removed"),
                ("Expires", "removed"),
                ("Also", "SSN"),
            ]
        );
        let note = Action::SaveItem { kind: ItemKind::SecureNote, new: true, changes: Vec::new() };
        let mut request = vault_write_request(Ask::Confirm, note);
        request.subject = Subject::Configuration { path: "chaveiro.toml".into() };
        assert_eq!(describe(&request).headline, "Save the new secure note?");
    }

    #[test]
    fn an_ssh_key_item_edit_lists_each_policy_change_first_and_marks_a_loosening_one() {
        let policy = |setting: &str, from: &str, to: &str, loosens: bool| LoginChange::Policy {
            setting: setting.into(),
            from: from.into(),
            to: to.into(),
            loosens,
        };
        // More value lines than the dialog shows: the policy lines are never counted away.
        let mut changes: Vec<LoginChange> = (1..=7)
            .map(|n| LoginChange::UriAdded { uri: format!("https://site{n}.example") })
            .collect();
        changes.push(LoginChange::Rename { name: "laptop".into() });
        changes.push(policy("gate", "confirm", "none", true));
        changes.push(policy("retain", "8h", "never", false));
        changes.push(LoginChange::Named { what: "notes".into(), part: None });
        let edit = Action::SaveItem { kind: ItemKind::SshKey, new: false, changes };
        let mut request = vault_write_request(Ask::Confirm, edit);
        request.subject = Subject::VaultItem { item: "laptop".into() };
        let view = describe(&request);
        assert_eq!(view.headline, "Save the changes to SSH key “laptop”?");
        let lines = change_lines(&view);
        assert_eq!(
            lines[..2],
            [
                ("Approval", "one click per use \u{2192} no approval"),
                ("Kept for", "8 hours \u{2192} not kept unlocked"),
            ],
            "(policy lines): expected them first, worded as a policy edit; received: {lines:?}"
        );
        assert!(view.facts[0].caution && !view.facts[1].caution, "{:?}", view.facts);
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.warning, loosening_warning());
        assert!(view.starts_on_deny());
        assert_eq!(lines.last(), Some(&("Also", "notes")));

        // A tightening edit asks as any other save.
        let tighter = Action::SaveItem {
            kind: ItemKind::SshKey,
            new: false,
            changes: vec![policy("gate", "none", "confirm", false)],
        };
        let view = describe(&vault_write_request(Ask::MasterPassword, tighter));
        assert_eq!(view.emblem, Emblem::Vault);
        assert_eq!(view.warning, "");
        assert_eq!(view.headline, "Save the changes to SSH key “GitHub”?");
    }

    #[test]
    fn saving_an_item_shows_the_folder_it_goes_to_or_that_it_leaves_its_folder() {
        let moved = Action::SaveItem {
            kind: ItemKind::SecureNote,
            new: false,
            changes: vec![LoginChange::Folder { folder: Some("Work/Servers".into()) }],
        };
        let view = describe(&vault_write_request(Ask::Confirm, moved));
        assert_eq!(change_lines(&view), [("Folder", "“Work/Servers”")]);
        let unfiled =
            Action::SaveLogin { new: false, changes: vec![LoginChange::Folder { folder: None }] };
        let view = describe(&vault_write_request(Ask::Confirm, unfiled));
        assert_eq!(change_lines(&view), [("Folder", "no folder")]);
    }

    #[test]
    fn revealing_a_field_of_a_locked_vault_asks_for_the_master_password() {
        let mut request = login_request();
        request.ask = Ask::MasterPassword;
        request.action = Action::Reveal;
        request.retention = None;
        request.subject = Subject::VaultField { item: "GitHub".into(), field: "TOTP code".into() };

        let view = describe(&request);

        assert_eq!(view.headline, "Reveal the TOTP code of “GitHub”?");
        assert_eq!(view.secret_label.as_deref(), Some("Master password"));
        assert!(!view.secret_shown, "(master password): expected it hidden as it is typed");
        assert_eq!(view.approve_label, "Reveal");
    }

    #[test]
    fn burst_button_names_the_process_it_would_allow() {
        let mut request = login_request();
        request.burst_seconds = Some(30);
        assert_eq!(describe(&request).burst_label.as_deref(), Some("Allow ssh for 30 s"));

        request.process = None;
        assert_eq!(describe(&request).burst_label.as_deref(), Some("Allow for 30 s"));
    }

    /// A field is read by `chaveiro`; what the allowance covers runs under its parent.
    #[test]
    fn the_burst_button_of_a_field_names_the_program_that_runs_chaveiro() {
        let mut request = login_request();
        request.action = Action::Reveal;
        request.subject = Subject::VaultField { item: "GitHub".into(), field: "password".into() };
        request.burst_seconds = Some(30);
        let process = request.process.as_mut().unwrap();
        process.name = "chaveiro".into();
        process.ancestors = vec!["deploy.sh".into(), "bash".into()];
        assert_eq!(describe(&request).burst_label.as_deref(), Some("Allow deploy.sh for 30 s"));
    }

    /// The burst button says it uses Windows Hello only in the dialog of a key whose vault
    /// is locked, with a check: there, pressed with the field empty, it starts it.
    #[test]
    fn the_burst_button_names_windows_hello_only_where_it_starts_it() {
        let check = chaveiro_prompt_proto::QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        };
        let key_use = PromptRequest {
            ask: Ask::MasterPassword,
            burst_seconds: Some(30),
            quick_unlock: Some(check.clone()),
            ..login_request()
        };
        let enrol =
            chaveiro_prompt_proto::QuickUnlock { mode: QuickUnlockMode::Enrol, ..check.clone() };
        let cases = [
            (
                "key use with a check",
                key_use.clone(),
                Some("Windows Hello \u{b7} allow ssh for 30 s"),
            ),
            (
                "key use without a check",
                PromptRequest { quick_unlock: None, ..key_use.clone() },
                None,
            ),
            ("key use, no burst", PromptRequest { burst_seconds: None, ..key_use.clone() }, None),
            ("an enrolment", PromptRequest { quick_unlock: Some(enrol), ..key_use.clone() }, None),
            ("an unlock", PromptRequest { action: Action::Unlock, ..key_use.clone() }, None),
            (
                "key use with a check the daemon runs",
                PromptRequest {
                    quick_unlock: Some(chaveiro_prompt_proto::QuickUnlock {
                        mode: QuickUnlockMode::UnlockInDaemon,
                        ..check
                    }),
                    ..key_use
                },
                Some("Touch ID \u{b7} allow ssh for 30 s"),
            ),
        ];
        for (place, request, expected) in cases {
            assert_eq!(
                describe(&request).burst_hello_label.as_deref(),
                expected,
                "({place}): burst button's Windows Hello label"
            );
        }
    }

    #[test]
    fn every_example_request_in_the_crate_is_a_valid_request() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("requests");
        let mut examples = 0;
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let file = std::fs::File::open(&path).unwrap();
            let request = chaveiro_prompt_proto::read_message::<PromptRequest>(
                &mut std::io::BufReader::new(file),
            );
            let headline =
                request.map(|request| request.map(|request| describe(&request).headline));
            assert!(
                matches!(&headline, Ok(Some(headline)) if headline.ends_with('?')),
                "({}): expected one request line that reads as a question | received: {headline:?}",
                path.display()
            );
            examples += 1;
        }
        assert!(examples >= 5, "(requests/): expected the example requests | received: {examples}");
    }

    #[test]
    fn approve_button_repeats_the_verb_of_the_headline() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("requests");
        let mut mismatches = Vec::new();
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            let file = std::fs::File::open(&path).unwrap();
            let request = chaveiro_prompt_proto::read_message::<PromptRequest>(
                &mut std::io::BufReader::new(file),
            )
            .unwrap()
            .unwrap();
            let view = describe(&request);
            // A policy edit asks to change it; the button saves the edit, as in any editor.
            let verb = match request.action {
                Action::ChangePolicy { .. } | Action::ChangeDatabaseSettings { .. } => "Change",
                _ => view.approve_label.split(' ').next().unwrap_or_default(),
            };
            if !view.headline.starts_with(verb) {
                mismatches.push(format!(
                    "{}: button {:?}, headline {:?}",
                    path.display(),
                    view.approve_label,
                    view.headline
                ));
            }
        }
        assert!(
            mismatches.is_empty(),
            "(approve button): expected the headline's verb | received:\n{}",
            mismatches.join("\n")
        );
    }

    #[test]
    fn keyboard_hint_names_the_keys_where_the_keyboard_starts() {
        let routine = describe(&login_request());
        assert_eq!(routine.keyboard_hint(false), "Enter to log in \u{b7} Esc to deny");

        let mut forwarded = login_request();
        forwarded.ask = Ask::Confirm;
        forwarded.origin = Origin::Forwarded {
            host: None,
            host_key_fingerprint: "SHA256:host".into(),
            through: Vec::new(),
        };
        let caution = describe(&forwarded);
        assert!(caution.starts_on_deny(), "(forwarded confirm): expected to start on deny");
        assert_eq!(
            caution.keyboard_hint(false),
            "Enter or Esc to deny",
            "(forwarded confirm): Enter presses the deny button"
        );
        assert_eq!(
            caution.keyboard_hint(true),
            "End shows the rest \u{b7} Esc to deny",
            "(forwarded confirm, list overflowing): the keyboard starts on the list"
        );
    }

    #[test]
    fn keyboard_hint_uses_the_words_of_the_buttons() {
        let mut request = login_request();
        request.action = Action::Unlock;
        request.subject = Subject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        };
        let view = describe(&request);
        assert_eq!(
            view.keyboard_hint(false),
            "Enter to unlock \u{b7} Esc to cancel",
            "(vault unlock): expected the buttons' words in lower case"
        );
    }

    #[test]
    fn ssh_requests_name_what_approving_does() {
        let mut request = login_request();
        assert_eq!(describe(&request).approve_label, "Log in", "(ssh login): button");

        request.action = Action::SshSignature { namespace: "git".into() };
        assert_eq!(describe(&request).approve_label, "Sign", "(ssh signature): button");

        request.action = Action::SshUnrecognized;
        assert_eq!(describe(&request).approve_label, "Sign", "(unrecognized data): button");
    }

    #[test]
    fn long_process_chain_is_cut_to_the_nearest_programs_without_repeats() {
        let mut request = login_request();
        request.burst_seconds = Some(30);
        request.process = Some(Process {
            pid: 3268,
            name: "ssh-keygen.exe".into(),
            executable: None,
            ancestors: [
                "powershell.exe",
                "powershell.exe",
                "cmd.exe",
                "Code.EXE",
                "WindowsTerminal.exe",
                "explorer.exe",
            ]
            .map(String::from)
            .to_vec(),
            working_directory: None,
        });

        let view = describe(&request);

        assert_eq!(
            view.facts.get(1).map(|fact| fact.value.as_str()),
            Some("ssh-keygen (pid 3268) ← powershell ← cmd ← Code ← …")
        );
        assert_eq!(view.burst_label.as_deref(), Some("Allow ssh-keygen for 30 s"));
    }

    /// Regression: the dialog of `git-credential` said neither Git nor the address.
    #[test]
    fn a_password_asked_for_git_names_git_and_the_address() {
        let mut request = unapproved_vault_login(None);
        request.action = Action::RevealForGit { address: "https://forge.example".to_owned() };
        for (item, headline) in [
            ("Forge", "Give Git the password of \u{201c}Forge\u{201d} for forge.example?"),
            ("https://forge.example", "Give Git a password for forge.example?"),
        ] {
            request.subject =
                Subject::VaultField { item: item.to_owned(), field: "password".to_owned() };
            let view = describe(&request);
            assert_eq!(view.headline, headline);
            assert_eq!(view.approve_label, "Allow");
        }
    }

    #[test]
    fn a_browser_fill_names_the_login_the_site_and_the_profile() {
        let mut request = unapproved_vault_login(None);
        request.subject =
            Subject::VaultField { item: "Forge".to_owned(), field: "password".to_owned() };
        for until_locked in [true, false] {
            request.action = Action::FillInBrowser {
                site: "https://forge.example".to_owned(),
                profile: "Firefox (Personal)".to_owned(),
                until_locked,
            };
            let view = describe(&request);
            assert_eq!(view.headline, "Fill \u{201c}Forge\u{201d} on forge.example?");
            assert_eq!(view.approve_label, "Fill");
            let has = |label: &str| view.facts.iter().any(|fact| fact.label == label);
            assert!(
                view.facts.iter().any(|fact| fact.value.contains("Firefox (Personal)")),
                "(facts of a fill): expected the profile | received: {:?}",
                view.facts
            );
            assert_eq!(has("Allowed"), until_locked, "(until the vault locks: {until_locked})");
        }
    }

    #[test]
    fn a_browser_pairing_names_the_profile_and_says_whom_it_trusts() {
        let mut request = unapproved_vault_login(None);
        request.action = Action::PairBrowser {
            profile: "Firefox (Personal)".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
        };
        let view = describe(&request);
        assert_eq!(
            view.headline,
            "Pair the browser \u{201c}Firefox (Personal)\u{201d} with the vault?"
        );
        assert_eq!(view.approve_label, "Pair");
        assert!(view.facts.iter().any(|fact| fact.value == "SHA256:abc"), "{:?}", view.facts);
        assert!(
            view.warning.contains("Pair only if you just asked for it"),
            "(pairing): expected the warning | received: {}",
            view.warning
        );
    }

    #[test]
    fn program_names_lose_only_a_trailing_exe() {
        let cases = [
            ("ssh.exe", "ssh"),
            ("GIT.EXE", "GIT"),
            ("ssh", "ssh"),
            ("exe", "exe"),
            (".exe", ".exe"),
            ("my.exe.sh", "my.exe.sh"),
            ("", ""),
            // A cut that would fall inside a character leaves the name alone.
            ("é.ex", "é.ex"),
        ];
        for (name, shown) in cases {
            assert_eq!(program_name(name), shown, "(program {name:?})");
        }
    }

    #[test]
    fn keyboard_starts_on_deny_only_for_a_yes_or_no_request_marked_for_caution() {
        let mut routine = login_request();
        routine.ask = Ask::Confirm;
        assert!(!describe(&routine).starts_on_deny());

        let mut forwarded = routine.clone();
        forwarded.origin = Origin::Unknown;
        assert!(describe(&forwarded).starts_on_deny());

        // With a password field the keyboard belongs in the field.
        forwarded.ask = Ask::Passphrase;
        assert!(!describe(&forwarded).starts_on_deny());
    }

    fn policy_request(ask: Ask, changes: Vec<PolicyChange>) -> PromptRequest {
        PromptRequest {
            ask,
            action: Action::ChangePolicy { changes },
            subject: Subject::SshKey {
                name: "git-signing".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            retention: None,
            process: Some(Process {
                pid: 812,
                name: "chaveiro-gui.exe".into(),
                executable: None,
                ancestors: Vec::new(),
                working_directory: None,
            }),
            ..login_request()
        }
    }

    fn change(setting: &str, from: &str, to: &str, loosens: bool) -> PolicyChange {
        PolicyChange { setting: setting.into(), from: from.into(), to: to.into(), loosens }
    }

    #[test]
    fn a_tightening_policy_edit_reads_change_by_change_and_saves_on_enter() {
        let view = describe(&policy_request(
            Ask::Confirm,
            vec![
                change("gate", "none", "confirm", false),
                change("relock_on", "[]", "[screen-lock, suspend]", false),
                change("origins", "[local, wsl]", "[local]", false),
            ],
        ));

        assert_eq!(view.headline, "Change the policy of git-signing?");
        assert_eq!(view.emblem, Emblem::Key);
        assert_eq!(view.warning, "");
        assert_eq!(
            view.facts,
            [
                Fact {
                    label: "Approval",
                    value: "no approval → one click per use".into(),
                    caution: false
                },
                Fact {
                    label: "Locks on",
                    value: "nothing → screen lock, suspend".into(),
                    caution: false
                },
                Fact {
                    label: "Answers",
                    value: "this computer, WSL → this computer".into(),
                    caution: false
                },
                Fact { label: "From", value: "This computer".into(), caution: false },
                Fact { label: "Asked by", value: "chaveiro-gui (pid 812)".into(), caution: false },
            ]
        );
        assert_eq!((view.approve_label, view.decline_label), ("Save", "Cancel"));
        assert!(!view.starts_on_deny(), "(tightening edit): expected Enter to save");
    }

    #[test]
    fn a_loosening_policy_edit_is_marked_and_starts_on_cancel() {
        let view = describe(&policy_request(
            Ask::Confirm,
            vec![
                change("gate", "confirm", "none", true),
                change("retain", "8h", "session", true),
                change("max_retain", "8h", "1h", false),
                change("origins", "[local]", "[local, forwarded:*.example.com]", true),
                change("prompt", "gui-only", "any", true),
                change("burst", "false", "true", true),
            ],
        ));

        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.warning, loosening_warning());
        let lines: Vec<(&str, &str, bool)> =
            view.facts.iter().map(|fact| (fact.label, fact.value.as_str(), fact.caution)).collect();
        assert_eq!(
            lines[..6],
            [
                ("Approval", "one click per use → no approval", true),
                ("Kept for", "8 hours → until logout", true),
                ("At most", "8 hours → 1 hour", false),
                ("Answers", "this computer → this computer, forwarded from *.example.com", true),
                ("Dialog", "dialog only → dialog or terminal", true),
                ("Burst", "not offered → offered", true),
            ]
        );
        assert!(view.starts_on_deny(), "(loosening edit): expected Enter to cancel");
    }

    #[test]
    fn a_policy_edit_that_lets_containers_in_says_containers() {
        let view = describe(&policy_request(
            Ask::Confirm,
            vec![change("origins", "[local]", "[local, container]", true)],
        ));

        let answers = view.facts.iter().find(|fact| fact.label == "Answers");
        assert_eq!(
            answers.map(|fact| fact.value.as_str()),
            Some("this computer → this computer, containers"),
            "(origins of the edit): expected the container origin in words"
        );
    }

    #[test]
    fn a_loosening_edit_of_a_protected_key_asks_for_its_secret() {
        let view = describe(&policy_request(
            Ask::Passphrase,
            vec![change("gate", "passphrase", "confirm", true)],
        ));
        assert_eq!(view.secret_label.as_deref(), Some("Passphrase for git-signing"));
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.facts[0].value, "passphrase every use → one click per use");
    }

    fn reload_request(
        ask: Ask,
        keys: Vec<KeyPolicyChanges>,
        settings: Vec<PolicyChange>,
        passphrase_of: Option<&str>,
    ) -> PromptRequest {
        PromptRequest {
            ask,
            action: Action::ReloadConfiguration {
                keys,
                settings,
                passphrase_of: passphrase_of.map(str::to_owned),
                first_vault: false,
            },
            subject: Subject::Configuration {
                path: "C:\\Users\\ana\\chaveiro\\config.toml".into(),
            },
            retention: None,
            process: Some(Process {
                pid: 4242,
                name: "chaveiro.exe".into(),
                executable: None,
                ancestors: vec!["pwsh.exe".into()],
                working_directory: None,
            }),
            ..login_request()
        }
    }

    fn reloaded_key(name: &str, added: bool, changes: Vec<PolicyChange>) -> KeyPolicyChanges {
        KeyPolicyChanges {
            name: name.into(),
            fingerprint: "SHA256:abc".into(),
            source: KeySource::File,
            added,
            changes,
        }
    }

    #[test]
    fn a_loosening_reload_lists_each_key_then_its_changes_and_starts_on_cancel() {
        let view = describe(&reload_request(
            Ask::Confirm,
            vec![
                reloaded_key(
                    "work",
                    false,
                    vec![
                        change("gate", "confirm", "none", true),
                        change("relock_on", "[]", "[screen-lock]", false),
                    ],
                ),
                reloaded_key("scratch", true, vec![change("gate", "confirm", "none", true)]),
            ],
            vec![change("vault.cli_gate", "confirm", "none", true)],
            None,
        ));

        assert_eq!(view.headline, "Load a configuration that loosens several keys or settings?");
        assert_eq!(view.subject, "C:\\Users\\ana\\chaveiro\\config.toml");
        assert_eq!(view.emblem, Emblem::Caution);
        assert_eq!(view.warning, reload_warning());
        let lines: Vec<(&str, &str, bool)> =
            view.facts.iter().map(|fact| (fact.label, fact.value.as_str(), fact.caution)).collect();
        assert_eq!(
            lines,
            [
                ("Key", "work · key file", false),
                ("Approval", "one click per use → no approval", true),
                ("Locks on", "nothing → screen lock", false),
                ("Key", "scratch · key file · new, compared with the defaults", false),
                ("Approval", "one click per use → no approval", true),
                ("Settings", "the agent and the vault", false),
                ("Vault reads", "one click per use → no approval", true),
                ("From", "This computer", false),
                ("Asked by", "chaveiro (pid 4242) ← pwsh", false),
            ]
        );
        assert_eq!((view.approve_label, view.decline_label), ("Load", "Cancel"));
        assert_eq!(view.secret_label, None);
        assert!(view.starts_on_deny(), "(loosening reload): expected Enter to cancel");
    }

    fn approval_request(sources: Vec<VaultSourceApproval>) -> PromptRequest {
        PromptRequest {
            ask: Ask::MasterPassword,
            action: Action::ApproveVaultSources { sources },
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "vault.example.com".into(),
            },
            ..login_request()
        }
    }

    #[test]
    fn an_approval_of_vault_sources_names_each_vault_with_the_source_it_would_read() {
        let one = describe(&approval_request(vec![VaultSourceApproval {
            vault: "work".into(),
            identity: "vault.attacker.example (ana@example.com)".into(),
            approved: Some("vault.work.example (ana@example.com)".into()),
        }]));
        assert_eq!(one.headline, "Approve the source of the vault work?");
        assert_eq!(one.emblem, Emblem::Caution);
        assert_eq!(
            one.facts
                .iter()
                .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
                .take(1)
                .collect::<Vec<_>>(),
            [("Vault", "work reads vault.attacker.example (ana@example.com)", true)]
        );
        assert_eq!((one.approve_label, one.decline_label), ("Approve", "Cancel"));
        assert_eq!(one.secret_label.as_deref(), Some("Master password for ana@example.com"));
        assert!(one.starts_on_deny(), "(approval of a source): expected Enter to cancel");

        let source = |vault: &str| VaultSourceApproval {
            vault: vault.into(),
            identity: "vault.attacker.example (ana@example.com)".into(),
            approved: None,
        };
        let several = describe(&approval_request(vec![source("work"), source("home")]));
        assert_eq!(several.headline, "Approve the sources of several vaults?");
        assert_eq!(
            several.facts.iter().filter(|fact| fact.label == "Vault").count(),
            2,
            "(several vaults): expected a line for each"
        );
    }

    #[test]
    fn a_reload_that_needs_a_secret_names_whose_it_is() {
        let key = || reloaded_key("work", false, vec![change("gate", "passphrase", "none", true)]);
        let passphrase =
            describe(&reload_request(Ask::Passphrase, vec![key()], Vec::new(), Some("work")));
        assert_eq!(passphrase.headline, "Load a configuration that loosens work?");
        assert_eq!(passphrase.secret_label.as_deref(), Some("Passphrase for work"));
        let master = describe(&reload_request(Ask::MasterPassword, vec![key()], Vec::new(), None));
        assert_eq!(master.secret_label.as_deref(), Some("Master password"));
    }

    #[test]
    fn a_loosened_vault_source_update_or_prompter_setting_reads_in_words() {
        let span = format!("{} \u{2192} {}", retention_label("12h"), retention_label("30d"));
        let named = format!("work \u{b7} {span}");
        let cases = [
            (("vaults.work.lock_after", "15m", "never"), "Vault idle", {
                "work \u{b7} 15 min \u{2192} never locks"
            }),
            // A vault's name may hold dots.
            (("vaults.home.old.cli_gate", "master", "none"), "Vault reads", {
                "home.old \u{b7} master password every use \u{2192} no approval"
            }),
            (("vault.quick_unlock_max_age", "12h", "30d"), "Quick unlock lasts", &span),
            (("vaults.work.quick_unlock_max_age", "12h", "30d"), "Quick unlock lasts", &named),
            (
                ("vault.quick_unlock_after_restart", "false", "true"),
                "Quick unlock after restart",
                { "off \u{2192} on" },
            ),
            (("vault.quick_unlock_login_password", "false", "true"), "Login password unlock", {
                "off \u{2192} on"
            }),
            (("update.check", "false", "true"), "Update check", "off \u{2192} on"),
            (("update.channel", "stable", "beta"), "Update channel", "stable \u{2192} beta"),
            (("update.install", "ask", "when-locked"), "Update install", {
                "asks first \u{2192} on its own, while locked"
            }),
            (
                ("agent.prompter", "the bundled dialog", "C:\\t\\y\u{202E}es.exe"),
                "Approval program",
                { "the bundled dialog \u{2192} C:\\t\\yes.exe" },
            ),
            (("vault", "none", "~/other.kdbx"), "Vault source", {
                "nothing \u{2192} ~/other.kdbx"
            }),
            (("vaults.w\u{202E}ork", "~/work.kdbx", "~/other.kdbx"), "Vault source", {
                "work \u{b7} ~/work.kdbx \u{2192} ~/other.kdbx"
            }),
            // The table of a vault named like a setting: what it reads is no duration.
            (("vaults.work.lock_after", "none", "~/other.kdbx"), "Vault source", {
                "work.lock_after \u{b7} nothing \u{2192} ~/other.kdbx"
            }),
            (("vaults.work.frobnicate", "1", "2"), "Setting", {
                "vaults.work.frobnicate: 1 \u{2192} 2"
            }),
        ];
        for ((setting, from, to), label, value) in cases {
            let fact = policy_change_fact(&change(setting, from, to, true));
            assert_eq!(
                (fact.label, fact.value.as_str(), fact.caution),
                (label, value, true),
                "({setting}): expected {label}: {value} | received: {fact:?}"
            );
        }
    }

    #[test]
    fn the_settings_of_a_reload_read_in_words() {
        let cases = [
            (change("agent.burst", "30s", "5m", true), ("Burst lasts", "30 s → 5 min")),
            (
                change("vault.lock_after", "15m", "never", true),
                ("Vault idle", "15 min → never locks"),
            ),
            (
                change("vault.relock_on", "[screen-lock, suspend]", "[]", true),
                ("Vault locks", "screen lock, suspend → nothing"),
            ),
            (change("vault.clipboard_clear", "30s", "2m", true), ("Clipboard", "30 s → 2 min")),
            (
                change("agent.allow_screen_capture", "false", "true", true),
                ("Screen capture", "blocked → allowed"),
            ),
            (
                change("vault.cli_gate", "master", "confirm", true),
                ("Vault reads", "master password every use → one click per use"),
            ),
        ];
        for (setting, (label, value)) in cases {
            let fact = policy_change_fact(&setting);
            assert_eq!(
                (fact.label, fact.value.as_str()),
                (label, value),
                "({}): expected {label}: {value} | received: {fact:?}",
                setting.setting
            );
        }
        let only_settings = describe(&reload_request(
            Ask::Confirm,
            Vec::new(),
            vec![change("agent.burst", "30s", "5m", true)],
            None,
        ));
        assert_eq!(
            only_settings.headline,
            "Load a configuration that loosens the agent's settings?"
        );
        // With no key before them the settings need no line to set them apart.
        assert_eq!(
            only_settings.facts.first().map(|fact| fact.label),
            Some("Burst lasts"),
            "(settings alone): expected the first setting to open the list"
        );
    }

    /// Regression: setting up the first vault asked whether to load an edited file, and
    /// told a user who had edited nothing to load it only if they had.
    #[test]
    fn the_first_vault_is_asked_about_as_a_setup_and_not_as_an_edit() {
        let mut request = reload_request(
            Ask::Confirm,
            Vec::new(),
            vec![change("vault", "none", "~/vault.kdbx", true)],
            None,
        );
        let Action::ReloadConfiguration { first_vault, .. } = &mut request.action else {
            panic!("(request): expected a reload | received: {:?}", request.action);
        };
        *first_vault = true;
        let view = describe(&request);
        assert_eq!(
            (view.headline.as_str(), view.approve_label),
            ("Set up this vault?", "Set up"),
            "(first vault): expected the dialog to name the setup"
        );
        assert!(
            view.warning.contains("adds this vault") && !view.warning.contains("edited"),
            "(first vault): expected no word of an edit | received: {}",
            view.warning
        );
        assert_eq!(view.emblem, Emblem::Caution);
    }

    #[test]
    fn an_unknown_policy_setting_is_named_with_its_raw_values() {
        let fact = policy_change_fact(&change("colour", "red", "blue", true));
        assert_eq!(
            fact,
            Fact { label: "Setting", value: "colour: red → blue".into(), caution: true }
        );
    }

    #[test]
    fn only_a_request_marked_for_caution_must_be_read_to_the_end() {
        let routine = describe(&login_request());
        assert!(!routine.must_read_to_end(), "(routine login): expected no reading gate");
        assert!(
            !routine.starts_on_list(true, false),
            "(routine login): expected focus off the list"
        );

        let reload = describe(&reload_request(
            Ask::Confirm,
            vec![reloaded_key("work", false, vec![change("gate", "confirm", "none", true)])],
            Vec::new(),
            None,
        ));
        assert!(reload.must_read_to_end(), "(loosening reload): expected the reading gate");
        assert_eq!(reload.read_to_end_hint(), "Scroll to the end of the list to enable Load.");
        assert!(
            reload.starts_on_list(true, false),
            "(long loosening reload): expected focus on list"
        );
        assert!(
            !reload.starts_on_list(false, false),
            "(short loosening reload): expected focus on deny"
        );
        // On a screen so short that the question and the warning scroll too, focusing the
        // list would scroll them away: the keyboard starts on deny, whatever the list does.
        assert!(
            !reload.starts_on_list(true, true) && !reload.starts_on_list(false, true),
            "(loosening reload, region above the buttons scrolling): expected focus on deny"
        );
        assert!(reload.starts_on_deny(), "(loosening reload): expected deny as the fallback");

        // With a password field the keyboard stays in the field; the page keys still scroll.
        let protected = describe(&policy_request(
            Ask::Passphrase,
            vec![change("gate", "passphrase", "confirm", true)],
        ));
        assert!(protected.must_read_to_end(), "(loosening edit): expected the reading gate");
        assert!(
            !protected.starts_on_list(true, false),
            "(secret asked): expected focus in the field"
        );
    }

    #[test]
    fn height_limit_follows_the_screen_within_bounds() {
        let cases = [
            (None, FALLBACK_HEIGHT_LIMIT),
            (Some(1032.0), 936.0),
            (Some(700.0), 604.0),
            // A tiny or nonsense work area still leaves room for the buttons.
            (Some(200.0), SMALLEST_HEIGHT_LIMIT),
            (Some(0.0), SMALLEST_HEIGHT_LIMIT),
        ];
        for (area, limit) in cases {
            let received = dialog_height_limit(area);
            assert!(
                (received - limit).abs() < f32::EPSILON,
                "(work area height {area:?}): expected limit {limit} | received: {received}"
            );
        }
    }

    #[test]
    fn list_that_fits_counts_as_read_at_once() {
        let mut reading = ListReading::default();
        assert!(reading.observe(0.0, 200.0, 180.0), "(list 180 in 200): expected read");
    }

    #[test]
    fn long_list_counts_as_read_once_its_end_was_shown_and_stays_so() {
        let mut reading = ListReading::default();
        assert!(!reading.observe(0.0, 300.0, 900.0), "(top of 900 in 300): expected unread");
        assert!(!reading.observe(500.0, 300.0, 900.0), "(800 of 900 shown): expected unread");
        // Within the slack of a fractional scroll stop.
        assert!(reading.observe(598.5, 300.0, 900.0), "(898.5 of 900 shown): expected read");
        assert!(reading.observe(0.0, 300.0, 900.0), "(back at the top): expected still read");
    }

    /// A request to sign in the folder `directory`, from `origin`.
    fn signature_in(origin: Origin, directory: Option<&str>) -> PromptRequest {
        PromptRequest {
            ask: Ask::Confirm,
            action: Action::SshSignature { namespace: "git".into() },
            origin,
            retention: None,
            process: Some(Process {
                pid: 4212,
                name: "ssh-keygen.exe".into(),
                executable: None,
                ancestors: vec!["git.exe".into(), "bash.exe".into()],
                working_directory: directory.map(str::to_owned),
            }),
            ..login_request()
        }
    }

    /// The text of the folder line of `request`, with `home` as the user's home folder.
    fn folder_line_of(request: &PromptRequest, home: Option<&str>) -> Option<String> {
        describe_for_home(request, home)
            .facts
            .into_iter()
            .find(|fact| fact.label == folder_label())
            .map(|fact| fact.value)
    }

    #[test]
    fn a_signature_adds_the_folder_line_after_who_asked_and_changes_nothing_else() {
        let request = signature_in(Origin::Local, Some(r"C:\Users\ana\projects\chaveiro"));
        let view = describe_for_home(&request, Some(r"C:\Users\ana"));
        let labels: Vec<&str> = view.facts.iter().map(|fact| fact.label).collect();
        // Under who asked: it describes that process, and it is the line a user glances at.
        assert_eq!(labels, ["From", "Asked by", "Working in"]);
        assert_eq!(
            view.facts[2],
            Fact {
                label: "Working in",
                value: r"chaveiro · ~\projects\chaveiro".into(),
                caution: false
            }
        );
        // A hint changes neither the emblem, the warning nor where the keyboard starts.
        assert_eq!((view.emblem, view.warning.as_str()), (Emblem::Key, ""));
        assert!(!view.starts_on_deny());
        assert!(!folder_label().to_lowercase().contains("repo"), "(label): it is not checked");
    }

    #[test]
    fn a_request_without_a_folder_has_no_folder_line() {
        assert_eq!(folder_line_of(&signature_in(Origin::Local, None), Some("/home/ana")), None);
        assert_eq!(folder_line_of(&signature_in(Origin::Local, Some("")), None), None);
        // Nothing but characters that cannot be shown leaves nothing to show.
        assert_eq!(folder_line_of(&signature_in(Origin::Local, Some("\n\u{202E}")), None), None);
        let mut no_process = signature_in(Origin::Local, Some("/srv/app"));
        no_process.process = None;
        assert_eq!(folder_line_of(&no_process, None), None);
    }

    #[test]
    fn a_folder_is_shown_only_for_a_request_on_this_computer_or_from_wsl() {
        let forwarded = Origin::Forwarded {
            host: Some("bastion".into()),
            host_key_fingerprint: "SHA256:hop".into(),
            through: Vec::new(),
        };
        for origin in [forwarded, Origin::Unknown] {
            let request = signature_in(origin.clone(), Some("/srv/app"));
            assert_eq!(folder_line_of(&request, None), None, "(origin {origin:?})");
        }
        let wsl = signature_in(Origin::Wsl { distribution: None }, Some("/srv/app"));
        assert_eq!(folder_line_of(&wsl, None).as_deref(), Some("app · /srv/app"));
    }

    #[test]
    fn a_folder_under_the_home_folder_starts_with_a_tilde() {
        let cases = [
            ("/home/ana/projects/chaveiro", "/home/ana", "chaveiro · ~/projects/chaveiro"),
            ("/home/ana", "/home/ana", "~"),
            ("/home/ana/", "/home/ana", "~"),
            // The next character has to end the home folder's name.
            ("/home/anabel/app", "/home/ana", "app · /home/anabel/app"),
            ("/srv/app", "/home/ana", "app · /srv/app"),
            ("/home/ana/app", "/home/ana/", "app · ~/app"),
            (r"C:\Users\Ana\app", r"c:\users\ana", r"app · ~\app"),
            (r"D:\work\app", r"C:\Users\ana", r"app · D:\work\app"),
            // Only a Windows path is compared without regard to case.
            ("/home/Ana/app", "/home/ana", "app · /home/Ana/app"),
        ];
        for (directory, home, line) in cases {
            let request = signature_in(Origin::Local, Some(directory));
            assert_eq!(
                folder_line_of(&request, Some(home)).as_deref(),
                Some(line),
                "(folder {directory}, home {home})"
            );
        }
        // Without a home folder nothing is shortened.
        let request = signature_in(Origin::Local, Some("/home/ana/app"));
        assert_eq!(folder_line_of(&request, None).as_deref(), Some("app · /home/ana/app"));
    }

    #[test]
    fn a_wsl_folder_names_its_distribution_and_keeps_its_home_folder() {
        // The home folder inside a distribution is not known here, so the path stays whole.
        let request = signature_in(
            Origin::Wsl { distribution: Some("Ubuntu".into()) },
            Some("/home/ana/projects/chaveiro"),
        );
        assert_eq!(
            folder_line_of(&request, Some("/home/ana")).as_deref(),
            Some("chaveiro · /home/ana/projects/chaveiro (Ubuntu)")
        );
    }

    #[test]
    fn a_long_path_loses_its_middle_and_keeps_its_last_folders_whole() {
        let deep = format!("/srv/{}chaveiro", "very-long-folder-name/".repeat(8));
        let line = folder_line_of(&signature_in(Origin::Local, Some(&deep)), None).unwrap();
        // The name is not said twice: it ends the path.
        assert!(line.starts_with("/srv/"), "(line): expected the path alone | received: {line}");
        assert!(line.ends_with("/chaveiro"), "(line): expected the folder last | received: {line}");
        assert!(line.contains('\u{2026}'), "(line): expected an elision | received: {line}");
        assert!(
            width_of(&line) <= MAX_FOLDER_COLUMNS,
            "(line): expected at most {MAX_FOLDER_COLUMNS} columns | received: {} in {line}",
            width_of(&line)
        );

        // Name, dot and path that just fit keep the name in front: 24 + 3 + 5 + 24 is 56.
        let fits = format!("/srv/{}", "n".repeat(24));
        assert_eq!(MAX_FOLDER_COLUMNS, 56, "(budget): the numbers in this test assume it");
        let line = folder_line_of(&signature_in(Origin::Local, Some(&fits)), None).unwrap();
        assert!(
            line.contains(" \u{b7} /srv/"),
            "(line): expected the name first | received: {line}"
        );
        // One character more and the name goes, while the path still fits whole.
        let over = format!("{fits}n");
        let line = folder_line_of(&signature_in(Origin::Local, Some(&over)), None).unwrap();
        assert_eq!(line, over, "(line): expected the path alone");

        // A name longer than the line is cut in its middle, from the path alone.
        let wide = format!("/srv/{}", "n".repeat(300));
        let line = folder_line_of(&signature_in(Origin::Local, Some(&wide)), None).unwrap();
        assert_eq!(width_of(&line), MAX_FOLDER_COLUMNS, "(line): received: {line}");
    }

    #[test]
    fn a_cut_keeps_twice_as_much_of_the_end_as_of_the_start() {
        assert_eq!(elide_keeping_end("0123456789", 10), "0123456789");
        assert_eq!(elide_keeping_end("0123456789ABCDEF", 10), "012\u{2026}ABCDEF");
        assert_eq!(elide_keeping_end("0123456789ABCDEF", 1), "\u{2026}");
        assert_eq!(elide_keeping_end("0123456789ABCDEF", 0), "\u{2026}");
    }

    #[test]
    fn wide_characters_take_two_columns_in_the_budget() {
        for (character, name, expected) in [
            ('a', "latin", 1),
            ('\u{e9}', "latin with accent", 1),
            ('\u{65e5}', "CJK ideograph", 2),
            ('\u{30d7}', "katakana", 2),
            ('\u{d55c}', "Hangul syllable", 2),
            ('\u{ff21}', "fullwidth latin", 2),
            ('\u{1f642}', "emoji", 2),
            ('\u{20bb7}', "CJK extension B", 2),
            ('\u{ff71}', "halfwidth katakana", 1),
        ] {
            assert_eq!(columns(character), expected, "({name}, U+{:04X})", u32::from(character));
        }
        assert_eq!(width_of("ab\u{65e5}\u{1f642}"), 6);
    }

    #[test]
    fn a_cut_of_wide_characters_fits_its_columns_and_never_splits_one() {
        let text = "\u{65e5}".repeat(40);
        for max in [1, 2, 3, 10, 11, 25, 56] {
            let cut = elide_keeping_end(&text, max);
            assert!(
                width_of(&cut) <= max.max(1),
                "(max {max}): expected at most {max} columns | received: {} in {cut}",
                width_of(&cut)
            );
            assert!(cut.contains('\u{2026}'), "(max {max}): expected an elision | received: {cut}");
        }
        // A cut that falls inside a wide character leaves the column empty.
        assert_eq!(elide_keeping_end(&"\u{65e5}".repeat(6), 6), "\u{2026}\u{65e5}\u{65e5}");
    }

    #[test]
    fn a_folder_of_wide_characters_stays_within_the_budget_and_names_its_end() {
        let folder =
            format!("/home/ana/{}/\u{8a2d}\u{5b9a}", "\u{65e5}\u{672c}\u{8a9e}".repeat(20));
        let request =
            signature_in(Origin::Wsl { distribution: Some("Ubuntu-24.04".into()) }, Some(&folder));
        let line = folder_line_of(&request, None).unwrap();
        assert!(width_of(&line) <= MAX_FOLDER_COLUMNS, "(line): received: {line}");
        assert!(
            line.ends_with("/\u{8a2d}\u{5b9a} (Ubuntu-24.04)"),
            "(line): expected the folder and the distribution last | received: {line}"
        );
        // 56 narrow characters would be 56 columns, but 56 wide ones would be 112.
        assert!(line.chars().count() < MAX_FOLDER_COLUMNS, "(line): received: {line}");
    }

    #[test]
    fn the_longest_lines_stay_within_the_budget_with_a_distribution_too() {
        let wide = format!("/{}/{}", "a".repeat(200), "b".repeat(200));
        let request =
            signature_in(Origin::Wsl { distribution: Some("Ubuntu-24.04".into()) }, Some(&wide));
        let line = folder_line_of(&request, None).unwrap();
        assert!(line.ends_with(" (Ubuntu-24.04)"), "(line): received: {line}");
        assert!(width_of(&line) <= MAX_FOLDER_COLUMNS, "(line): received: {line}");
    }

    #[test]
    fn a_root_or_a_drive_has_no_name_to_put_first() {
        for (directory, line) in
            [("/", "/"), (r"C:\", r"C:\"), ("~", "~"), ("relative", "relative")]
        {
            let request = signature_in(Origin::Local, Some(directory));
            assert_eq!(
                folder_line_of(&request, None).as_deref(),
                Some(line),
                "(folder {directory})"
            );
        }
    }

    #[test]
    fn a_folder_cannot_carry_a_line_break_or_a_reordering_mark_into_the_dialog() {
        let request =
            signature_in(Origin::Local, Some("/srv/\u{202E}gpj.exe\nsigned by ana\u{200B}/app"));
        let line = folder_line_of(&request, None).unwrap();
        assert_eq!(line, "app · /srv/gpj.exesigned by ana/app");

        // Not control characters, yet Slint breaks a line on U+2028 and U+2029, and U+061C
        // is a direction mark. Each would add lines to the value column or reorder it.
        let request = signature_in(
            Origin::Wsl { distribution: Some("Ubu\u{2028}ntu\u{2029}".into()) },
            Some("/srv/a\u{2028}b\u{2029}c\u{61C}d\u{ad}/app"),
        );
        let line = folder_line_of(&request, None).unwrap();
        assert_eq!(line, "app · /srv/abcd/app (Ubuntu)");
        assert!(!line.contains(['\u{2028}', '\u{2029}', '\u{61C}', '\u{ad}']), "(line): {line:?}");
    }

    #[test]
    fn a_path_is_split_by_how_it_is_spelled_and_not_by_the_host() {
        for (path, windows) in [
            (r"C:\Users\ana", true),
            ("c:/Users/ana", true),
            (r"\\server\share\dir", true),
            ("/home/ana", false),
            ("~/app", false),
            ("a:", true),
            ("1:\\x", false),
            ("", false),
        ] {
            assert_eq!(is_windows_path(path), windows, "(path {path:?})");
        }
    }

    #[test]
    fn deny_button_counts_down_only_near_the_end() {
        assert_eq!(deny_label("Deny", 100), "Deny");
        assert_eq!(deny_label("Deny", 16), "Deny");
        assert_eq!(deny_label("Deny", 15), "Deny · 15 s");
        assert_eq!(deny_label("Deny", 0), "Deny · 0 s");
        assert_eq!(deny_label("Cancel", 100), "Cancel");
        assert_eq!(deny_label("Cancel", 3), "Cancel · 3 s");
    }

    /// The label the window shows with `left` before the end: the seconds rounded up.
    fn label_at(left: Duration) -> String {
        let seconds = u64::try_from(left.as_millis().div_ceil(1000)).unwrap();
        deny_label("Deny", seconds)
    }

    #[test]
    fn the_label_changes_exactly_when_it_is_said_to() {
        let millis = Duration::from_millis;
        for (left, expected) in [
            (millis(90_000), millis(75_000)),
            (millis(15_001), millis(1)),
            (millis(15_000), millis(1_000)),
            (millis(14_250), millis(250)),
            (millis(2_000), millis(1_000)),
            (millis(1_001), millis(1)),
            (millis(400), millis(400)),
            (Duration::ZERO, Duration::ZERO),
        ] {
            let received = label_changes_in(left);
            assert_eq!(
                received, expected,
                "(left {left:?}): expected the label to change in {expected:?} | received: {received:?}"
            );
        }
    }

    /// Walks the time left down in steps of 7 ms and checks the claim of `label_changes_in`
    /// against the label itself: it holds for the whole wait and is another at its end.
    #[test]
    fn the_label_holds_until_the_wait_is_over_and_differs_after_it() {
        let mut checked = 0;
        for left_ms in (1..=40_000u64).step_by(7) {
            let left = Duration::from_millis(left_ms);
            let wait = label_changes_in(left);
            let (now, then) = (label_at(left), label_at(left - wait));
            assert_ne!(
                now, then,
                "(left {left:?}): expected the label to change after {wait:?} | received: {now:?} both times"
            );
            if wait > Duration::from_millis(1) {
                let before_the_end = label_at(left - (wait - Duration::from_millis(1)));
                assert_eq!(
                    now, before_the_end,
                    "(left {left:?}): expected the label to hold for the wait of {wait:?} | received: {before_the_end:?} 1 ms before its end instead of {now:?}"
                );
            }
            checked += 1;
        }
        assert!(
            checked > 5_000,
            "(walk): expected thousands of times checked | received: {checked}"
        );
    }

    /// An offset the test names, so the clock of the machine does not matter.
    struct FixedOffset(Option<i32>);

    impl UtcOffsets for FixedOffset {
        fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
            self.0
        }
    }

    /// 2026-12-07 14:00:00 UTC, in seconds.
    const NOON_ISH: u64 = 1_796_652_000;
    const HOUR: u64 = 3_600;

    fn certificate(
        key_id: &str,
        principals: &[&str],
        valid_before: Option<u64>,
    ) -> LoginCertificate {
        LoginCertificate {
            key_id: key_id.into(),
            principals: principals.iter().map(|principal| (*principal).into()).collect(),
            valid_before,
            client_presented: false,
        }
    }

    #[test]
    fn a_certificate_the_client_presented_is_marked_as_the_clients_and_not_chaveiros() {
        let presented = LoginCertificate {
            client_presented: true,
            ..certificate("alice@example.com", &["alice"], None)
        };
        let mut request = login_request();
        request.action = Action::SshLogin {
            user: "deploy".into(),
            host: None,
            host_key_fingerprint: None,
            certificate: Some(presented.clone()),
        };

        let view = describe(&request);

        let facts: Vec<(&str, &str, bool)> = view
            .facts
            .iter()
            .filter(|fact| fact.label == "Certificate" || fact.label == "Set up by")
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect();
        assert_eq!(
            facts,
            [
                ("Certificate", "alice@example.com · alice · no expiry", true),
                ("Set up by", "the client, not chaveiro", true),
            ],
            "(facts of a client-presented certificate)"
        );
        // The one chaveiro serves has neither the mark nor the second line.
        let mut served = request.clone();
        served.action = Action::SshLogin {
            user: "deploy".into(),
            host: None,
            host_key_fingerprint: None,
            certificate: Some(LoginCertificate { client_presented: false, ..presented }),
        };
        let served = describe(&served);
        assert!(
            served
                .facts
                .iter()
                .all(|fact| fact.label != "Set up by"
                    && (fact.label != "Certificate" || !fact.caution)),
            "(facts of a served certificate): expected no caution | received: {:?}",
            served.facts
        );
    }

    #[test]
    fn a_certificate_ending_today_shows_the_time_and_one_ending_later_the_day_too() {
        let offset = FixedOffset(Some(-3 * 3_600));
        // 14:00 UTC is 11:00 in UTC-03:00; four hours on, 15:00.
        let today =
            certificate("alice@example.com", &["alice", "deploy"], Some(NOON_ISH + 4 * HOUR));
        let tomorrow = certificate("alice@example.com", &["alice"], Some(NOON_ISH + 30 * HOUR));

        assert_eq!(
            certificate_fact(&today, NOON_ISH, &offset),
            Fact {
                label: "Certificate",
                value: "alice@example.com · alice, deploy · until 15:00".into(),
                caution: false
            }
        );
        assert_eq!(
            certificate_fact(&tomorrow, NOON_ISH, &offset).value,
            "alice@example.com · alice · until 2026-12-08 17:00"
        );
    }

    #[test]
    fn the_day_is_the_users_day_not_utc() {
        // 23:30 UTC on the 7th is 20:30 in UTC-03:00. An hour later it is the 8th in UTC
        // and still the 7th for the user.
        let late = 1_796_652_000 + 9 * HOUR + HOUR / 2;
        let ends_after_utc_midnight = certificate("id", &["a"], Some(late + HOUR));
        let behind = FixedOffset(Some(-3 * 3_600));
        assert_eq!(
            certificate_fact(&ends_after_utc_midnight, late, &behind).value,
            "id · a · until 21:30",
            "(three hours behind UTC)"
        );
        assert_eq!(
            certificate_fact(&ends_after_utc_midnight, late, &FixedOffset(Some(0))).value,
            "id · a · until 2026-12-08 00:30",
            "(UTC)"
        );
    }

    #[test]
    fn without_an_offset_from_the_system_the_time_is_utc_and_says_so() {
        let ends = certificate("id", &["a"], Some(NOON_ISH + HOUR));

        assert_eq!(
            certificate_fact(&ends, NOON_ISH, &FixedOffset(None)).value,
            "id · a · until 15:00 UTC"
        );
    }

    #[test]
    fn a_certificate_that_does_not_end_says_so_and_one_for_any_user_says_that() {
        let forever = certificate("ci", &[], None);

        assert_eq!(
            certificate_fact(&forever, NOON_ISH, &FixedOffset(Some(0))).value,
            "ci · any user · no expiry"
        );
    }

    #[test]
    fn a_key_id_and_principals_cannot_reorder_or_break_the_line() {
        // A right-to-left override, a line break and a zero-width space in each text.
        let spoof = certificate(
            "al\u{202E}ice\nroot\u{200B}",
            &["ro\u{202E}ot", "dep\nloy", "\u{2066}"],
            Some(NOON_ISH + HOUR),
        );

        let value = certificate_fact(&spoof, NOON_ISH, &FixedOffset(Some(0))).value;

        assert_eq!(value, "aliceroot · root, deploy · until 15:00");
        assert!(
            !value.chars().any(chaveiro_core::display_text::is_hidden_in_display),
            "(certificate line): expected no hidden characters | received: {value:?}"
        );
    }

    #[test]
    fn a_long_certificate_line_is_cut_before_its_end_and_never_loses_the_expiry() {
        let offset = FixedOffset(Some(0));
        let cases = [
            ("k".repeat(300), vec!["p".repeat(300)]),
            ("k".repeat(300), vec!["alice".to_owned()]),
            ("alice@example.com".to_owned(), (0..40).map(|n| format!("user{n}")).collect()),
            ("鍵".repeat(100), vec!["鍵".repeat(100)]),
            (String::new(), vec!["p".repeat(300)]),
        ];
        for (key_id, principals) in cases {
            let principals: Vec<&str> = principals.iter().map(String::as_str).collect();
            let fact = certificate_fact(
                &certificate(&key_id, &principals, Some(NOON_ISH + HOUR)),
                NOON_ISH,
                &offset,
            );
            assert!(
                width_of(&fact.value) <= MAX_CERTIFICATE_COLUMNS,
                "(certificate line of {} columns): expected at most {MAX_CERTIFICATE_COLUMNS} | received: {:?}",
                width_of(&fact.value),
                fact.value
            );
            assert!(
                fact.value.ends_with(" · until 15:00"),
                "(certificate line): expected the expiry kept | received: {:?}",
                fact.value
            );
        }
    }

    #[test]
    fn a_short_key_id_gives_the_room_it_does_not_use_to_the_principals() {
        let line = certificate_line("ci", &"p".repeat(100), "until 15:00");

        assert!(
            line.starts_with("ci · ppp"),
            "(line): expected the key id whole | received: {line:?}"
        );
        assert!(
            width_of(&line) == MAX_CERTIFICATE_COLUMNS,
            "(line width): expected {MAX_CERTIFICATE_COLUMNS} | received: {} in {line:?}",
            width_of(&line)
        );
        assert!(
            line.contains('\u{2026}'),
            "(line): expected the principals cut | received: {line:?}"
        );
    }

    #[test]
    fn elide_end_keeps_the_start_and_never_passes_the_room() {
        assert_eq!(elide_end("abcdef", 6), "abcdef");
        assert_eq!(elide_end("abcdefg", 6), "abcde\u{2026}");
        // A wide character that does not fit is left out.
        assert_eq!(elide_end("ab鍵cd", 4), "ab\u{2026}");
        assert_eq!(elide_end("ab鍵cd", 5), "ab鍵\u{2026}");
        assert_eq!(elide_end("abc", 0), "\u{2026}");
    }

    #[test]
    fn the_certificate_line_is_on_the_dialog_after_who_asked_and_changes_nothing_else() {
        let mut request = login_request();
        request.action = Action::SshLogin {
            user: "deploy".into(),
            host: Some("bastion.example.com".into()),
            host_key_fingerprint: Some("SHA256:host".into()),
            // Far enough ahead that the clock of the machine does not change what it says.
            certificate: Some(certificate("alice@example.com", &["alice"], None)),
        };

        let view = describe(&request);

        let labels: Vec<&str> = view.facts.iter().map(|fact| fact.label).collect();
        assert_eq!(labels, ["From", "Asked by", "Certificate"]);
        assert_eq!(view.facts[2].value, "alice@example.com · alice · no expiry");
        assert!(!view.facts[2].caution);
        assert_eq!(view.emblem, Emblem::Key);
        assert_eq!(view.headline, "Log in to bastion.example.com as deploy?");
        assert_eq!(view.warning, "");
    }

    #[test]
    fn a_login_without_a_certificate_has_no_certificate_line() {
        let view = describe(&login_request());

        assert!(
            view.facts.iter().all(|fact| fact.label != "Certificate"),
            "(facts of a login with no certificate): expected none labelled Certificate | received: {:?}",
            view.facts
        );
    }

    /// Runs `work` with the language of the thread set to `language`.
    fn speaking<R>(language: chaveiro_i18n::Language, work: impl FnOnce() -> R) -> R {
        chaveiro_i18n::with_language(language, work)
    }

    #[test]
    fn a_container_request_is_worded_in_portuguese_and_keeps_its_caution() {
        use chaveiro_i18n::Language::BrazilianPortuguese;
        let mut request = login_request();
        for (container, namespace, shown) in [
            (
                Some("docker 3f2a9c1d4e5b"),
                Some("user:[4026532456]"),
                "Contêiner \u{b7} docker 3f2a9c1d4e5b \u{b7} user:[4026532456]",
            ),
            (Some("podman 0a1b2c3d4e5f"), None, "Contêiner \u{b7} podman 0a1b2c3d4e5f"),
            (None, Some("pid:[4026532999]"), "Contêiner \u{b7} pid:[4026532999]"),
            (None, None, "Contêiner \u{b7} namespaces ilegíveis"),
        ] {
            request.origin = Origin::Container {
                container: container.map(Into::into),
                namespace: namespace.map(Into::into),
            };
            let view = speaking(BrazilianPortuguese, || describe(&request));
            let from = view.facts.first().expect("expected the origin fact first | received: none");
            assert_eq!((from.label, from.value.as_str(), from.caution), ("Origem", shown, true));
            assert_eq!(view.emblem, Emblem::Caution, "(origin {shown})");
            // The warning keeps both halves of the English one: where it comes from, and the
            // condition under which to allow it.
            assert_eq!(
                view.warning,
                "Esta solicitação vem de dentro de um contêiner, não de um programa deste \
                 computador. Permita somente se foi você quem a iniciou.",
                "(origin {shown})"
            );
        }
        let answers =
            speaking(BrazilianPortuguese, || policy_value_words("origins", "[local, container]"));
        assert_eq!(answers, "este computador, contêineres");
    }

    #[test]
    fn a_span_is_counted_in_the_words_of_the_language() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        let spans = [("30s", "30 s", "30 s"), ("15m", "15 min", "15 min")];
        for (value, english, portuguese) in spans {
            assert_eq!(speaking(English, || retention_label(value)), english, "(en {value})");
            assert_eq!(
                speaking(BrazilianPortuguese, || retention_label(value)),
                portuguese,
                "(pt-BR {value})"
            );
        }
        let counted = [
            ("1h", "1 hour", "1 hora"),
            ("2h", "2 hours", "2 horas"),
            ("1d", "1 day", "1 dia"),
            ("14d", "14 days", "14 dias"),
        ];
        for (value, english, portuguese) in counted {
            assert_eq!(speaking(English, || retention_label(value)), english, "(en {value})");
            assert_eq!(
                speaking(BrazilianPortuguese, || retention_label(value)),
                portuguese,
                "(pt-BR {value})"
            );
        }
        assert_eq!(
            speaking(BrazilianPortuguese, || retention_label("never")),
            "Só desta vez",
            "(pt-BR never)"
        );
    }

    #[test]
    fn the_quick_unlock_age_is_the_largest_whole_unit() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        let ages = [
            (86_400, "1 day", "1 dia"),
            (1_209_600, "14 days", "14 dias"),
            (43_200, "12 hours", "12 horas"),
            (5_400, "1 hour", "1 hora"),
            (3_600, "1 hour", "1 hora"),
            (3_540, "59 minutes", "59 minutos"),
            (60, "1 minute", "1 minuto"),
        ];
        for (seconds, english, portuguese) in ages {
            assert_eq!(speaking(English, || quick_unlock_age(seconds)), english, "(en {seconds})");
            assert_eq!(
                speaking(BrazilianPortuguese, || quick_unlock_age(seconds)),
                portuguese,
                "(pt-BR {seconds})"
            );
        }
    }

    #[test]
    fn the_quick_unlock_warning_keeps_every_consequence_in_both_languages() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        let with_restart =
            speaking(BrazilianPortuguese, || quick_unlock_warning(1_209_600, true, false));
        let without_restart =
            speaking(BrazilianPortuguese, || quick_unlock_warning(1_209_600, false, false));
        // The first two sentences do not depend on the restart; the third says it only when
        // the password comes first after one.
        assert_eq!(with_restart[..2], without_restart[..2], "(pt-BR, first sentences)");
        assert!(
            with_restart[2].contains("14 dias") && with_restart[2].contains("reiniciar"),
            "(pt-BR, password after a restart): expected the age and the restart | received: {:?}",
            with_restart[2]
        );
        assert!(
            without_restart[2].contains("14 dias") && !without_restart[2].contains("reiniciar"),
            "(pt-BR, no password after a restart): expected the age and no restart | received: {:?}",
            without_restart[2]
        );
        // The English is the text the command line and the window show too.
        for password_after_restart in [true, false] {
            let dialog = speaking(English, || {
                quick_unlock_warning(1_209_600, password_after_restart, false)
            });
            let shared = Mechanism::of_this_system().warning(
                Duration::from_secs(1_209_600),
                !password_after_restart,
                false,
            );
            assert_eq!(dialog, shared, "(en, password after restart {password_after_restart})");
        }
    }

    #[test]
    fn every_kind_of_save_has_its_own_headline_in_both_languages() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        let item = Subject::VaultItem { item: "Visa".into() };
        let none = Subject::Vault { account: "ana".into(), server: "vault.example.com".into() };
        let kinds = [
            (SavedKind::Login, "login", "login"),
            (SavedKind::SecureNote, "secure note", "nota segura"),
            (SavedKind::Card, "card", "cartão"),
            (SavedKind::Identity, "identity", "identidade"),
        ];
        for (kind, english, portuguese) in kinds {
            for new in [true, false] {
                let said = |language, subject: &Subject| {
                    speaking(language, || save_headline(kind, new, subject))
                };
                let (en_named, pt_named) = (said(English, &item), said(BrazilianPortuguese, &item));
                let (en_bare, pt_bare) = (said(English, &none), said(BrazilianPortuguese, &none));
                assert!(
                    en_named.contains(english) && en_named.contains("\u{201c}Visa\u{201d}"),
                    "(en {kind:?}, new {new}): expected the kind and the name | received: {en_named:?}"
                );
                assert!(
                    pt_named.contains(portuguese) && pt_named.contains("\u{201c}Visa\u{201d}"),
                    "(pt-BR {kind:?}, new {new}): expected the kind and the name | received: {pt_named:?}"
                );
                assert!(
                    en_bare.contains(english) && !en_bare.contains("Visa"),
                    "(en {kind:?}, new {new}): expected the kind alone | received: {en_bare:?}"
                );
                assert!(
                    pt_bare.contains(portuguese) && !pt_bare.contains("Visa"),
                    "(pt-BR {kind:?}, new {new}): expected the kind alone | received: {pt_bare:?}"
                );
            }
        }
    }

    #[test]
    fn a_vault_field_reads_with_and_without_its_article() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        let cases = [
            ("password", "password", "the password", "senha", "a senha"),
            (
                "card number",
                "card number",
                "the card number",
                "número do cartão",
                "o número do cartão",
            ),
            // A card's and an identity's fields, which a merge leaves out or sets aside.
            (
                "cardholder name",
                "cardholder name",
                "the cardholder name",
                "nome do titular",
                "o nome do titular",
            ),
            (
                "expiry date",
                "expiry date",
                "the expiry date",
                "data de expiração",
                "a data de expiração",
            ),
            (
                "address line 2",
                "address line 2",
                "the address line 2",
                "endereço, linha 2",
                "o endereço, linha 2",
            ),
            ("postal code", "postal code", "the postal code", "código postal", "o código postal"),
            (
                "field \u{201c}Region\u{201d}",
                "field \u{201c}Region\u{201d}",
                "the field \u{201c}Region\u{201d}",
                "campo \u{201c}Region\u{201d}",
                "o campo \u{201c}Region\u{201d}",
            ),
            (
                "something new",
                "something new",
                "the something new",
                "something new",
                "o something new",
            ),
        ];
        for (field, english_bare, english_article, portuguese_bare, portuguese_article) in cases {
            let english = speaking(English, || field_words(field));
            let portuguese = speaking(BrazilianPortuguese, || field_words(field));
            assert_eq!(
                (english.bare, english.with_article),
                (english_bare.to_owned(), english_article.to_owned()),
                "(en {field:?})"
            );
            assert_eq!(
                (portuguese.bare, portuguese.with_article),
                (portuguese_bare.to_owned(), portuguese_article.to_owned()),
                "(pt-BR {field:?})"
            );
        }
    }

    #[test]
    fn a_setting_the_dialog_does_not_know_has_no_label_of_its_own() {
        assert_eq!(setting_label("gate"), Some("Approval"), "(known setting)");
        assert_eq!(setting_label("vault.clipboard_clear"), Some("Clipboard"), "(known setting)");
        assert_eq!(setting_label("mystery"), None, "(unknown setting)");
        let sentence = |language| {
            speaking(language, || {
                ["screen-lock", "suspend", "logout", "tilt-the-laptop"]
                    .map(crate::policy_terms::relock_event_words)
                    .join(", ")
            })
        };
        assert_eq!(
            sentence(chaveiro_i18n::Language::English),
            "screen lock, suspend, logout, tilt the laptop"
        );
        assert_eq!(
            sentence(chaveiro_i18n::Language::BrazilianPortuguese),
            "bloqueio de tela, suspensão, saída da sessão, tilt the laptop"
        );
    }

    #[test]
    fn the_hold_hints_and_the_countdown_follow_the_language() {
        use chaveiro_i18n::Language::{BrazilianPortuguese, English};
        assert_eq!(
            speaking(English, hold_hint),
            "Held for a moment, so a stray key or click can\u{2019}t answer"
        );
        assert_ne!(speaking(BrazilianPortuguese, hold_hint), speaking(English, hold_hint));
        assert_ne!(speaking(BrazilianPortuguese, key_hold_hint), speaking(English, key_hold_hint));
        assert_eq!(speaking(BrazilianPortuguese, || deny_label("Negar", 9)), "Negar \u{b7} 9 s");
        assert_eq!(speaking(BrazilianPortuguese, || deny_label("Negar", 100)), "Negar");
    }

    #[test]
    fn the_keys_hint_names_the_buttons_in_the_language_of_the_dialog() {
        use chaveiro_i18n::Language::BrazilianPortuguese;
        let view = describe(&login_request());
        let hint =
            speaking(BrazilianPortuguese, || describe(&login_request()).keyboard_hint(false));
        assert_eq!(view.decline_label, "Deny", "(English labels)");
        assert!(
            hint.contains("Enter para") && hint.contains("Esc para negar"),
            "(pt-BR keys hint): expected the verbs of the buttons after para | received: {hint:?}"
        );
    }

    #[test]
    fn an_import_counts_each_kind_and_marks_ssh_keys_and_what_is_not_carried() {
        let mut request = login_request();
        request.ask = Ask::Confirm;
        request.action = Action::ImportItems {
            file: "/home/ana/export.json".into(),
            counts: TransferCounts { logins: 2, ssh_keys: 1, ..TransferCounts::default() },
            left_out: vec![TransferLeft { what: TransferLoss::Attachments, count: 4 }],
        };

        let view = describe(&request);

        assert_eq!(view.headline, "Import 3 items into the vault?");
        assert_eq!(view.approve_label, "Import");
        let facts: Vec<_> = view
            .facts
            .iter()
            .take_while(|fact| fact.label != "From")
            .map(|fact| (fact.label, fact.value.as_str(), fact.caution))
            .collect();
        assert_eq!(
            facts,
            [
                ("File", "/home/ana/export.json", false),
                ("Logins", "2", false),
                ("SSH keys", "1", true),
                ("Not carried", "attachments (4)", true),
            ]
        );
    }

    #[test]
    fn deleting_an_accounts_folder_says_its_items_stay_and_reads_as_a_caution() {
        let view = describe(&folder_write_request(
            Ask::Confirm,
            Action::DeleteFolderKeepingItems { items: 2 },
        ));

        assert_eq!(
            view.headline,
            "Delete the folder \u{201c}Work/Bank\u{201d} and keep its items?"
        );
        assert_eq!((view.approve_label, view.emblem), ("Delete folder", Emblem::Caution));
        assert!(view.warning.contains("Its items are not deleted"), "{}", view.warning);
        assert_eq!(
            folder_lines(&view),
            [("Folder", "Work/Bank", false), ("Holds", "2 items", false)]
        );
    }

    #[test]
    fn making_a_folder_names_it_and_is_routine() {
        let view = describe(&folder_write_request(Ask::Confirm, Action::CreateFolder));

        assert_eq!(view.headline, "Create the folder \u{201c}Work/Bank\u{201d}?");
        assert_eq!((view.approve_label, view.warning.as_str()), ("Create", ""));
        assert_eq!(folder_lines(&view), [("Folder", "Work/Bank", false)]);
    }

    #[test]
    fn an_unencrypted_export_is_warned_about_and_starts_on_deny() {
        let export = |unencrypted| {
            let mut request = login_request();
            request.ask = Ask::Confirm;
            request.action = Action::ExportItems {
                file: "/home/ana/out.json".into(),
                unencrypted,
                counts: TransferCounts { logins: 2, ..TransferCounts::default() },
                left_out: Vec::new(),
            };
            describe(&request)
        };

        let (plain, sealed) = (export(true), export(false));

        assert_eq!(plain.headline, "Export 2 items to a file?");
        assert_eq!((plain.approve_label, plain.emblem), ("Export", Emblem::Caution));
        assert!(plain.warning.contains("not encrypted"), "{}", plain.warning);
        assert!(plain.starts_on_deny() && sealed.warning.is_empty(), "{}", sealed.warning);
        assert_eq!(
            plain.facts[1],
            Fact { label: "Protection", value: "not encrypted".into(), caution: true }
        );
    }

    #[test]
    fn the_password_of_an_export_file_is_not_called_the_master_password() {
        let mut request = login_request();
        request.ask = Ask::NewPassword;
        request.action = Action::ExportPassword;

        let view = describe(&request);

        assert_eq!(
            (view.secret_label.as_deref(), view.confirm_label.as_deref()),
            (Some("Password for the export file"), Some("The same password again"))
        );
    }
}

#[cfg(test)]
mod sign_session_tests {
    use chaveiro_prompt_proto::SignSessionOffer;

    use super::*;

    #[test]
    fn the_session_button_names_what_is_signed_by_whom_and_for_how_long() {
        let request = |namespace: &str| PromptRequest {
            version: chaveiro_prompt_proto::PROTOCOL_VERSION,
            id: "1".into(),
            ask: Ask::Confirm,
            subject: Subject::SshKey {
                name: "git".into(),
                fingerprint: "SHA256:x".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshSignature { namespace: namespace.into() },
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            sign_session: Some(SignSessionOffer { seconds: 3600, program: "bash".into() }),
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 1000,
        };
        let git = session_label(&request("git")).unwrap_or_default();
        assert!(git.contains("bash") && git.contains("Git") && git.contains('1'), "{git:?}");
        let other = session_label(&request("file")).unwrap_or_default();
        assert!(other.contains("file"), "received: {other:?}");
        let mut none = request("git");
        none.sign_session = None;
        assert_eq!(session_label(&none), None);
    }
}
