// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines of what a request changes: the fields of an item, and the settings of a
//! policy, a configuration or a database.

use std::borrow::Cow;

use chaveiro_core::display_text::without_disguises;
use chaveiro_core::duration::parse_duration;
use chaveiro_i18n::tr;
use chaveiro_prompt_proto::{
    FieldBecomes, FieldKindChange, ItemPart, KeyPolicyChanges, KeySource, LoginChange,
    PolicyChange, PolicySetting,
};

use super::{Fact, retention_label};
use crate::policy_terms::{burst_words, origin_list_words, prompt_mode_words, relock_list_words};

/// A field of a vault item named for a headline and for the subject line: the noun alone
/// (`password`) and with its article (`the password`). The article is part of the
/// translation because it agrees with the noun in some languages.
pub(super) struct FieldWords {
    pub(super) bare: String,
    pub(super) with_article: String,
}

/// How a field of a vault item reads. The daemon names the fields it knows in English
/// (`password`, `TOTP code`, `field “Region”`); those are put in the language of the
/// dialog, and a name this version does not know is shown as it came.
pub(super) fn field_words(field: &str) -> FieldWords {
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
pub(super) fn merge_part_words(what: &str, part: Option<&ItemPart>) -> FieldWords {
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

/// The most lines a save shows for its values; the rest is counted on one more line.
const MAX_CHANGE_LINES: usize = 6;
/// The most characters of a URI shown; a longer one loses its middle.
const MAX_URI_CHARS: usize = 60;

/// What a save writes: one line per non-secret value (the new name, the user name, each
/// URI added or removed), then one line naming the rest. Past [`MAX_CHANGE_LINES`] value
/// lines, the others are counted, not shown, so the buttons stay in reach.
pub(super) fn login_change_facts(changes: &[LoginChange]) -> Vec<Fact> {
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
pub(super) fn collections_fact(collections: &[String]) -> Fact {
    let names: Vec<String> = collections.iter().map(|name| quoted(name)).collect();
    Fact {
        label: if names.len() == 1 { tr!("Collection") } else { tr!("Collections") },
        value: names.join(", "),
        caution: false,
    }
}

/// `text` between curly quotes.
pub(super) fn quoted(text: &str) -> String {
    format!("\u{201c}{text}\u{201d}")
}

/// `text` quoted, or `removed` for a value a change takes away.
fn quoted_or_removed(text: &Option<String>) -> String {
    text.as_deref().map_or_else(|| tr!("removed").into(), quoted)
}

/// `text` cut to `max` characters by replacing its middle with an ellipsis: both the host
/// at the start and the page at the end of a URI stay readable.
pub(super) fn elide_middle(text: &str, max: usize) -> String {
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
pub(super) fn reloaded_key_fact(key: &KeyPolicyChanges) -> Fact {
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
pub(super) fn policy_change_fact(change: &PolicyChange) -> Fact {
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
pub(super) fn database_setting_fact(change: &PolicyChange) -> Fact {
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
pub(super) fn ssh_key_facts(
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
pub(super) fn policy_value_words(setting: &str, value: &str) -> String {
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

#[cfg(test)]
mod tests;
