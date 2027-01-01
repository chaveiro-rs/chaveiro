// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::Duration;

use chaveiro_prompt_proto::{Ask, KeySource, QuickUnlockMode};

use super::*;
use crate::view::headline::quick_unlock_headline;
use crate::view::tests::{
    folder_lines, login_request, speaking, unapproved_vault_login, vault_write_request,
};
use crate::view::{Emblem, describe};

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
    let english =
        speaking(English, || quick_unlock_warning_for(Mechanism::TouchId, 1_209_600, false, true));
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
fn a_write_to_an_organization_item_names_it_and_says_who_it_reaches() {
    let request = PromptRequest {
        subject: Subject::OrganizationItem { item: "GitHub".into(), organization: "Acme".into() },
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
    assert!(view.starts_on_deny(), "(delete a Secure Enclave key): expected the keyboard on deny");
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
        let dialog =
            speaking(English, || quick_unlock_warning(1_209_600, password_after_restart, false));
        let shared = Mechanism::of_this_system().warning(
            Duration::from_secs(1_209_600),
            !password_after_restart,
            false,
        );
        assert_eq!(dialog, shared, "(en, password after restart {password_after_restart})");
    }
}
