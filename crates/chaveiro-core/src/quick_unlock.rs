// SPDX-License-Identifier: GPL-3.0-or-later

//! Words and names quick unlock shares between the daemon, the dialog, the command line and
//! the window, so each says the same thing.
//!
//! Quick unlock opens the vault with Windows Hello (a face, a fingerprint or the Windows
//! PIN), Touch ID or a PIN the TPM checks ([`Mechanism`]) instead of the master password,
//! for a limited time after the password was last typed. The vault side is in `chaveiro-vault`'s `account` module.

use std::time::Duration;

/// The namespace of an install that sets none of the `CHAVEIRO_*` overrides: the one every
/// earlier version used, so credentials already stored keep their names.
/// `chaveiro_platform::credentials::LEGACY_NAMESPACE` is this same value.
pub const LEGACY_NAMESPACE: &str = "chaveiro";

/// What the namespace of every test starts with, the credentials of a real install never do:
/// a derived namespace is `chaveiro-` and 16 hex digits, and `t` is no hex digit.
/// `chaveiro_platform::credentials::TEST_NAMESPACE_PREFIX` is this same value.
pub const TEST_NAMESPACE_PREFIX: &str = "chaveiro-test-";

/// Between a namespace and the account's id in the name of a system credential.
const CREDENTIAL_INFIX: &str = "-quick-unlock-";

/// Hex digits a derived namespace has after `chaveiro-`.
const DERIVED_NAMESPACE_DIGITS: usize = 16;

/// Hex digits of an account id: the only id the daemon makes (`chaveiro-vault`'s
/// `credential_id`).
const ACCOUNT_ID_DIGITS: usize = 16;

/// What the command line and the window say on a system without quick unlock.
pub const NOT_SUPPORTED: &str = "not supported on this system yet";

/// The name of the system credential of the account whose id is `account_id`, in
/// `namespace` (`chaveiro_platform::credentials::namespace`): `chaveiro-quick-unlock-<id>`
/// for an install with no overrides, `chaveiro-<16 hex>-quick-unlock-<id>` for a sandbox.
/// The id is 16 lowercase hex digits.
#[must_use]
pub fn credential_name(namespace: &str, account_id: &str) -> String {
    format!("{namespace}{CREDENTIAL_INFIX}{account_id}")
}

/// Whether `name` has the shape [`credential_name`] gives, in the legacy namespace, a
/// derived one or a test one ([`TEST_NAMESPACE_PREFIX`] and a label of `[a-z0-9-]`). The
/// dialog uses it to refuse the key of any program but chaveiro's: it checks the shape and
/// not one namespace, so it needs no environment of its own, and a daemon and a dialog
/// cannot disagree about a variable.
#[must_use]
pub fn is_credential_name(name: &str) -> bool {
    if let Some(test_name) = name.strip_prefix(TEST_NAMESPACE_PREFIX) {
        return test_name.rsplit_once(CREDENTIAL_INFIX).is_some_and(|(label, id)| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                && id.len() == ACCOUNT_ID_DIGITS
                && is_lower_hex(id)
        });
    }
    let Some(after_app) = name.strip_prefix(LEGACY_NAMESPACE) else { return false };
    let after_namespace = after_app
        .strip_prefix('-')
        .filter(|digits| digits.get(..DERIVED_NAMESPACE_DIGITS).is_some_and(is_lower_hex))
        .and_then(|digits| digits.get(DERIVED_NAMESPACE_DIGITS..))
        .filter(|rest| rest.starts_with(CREDENTIAL_INFIX))
        .unwrap_or(after_app);
    after_namespace
        .strip_prefix(CREDENTIAL_INFIX)
        .is_some_and(|id| id.len() == ACCOUNT_ID_DIGITS && is_lower_hex(id))
}

/// Whether `text` is lowercase hex digits only.
fn is_lower_hex(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// `max_age` in words: `14 days`, `1 day`, `12 hours`, `90 minutes`. Rounded down to the
/// largest unit that fits at least once.
#[must_use]
pub fn age_in_words(max_age: Duration) -> String {
    let seconds = max_age.as_secs();
    let (amount, unit) = match seconds {
        86_400.. => (seconds / 86_400, "day"),
        3600.. => (seconds / 3600, "hour"),
        _ => (seconds / 60, "minute"),
    };
    let plural = if amount == 1 { "" } else { "s" };
    format!("{amount} {unit}{plural}")
}

/// The warning shown before quick unlock is turned on, by the command line, the window and
/// the dialog: what the user trades for not typing the password. Kept short: the dialog
/// must fit a small laptop screen with it.
///
/// `after_restart` is `quick_unlock_after_restart`: when it is off, the warning adds that
/// the master password comes first after a restart.
#[must_use]
pub fn warning(max_age: Duration, after_restart: bool) -> [String; 3] {
    let restart = if after_restart { "" } else { ", and a restart needs the password first" };
    [
        "Your Windows PIN also unlocks the vault.".to_owned(),
        "Any program you run can ask Windows Hello for the key; a face needs no click. \
         Approve only while chaveiro's banner shows."
            .to_owned(),
        format!(
            "It turns off after {} and at logout until turned on again{restart}.",
            age_in_words(max_age)
        ),
    ]
}

/// What opens the vault in place of the master password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    /// Windows Hello: a face, a fingerprint or the Windows PIN, in the dialog.
    WindowsHello,
    /// Touch ID of a Mac, through a key of the Secure Enclave, asked by the agent.
    TouchId,
    /// A PIN that opens a secret sealed in the TPM of a Linux machine, asked by the agent.
    TpmPin,
}

impl Mechanism {
    /// What this system opens the vault with: the program that words quick unlock runs on
    /// the machine whose agent it talks to.
    #[must_use]
    pub const fn of_this_system() -> Self {
        if cfg!(target_os = "macos") {
            Self::TouchId
        } else if cfg!(target_os = "linux") {
            Self::TpmPin
        } else {
            Self::WindowsHello
        }
    }

    /// How the system names it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::WindowsHello => "Windows Hello",
            Self::TouchId => "Touch ID",
            Self::TpmPin => "TPM PIN",
        }
    }

    /// What the user trades for it: [`warning`] or [`touch_id_warning`]. `login_password` is
    /// `quick_unlock_login_password`; Windows Hello has no such choice and ignores it.
    #[must_use]
    pub fn warning(
        self,
        max_age: Duration,
        after_restart: bool,
        login_password: bool,
    ) -> [String; 3] {
        match self {
            Self::WindowsHello => warning(max_age, after_restart),
            Self::TouchId => touch_id_warning(max_age, after_restart, login_password),
            Self::TpmPin => tpm_pin_warning(max_age, after_restart),
        }
    }
}

/// [`warning`] for a Mac. The key is one of the Secure Enclave with the access control of
/// the fingerprints enrolled when quick unlock is turned on: no password opens it, and a
/// fingerprint enrolled later makes it useless, so quick unlock turns itself off.
///
/// With `login_password` (`quick_unlock_login_password`) the access control also takes the
/// Mac's login password: then anyone who knows it unlocks the vault without the master
/// password, and a new fingerprint no longer turns quick unlock off.
#[must_use]
pub fn touch_id_warning(
    max_age: Duration,
    after_restart: bool,
    login_password: bool,
) -> [String; 3] {
    let restart = if after_restart { "" } else { ", and a restart needs the password first" };
    let about_who_unlocks = if login_password {
        "Any fingerprint enrolled on this Mac, and anyone who knows its login password, unlocks \
         the vault without the master password. A new fingerprint no longer turns quick unlock off."
    } else {
        "Any fingerprint enrolled on this Mac unlocks the vault; one enrolled later turns \
         quick unlock off."
    };
    [
        about_who_unlocks.to_owned(),
        "Any program you run can start the Touch ID prompt, which does not say who asks. \
         Touch the sensor only after you asked chaveiro to unlock."
            .to_owned(),
        format!(
            "It turns off after {} and at logout until turned on again{restart}.",
            age_in_words(max_age)
        ),
    ]
}

/// [`warning`] for a TPM PIN.
#[must_use]
pub fn tpm_pin_warning(max_age: Duration, after_restart: bool) -> [String; 3] {
    let restart = if after_restart { "" } else { ", and a restart needs the password first" };
    [
        "Anyone who knows the PIN unlocks the vault on this computer.".to_owned(),
        "Any program you run can try PINs; enough wrong ones lock the TPM for everything that \
         uses it."
            .to_owned(),
        format!(
            "It turns off after {} and at logout until turned on again{restart}.",
            age_in_words(max_age)
        ),
    ]
}

/// Why `quick_unlock_login_password` cannot be on for `mechanism`, or `None` where it can.
/// Only Touch ID has the choice, as the access control of its Secure Enclave key; Windows
/// Hello already takes the Windows PIN, and has nothing to add.
#[must_use]
pub fn login_password_refusal(mechanism: Mechanism) -> Option<String> {
    (mechanism != Mechanism::TouchId).then(|| {
        format!(
            "(quick_unlock_login_password): expected Touch ID on a Mac | received: {}; the \
             Mac's login password is a choice of Touch ID quick unlock only",
            mechanism.name()
        )
    })
}

/// The line an unlock dialog shows when quick unlock just turned off because the master
/// password was last typed more than `max_age` ago.
#[must_use]
pub fn expired_notice(max_age: Duration) -> String {
    format!(
        "Quick unlock turned off after {}. Turn it on again once unlocked.",
        age_in_words(max_age)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_legacy_namespace_gives_the_names_earlier_versions_stored() {
        assert_eq!(
            credential_name(LEGACY_NAMESPACE, "1f2e3d4c5b6a7980"),
            "chaveiro-quick-unlock-1f2e3d4c5b6a7980"
        );
    }

    #[test]
    fn a_derived_namespace_goes_before_the_infix() {
        assert_eq!(
            credential_name("chaveiro-0123456789abcdef", "1f2e3d4c5b6a7980"),
            "chaveiro-0123456789abcdef-quick-unlock-1f2e3d4c5b6a7980"
        );
    }

    #[test]
    fn the_dialog_accepts_the_names_of_both_kinds_of_namespace() {
        for namespace in [LEGACY_NAMESPACE, "chaveiro-0123456789abcdef"] {
            let name = credential_name(namespace, "1f2e3d4c5b6a7980");
            assert!(
                is_credential_name(&name),
                "(is_credential_name {name:?}): expected true | received: false"
            );
        }
    }

    #[test]
    fn the_dialog_accepts_the_name_of_a_test_namespace_and_only_that_shape() {
        let name = credential_name("chaveiro-test-4242-hello", "1f2e3d4c5b6a7980");
        assert!(is_credential_name(&name), "(is_credential_name {name:?}): expected true");
        for name in [
            "chaveiro-test--quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-test-Upper-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-test-a_b-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-test-a-quick-unlock-1f2e3d4c5b6a798",
            "chaveiro-test-a-quick-unlock-1f2e3d4c5b6a7980-x",
            "chaveiro-test-a",
            "chaveiro-test-",
        ] {
            assert!(
                !is_credential_name(name),
                "(is_credential_name {name:?}): expected false | received: true"
            );
        }
    }

    #[test]
    fn the_dialog_refuses_a_name_that_is_not_chaveiros() {
        for name in [
            "",
            "chaveiro",
            "chaveiro-quick-unlock-",
            "chaveiro-0123456789abcdef-quick-unlock-",
            // The id is the 16 lowercase hex digits the daemon makes, nothing else.
            "chaveiro-quick-unlock-example",
            "chaveiro-quick-unlock-a",
            "chaveiro-quick-unlock-1f2e3d4c5b6a798",
            "chaveiro-quick-unlock-1f2e3d4c5b6a79800",
            "chaveiro-quick-unlock-1F2E3D4C5B6A7980",
            "chaveiro-quick-unlock-1f2e3d4c5b6a798g",
            "chaveiro-quick-unlock-1f2e3d4c5b6a7980-x",
            "chaveiro-0123456789abcdef-quick-unlock-a",
            // The namespace is not 16 lowercase hex digits.
            "chaveiro-0123456789abcde-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-0123456789abcdeg-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-0123456789ABCDEF-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-sandbox-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-0123456789abcdef0-quick-unlock-1f2e3d4c5b6a7980",
            // Not chaveiro's.
            "other-quick-unlock-1f2e3d4c5b6a7980",
            "mybank-0123456789abcdef-quick-unlock-1f2e3d4c5b6a7980",
            "chaveiro-0123456789abcdef-signing-1f2e3d4c5b6a7980",
        ] {
            assert!(
                !is_credential_name(name),
                "(is_credential_name {name:?}): expected false | received: true"
            );
        }
    }

    #[test]
    fn ages_read_in_the_largest_whole_unit() {
        let cases = [
            (14 * 86_400, "14 days"),
            (86_400, "1 day"),
            (36 * 3600, "1 day"),
            (12 * 3600, "12 hours"),
            (3600, "1 hour"),
            (90 * 60, "1 hour"),
            (59 * 60, "59 minutes"),
            (60, "1 minute"),
        ];
        for (seconds, words) in cases {
            assert_eq!(
                age_in_words(Duration::from_secs(seconds)),
                words,
                "(age of {seconds} s): expected {words:?}"
            );
        }
    }

    #[test]
    fn the_warning_says_the_three_things_the_user_trades() {
        let [pin, programs, password] = warning(Duration::from_secs(14 * 86_400), true);
        assert!(pin.contains("Windows PIN also unlocks the vault"), "received: {pin}");
        assert!(
            programs.contains("Any program you run")
                && programs.contains("only while chaveiro's banner shows")
                && programs.contains("a face needs no click"),
            "received: {programs}"
        );
        assert!(
            password.contains("turns off after 14 days")
                && password.contains("at logout")
                && password.contains("until turned on again")
                && !password.contains("restart"),
            "received: {password}"
        );
        let [_, _, password] = warning(Duration::from_secs(14 * 86_400), false);
        assert!(
            password.ends_with("turned on again, and a restart needs the password first."),
            "(quick_unlock_after_restart off): expected the restart sentence | received: {password}"
        );
    }

    #[test]
    fn the_touch_id_warning_says_what_a_mac_gives_up_and_never_a_windows_word() {
        let [fingers, programs, password] =
            touch_id_warning(Duration::from_secs(14 * 86_400), true, false);
        assert!(
            fingers.contains("Any fingerprint enrolled on this Mac")
                && fingers.contains("one enrolled later turns quick unlock off"),
            "(first sentence): expected every enrolled finger and the effect of a new one | \
             received: {fingers}"
        );
        assert!(
            programs.contains("Any program you run") && programs.contains("does not say who asks"),
            "(second sentence): expected that any program can start the prompt | received: \
             {programs}"
        );
        assert!(
            password.contains("turns off after 14 days") && !password.contains("restart"),
            "(third sentence): expected the age and no restart rule | received: {password}"
        );
        let [_, _, password] = touch_id_warning(Duration::from_secs(14 * 86_400), false, false);
        assert!(
            password.ends_with("turned on again, and a restart needs the password first."),
            "(quick_unlock_after_restart off): expected the restart sentence | received: {password}"
        );
        for sentence in [&fingers, &programs, &password] {
            assert!(
                !sentence.contains("Windows") && !sentence.contains("PIN"),
                "(Touch ID warning): expected no word of Windows | received: {sentence}"
            );
        }
    }

    #[test]
    fn the_login_password_variant_says_who_else_unlocks_and_that_a_new_finger_changes_nothing() {
        let age = Duration::from_secs(14 * 86_400);
        let [fingers, programs, password] = touch_id_warning(age, true, true);
        assert!(
            fingers.contains("anyone who knows its login password")
                && fingers.contains("unlocks the vault without the master password")
                && fingers.contains("A new fingerprint no longer turns quick unlock off"),
            "(first sentence): expected the login password and the new fingerprint | received: \
             {fingers}"
        );
        // The other two sentences are the same as without the setting.
        let [_, plain_programs, plain_password] = touch_id_warning(age, true, false);
        assert_eq!((programs, password), (plain_programs, plain_password));
        // Without the setting, the sentence says nothing of a login password.
        let [plain_fingers, _, _] = touch_id_warning(age, true, false);
        assert!(
            !plain_fingers.contains("login password"),
            "(first sentence without the setting): expected no login password | received: \
             {plain_fingers}"
        );
    }

    #[test]
    fn each_mechanism_has_its_name_and_its_own_warning() {
        let age = Duration::from_secs(3600);
        assert_eq!(Mechanism::WindowsHello.name(), "Windows Hello");
        assert_eq!(Mechanism::TouchId.name(), "Touch ID");
        assert_eq!(Mechanism::TpmPin.name(), "TPM PIN");
        assert_eq!(Mechanism::TpmPin.warning(age, false, true), tpm_pin_warning(age, false));
        assert!(login_password_refusal(Mechanism::TpmPin).is_some(), "(a Mac's choice)");
        assert_eq!(Mechanism::WindowsHello.warning(age, true, false), warning(age, true));
        // Windows Hello has no login password choice: the flag changes nothing there.
        assert_eq!(Mechanism::WindowsHello.warning(age, true, true), warning(age, true));
        assert_eq!(
            Mechanism::TouchId.warning(age, false, false),
            touch_id_warning(age, false, false)
        );
        assert_eq!(
            Mechanism::TouchId.warning(age, false, true),
            touch_id_warning(age, false, true)
        );
        assert_ne!(
            Mechanism::WindowsHello.warning(age, true, false),
            Mechanism::TouchId.warning(age, true, false)
        );
    }

    #[test]
    fn only_touch_id_may_take_the_login_password() {
        assert_eq!(login_password_refusal(Mechanism::TouchId), None);
        let refusal = login_password_refusal(Mechanism::WindowsHello)
            .expect("(Windows Hello): expected a refusal | received: none");
        assert_eq!(
            refusal,
            "(quick_unlock_login_password): expected Touch ID on a Mac | received: Windows \
             Hello; the Mac's login password is a choice of Touch ID quick unlock only"
        );
    }

    #[test]
    fn the_expired_notice_names_the_age_and_what_to_do() {
        assert_eq!(
            expired_notice(Duration::from_secs(14 * 86_400)),
            "Quick unlock turned off after 14 days. Turn it on again once unlocked."
        );
    }
}
