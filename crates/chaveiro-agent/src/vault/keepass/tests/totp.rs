// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of which strings define an entry's TOTP, in what order, and what an edit of the
//! TOTP leaves in the entry, through an account over a database file.
//!
//! The codes are RFC 6238 appendix B's: three seeds, one per hash, that give three different
//! eight-digit codes at 59 seconds, so a code says which definition of the entry produced it.

use chaveiro_kdbx::test_support::TestEntry;

use super::write::{editable_login, entry_of, reopened, run_ok, secret, string_of};
use super::*;
use crate::vault::VaultWrite;
use std::time::{SystemTime, UNIX_EPOCH};

/// The appendix's seeds in base32 (SHA-1 ASCII `1234567890` repeated to 20 bytes, SHA-256 to
/// 32, SHA-512 to 64), and the 8-digit code each gives at [`AT`].
const SHA1_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SHA256_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const SHA512_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
const SHA1_CODE: &str = "94287082";
const SHA256_CODE: &str = "46119246";
const SHA512_CODE: &str = "90693936";
/// The strings of an entry, by name.
type Strings = Vec<(&'static str, String)>;

/// The time the codes are compared at.
const AT: u64 = 59;

/// An `otpauth://` URI for `seed` with eight digits and `algorithm`.
fn uri(seed: &str, algorithm: &str) -> String {
    format!("otpauth://totp/x?secret={seed}&digits=8&algorithm={algorithm}")
}

/// A login named `title` with `strings` besides its title, user name and password.
fn login_entry(uuid_byte: u8, title: &str, strings: &[(&str, &str)]) -> TestEntry {
    let mut entry = TestEntry::login(uuid_byte, title, "me", "pw");
    entry.fields.extend(strings.iter().map(|(key, value)| field(key, value, true)));
    entry
}

/// An account over a database of `entries`.
fn account_of(label: &str, entries: Vec<TestEntry>) -> (Scratch, KeePassAccount) {
    let scratch = Scratch::new(label);
    scratch.hold_bytes(&written_database(&Kdbx4Writer::new(), entries));
    let account = reopened(&scratch);
    (scratch, account)
}

fn id_of(account: &KeePassAccount, name: &str) -> String {
    item_named(&account.items().unwrap(), name).id.clone()
}

/// What `reveal` gives for the TOTP of the item named `name`, at [`AT`].
fn code_of(account: &KeePassAccount, name: &str) -> Result<Option<String>, VaultError> {
    let id = id_of(account, name);
    account.reveal(&id, SecretField::Totp, AT).map(|secret| secret.map(|s| s.value.to_string()))
}

/// Every string of the entry that defines a TOTP, by name, sorted.
fn totp_strings(account: &KeePassAccount, id: &str) -> Vec<(String, String)> {
    let mut strings: Vec<(String, String)> = entry_of(account, id)
        .fields
        .iter()
        .filter(|field| entries::is_totp_field(&field.key))
        .map(|field| (field.key.clone(), field.value.expose().to_owned()))
        .collect();
    strings.sort();
    strings
}

#[test]
fn the_totp_is_read_in_keepassxcs_order() {
    let keeotp_sha256 = format!("key={SHA256_SEED}&size=8&otpHashMode=Sha256");
    // (name, its strings, the code KeePassXC shows for them, which is the first definition
    // in its order: `TOTP Settings`, `otp`, `TimeOtp-*`)
    let layouts: [(&str, Strings, &str); 9] = [
        (
            "settings beside otp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TOTP Seed", SHA1_SEED.to_owned()),
                ("TOTP Settings", "30;8".to_owned()),
            ],
            SHA1_CODE,
        ),
        (
            "settings uri beside otp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TOTP Settings", uri(SHA512_SEED, "SHA512")),
            ],
            SHA512_CODE,
        ),
        (
            "settings keeotp beside otp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TOTP Settings", format!("key={SHA512_SEED}&size=8&otpHashMode=Sha512")),
            ],
            SHA512_CODE,
        ),
        (
            "otp beside timeotp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TimeOtp-Secret-Base32", SHA1_SEED.to_owned()),
                ("TimeOtp-Length", "8".to_owned()),
            ],
            SHA256_CODE,
        ),
        (
            "timeotp beside a lone seed",
            vec![
                ("TimeOtp-Secret-Base32", SHA512_SEED.to_owned()),
                ("TimeOtp-Algorithm", "HMAC-SHA-512".to_owned()),
                ("TimeOtp-Length", "8".to_owned()),
                ("TOTP Seed", SHA1_SEED.to_owned()),
            ],
            SHA512_CODE,
        ),
        (
            "empty otp and settings are skipped",
            vec![
                ("otp", String::new()),
                ("TOTP Settings", String::new()),
                ("TimeOtp-Secret-Base32", SHA256_SEED.to_owned()),
                ("TimeOtp-Algorithm", "HMAC-SHA-256".to_owned()),
                ("TimeOtp-Length", "8".to_owned()),
            ],
            SHA256_CODE,
        ),
        ("keeotp", vec![("otp", keeotp_sha256.clone())], SHA256_CODE),
        (
            // `=` padding as KeeOtp writes it, `%3d`, and a hash in another case.
            "keeotp padded",
            vec![(
                "otp",
                format!("key={SHA256_SEED}%3d%3d%3d%3d&size=8&otpHashMode=sha256&type=Totp"),
            )],
            SHA256_CODE,
        ),
        (
            "keeotp defaults",
            vec![("otp", format!("key={SHA1_SEED}"))],
            // Six digits of the SHA-1 seed's code at 59 seconds: the last six of RFC 6238's
            // eight (94287082 is 287082 modulo 10^6).
            &SHA1_CODE[2..],
        ),
    ];
    let entries: Vec<TestEntry> = layouts
        .iter()
        .zip(1u8..)
        .map(|((name, strings, _), byte)| {
            let strings: Vec<(&str, &str)> =
                strings.iter().map(|(key, value)| (*key, value.as_str())).collect();
            login_entry(byte, name, &strings)
        })
        .collect();
    let (_scratch, account) = account_of("totp-order", entries);
    for (name, _, expected) in layouts {
        assert_eq!(
            code_of(&account, name).unwrap().as_deref(),
            Some(expected),
            "({name}): expected the code of the first definition in KeePassXC's order, at {AT}s"
        );
    }
}

#[test]
fn a_totp_the_read_cannot_use_is_an_error_naming_the_string_it_came_from() {
    let cases: [(&str, Strings, &str); 6] = [
        (
            "hotp",
            vec![("otp", format!("key={SHA1_SEED}&type=Hotp&counter=3"))],
            "(entry \"hotp\" otp): (KeeOtp type): expected type=Totp, a code that follows the \
             clock | received: type=Hotp, a counter-based code",
        ),
        (
            "hash",
            vec![("otp", format!("key={SHA1_SEED}&otpHashMode=Md5"))],
            "(entry \"hash\" otp): (KeeOtp otpHashMode): expected Sha1, Sha256 or Sha512 | \
             received: Md5",
        ),
        (
            "no key",
            vec![("otp", "key=&size=8".to_owned())],
            "(entry \"no key\" otp): (TOTP secret): expected at least 8 bits of base32 | \
             received: none",
        ),
        (
            "bad settings",
            vec![("TOTP Seed", SHA1_SEED.to_owned()), ("TOTP Settings", "30;steam".to_owned())],
            "(entry \"bad settings\" TOTP Settings): expected period;digits, such as 30;6 | \
             received: 30;steam",
        ),
        (
            "bad algorithm",
            vec![
                ("TimeOtp-Secret-Base32", SHA1_SEED.to_owned()),
                ("TimeOtp-Algorithm", "MD5".to_owned()),
            ],
            "(entry \"bad algorithm\" TimeOtp-Algorithm): expected HMAC-SHA-1, HMAC-SHA-256 or \
             HMAC-SHA-512 | received: MD5",
        ),
        (
            "hex",
            vec![("TimeOtp-Secret-Hex", "3132".to_owned())],
            "(entry \"hex\" TimeOtp-Secret): expected the seed in TimeOtp-Secret-Base32 | \
             received: another encoding of it",
        ),
    ];
    let entries: Vec<TestEntry> = cases
        .iter()
        .zip(1u8..)
        .map(|((name, strings, _), byte)| {
            let strings: Vec<(&str, &str)> =
                strings.iter().map(|(key, value)| (*key, value.as_str())).collect();
            login_entry(byte, name, &strings)
        })
        .collect();
    let (_scratch, account) = account_of("totp-errors", entries);
    for (name, _, expected) in cases {
        match code_of(&account, name) {
            Err(VaultError::Unavailable(reason)) => assert_eq!(reason, expected, "({name})"),
            other => panic!("({name}): expected the TOTP unavailable | received: {other:?}"),
        }
    }
}

#[test]
fn an_edit_reads_the_totp_whichever_strings_hold_it_as_the_value_that_gives_its_codes() {
    let keeotp = format!("key={SHA256_SEED}&size=8&step=60&otpHashMode=Sha256");
    let (_scratch, account) = account_of(
        "totp-edit-read",
        vec![
            login_entry(
                1,
                "legacy",
                &[("TOTP Seed", SHA1_SEED), ("TOTP Settings", "60;8"), ("otp", "!!!")],
            ),
            login_entry(
                2,
                "keepass2",
                &[
                    ("TimeOtp-Secret-Base32", SHA512_SEED),
                    ("TimeOtp-Algorithm", "HMAC-SHA-512"),
                    ("TimeOtp-Length", "8"),
                ],
            ),
            login_entry(3, "keeotp", &[("otp", &keeotp)]),
            login_entry(4, "steam", &[("TOTP Seed", SHA1_SEED), ("TOTP Settings", "30;S")]),
            login_entry(5, "plain", &[("otp", &uri(SHA1_SEED, "SHA1"))]),
        ],
    );
    let read = |name: &str| editable_login(&account, &id_of(&account, name)).totp.unwrap();
    // The values name each generator, so another program that reads them gives its codes.
    assert_eq!(
        read("legacy").as_str(),
        format!("otpauth://totp/legacy?secret={SHA1_SEED}&digits=8&period=60")
    );
    assert_eq!(
        read("keepass2").as_str(),
        format!("otpauth://totp/keepass2?secret={SHA512_SEED}&algorithm=SHA512&digits=8")
    );
    assert_eq!(
        read("keeotp").as_str(),
        format!("otpauth://totp/keeotp?secret={SHA256_SEED}&algorithm=SHA256&digits=8&period=60")
    );
    assert_eq!(read("steam").as_str(), format!("steam://{SHA1_SEED}"));
    // An `otp` string in a form Bitwarden takes is the value as written.
    assert_eq!(read("plain").as_str(), uri(SHA1_SEED, "SHA1"));
}

#[test]
fn an_edit_of_the_totp_leaves_one_definition_in_the_entry() {
    let (scratch, mut account) = account_of(
        "totp-edit",
        vec![
            // `TOTP Settings` would win over the new `otp`.
            login_entry(
                1,
                "legacy",
                &[
                    ("TOTP Seed", SHA1_SEED),
                    ("TOTP Settings", "30;8"),
                    ("otp", &uri(SHA512_SEED, "SHA512")),
                ],
            ),
            // KeePass 2 reads only `TimeOtp-*`: they follow the new TOTP, a second encoding
            // of the seed (it wants exactly one) goes.
            login_entry(
                2,
                "keepass2",
                &[
                    ("otp", &uri(SHA1_SEED, "SHA1")),
                    ("TimeOtp-Secret-Base32", SHA1_SEED),
                    ("TimeOtp-Secret-Hex", "3132"),
                    ("TimeOtp-Length", "6"),
                ],
            ),
            login_entry(3, "keepass2 alone", &[("TimeOtp-Secret-Base32", SHA512_SEED)]),
            login_entry(4, "none", &[("Notes", "no TOTP yet")]),
        ],
    );
    let new_value = uri(SHA256_SEED, "SHA256");
    for name in ["legacy", "keepass2", "keepass2 alone", "none"] {
        let id = id_of(&account, name);
        let mut login = editable_login(&account, &id);
        login.totp = secret(&new_value);
        run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    }

    let account = reopened(&scratch);
    for name in ["legacy", "keepass2", "keepass2 alone", "none"] {
        let id = id_of(&account, name);
        assert_eq!(
            code_of(&account, name).unwrap().as_deref(),
            Some(SHA256_CODE),
            "({name}): expected the code of the new TOTP"
        );
        for gone in ["TOTP Seed", "TOTP Settings", "TimeOtp-Secret-Hex"] {
            assert_eq!(string_of(&account, &id, gone), None, "({name}): expected {gone} removed");
        }
        assert_eq!(
            string_of(&account, &id, "otp").as_deref(),
            Some(new_value.as_str()),
            "({name}): otp"
        );
    }
    // KeePass 2's strings say what `otp` says, where there were some.
    for name in ["keepass2", "keepass2 alone"] {
        let id = id_of(&account, name);
        let time_otp: Vec<(String, String)> = totp_strings(&account, &id)
            .into_iter()
            .filter(|(key, _)| key.starts_with("TimeOtp-"))
            .collect();
        let expected = [
            ("TimeOtp-Algorithm", "HMAC-SHA-256"),
            ("TimeOtp-Length", "8"),
            ("TimeOtp-Period", "30"),
            ("TimeOtp-Secret-Base32", SHA256_SEED),
        ];
        assert_eq!(
            time_otp,
            expected.map(|(key, value)| (key.to_owned(), value.to_owned())),
            "({name}): TimeOtp strings"
        );
    }
    // An entry that had none is not given any.
    let none = id_of(&account, "none");
    assert!(
        totp_strings(&account, &none).iter().all(|(key, _)| key == "otp"),
        "(none): expected only otp | received: {:?}",
        totp_strings(&account, &none)
    );
}

#[test]
fn a_totp_keepass_2_cannot_generate_removes_its_strings_and_one_it_can_keeps_them() {
    let time_otp = [
        ("TimeOtp-Secret-Base32", SHA1_SEED),
        ("TimeOtp-Algorithm", "HMAC-SHA-1"),
        ("TimeOtp-Length", "6"),
        ("TimeOtp-Period", "30"),
    ];
    let (scratch, mut account) = account_of(
        "totp-edit-keepass2",
        vec![
            login_entry(1, "steam", &time_otp),
            login_entry(2, "ten digits", &time_otp),
            login_entry(3, "slow", &time_otp),
        ],
    );
    let cases = [
        ("steam", format!("steam://{SHA1_SEED}")),
        ("ten digits", format!("otpauth://totp/x?secret={SHA1_SEED}&digits=10")),
        (
            "slow",
            format!("otpauth://totp/x?secret={SHA1_SEED}&digits=7&period=45&algorithm=SHA512"),
        ),
    ];
    for (name, value) in &cases {
        let id = id_of(&account, name);
        let mut login = editable_login(&account, &id);
        login.totp = secret(value);
        run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    }
    let account = reopened(&scratch);
    for name in ["steam", "ten digits"] {
        let id = id_of(&account, name);
        assert_eq!(
            totp_strings(&account, &id).iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
            ["otp"],
            "({name}): expected KeePass 2's strings gone, since they would show the old code"
        );
    }
    let slow = id_of(&account, "slow");
    let strings = totp_strings(&account, &slow);
    let value_of =
        |key: &str| strings.iter().find(|(name, _)| name == key).map(|(_, v)| v.as_str());
    assert_eq!(value_of("TimeOtp-Algorithm"), Some("HMAC-SHA-512"));
    assert_eq!(value_of("TimeOtp-Length"), Some("7"));
    assert_eq!(value_of("TimeOtp-Period"), Some("45"));
    assert_eq!(value_of("TimeOtp-Secret-Base32"), Some(SHA1_SEED));
}

#[test]
fn removing_the_totp_removes_every_string_that_defined_it() {
    let (scratch, mut account) = account_of(
        "totp-remove",
        vec![login_entry(
            1,
            "everything",
            &[
                ("otp", &uri(SHA256_SEED, "SHA256")),
                ("TOTP Seed", SHA1_SEED),
                ("TOTP Settings", "30;8"),
                ("TimeOtp-Secret-Base32", SHA512_SEED),
                ("TimeOtp-Length", "8"),
            ],
        )],
    );
    let id = id_of(&account, "everything");
    let mut login = editable_login(&account, &id);
    assert!(login.totp.is_some());
    login.totp = None;
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });

    let account = reopened(&scratch);
    assert_eq!(totp_strings(&account, &id), []);
    assert_eq!(code_of(&account, "everything").unwrap(), None);
}

#[test]
fn an_edit_that_leaves_the_totp_alone_leaves_every_string_of_it_as_it_was() {
    // Definitions that disagree, as another program may leave them.
    let strings = [
        ("otp", "!!!"),
        ("TOTP Seed", SHA1_SEED),
        ("TOTP Settings", "30;8"),
        ("TimeOtp-Secret-Base32", SHA512_SEED),
        ("TimeOtp-Length", "8"),
    ];
    let (scratch, mut account) =
        account_of("totp-edit-untouched", vec![login_entry(1, "mixed", &strings)]);
    let id = id_of(&account, "mixed");
    let before = totp_strings(&account, &id);
    let mut login = editable_login(&account, &id);
    login.password = secret("a new password");
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });

    let account = reopened(&scratch);
    assert_eq!(string_of(&account, &id, "Password").as_deref(), Some("a new password"));
    assert_eq!(totp_strings(&account, &id), before);
}

/// The code `keepassxc-cli show --totp` prints for the entry `title`, now.
fn keepassxc_code(database: &Path, title: &str) -> String {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("keepassxc-cli")
        .args(["show", "--quiet", "--totp"])
        .arg(database)
        .arg(title)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!("(keepassxc-cli): expected it on the PATH | received: {error}")
        });
    writeln!(child.stdin.take().unwrap(), "{WRITTEN_PASSWORD}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "({title}): expected keepassxc-cli to show a TOTP | received: {} {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Checks that `keepassxc-cli` and the account show the same code for `title` at the same
/// time: the clock is read around the command, and a step that changed in between asks again.
fn assert_keepassxc_agrees(scratch: &Scratch, account: &KeePassAccount, title: &str) {
    let id = id_of(account, title);
    for _ in 0..5 {
        let before = account.reveal(&id, SecretField::Totp, unix_seconds());
        let theirs = keepassxc_code(&scratch.database(), title);
        let at = unix_seconds();
        let after = account.reveal(&id, SecretField::Totp, at);
        let ours = |secret: Result<Option<RevealedSecret>, VaultError>| {
            secret.unwrap().map(|secret| secret.value.to_string())
        };
        let (before, after) = (ours(before), ours(after));
        if before == after {
            assert_eq!(
                before.as_deref(),
                Some(theirs.as_str()),
                "({title}): expected the code keepassxc-cli shows | received: ours"
            );
            return;
        }
    }
    panic!("({title}): expected a step that holds for one run of keepassxc-cli | received: none");
}

/// The entries the order test and the edit tests use, through KeePassXC itself: the codes
/// of its own order, and the code of a new TOTP after an edit leaves one definition.
/// Needs `keepassxc-cli` on the PATH, so it runs on request.
#[test]
#[ignore = "needs keepassxc-cli on the PATH; run with --run-ignored only"]
fn keepassxc_shows_the_codes_chaveiro_reads_and_the_codes_of_its_edits() {
    let keeotp = format!("key={SHA256_SEED}%3d%3d%3d%3d&size=8&otpHashMode=Sha256&step=45");
    let layouts: [(&str, Strings); 8] = [
        (
            "settings beside otp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TOTP Seed", SHA1_SEED.to_owned()),
                ("TOTP Settings", "30;8".to_owned()),
            ],
        ),
        (
            "settings uri beside otp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TOTP Settings", uri(SHA512_SEED, "SHA512")),
            ],
        ),
        (
            "otp beside timeotp",
            vec![
                ("otp", uri(SHA256_SEED, "SHA256")),
                ("TimeOtp-Secret-Base32", SHA1_SEED.to_owned()),
                ("TimeOtp-Length", "8".to_owned()),
            ],
        ),
        (
            "timeotp",
            vec![
                ("TimeOtp-Secret-Base32", SHA512_SEED.to_owned()),
                ("TimeOtp-Algorithm", "HMAC-SHA-512".to_owned()),
                ("TimeOtp-Length", "8".to_owned()),
                ("TimeOtp-Period", "60".to_owned()),
            ],
        ),
        ("keeotp", vec![("otp", keeotp)]),
        ("keeotp defaults", vec![("otp", format!("key={SHA1_SEED}"))]),
        ("legacy", vec![("TOTP Seed", SHA1_SEED.to_owned()), ("TOTP Settings", "60;8".to_owned())]),
        ("steam", vec![("otp", format!("otpauth://totp/x?secret={SHA1_SEED}&encoder=steam"))]),
    ];
    let entries: Vec<TestEntry> = layouts
        .iter()
        .zip(1u8..)
        .map(|((name, strings), byte)| {
            let strings: Vec<(&str, &str)> =
                strings.iter().map(|(key, value)| (*key, value.as_str())).collect();
            login_entry(byte, name, &strings)
        })
        .collect();
    let (scratch, mut account) = account_of("totp-keepassxc", entries);
    for (name, _) in &layouts {
        assert_keepassxc_agrees(&scratch, &account, name);
    }

    // After an edit KeePassXC reads one definition, and it is the new one.
    let new_value = uri(SHA256_SEED, "SHA256");
    for (name, _) in &layouts {
        let id = id_of(&account, name);
        let mut login = editable_login(&account, &id);
        login.totp = secret(&new_value);
        run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    }
    let account = reopened(&scratch);
    for (name, _) in &layouts {
        assert_keepassxc_agrees(&scratch, &account, name);
        let expected = chaveiro_totp::Totp::parse(&new_value).unwrap().generate(unix_seconds());
        let id = id_of(&account, name);
        let shown = account.reveal(&id, SecretField::Totp, unix_seconds()).unwrap().unwrap();
        // The step may change between the two readings of the clock: one retry.
        assert!(
            shown.value.as_str() == expected.as_str()
                || shown.value.as_str()
                    == chaveiro_totp::Totp::parse(&new_value)
                        .unwrap()
                        .generate(unix_seconds())
                        .as_str(),
            "({name}): expected the code of the new TOTP | received: {}",
            shown.value.as_str()
        );
    }
}
