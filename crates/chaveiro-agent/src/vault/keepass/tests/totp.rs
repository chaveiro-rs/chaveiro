// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests of which strings define an entry's TOTP, in what order, and what an edit of the
//! TOTP leaves in the entry, through an account over a database file.
//!
//! The codes are RFC 6238 appendix B's: three seeds, one per hash, that give three different
//! eight-digit codes at 59 seconds, so a code says which definition of the entry produced it.

use chaveiro_kdbx::test_support::TestEntry;

use super::write::{a_login, editable_login, entry_of, reopened, run_ok, secret, string_of};
use super::*;
use crate::vault::{VaultWrite, WriteError};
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
    let cases: [(&str, Strings, &str); 7] = [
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
             HMAC-SHA-512, the only names KeePass 2 shows a code for | received: MD5",
        ),
        (
            // KeePass 2 takes the names in this case only.
            "lowercase algorithm",
            vec![
                ("TimeOtp-Secret-Base32", SHA1_SEED.to_owned()),
                ("TimeOtp-Algorithm", "hmac-sha-256".to_owned()),
            ],
            "(entry \"lowercase algorithm\" TimeOtp-Algorithm): expected HMAC-SHA-1, \
             HMAC-SHA-256 or HMAC-SHA-512, the only names KeePass 2 shows a code for | \
             received: hmac-sha-256",
        ),
        (
            "hex",
            vec![("TimeOtp-Secret-Hex", "313".to_owned())],
            "(entry \"hex\" TimeOtp-Secret-Hex): expected an even number of hex digits | \
             received: 3 characters",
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

/// RFC 6238 appendix B's seeds as the text they are: KeePass 2's other seed strings hold the
/// same bytes in hex and in base64.
const SHA1_TEXT: &str = "12345678901234567890";
const SHA256_TEXT: &str = "12345678901234567890123456789012";
const SHA512_TEXT: &str = "1234567890123456789012345678901234567890123456789012345678901234";

fn hex_of(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

fn base64_of(text: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// The logins that hold `layouts`, named after them.
fn entries_of(layouts: &[(String, Strings)]) -> Vec<TestEntry> {
    layouts
        .iter()
        .zip(1u8..)
        .map(|((name, strings), byte)| {
            let strings: Vec<(&str, &str)> =
                strings.iter().map(|(key, value)| (*key, value.as_str())).collect();
            login_entry(byte, name, &strings)
        })
        .collect()
}

#[test]
fn every_seed_form_of_keepass_2_gives_the_codes_of_rfc_6238() {
    let hashes = [
        ("HMAC-SHA-1", SHA1_TEXT, SHA1_CODE),
        ("HMAC-SHA-256", SHA256_TEXT, SHA256_CODE),
        ("HMAC-SHA-512", SHA512_TEXT, SHA512_CODE),
    ];
    let mut layouts: Vec<(String, Strings)> = Vec::new();
    let mut expected: Vec<&str> = Vec::new();
    for (algorithm, text, code) in hashes {
        let base64 = base64_of(text);
        let forms = [
            ("UTF-8", "TimeOtp-Secret", text.to_owned()),
            ("hex", "TimeOtp-Secret-Hex", hex_of(text)),
            ("hex in capitals", "TimeOtp-Secret-Hex", hex_of(text).to_uppercase()),
            ("base64", "TimeOtp-Secret-Base64", base64.clone()),
            // .NET, which KeePass 2 is, skips white space in base64.
            (
                "base64 over two lines",
                "TimeOtp-Secret-Base64",
                format!("{}\r\n{}", &base64[..8], &base64[8..]),
            ),
        ];
        for (form, key, seed) in forms {
            layouts.push((
                format!("{algorithm} {form}"),
                vec![
                    (key, seed),
                    ("TimeOtp-Algorithm", algorithm.to_owned()),
                    ("TimeOtp-Length", "8".to_owned()),
                ],
            ));
            expected.push(code);
        }
    }
    let (_scratch, account) = account_of("totp-seed-forms", entries_of(&layouts));
    for ((name, _), code) in layouts.iter().zip(expected) {
        assert_eq!(
            code_of(&account, name).unwrap().as_deref(),
            Some(code),
            "({name}): expected the code of RFC 6238 appendix B at {AT}s"
        );
    }
}

#[test]
fn keepass_2_reads_the_seed_strings_in_its_own_order_whatever_the_order_in_the_file() {
    // Four seeds that give four codes, one in each string, as KeePass 2 prefers them.
    let texts = ["12345678901234567890", "12345678901234567891", "12345678901234567892", "ab"];
    let code_of_text = |text: &str| {
        let seed = chaveiro_totp::base32_encode(text.as_bytes());
        let uri = format!("otpauth://totp/x?secret={}&digits=8", seed.as_str());
        chaveiro_totp::Totp::parse(&uri).unwrap().generate(AT).as_str().to_owned()
    };
    let in_preference = [
        ("TimeOtp-Secret", texts[0].to_owned()),
        ("TimeOtp-Secret-Hex", hex_of(texts[1])),
        (
            "TimeOtp-Secret-Base32",
            chaveiro_totp::base32_encode(texts[2].as_bytes()).as_str().to_owned(),
        ),
        ("TimeOtp-Secret-Base64", base64_of(texts[3])),
    ];
    let mut layouts: Vec<(String, Strings)> = Vec::new();
    for (preferred, (key, _)) in in_preference.iter().enumerate() {
        // The file lists the strings the other way round: the least preferred first.
        let mut strings: Strings = in_preference[preferred..].iter().rev().cloned().collect();
        strings.push(("TimeOtp-Length", "8".to_owned()));
        layouts.push((format!("{key} first"), strings));
    }
    let (_scratch, account) = account_of("totp-seed-order", entries_of(&layouts));
    for ((name, _), text) in layouts.iter().zip(texts) {
        assert_eq!(
            code_of(&account, name).unwrap().as_deref(),
            Some(code_of_text(text).as_str()),
            "({name}): expected the code of the seed in the string KeePass 2 reads first"
        );
    }
}

#[test]
fn a_seed_that_cannot_be_decoded_is_the_seed_all_the_same_and_an_empty_one_is_skipped() {
    let layouts: Vec<(String, Strings)> = vec![
        // KeePass 2 shows no code here, and does not fall back to the base32 seed.
        (
            "hex before base32".into(),
            vec![
                ("TimeOtp-Secret-Hex", "zz".to_owned()),
                ("TimeOtp-Secret-Base32", SHA1_SEED.into()),
            ],
        ),
        (
            "unpadded base64".into(),
            vec![("TimeOtp-Secret-Base64", base64_of(SHA1_TEXT).trim_end_matches('=').to_owned())],
        ),
        ("url-safe base64".into(), vec![("TimeOtp-Secret-Base64", "-_-_".to_owned())]),
        (
            "empty before base32".into(),
            vec![
                ("TimeOtp-Secret", String::new()),
                ("TimeOtp-Secret-Hex", String::new()),
                ("TimeOtp-Secret-Base32", SHA1_SEED.into()),
                ("TimeOtp-Length", "8".to_owned()),
            ],
        ),
    ];
    let (_scratch, account) = account_of("totp-seed-refused", entries_of(&layouts));
    let refusals = [
        (
            "hex before base32",
            "(entry \"hex before base32\" TimeOtp-Secret-Hex): expected hex digits only, 0-9 and \
             a-f | received: another character in the byte at position 0",
        ),
        (
            "unpadded base64",
            "(entry \"unpadded base64\" TimeOtp-Secret-Base64): expected standard base64 with its \
             = padding | received: text that is not",
        ),
        (
            "url-safe base64",
            "(entry \"url-safe base64\" TimeOtp-Secret-Base64): expected standard base64 with its \
             = padding | received: text that is not",
        ),
    ];
    for (name, expected) in refusals {
        match code_of(&account, name) {
            Err(VaultError::Unavailable(reason)) => assert_eq!(reason, expected, "({name})"),
            other => panic!("({name}): expected the TOTP unavailable | received: {other:?}"),
        }
    }
    assert_eq!(code_of(&account, "empty before base32").unwrap().as_deref(), Some(SHA1_CODE));
}

/// The code of the SHA-1 seed with `digits` and `period`, at [`AT`].
fn sha1_code(digits: u32, period: u32) -> String {
    let uri = format!("otpauth://totp/x?secret={SHA1_SEED}&digits={digits}&period={period}");
    chaveiro_totp::Totp::parse(&uri).unwrap().generate(AT).as_str().to_owned()
}

#[test]
fn timeotp_length_and_period_are_numbers_as_keepass_2_reads_them() {
    // The digits and the step each text gives; six and thirty where KeePass 2 uses its
    // default. A text with a parameter in it is not a number, so it never reaches the URI.
    type Case = (&'static str, Option<&'static str>, Option<&'static str>, (u32, u32));
    let cases: [Case; 11] = [
        ("neither", None, None, (6, 30)),
        ("numbers", Some("8"), Some("60"), (8, 60)),
        ("plus and spaces", Some(" +8 "), Some(" +60 "), (8, 60)),
        ("zero", Some("0"), Some("0"), (6, 30)),
        ("text", Some("abc"), Some("soon"), (6, 30)),
        ("negative", Some("-5"), Some("-60"), (6, 30)),
        ("past 32 bits", Some("4294967296"), Some("4294967296"), (6, 30)),
        ("a seed in the length", Some("8&secret=MZXW6YTB"), None, (6, 30)),
        ("a seed in the period", None, Some("60&secret=MZXW6YTB"), (6, 30)),
        ("steam in the period", None, Some("30&encoder=steam"), (6, 30)),
        ("a hash in the period", None, Some("60&algorithm=SHA512"), (6, 30)),
    ];
    let layouts: Vec<(String, Strings)> = cases
        .iter()
        .map(|(name, length, period, _)| {
            let mut strings: Strings = vec![("TimeOtp-Secret", SHA1_TEXT.to_owned())];
            strings.extend(length.map(|text| ("TimeOtp-Length", text.to_owned())));
            strings.extend(period.map(|text| ("TimeOtp-Period", text.to_owned())));
            ((*name).to_owned(), strings)
        })
        .collect();
    let (_scratch, account) = account_of("totp-length-period", entries_of(&layouts));
    for (name, _, _, (digits, period)) in cases {
        assert_eq!(
            code_of(&account, name).unwrap(),
            Some(sha1_code(digits, period)),
            "({name}): expected the code of {digits} digits every {period} seconds"
        );
    }
}

#[test]
fn a_timeotp_length_past_eight_digits_is_an_error_as_keepass_2_shows_no_code() {
    let layouts: Vec<(String, Strings)> = ["9", "10", "4294967295"]
        .into_iter()
        .map(|length| {
            (
                format!("{length} digits"),
                vec![
                    ("TimeOtp-Secret", SHA1_TEXT.to_owned()),
                    ("TimeOtp-Length", length.to_owned()),
                ],
            )
        })
        .collect();
    let (_scratch, account) = account_of("totp-length-past-eight", entries_of(&layouts));
    for (name, _) in &layouts {
        let digits = name.trim_end_matches(" digits");
        match code_of(&account, name) {
            Err(VaultError::Unavailable(reason)) => assert_eq!(
                reason,
                format!(
                    "(entry \"{name}\" TimeOtp-Length): expected at most 8 digits, the most \
                     KeePass 2 shows a code for | received: {digits}"
                )
            ),
            other => panic!("({name}): expected the TOTP unavailable | received: {other:?}"),
        }
    }
}

#[test]
fn base32_seed_strings_are_read_as_keepass_2_reads_them() {
    let with = |text: String| vec![("TimeOtp-Secret-Base32", text), ("TimeOtp-Length", "8".into())];
    let (head, tail) = SHA1_SEED.split_at(8);
    let not_base32 = |position: usize| {
        format!(
            "expected base32, the letters A-Z and the digits 2-7 | received: \
             another character at position {position}"
        )
    };
    // The same seed in any case, with padding, and with whatever follows an `=` in the last block.
    let same: Vec<(&str, String)> = vec![
        ("lowercase", SHA1_SEED.to_lowercase()),
        ("padded", format!("{SHA1_SEED}======")),
        ("past the padding", format!("{SHA1_SEED}=1 !\n")),
    ];
    // KeePass 2 shows no code for these, with the detail the error gives.
    let refused: Vec<(&str, String, String)> = vec![
        ("a digit one", format!("{SHA1_SEED}1"), not_base32(SHA1_SEED.len())),
        ("a space", format!("{head} {tail}"), not_base32(8)),
        ("a hyphen", format!("{head}-{tail}"), not_base32(8)),
        ("a line break", format!("{SHA1_SEED}\n"), not_base32(SHA1_SEED.len())),
    ];
    let layouts: Vec<(String, Strings)> = same
        .iter()
        .map(|(name, text)| ((*name).to_owned(), with(text.clone())))
        .chain(refused.iter().map(|(name, text, _)| ((*name).to_owned(), with(text.clone()))))
        .collect();
    let (_scratch, account) = account_of("totp-base32-strict", entries_of(&layouts));
    for (name, _) in &same {
        assert_eq!(
            code_of(&account, name).unwrap().as_deref(),
            Some(SHA1_CODE),
            "({name}): expected the code of the seed"
        );
    }
    for (name, _, detail) in &refused {
        match code_of(&account, name) {
            Err(VaultError::Unavailable(reason)) => assert_eq!(
                reason,
                format!("(entry \"{name}\" TimeOtp-Secret-Base32): {detail}"),
                "({name})"
            ),
            other => panic!("({name}): expected the TOTP unavailable | received: {other:?}"),
        }
    }
}

/// An `otpauth://` URI for the SHA-1 seed with `period` and eight digits.
fn uri_with_period(period: u32) -> String {
    format!("otpauth://totp/x?secret={SHA1_SEED}&digits=8&period={period}")
}

#[test]
fn a_step_longer_than_a_day_is_an_error_and_a_day_is_not() {
    // Every kind of string a step is in, at the limit KeePassXC keeps and a second beyond.
    let layouts_at = |period: u32| -> Vec<(&'static str, &'static str, Strings)> {
        vec![
            ("uri", "otp", vec![("otp", uri_with_period(period))]),
            ("keeotp", "otp", vec![("otp", format!("key={SHA1_SEED}&size=8&step={period}"))]),
            ("settings uri", "TOTP Settings", vec![("TOTP Settings", uri_with_period(period))]),
            (
                "legacy",
                "TOTP Settings",
                vec![("TOTP Seed", SHA1_SEED.to_owned()), ("TOTP Settings", format!("{period};8"))],
            ),
            (
                "keepass 2",
                "TimeOtp-Period",
                vec![
                    ("TimeOtp-Secret-Base32", SHA1_SEED.to_owned()),
                    ("TimeOtp-Length", "8".to_owned()),
                    ("TimeOtp-Period", period.to_string()),
                ],
            ),
        ]
    };
    let mut layouts: Vec<(String, Strings)> = Vec::new();
    for period in [86_400, 86_401, 100_000] {
        for (name, _, strings) in layouts_at(period) {
            layouts.push((format!("{name} {period}"), strings));
        }
    }
    let (_scratch, account) = account_of("totp-step", entries_of(&layouts));
    let at_the_limit = chaveiro_totp::Totp::parse(&uri_with_period(86_400)).unwrap();
    for period in [86_400, 86_401, 100_000] {
        for (name, field, _) in layouts_at(period) {
            let entry = format!("{name} {period}");
            match (period, code_of(&account, &entry)) {
                (86_400, Ok(code)) => assert_eq!(
                    code.as_deref(),
                    Some(at_the_limit.generate(AT).as_str()),
                    "({entry}): expected the code of the longest step"
                ),
                (86_400, other) => {
                    panic!("({entry}): expected the code of the longest step | received: {other:?}")
                }
                (_, Err(VaultError::Unavailable(reason))) => assert_eq!(
                    reason,
                    format!(
                        "(entry \"{entry}\" {field}): (TOTP period): expected at most 86400 \
                         seconds, the longest step KeePassXC keeps | received: {period} seconds"
                    )
                ),
                (_, other) => panic!(
                    "({entry}): expected the TOTP unavailable, as KeePassXC cuts the step | \
                     received: {other:?}"
                ),
            }
        }
    }
}

#[test]
fn a_totp_with_a_step_longer_than_a_day_is_refused_on_a_write_and_the_entry_stays() {
    let (scratch, mut account) = account_of(
        "totp-step-write",
        vec![
            login_entry(1, "long", &[("otp", &uri_with_period(100_000))]),
            login_entry(2, "short", &[("otp", &uri_with_period(60))]),
        ],
    );
    let expected = "(TOTP period): expected at most 86400 seconds, the longest step KeePassXC \
                    keeps | received: 86401 seconds";
    // An edit that sets a step beyond the limit, and a new login with one.
    let id = id_of(&account, "short");
    let mut login = editable_login(&account, &id);
    login.totp = secret(&uri_with_period(86_401));
    match account.start_write(VaultWrite::UpdateLogin { id: &id, item: &login }) {
        Err(WriteError::Refused(reason)) => assert_eq!(reason, expected, "(edit)"),
        Err(other) => panic!("(edit): expected a refusal | received: {other:?}"),
        Ok(_) => panic!("(edit): expected a refusal | received: a write"),
    }
    let mut created = a_login("created");
    created.totp = secret(&uri_with_period(86_401));
    match account.start_write(VaultWrite::CreateLogin(&created)) {
        Err(WriteError::Refused(reason)) => assert_eq!(reason, expected, "(new login)"),
        Err(other) => panic!("(new login): expected a refusal | received: {other:?}"),
        Ok(_) => panic!("(new login): expected a refusal | received: a write"),
    }
    let account = reopened(&scratch);
    assert_eq!(
        string_of(&account, &id, "otp").as_deref(),
        Some(uri_with_period(60).as_str()),
        "(otp after the refused edit): expected it as it was"
    );

    // The limit itself goes through, and so does an edit that leaves a long step alone.
    let mut account = account;
    login.totp = secret(&uri_with_period(86_400));
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &id, item: &login });
    let long = id_of(&account, "long");
    let mut untouched = editable_login(&account, &long);
    untouched.password = secret("a new password");
    run_ok(&mut account, VaultWrite::UpdateLogin { id: &long, item: &untouched });
    let account = reopened(&scratch);
    assert_eq!(string_of(&account, &id, "otp").as_deref(), Some(uri_with_period(86_400).as_str()));
    assert_eq!(
        string_of(&account, &long, "otp").as_deref(),
        Some(uri_with_period(100_000).as_str())
    );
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
    let layouts: [(&str, Strings); 9] = [
        // The longest step KeePassXC keeps.
        ("a day", vec![("otp", uri_with_period(86_400))]),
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

/// Where KeePassXC and chaveiro differ on purpose: a step beyond a day, which KeePassXC cuts
/// to a day, and an unknown `TimeOtp-Algorithm`, which it reads as SHA-1. KeePass 2 shows no
/// code for the second, so chaveiro refuses both rather than show another program's code.
/// Needs `keepassxc-cli` on the PATH, so it runs on request.
#[test]
#[ignore = "needs keepassxc-cli on the PATH; run with --run-ignored only"]
fn keepassxc_shows_a_code_for_what_chaveiro_refuses_as_a_long_step_and_an_unknown_hash() {
    let layouts: [(&str, Strings); 2] = [
        ("long step", vec![("otp", uri_with_period(100_000))]),
        (
            "unknown hash",
            vec![
                ("TimeOtp-Secret-Base32", SHA1_SEED.to_owned()),
                ("TimeOtp-Algorithm", "MD5".to_owned()),
                ("TimeOtp-Length", "8".to_owned()),
            ],
        ),
    ];
    let layouts: Vec<(String, Strings)> =
        layouts.into_iter().map(|(name, strings)| (name.to_owned(), strings)).collect();
    let (scratch, account) = account_of("totp-keepassxc-differs", entries_of(&layouts));
    let sha1_at_a_day = chaveiro_totp::Totp::parse(&uri_with_period(86_400)).unwrap();
    let sha1 = chaveiro_totp::Totp::parse(&uri_with_period(30)).unwrap();
    for (name, expected) in [("long step", &sha1_at_a_day), ("unknown hash", &sha1)] {
        let id = id_of(&account, name);
        assert!(
            matches!(
                account.reveal(&id, SecretField::Totp, unix_seconds()),
                Err(VaultError::Unavailable(_))
            ),
            "({name}): expected chaveiro to refuse it"
        );
        // The step may change between the clock and the command: one retry.
        let theirs = keepassxc_code(&scratch.database(), name);
        let wanted = |at: u64| expected.generate(at).as_str().to_owned();
        let (before, after) = (unix_seconds().saturating_sub(2), unix_seconds());
        assert!(
            theirs == wanted(before) || theirs == wanted(after),
            "({name}): expected the code of {expected:?} | received: {theirs}"
        );
    }
}

/// What KeePass 2.62's `{TIMEOTP}` gives for the entry `title`, through KPScript: `None` when
/// it gives nothing.
fn keepass_2_code(kpscript: &str, database: &Path, title: &str) -> Option<String> {
    let output = std::process::Command::new(kpscript)
        .arg("-c:GetEntryString")
        .arg(database)
        .arg(format!("-pw:{WRITTEN_PASSWORD}"))
        .arg(format!("-ref-Title:{title}"))
        .arg("-Field:Password")
        .arg("-Spr")
        .output()
        .unwrap_or_else(|error| {
            panic!("(KPScript {kpscript}): expected it to run | received: {error}")
        });
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("OK: Operation completed successfully."),
        "({title}): expected KPScript to succeed | received: {text} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let code = text.lines().next().unwrap_or_default().trim();
    (!code.is_empty()).then(|| code.to_owned())
}

/// Checks that KeePass 2 and the account give the same for `title` at the same time: a code
/// for both when `shows_a_code`, none for both when not. The clock is read around the
/// command, and a step that changed in between asks again.
fn assert_keepass_2_agrees(
    kpscript: &str,
    scratch: &Scratch,
    account: &KeePassAccount,
    title: &str,
    shows_a_code: bool,
) {
    let id = id_of(account, title);
    // A TOTP that cannot be read gives no code, which KeePass 2 must give too.
    let ours = |at: u64| {
        account
            .reveal(&id, SecretField::Totp, at)
            .ok()
            .flatten()
            .map(|secret| secret.value.to_string())
    };
    for _ in 0..5 {
        let before = ours(unix_seconds());
        let theirs = keepass_2_code(kpscript, &scratch.database(), title);
        let after = ours(unix_seconds());
        if before == after {
            assert_eq!(
                theirs.is_some(),
                shows_a_code,
                "({title}): expected KeePass 2 to show a code: {shows_a_code} | received: {theirs:?}"
            );
            assert_eq!(
                before, theirs,
                "({title}): expected KeePass 2's code, or none | received: ours"
            );
            return;
        }
    }
    panic!("({title}): expected a step that holds for one run of KPScript | received: none");
}

/// The seeds, hashes and refusals of KeePass 2's `TimeOtp-*` strings, through KeePass 2.62
/// itself: the codes of its own `{TIMEOTP}` for each encoding of the seed and for the order it
/// reads them in, and no code where chaveiro refuses. This is how the rules of the
/// `time_otp` module were found. Needs KPScript (set `KPSCRIPT` to its path) and a Windows
/// host, so it runs on request.
#[test]
#[ignore = "needs KPScript 2.62 (set KPSCRIPT to its path) on Windows; run with --run-ignored only"]
fn keepass_2_shows_the_codes_chaveiro_reads_from_the_timeotp_strings() {
    let kpscript = std::env::var("KPSCRIPT").unwrap_or_else(|_| {
        panic!("(KPSCRIPT): expected the path of KPScript.exe | received: unset")
    });
    let base64 = base64_of(SHA1_TEXT);
    let text_of = |digit: char| SHA1_TEXT.replace('0', &digit.to_string());
    let seed = |key: &'static str, value: String| (key, value);
    let length = || ("TimeOtp-Length", "8".to_owned());
    let mut layouts: Vec<(String, Strings)> = Vec::new();
    let mut add = |name: &str, strings: Strings| layouts.push((name.to_owned(), strings));
    // The encodings of one seed, and what each takes.
    add("utf-8", vec![seed("TimeOtp-Secret", SHA1_TEXT.to_owned()), length()]);
    add("utf-8 with spaces", vec![seed("TimeOtp-Secret", format!(" {SHA1_TEXT} ")), length()]);
    add(
        "utf-8 multibyte",
        vec![seed("TimeOtp-Secret", "p\u{e4}ssword-\u{e9}-\u{fc}".into()), length()],
    );
    add("hex", vec![seed("TimeOtp-Secret-Hex", hex_of(SHA1_TEXT)), length()]);
    add(
        "hex in capitals",
        vec![seed("TimeOtp-Secret-Hex", hex_of(SHA1_TEXT).to_uppercase()), length()],
    );
    add("base64", vec![seed("TimeOtp-Secret-Base64", base64.clone()), length()]);
    add(
        "base64 over lines",
        vec![
            seed("TimeOtp-Secret-Base64", format!("\n{}\r\n{}\n", &base64[..8], &base64[8..])),
            length(),
        ],
    );
    // Bytes whose base64 has `+` and `/`.
    add(
        "base64 plus and slash",
        vec![seed("TimeOtp-Secret-Base64", "+/+/+/+/+/+/+/+/+/+/+/+/+/8=".into()), length()],
    );
    add("base32", vec![seed("TimeOtp-Secret-Base32", SHA1_SEED.into()), length()]);
    add(
        "base32 in lowercase",
        vec![seed("TimeOtp-Secret-Base32", SHA1_SEED.to_lowercase()), length()],
    );
    add(
        "base32 padded",
        vec![seed("TimeOtp-Secret-Base32", format!("{SHA1_SEED}======")), length()],
    );
    // The order: each string beside all the ones it is preferred to, the other way in the file.
    let forms = [
        ("TimeOtp-Secret", text_of('1')),
        ("TimeOtp-Secret-Hex", hex_of(&text_of('2'))),
        (
            "TimeOtp-Secret-Base32",
            chaveiro_totp::base32_encode(text_of('3').as_bytes()).as_str().to_owned(),
        ),
        ("TimeOtp-Secret-Base64", base64_of(&text_of('4'))),
    ];
    for (preferred, (key, _)) in forms.iter().enumerate() {
        let mut strings: Strings = forms[preferred..].iter().rev().cloned().collect();
        strings.push(length());
        add(&format!("{key} first"), strings);
    }
    add(
        "empty strings are skipped",
        vec![
            seed("TimeOtp-Secret", String::new()),
            seed("TimeOtp-Secret-Hex", String::new()),
            seed("TimeOtp-Secret-Base32", SHA1_SEED.into()),
            length(),
        ],
    );
    // What the hash, the length and the step take.
    for (algorithm, text) in
        [("HMAC-SHA-1", SHA1_TEXT), ("HMAC-SHA-256", SHA256_TEXT), ("HMAC-SHA-512", SHA512_TEXT)]
    {
        add(
            algorithm,
            vec![
                seed("TimeOtp-Secret", text.to_owned()),
                seed("TimeOtp-Algorithm", algorithm.into()),
                length(),
            ],
        );
    }
    add(
        "empty algorithm",
        vec![
            seed("TimeOtp-Secret", SHA1_TEXT.to_owned()),
            seed("TimeOtp-Algorithm", String::new()),
        ],
    );
    add(
        "one digit",
        vec![seed("TimeOtp-Secret", SHA1_TEXT.to_owned()), seed("TimeOtp-Length", "1".into())],
    );
    add(
        "a day",
        vec![
            seed("TimeOtp-Secret", SHA1_TEXT.to_owned()),
            seed("TimeOtp-Period", "86400".into()),
            length(),
        ],
    );
    // What KeePass 2 shows no code for, and chaveiro refuses: the names are exact, hex has no
    // spaces or odd length, base64 needs its padding and the standard alphabet.
    for algorithm in
        ["MD5", "hmac-sha-256", " HMAC-SHA-256 ", "SHA256", "HMAC-SHA256", "HMAC-SHA-384"]
    {
        add(
            &format!("algorithm <{algorithm}>"),
            vec![
                seed("TimeOtp-Secret", SHA1_TEXT.to_owned()),
                seed("TimeOtp-Algorithm", algorithm.into()),
                length(),
            ],
        );
    }
    add("hex of odd length", vec![seed("TimeOtp-Secret-Hex", "abc".into()), length()]);
    add(
        "hex with a space",
        vec![
            seed(
                "TimeOtp-Secret-Hex",
                format!("{} {}", &hex_of(SHA1_TEXT)[..8], &hex_of(SHA1_TEXT)[8..]),
            ),
            length(),
        ],
    );
    add(
        "hex with a trailing space",
        vec![seed("TimeOtp-Secret-Hex", format!("{} ", hex_of(SHA1_TEXT))), length()],
    );
    add(
        "base64 with no padding",
        vec![seed("TimeOtp-Secret-Base64", base64.trim_end_matches('=').into()), length()],
    );
    add(
        "base64 url-safe",
        vec![seed("TimeOtp-Secret-Base64", "-_-_-_-_-_-_-_-_-_-_-_-_-_8=".into()), length()],
    );
    add("base32 with nothing in it", vec![seed("TimeOtp-Secret-Base32", "1!".into()), length()]);
    add("only empty strings", vec![seed("TimeOtp-Secret-Base32", String::new()), length()]);
    // The refused one decides, not the next: no fall-through to the base64 seed.
    add(
        "base32 refused before base64",
        vec![
            seed("TimeOtp-Secret-Base32", "1!".into()),
            seed("TimeOtp-Secret-Base64", base64.clone()),
            length(),
        ],
    );

    // KPScript compiles the placeholder in the password of each entry.
    let mut entries = entries_of(&layouts);
    for entry in &mut entries {
        for password in entry.fields.iter_mut().filter(|field| field.key == "Password") {
            password.value = "{TIMEOTP}".into();
        }
    }
    let (scratch, account) = account_of("totp-keepass-2", entries);
    // The cases added last are the ones KeePass 2 shows no code for.
    let refused = |name: &str| {
        name.starts_with("algorithm <")
            || [
                "hex of odd length",
                "hex with a space",
                "hex with a trailing space",
                "base64 with no padding",
                "base64 url-safe",
                "base32 with nothing in it",
                "only empty strings",
                "base32 refused before base64",
            ]
            .contains(&name)
    };
    for (name, _) in &layouts {
        assert_keepass_2_agrees(&kpscript, &scratch, &account, name, !refused(name));
    }
}

/// The length, the step and the base32 seed of KeePass 2's `TimeOtp-*` strings, through KeePass
/// 2.62 itself: what it takes as a number, what it replaces with six digits and thirty seconds,
/// the more than eight digits it shows no code for, and the base32 text it reads. Needs
/// KPScript (set `KPSCRIPT` to its path) and a Windows host, so it runs on request.
#[test]
#[ignore = "needs KPScript 2.62 (set KPSCRIPT to its path) on Windows; run with --run-ignored only"]
fn keepass_2_reads_the_length_period_and_base32_of_the_timeotp_strings_as_chaveiro_does() {
    let kpscript = std::env::var("KPSCRIPT").unwrap_or_else(|_| {
        panic!("(KPSCRIPT): expected the path of KPScript.exe | received: unset")
    });
    // (name, strings, whether KeePass 2 shows a code).
    let mut layouts: Vec<(String, Strings, bool)> = Vec::new();
    let mut add = |name: String, strings: Strings, shows_a_code: bool| {
        layouts.push((name, strings, shows_a_code));
    };
    let seeded = |extra: Strings| -> Strings {
        let mut strings: Strings = vec![("TimeOtp-Secret", SHA1_TEXT.to_owned())];
        strings.extend(extra);
        strings
    };
    for length in [
        "8",
        "1",
        "08",
        "+8",
        " 8 ",
        "\t8\t",
        "0",
        "-0",
        "abc",
        "-5",
        "8.0",
        "0x8",
        "8 9",
        "++8",
        "\u{668}",
        "4294967296",
        "99999999999",
        "8&secret=MZXW6YTB",
        "8&algorithm=SHA512",
    ] {
        add(
            format!("length <{length}>"),
            seeded(vec![("TimeOtp-Length", length.to_owned())]),
            true,
        );
    }
    for length in ["9", "10", "4294967295"] {
        add(
            format!("length <{length}>"),
            seeded(vec![("TimeOtp-Length", length.to_owned())]),
            false,
        );
    }
    for period in [
        "60",
        "1",
        "+60",
        " 60 ",
        "\t60\t",
        "86400",
        "0",
        "-0",
        "abc",
        "-5",
        "6e1",
        "60.0",
        "4294967296",
        "60&secret=MZXW6YTB",
        "60&encoder=steam",
        "60&algorithm=SHA512",
    ] {
        add(
            format!("period <{period}>"),
            seeded(vec![("TimeOtp-Period", period.to_owned())]),
            true,
        );
    }
    let (head, tail) = SHA1_SEED.split_at(8);
    let base32 = |text: String| -> Strings {
        vec![("TimeOtp-Secret-Base32", text), ("TimeOtp-Length", "8".into())]
    };
    for (name, text, shows_a_code) in [
        ("plain", SHA1_SEED.to_owned(), true),
        ("lowercase", SHA1_SEED.to_lowercase(), true),
        ("mixed case", format!("{head}{}", tail.to_lowercase()), true),
        ("padded", format!("{SHA1_SEED}======"), true),
        ("one padding", format!("{SHA1_SEED}="), true),
        ("long padding", format!("{SHA1_SEED}================"), true),
        ("past the padding", format!("{SHA1_SEED}=1 !"), true),
        // A padding ends its block of eight characters, and the next block is read.
        ("a padding that ends a block", format!("{head}={tail}"), true),
        ("a padding inside a block", format!("{}={}", &SHA1_SEED[..6], &SHA1_SEED[7..]), true),
        ("a padding first", format!("={SHA1_SEED}"), true),
        ("a block of padding", format!("{head}========{tail}"), true),
        ("a padding with junk after it", format!("{head}=1 !-{tail}"), true),
        ("bits past the last byte", format!("{}F", &SHA1_SEED[..SHA1_SEED.len() - 1]), true),
        ("a nine-character tail", format!("{SHA1_SEED}G"), true),
        ("a digit zero", format!("{SHA1_SEED}0"), false),
        ("a digit one", format!("{SHA1_SEED}1"), false),
        ("a digit eight", format!("{SHA1_SEED}8"), false),
        ("a digit nine", format!("{SHA1_SEED}9"), false),
        ("a space inside", format!("{head} {tail}"), false),
        ("a leading space", format!(" {SHA1_SEED}"), false),
        ("a trailing space", format!("{SHA1_SEED} "), false),
        ("a hyphen", format!("{head}-{tail}"), false),
        ("a line break", format!("{head}\n{tail}"), false),
        ("a tab", format!("{SHA1_SEED}\t"), false),
        ("a letter with an accent", format!("{head}\u{e9}{tail}"), false),
        ("only padding", "========".to_owned(), false),
        ("a single letter", "J".to_owned(), false),
    ] {
        add(format!("base32 {name}"), base32(text), shows_a_code);
    }
    let layouts_only: Vec<(String, Strings)> =
        layouts.iter().map(|(name, strings, _)| (name.clone(), strings.clone())).collect();
    // KPScript compiles the placeholder in the password of each entry.
    let mut entries = entries_of(&layouts_only);
    for entry in &mut entries {
        for password in entry.fields.iter_mut().filter(|field| field.key == "Password") {
            password.value = "{TIMEOTP}".into();
        }
    }
    let (scratch, account) = account_of("totp-keepass-2-numbers", entries);
    for (name, _, shows_a_code) in &layouts {
        assert_keepass_2_agrees(&kpscript, &scratch, &account, name, *shows_a_code);
    }
}
