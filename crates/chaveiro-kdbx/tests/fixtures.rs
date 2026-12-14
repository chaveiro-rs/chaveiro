// SPDX-License-Identifier: GPL-3.0-or-later

//! Opens real databases written by KeePassXC (see `tests/fixtures/README.md` for how each was
//! made and which credentials open it) and checks that every one reads back the same content.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::path::PathBuf;

use chaveiro_kdbx::{
    Applied, Argon2Variant, Change, Cipher, CompositeKey, Compression, Context, Database, Editor,
    Entry, EntryEdit, Header, KdbxError, Kdf, KeeAgentLocation, NewField, ParseLimits,
    TransformLimits, Uuid,
};

const PASSWORD: &str = "fixture-password";

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("fixture {}: {error}", path.display()))
}

/// What opens a fixture.
struct Credentials {
    password: Option<&'static str>,
    key_file: Option<&'static str>,
}

impl Credentials {
    fn composite(&self) -> CompositeKey {
        let key_file = self.key_file.map(fixture);
        CompositeKey::new(self.password, key_file.as_deref()).unwrap()
    }
}

const PASSWORD_ONLY: Credentials = Credentials { password: Some(PASSWORD), key_file: None };

fn key_file_only(name: &'static str) -> Credentials {
    Credentials { password: None, key_file: Some(name) }
}

fn open(name: &str, credentials: &Credentials) -> Result<Database, KdbxError> {
    let bytes = fixture(name);
    let header = Header::parse(&bytes)?;
    let transformed = header.transform(&credentials.composite(), &TransformLimits::default())?;
    Database::open(&bytes, &header, &transformed)
}

fn entry<'a>(database: &'a Database, title: &str) -> &'a Entry {
    database
        .entries()
        .iter()
        .find(|entry| entry.title() == Some(title))
        .unwrap_or_else(|| panic!("no entry titled {title:?} in {:?}", database.name()))
}

/// 2024-01-02T03:04:05Z and 2030-01-01T00:00:00Z as Unix seconds.
const EXAMPLE_CREATED: i64 = 1_704_164_645;
const EXAMPLE_EXPIRES: i64 = 1_893_456_000;

/// Every fixture was built from the same content; this is that content.
fn assert_content(database: &Database, fixture_name: &str) {
    let context = |what: &str| format!("{fixture_name}: {what}");
    assert_eq!(database.name(), "Chaveiro fixture", "{}", context("database name"));
    assert!(database.recycle_bin_enabled());
    let bin = database.recycle_bin_uuid().expect("a recycle bin uuid");
    assert_eq!(bin.as_bytes(), &[9; 16]);

    let groups: Vec<(Vec<&str>, bool)> = database
        .groups()
        .iter()
        .map(|group| (group.path.iter().map(String::as_str).collect(), group.in_recycle_bin))
        .collect();
    assert_eq!(
        groups,
        [
            (vec![], false),
            (vec!["Work"], false),
            (vec!["Work", "Servers"], false),
            (vec!["Recycle Bin"], true),
            (vec!["SSH keys"], false),
        ],
        "{}",
        context("group tree (root has an empty path)")
    );
    let titles: Vec<&str> =
        database.entries().iter().map(|entry| entry.title().unwrap_or("")).collect();
    assert_eq!(
        titles,
        [
            "Example login",
            "TOTP example",
            "Build server",
            "Deleted entry",
            "Deploy key",
            "Encrypted deploy key"
        ],
        "{}",
        context("entries in document order (history entries are not listed)")
    );

    let login = entry(database, "Example login");
    assert_eq!(login.username(), Some("alice"));
    assert_eq!(login.password().unwrap().expose(), "current-password-3");
    assert_eq!(login.url(), Some("https://example.com/login"));
    assert_eq!(
        login.notes().unwrap().expose(),
        "first line\nsecond line with accents: ação, ünïcode & <markup>"
    );
    let answer = login.field("Security answer").unwrap();
    assert_eq!((answer.value.expose(), answer.protected), ("first pet: Rex", true));
    let account = login.field("Account ID").unwrap();
    assert_eq!((account.value.expose(), account.protected), ("A-1234", false));
    assert!(login.field("Password").unwrap().protected);
    assert!(!login.field("Title").unwrap().protected);
    assert_eq!(login.tags, ["personal", "web"]);
    assert_eq!(login.times.creation, Some(EXAMPLE_CREATED));
    assert_eq!(login.times.expiry, Some(EXAMPLE_EXPIRES));
    assert!(login.times.expires);
    assert!(login.times.last_modification.is_some());
    assert_eq!(login.group_path, Vec::<String>::new());
    assert!(!login.in_recycle_bin);
    let attachments: Vec<&str> = login.attachments.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(attachments, ["binary.bin", "notes.txt"], "{}", context("attachments"));
    assert_eq!(
        login.attachment("notes.txt").unwrap().data.expose(),
        b"attachment text\nwith two lines\n"
    );
    let all_bytes: Vec<u8> = (0..=255).collect();
    assert_eq!(login.attachment("binary.bin").unwrap().data.expose(), all_bytes.as_slice());

    let totp = entry(database, "TOTP example");
    let otp = totp.field("otp").unwrap();
    assert_eq!(
        otp.value.expose(),
        "otpauth://totp/Example:carol?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=6"
    );
    assert!(otp.protected);
    assert_eq!(totp.password().unwrap().expose(), "totp-account-password");
    assert_eq!(totp.url(), Some("https://totp.example.org"));

    let server = entry(database, "Build server");
    assert_eq!(server.group_path, ["Work", "Servers"]);
    assert_eq!(server.password().unwrap().expose(), "nested-group-password");

    let deleted = entry(database, "Deleted entry");
    assert!(deleted.in_recycle_bin, "{}", context("the recycle bin entry is flagged"));
    assert_eq!(deleted.group_path, ["Recycle Bin"]);
    assert_eq!(deleted.password().unwrap().expose(), "deleted-password");
    assert!(database.entries().iter().filter(|e| e.in_recycle_bin).count() == 1);
}

/// The two SSH entries: the attachment holds an OpenSSH private key whose public half is the
/// committed `.pub` file, and `KeeAgent.settings` points at it.
fn assert_ssh_entries(database: &Database, fixture_name: &str) {
    for (title, attachment, public_key_file, passphrase, confirm, lifetime) in [
        ("Deploy key", "id_ed25519", "deploy-key.pub", "plain-entry-password", false, None),
        (
            "Encrypted deploy key",
            "id_ed25519_encrypted",
            "deploy-key-encrypted.pub",
            "ssh-key-passphrase",
            true,
            Some(300),
        ),
    ] {
        let ssh = entry(database, title);
        assert_eq!(ssh.password().unwrap().expose(), passphrase, "{fixture_name}: {title}");
        assert_eq!(ssh.group_path, ["SSH keys"]);
        let settings = ssh.keeagent_settings().unwrap().unwrap_or_else(|| {
            panic!("{fixture_name}: {title}: expected KeeAgent.settings | received: none")
        });
        assert!(settings.allow_use && settings.add_at_database_open);
        assert!(settings.remove_at_database_close);
        assert_eq!(settings.use_confirm_constraint, confirm);
        assert_eq!(settings.use_lifetime_constraint, lifetime.is_some());
        assert_eq!(settings.lifetime_constraint_seconds, lifetime.unwrap_or(600));
        assert_eq!(
            settings.location,
            Some(KeeAgentLocation::Attachment { name: attachment.to_owned() }),
            "{fixture_name}: {title}"
        );

        let key = ssh.attachment(attachment).unwrap().data.expose();
        let text = std::str::from_utf8(key).expect("an OpenSSH key file is text");
        assert!(
            text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            "{fixture_name}: {title}: expected an OpenSSH private key | received: {:?}",
            &text[..text.len().min(40)]
        );
        // The public key blob sits unencrypted inside the private key file, encrypted or not.
        let public = String::from_utf8(fixture(public_key_file)).unwrap();
        let blob = base64_decode(public.split_whitespace().nth(1).unwrap());
        let body: String = text.lines().filter(|line| !line.starts_with("-----")).collect();
        let private = base64_decode(&body);
        let public_key_bytes = &blob[blob.len() - 32..];
        assert!(
            private.windows(32).any(|window| window == public_key_bytes),
            "{fixture_name}: {title}: the attached private key does not belong to {public_key_file}"
        );
    }
}

/// Minimal base64 decoder for the test: the alphabet of RFC 4648 with optional padding.
fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut accumulator, mut bits) = (0u32, 0u32);
    for byte in text.bytes().filter(|byte| *byte != b'=') {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            other => panic!("not base64: {other:#x}"),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    out
}

fn check(name: &str, credentials: &Credentials) -> Database {
    let database = open(&format!("{name}.kdbx"), credentials)
        .unwrap_or_else(|error| panic!("{name}: expected to open | received: {error}"));
    assert_content(&database, name);
    assert_ssh_entries(&database, name);
    database
}

#[test]
fn kdbx3_password() {
    let database = check("kdbx3-password", &PASSWORD_ONLY);
    assert_eq!((database.version().major, database.version().minor), (3, 1));
}

#[test]
fn kdbx3_key_file_v2_only() {
    check("kdbx3-keyfile-v2", &key_file_only("fixture-v2.keyx"));
}

#[test]
fn kdbx3_password_and_key_file() {
    check(
        "kdbx3-password-and-keyfile",
        &Credentials { password: Some(PASSWORD), key_file: Some("fixture-v2.keyx") },
    );
}

#[test]
fn kdbx3_key_file_v1_only() {
    check("kdbx3-keyfile-v1", &key_file_only("fixture-v1.keyx"));
}

#[test]
fn kdbx3_key_file_of_32_raw_bytes() {
    check("kdbx3-keyfile-raw32", &key_file_only("fixture-raw32.key"));
}

#[test]
fn kdbx3_key_file_of_64_hex_characters() {
    check("kdbx3-keyfile-hex64", &key_file_only("fixture-hex64.key"));
}

#[test]
fn kdbx3_key_file_of_any_other_content_is_hashed() {
    check("kdbx3-keyfile-hashed", &key_file_only("fixture-other.key"));
}

#[test]
fn kdbx4_aes_kdf_with_aes() {
    let database = check("kdbx4-aes-kdf-aes", &PASSWORD_ONLY);
    assert_eq!((database.version().major, database.version().minor), (4, 0));
}

#[test]
fn kdbx4_argon2d_with_aes() {
    check("kdbx4-argon2d-aes", &PASSWORD_ONLY);
}

#[test]
fn kdbx4_argon2id_with_chacha20() {
    check("kdbx4-argon2id-chacha20", &PASSWORD_ONLY);
}

#[test]
fn kdbx4_aes_kdf_with_twofish() {
    check("kdbx4-aes-kdf-twofish", &PASSWORD_ONLY);
}

#[test]
fn headers_report_the_version_cipher_compression_and_kdf_of_each_fixture() {
    let argon2d = Header::parse(&fixture("kdbx4-argon2d-aes.kdbx")).unwrap();
    assert_eq!(
        (argon2d.version().major, argon2d.cipher(), argon2d.compression()),
        (4, Cipher::Aes256Cbc, Compression::Gzip)
    );
    assert_eq!(
        argon2d.kdf(),
        Kdf::Argon2 {
            variant: Argon2Variant::D,
            version: 0x13,
            memory_bytes: 2_097_152,
            iterations: 2,
            parallelism: 2
        }
    );
    let argon2id = Header::parse(&fixture("kdbx4-argon2id-chacha20.kdbx")).unwrap();
    assert_eq!(argon2id.cipher(), Cipher::ChaCha20);
    assert_eq!(
        argon2id.kdf(),
        Kdf::Argon2 {
            variant: Argon2Variant::Id,
            version: 0x13,
            memory_bytes: 1_048_576,
            iterations: 3,
            parallelism: 1
        }
    );
    let twofish = Header::parse(&fixture("kdbx4-aes-kdf-twofish.kdbx")).unwrap();
    assert_eq!(twofish.cipher(), Cipher::Twofish256Cbc);
    assert!(matches!(twofish.kdf(), Kdf::AesKdf { rounds } if rounds > 0));
    let kdbx3 = Header::parse(&fixture("kdbx3-password.kdbx")).unwrap();
    assert_eq!((kdbx3.version().major, kdbx3.version().minor), (3, 1));
    assert_eq!(kdbx3.cipher(), Cipher::Aes256Cbc);
    assert!(matches!(kdbx3.kdf(), Kdf::AesKdf { rounds } if rounds > 1_000_000));
}

#[test]
fn a_wrong_or_missing_credential_is_wrong_key_for_every_credential_shape() {
    let cases: [(&str, Credentials); 6] = [
        ("kdbx3-password", Credentials { password: Some("not the password"), key_file: None }),
        ("kdbx3-keyfile-v2", key_file_only("fixture-v1.keyx")),
        ("kdbx3-password-and-keyfile", PASSWORD_ONLY),
        ("kdbx3-password-and-keyfile", key_file_only("fixture-v2.keyx")),
        ("kdbx4-argon2d-aes", Credentials { password: Some("fixture-Password"), key_file: None }),
        ("kdbx4-argon2id-chacha20", Credentials { password: Some(""), key_file: None }),
    ];
    for (name, credentials) in cases {
        let error = open(&format!("{name}.kdbx"), &credentials)
            .err()
            .unwrap_or_else(|| panic!("{name}: expected WrongKey | received: the database opened"));
        assert!(error.is_wrong_key(), "{name}: expected WrongKey | received: {error}");
    }
}

#[test]
fn a_composite_key_needs_a_password_or_a_key_file() {
    let error = CompositeKey::new(None, None).err().unwrap();
    assert_eq!(
        error.to_string(),
        "(credentials): expected a password, a key file or both | received: neither"
    );
}

#[test]
fn a_kdf_above_the_callers_ceiling_is_refused_without_deriving() {
    let bytes = fixture("kdbx3-password.kdbx");
    let header = Header::parse(&bytes).unwrap();
    let ceiling = TransformLimits { max_aes_rounds: 1_000, ..TransformLimits::default() };
    let error = header.transform(&PASSWORD_ONLY.composite(), &ceiling).err().unwrap();
    assert!(
        matches!(error, KdbxError::LimitExceeded { .. }),
        "expected LimitExceeded | received: {error}"
    );
}

/// KeePassXC re-randomises the master seed, the KDF seed and the IV on every save, so a transformed key never reopens a file another client saved; the
/// composite key does.
#[test]
fn a_file_saved_again_by_keepassxc_needs_a_new_transform_but_the_same_composite_key() {
    for (original, resaved) in [
        ("kdbx3-password", "kdbx3-password-resaved"),
        ("kdbx4-aes-kdf-aes", "kdbx4-aes-kdf-aes-resaved"),
    ] {
        let first_bytes = fixture(&format!("{original}.kdbx"));
        let second_bytes = fixture(&format!("{resaved}.kdbx"));
        let first = Header::parse(&first_bytes).unwrap();
        let second = Header::parse(&second_bytes).unwrap();
        assert_ne!(
            first.kdf_digest(),
            second.kdf_digest(),
            "{original}: expected a different KDF seed after a save | received: the same one"
        );
        assert_ne!(first.header_digest(), second.header_digest());

        let composite = PASSWORD_ONLY.composite();
        let stale = first.transform(&composite, &TransformLimits::default()).unwrap();
        let error = Database::open(&second_bytes, &second, &stale).err().unwrap();
        assert!(
            error.is_wrong_key(),
            "{resaved}: expected WrongKey with the old transformed key | received: {error}"
        );

        // Rebuilding the composite key from its digest and transforming again opens it.
        let rebuilt = CompositeKey::copied_from_digest(composite.expose_digest());
        let fresh = second.transform(&rebuilt, &TransformLimits::default()).unwrap();
        let database = Database::open(&second_bytes, &second, &fresh).unwrap();
        assert_eq!(database.name(), "Chaveiro fixture");
        assert_eq!(
            entry(&database, "Example login").password().unwrap().expose(),
            "current-password-3"
        );
    }
}

/// A database KeePassXC wrote, edited and saved by the editor: the edit lands, the entry's
/// old state goes to its history, and what the editor does not touch (the other entries,
/// the attachments, the custom data, the KDF and the ciphers) reads back as it was. The
/// KDBX 3.1 fixture stays KDBX 3.1, its attachments in `Meta/Binaries`.
#[test]
fn the_editor_saves_every_password_fixture_with_the_edit_and_all_else_kept() {
    for name in [
        "kdbx3-password",
        "kdbx4-aes-kdf-aes",
        "kdbx4-argon2d-aes",
        "kdbx4-argon2id-chacha20",
        "kdbx4-aes-kdf-twofish",
    ] {
        let file = format!("{name}.kdbx");
        let bytes = fixture(&file);
        let header = Header::parse(&bytes).unwrap();
        let composite = PASSWORD_ONLY.composite();
        let transformed = header.transform(&composite, &TransformLimits::default()).unwrap();
        let before = Database::open(&bytes, &header, &transformed).unwrap();
        let mut editor =
            Editor::open(&bytes, &header, &transformed, &ParseLimits::default()).unwrap();

        let login = entry(&before, "Example login");
        let history_before = editor.history_of(login.uuid).len();
        let edit = EntryEdit {
            set_fields: vec![NewField::new("Password", "edited-password").protected(true)],
            ..EntryEdit::default()
        };
        let context = Context { now: EXAMPLE_EXPIRES, spare_uuid: Uuid::from_bytes([0x99; 16]) };
        let applied = editor.apply(&Change::Edit { uuid: login.uuid, edit }, &context).unwrap();
        assert_eq!(applied, Applied::Changed, "{file}: expected the edit to change the entry");

        // A counter is a poor random source and a fine one here: the seeds only have to differ
        // from the file's own.
        let mut counter = 0x40_u8;
        let mut fill = |buffer: &mut [u8]| {
            for byte in buffer {
                counter = counter.wrapping_add(1);
                *byte = counter;
            }
            Ok(())
        };
        let saved = editor.save(&composite, &TransformLimits::default(), &mut fill).unwrap();

        let saved_header = Header::parse(&saved.bytes).unwrap();
        let after = Database::open(&saved.bytes, &saved_header, &saved.transformed).unwrap();
        assert_eq!(
            (saved_header.cipher(), saved_header.compression(), saved_header.version()),
            (header.cipher(), header.compression(), header.version()),
            "{file}: expected the cipher, compression and version of the original"
        );
        assert_eq!(
            saved_header.kdf(),
            header.kdf(),
            "{file}: expected the key derivation of the original"
        );
        assert_ne!(
            saved_header.kdf_digest(),
            header.kdf_digest(),
            "{file}: expected new seeds in the saved file"
        );

        let edited = entry(&after, "Example login");
        assert_eq!(edited.password().unwrap().expose(), "edited-password", "{file}");
        assert_eq!(
            Editor::open(&saved.bytes, &saved_header, &saved.transformed, &ParseLimits::default())
                .unwrap()
                .history_of(login.uuid)
                .len(),
            history_before + 1,
            "{file}: expected the old entry pushed to its history"
        );
        let attachments = |entry: &Entry| -> Vec<(String, Vec<u8>)> {
            entry.attachments.iter().map(|a| (a.name.clone(), a.data.expose().to_vec())).collect()
        };
        assert_eq!(attachments(edited), attachments(login), "{file}: attachments");
        assert_eq!(edited.tags, login.tags, "{file}: tags");
        assert_eq!(edited.times.creation, login.times.creation, "{file}: creation time");
        assert_eq!(edited.times.last_modification, Some(EXAMPLE_EXPIRES), "{file}: modified");
        // Every other entry, the SSH key attachments included, is what it was.
        for title in
            ["TOTP example", "Build server", "Deleted entry", "Deploy key", "Encrypted deploy key"]
        {
            let (was, is) = (entry(&before, title), entry(&after, title));
            let fields = |entry: &Entry| -> Vec<(String, String, bool)> {
                entry
                    .fields
                    .iter()
                    .map(|f| (f.key.clone(), f.value.expose().to_owned(), f.protected))
                    .collect()
            };
            assert_eq!(fields(is), fields(was), "{file}: fields of {title}");
            assert_eq!(attachments(is), attachments(was), "{file}: attachments of {title}");
            assert_eq!(is.group_path, was.group_path, "{file}: group of {title}");
            assert_eq!(is.in_recycle_bin, was.in_recycle_bin, "{file}: bin flag of {title}");
        }
        assert_eq!(after.name(), before.name(), "{file}: database name");
        assert_eq!(after.recycle_bin_uuid(), before.recycle_bin_uuid(), "{file}: recycle bin");
    }
}

/// `kdbx3-password-edited-by-chaveiro` (see the README): the editor's KDBX 3.1 output, which
/// `keepassxc-cli` opened and exported. It stays readable, and as the edit left it.
#[test]
fn a_kdbx_3_database_chaveiro_edited_reads_back_with_the_edit_and_all_else_kept() {
    let original = open("kdbx3-password.kdbx", &PASSWORD_ONLY).unwrap();
    let edited = open("kdbx3-password-edited-by-chaveiro.kdbx", &PASSWORD_ONLY).unwrap();
    assert_eq!((edited.version().major, edited.version().minor), (3, 1));

    let (was, is) = (entry(&original, "Example login"), entry(&edited, "Example login"));
    assert_eq!(is.password().unwrap().expose(), "edited-by-chaveiro");
    let attachments = |entry: &Entry| -> Vec<(String, Vec<u8>)> {
        entry.attachments.iter().map(|a| (a.name.clone(), a.data.expose().to_vec())).collect()
    };
    assert_eq!(attachments(is), attachments(was), "(edited entry): attachments");
    let added = entry(&edited, "Added by chaveiro");
    assert_eq!(
        added.attachment("added.txt").unwrap().data.expose(),
        b"attachment added by chaveiro\n"
    );
    assert!(
        entry(&edited, "TOTP example").in_recycle_bin,
        "(removed entry): expected it in the bin"
    );
    for title in ["Build server", "Deleted entry", "Deploy key", "Encrypted deploy key"] {
        let (was, is) = (entry(&original, title), entry(&edited, title));
        assert_eq!(attachments(is), attachments(was), "(attachments of {title})");
        assert_eq!(is.password().unwrap().expose(), was.password().unwrap().expose(), "{title}");
    }
}

/// The two `kdbx4-keepassxc-history-full` databases (see the README): KeePassXC wrote the first,
/// with an entry whose history already holds `HistoryMaxItems` (3) items, an attachment,
/// custom strings, entry and database custom data and tags. chaveiro edited it to make the
/// second, and `keepassxc-cli` opened and exported both.
#[test]
fn a_database_chaveiro_edited_keeps_what_keepassxc_wrote_and_the_history_limit() {
    let rich = Uuid::from_bytes([0x11; 16]);
    let read = |name: &str| {
        let bytes = fixture(name);
        let header = Header::parse(&bytes).unwrap();
        let transformed =
            header.transform(&PASSWORD_ONLY.composite(), &TransformLimits::default()).unwrap();
        let database = Database::open(&bytes, &header, &transformed).unwrap();
        let editor = Editor::open(&bytes, &header, &transformed, &ParseLimits::default()).unwrap();
        (database, editor)
    };
    let (original, original_editor) = read("kdbx4-keepassxc-history-full.kdbx");
    let (edited, edited_editor) = read("kdbx4-keepassxc-history-full-edited-by-chaveiro.kdbx");

    let (was, is) = (entry(&original, "Rich login"), entry(&edited, "Rich login"));
    assert_eq!(
        (was.password().unwrap().expose(), is.password().unwrap().expose()),
        ("old-secret-1", "new-secret-2")
    );
    assert_eq!(
        (was.url(), is.url()),
        (Some("https://rich.example/v2"), Some("https://rich.example/v3"))
    );
    for kept in ["UserName", "Notes", "Account ID", "Security answer"] {
        let field =
            |entry: &Entry| entry.field(kept).map(|f| (f.value.expose().to_owned(), f.protected));
        assert_eq!(field(is), field(was), "(edited entry): expected {kept} unchanged");
    }
    assert_eq!(is.tags, was.tags, "(edited entry): tags");
    assert_eq!(
        is.attachment("hello.txt").unwrap().data.expose(),
        was.attachment("hello.txt").unwrap().data.expose(),
        "(edited entry): the attachment"
    );
    assert_eq!(
        entry(&edited, "Untouched").password().unwrap().expose(),
        "untouched-secret",
        "(other entry): expected it unchanged"
    );
    // The history was at its limit: the oldest item went, the replaced state came in, and
    // the count stayed at the limit.
    assert_eq!(original_editor.history_of(rich).len(), 3, "(history before): the limit");
    assert_eq!(edited_editor.history_of(rich).len(), 3, "(history after): the limit");
    assert!(
        is.times.last_modification > was.times.last_modification,
        "(edited entry): expected a later modification time"
    );
}

#[test]
fn a_database_chaveiro_created_opens_with_keepassxc_2_7_defaults_and_its_content() {
    let name = "kdbx4-created-by-chaveiro.kdbx";
    let header = Header::parse(&fixture(name)).unwrap();
    assert_eq!(
        (header.version().major, header.cipher(), header.compression(), header.kdf()),
        (4, Cipher::Aes256Cbc, Compression::Gzip, Kdf::KEEPASSXC_DEFAULT)
    );
    let database = open(name, &PASSWORD_ONLY).unwrap();
    assert_eq!(database.name(), "Created by chaveiro");
    assert!(database.recycle_bin_enabled(), "{name}: expected the recycle bin on");
    let first = entry(&database, "First entry");
    assert_eq!(first.password().map(|password| password.expose()), Some("first-password"));
    assert_eq!(
        first.attachment("note.txt").map(|attachment| attachment.data.expose()),
        Some(&b"hello\n"[..])
    );
    let binned = entry(&database, "Binned entry");
    assert!(
        binned.in_recycle_bin && binned.group_path == ["Recycle Bin"],
        "{name}: expected \"Binned entry\" in the recycle bin | received: {:?}",
        binned.group_path
    );
}

#[test]
fn a_database_chaveiro_re_keyed_opens_with_the_new_key_only() {
    let name = "kdbx4-created-by-chaveiro-rekeyed.kdbx";
    let new_key = Credentials { password: Some(PASSWORD), key_file: Some("fixture-other.key") };
    let header = Header::parse(&fixture(name)).unwrap();
    assert_eq!(header.cipher(), Cipher::ChaCha20);
    assert!(
        matches!(header.kdf(), Kdf::Argon2 { variant: Argon2Variant::D, .. }),
        "{name}: expected Argon2d | received: {:?}",
        header.kdf()
    );
    let database = open(name, &new_key).unwrap();
    assert_eq!(database.name(), "Re-keyed by chaveiro");
    assert_eq!(
        entry(&database, "First entry").password().map(|password| password.expose()),
        Some("first-password")
    );
    let error = open(name, &PASSWORD_ONLY).err().unwrap_or_else(|| {
        panic!("{name}: expected WrongKey for the old key | received: it opened")
    });
    assert!(error.is_wrong_key(), "{name}: expected WrongKey | received: {error}");
}
