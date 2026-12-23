// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon against a real Vaultwarden, through the vault client it ships with: a
//! login, a signature with a vault key, a sync, a lock and a logout, the items read one
//! field at a time, a login created, edited and trashed, and an SSH key made, served and
//! trashed. It runs only when
//! `CHAVEIRO_TEST_VAULTWARDEN_URL` is set (see
//! `crates/chaveiro-vault/tests/vaultwarden/README.md`) and prints a note otherwise.

// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use chaveiro_agent::daemon::{Daemon, Options, Replacements, StopReason};
use chaveiro_agent::vault::client::CredentialTokenStore;
use chaveiro_core::engine::Prompter;
use chaveiro_platform::credentials;
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Paths;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    CallError, Client, ErrorCode, Request, Response, SecretText, SshKeyMaterial, VaultCard,
    VaultCardChanges, VaultCustomField, VaultExportFormat, VaultFieldKind, VaultFieldSummary,
    VaultIdentity, VaultIdentityChanges, VaultIdentityFields, VaultImportFormat, VaultItem,
    VaultItemType, VaultListedCard, VaultListedIdentity, VaultLogin, VaultLoginChanges,
    VaultLoginMethod, VaultNewItem, VaultNewSshKey, VaultNote, VaultSshKeyPolicy, VaultState,
    VaultStatus,
};
use chaveiro_ssh::agent::{Approver, AskOutcome};
use chaveiro_ssh::key::PublicKeyInfo;
use chaveiro_ssh::security_key::Authenticator;
use chaveiro_ssh::security_key::testing::{KEY_HANDLE, ScriptedAuthenticator};
use chaveiro_ssh_parse::wire::{Reader, Writer};
use chaveiro_vault::account::TokenStore;
use chaveiro_vault::api::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// The same seeding the vault client's tests use.
#[path = "../../chaveiro-vault/tests/vaultwarden/seed.rs"]
mod seed;
#[path = "../../chaveiro-vault/tests/vaultwarden/seed_org.rs"]
mod seed_org;

/// A user who approves every dialog and types `0` when it asks for a secret.
struct TypesTheMasterPassword(String);

impl Approver for TypesTheMasterPassword {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let response = prompt::PromptResponse {
            id: request.id.clone(),
            decision: prompt::Decision::Approve,
            secret: request.ask.needs_secret().then(|| prompt::Secret::new(self.0.clone())),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        // Told the secret was wrong, this user types the same one again, until the agent
        // has had enough.
        loop {
            match respond(response.clone()) {
                prompt::Verdict::Accepted => return AskOutcome::Answered,
                prompt::Verdict::Cancelled => return AskOutcome::Cancelled,
                prompt::Verdict::Rejected { .. } => {}
            }
        }
    }
}

/// A daemon's directories and endpoints under the system temp dir, removed on drop.
struct Sandbox {
    directory: PathBuf,
    options: Options,
}

impl Sandbox {
    fn new(config: &str) -> Self {
        let unique = format!("chaveiro-daemon-vaultwarden-{}", seed::random_hex(6));
        let directory = Paths::sandbox_base_directory().join(&unique);
        let home = directory.join("home");
        fs::create_dir_all(&home).unwrap();
        // A test namespace of its own: the vault tokens this daemon stores never mix with a
        // real install's, and a run killed before its cleanup leaves recognisable entries.
        let paths = Paths::sandboxed(&directory, &unique).unwrap();
        let config_file = paths.config_file();
        fs::create_dir_all(config_file.parent().unwrap()).unwrap();
        fs::write(&config_file, config).unwrap();
        Self { directory, options: Options { paths, config_file, home } }
    }

    fn control(&self) -> Client<Stream> {
        Client::new(Stream::connect(&self.options.paths.control).unwrap())
    }

    /// Sends one ssh-agent request and returns the reply without its length.
    fn agent_request(&self, body: &[u8]) -> Vec<u8> {
        let mut stream = Stream::connect(&self.options.paths.agent).unwrap();
        let mut frame = Vec::new();
        Writer::new(&mut frame).string(body);
        stream.write_all(&frame).unwrap();
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length).unwrap();
        let mut reply = vec![0_u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut reply).unwrap();
        reply
    }

    /// The identities the agent lists: (public key blob, name).
    fn identities(&self) -> Vec<(Vec<u8>, String)> {
        let reply = self.agent_request(&[11]);
        let mut reader = Reader::new(&reply);
        assert_eq!(
            reader.u8("type").unwrap(),
            12,
            "(reply): expected IDENTITIES_ANSWER 12 | received: {reply:?}"
        );
        (0..reader.u32("count").unwrap())
            .map(|_| {
                (
                    reader.string("blob").unwrap().to_vec(),
                    reader.utf8("comment").unwrap().to_owned(),
                )
            })
            .collect()
    }

    /// Asks for a signature over a file digest, as `ssh-keygen -Y sign` does. Returns the
    /// type of the reply: 14 is a signature, 5 a refusal.
    fn sign_a_file_with(&self, key_blob: &[u8]) -> u8 {
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        let mut sign = Vec::new();
        Writer::new(&mut sign).u8(13).string(key_blob).string(&data).u32(0);
        self.agent_request(&sign)[0]
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.options.paths.audit_log()).unwrap_or_default()
    }
}

/// The names the vault client keeps its tokens under, as `chaveiro_vault::account` picks
/// them.
const VAULT_TOKEN_NAMES: [&str; 3] = ["session", "api-key", "remember-device"];

impl Sandbox {
    /// The store the daemon of this sandbox keeps its vault tokens in: Credential Manager
    /// on Windows, files under the state directory elsewhere, under names derived from
    /// this sandbox's cache directory.
    fn vault_tokens(&self) -> CredentialTokenStore {
        CredentialTokenStore::new(
            credentials::default_store(
                &self.options.paths.state_dir,
                &self.options.paths.credential_namespace,
            ),
            &self.options.paths.cache_dir.join("vault"),
        )
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // On Windows the tokens live in the user's Credential Manager, outside the
        // directory: delete this sandbox's own names, passed or failed, so no run leaves
        // entries behind. The names first, as the daemon's store reads them; then
        // everything else under the sandbox's test namespace, such as a name this test
        // never heard of. A run killed before this runs leaves entries under
        // `chaveiro-test-*`, which the nextest setup script sweeps on the next run.
        let tokens = self.vault_tokens();
        for name in VAULT_TOKEN_NAMES {
            let _ = tokens.delete(name);
        }
        let _ = credentials::delete_test_namespace(&self.options.paths.credential_namespace);
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn fixture(name: &str) -> String {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures").join(name);
    fs::read_to_string(path).unwrap()
}

/// An SSH key item holding the unencrypted fixture key `fixture_name`, with `fields`.
fn ssh_key_item(name: &str, fixture_name: &str, fields: &[Value]) -> Value {
    let public_key = fixture(&format!("{fixture_name}.pub")).trim().to_owned();
    let fingerprint = PublicKeyInfo::from_openssh_line(&public_key).unwrap().fingerprint;
    json!({
        "name": name,
        "sshKey": {
            "privateKey": fixture(fixture_name),
            "publicKey": public_key,
            "keyFingerprint": fingerprint,
        },
        "fields": fields,
    })
}

fn vault_of(response: Result<Response, CallError>) -> VaultStatus {
    match response {
        Ok(Response::Vault(vault)) => vault,
        other => panic!("expected the vault | received: {other:?}"),
    }
}

fn names(identities: &[(Vec<u8>, String)]) -> Vec<&str> {
    identities.iter().map(|(_, name)| name.as_str()).collect()
}

/// Regression for issue #109: vault tokens of earlier test runs piled up as
/// `chaveiro/vault.<hash>.session.0` in the user's Credential Manager. This sandbox keeps
/// them under a test namespace, and the store its daemon opens takes no other while a test
/// run is on. Needs no server.
#[test]
fn the_sandbox_keeps_its_vault_tokens_in_a_test_namespace() {
    let sandbox = Sandbox::new("");
    let namespace = &sandbox.options.paths.credential_namespace;
    assert!(
        namespace.starts_with(credentials::TEST_NAMESPACE_PREFIX),
        "(credential namespace of the sandbox): expected it to start with {} | received: \
         {namespace}",
        credentials::TEST_NAMESPACE_PREFIX
    );
    // The store the daemon opens with these paths, and so the one the tests read.
    let _ = sandbox.vault_tokens();
}

#[test]
fn a_login_serves_the_vault_keys_and_a_sync_brings_the_ones_added_since() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    // Signs for anyone on this machine once the vault is unlocked.
    let free = [seed::text("chaveiro.gate", "none")];
    seeded.create_item(5, &ssh_key_item("deploy", "id_ed25519_plain", &free));

    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();

    // A device that never saw the account serves nothing and cannot unlock.
    let before = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(
        (before.state, before.ssh_keys, before.synced_seconds_ago),
        (VaultState::LoggedOut, 0, None)
    );
    assert!(sandbox.identities().is_empty());
    match control.call(&Request::VaultUnlock) {
        Err(CallError::Refused(refusal)) => assert_eq!(refusal.code, ErrorCode::VaultLoggedOut),
        other => panic!("(unlock while logged out): expected a refusal | received: {other:?}"),
    }

    // The login takes the email from the configuration and the password from the dialog.
    let logged_in =
        vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    assert_eq!(
        (logged_in.state, logged_in.account.as_deref(), logged_in.ssh_keys),
        (VaultState::Unlocked, Some(seeded.email.as_str()), 1)
    );
    assert!(!logged_in.login_required);
    let identities = sandbox.identities();
    assert_eq!(names(&identities), ["deploy"]);
    assert_eq!(sandbox.sign_a_file_with(&identities[0].0), 14, "(gate none): expected a signature");

    // A key added in the web vault arrives with the next sync, under the default policy:
    // one click per use, which this user gives.
    seeded.create_item(5, &ssh_key_item("backup", "id_ed25519_plain_second", &[]));
    let synced = vault_of(control.call(&Request::VaultSync));
    assert_eq!((synced.ssh_keys, synced.sync_problem), (2, None));
    // By name, whatever order the server has the items in.
    let identities = sandbox.identities();
    assert_eq!(names(&identities), ["backup", "deploy"]);
    assert_eq!(sandbox.sign_a_file_with(&identities[0].0), 14, "(new key): expected a signature");

    // Locked, the keys are still listed, and a signature asks for the master password,
    // which unlocks the vault from the copy on the device.
    let locked = vault_of(control.call(&Request::VaultLock));
    assert_eq!((locked.state, locked.ssh_keys), (VaultState::Locked, 2));
    assert_eq!(names(&sandbox.identities()), ["backup", "deploy"]);
    assert_eq!(
        sandbox.sign_a_file_with(&identities[1].0),
        14,
        "(locked vault): expected a signature"
    );
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
    let audit = sandbox.audit();
    assert!(audit.contains(r#""action":"login""#), "received: {audit}");
    assert!(audit.contains(r#""approval":"master-password""#), "received: {audit}");

    // The account leaves the device, and its keys leave the agent.
    let logged_out = vault_of(control.call(&Request::VaultLogout));
    assert_eq!((logged_out.state, logged_out.ssh_keys), (VaultState::LoggedOut, 0));
    assert!(sandbox.identities().is_empty());
    assert!(
        !sandbox.options.paths.cache_dir.join("vault").join("index.json").exists(),
        "(logout): expected the offline copy removed"
    );
}

#[test]
fn the_items_of_the_vault_are_listed_and_read_one_field_at_a_time() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let login = json!({
        "name": "GitHub",
        "notes": "recovery codes are in the safe",
        "login": {
            "username": "ana",
            "password": "correct horse",
            "totp": "JBSWY3DPEHPK3PXP",
            "uris": [{"uri": "https://github.com", "match": null}],
        },
        "fields": [seed::hidden("Recovery", "4729-1180")],
    });
    let login_id = seeded.create_item(1, &login);
    seeded.create_item(5, &ssh_key_item("deploy", "id_ed25519_plain", &[]));

    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));

    let Response::VaultItems { items } =
        control.call(&Request::VaultItems { search: Some("git".into()), prompt: true }).unwrap()
    else {
        panic!("expected the items");
    };
    assert_eq!(
        items,
        [VaultItem {
            id: login_id.clone(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
            uris: vec!["https://github.com".into()],
            favorite: false,
            folder: None,
            filled_fields: Some(
                ["username", "uri", "password", "totp", "notes", "Recovery"]
                    .map(String::from)
                    .to_vec()
            ),
            custom_fields: Some(vec![VaultFieldSummary {
                name: "Recovery".into(),
                kind: VaultFieldKind::Hidden
            }]),
            // A personal login of an account at the security version this client writes.
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            attachments: Vec::new(),
        }]
    );

    let mut get = |item: &str, field: &str| match control.call(&Request::VaultGet {
        item: item.into(),
        field: field.into(),
        prompt: true,
    }) {
        Ok(Response::VaultField(value)) => value,
        other => panic!("({item} {field}): expected the field | received: {other:?}"),
    };
    assert_eq!(get("github", "password").value.expose(), "correct horse");
    assert_eq!(get(&login_id, "username").value.expose(), "ana");
    assert_eq!(get("GitHub", "Recovery").value.expose(), "4729-1180");
    assert_eq!(get("GitHub", "notes").value.expose(), "recovery codes are in the safe");
    let code = get("GitHub", "totp");
    assert!(
        code.value.expose().len() == 6 && code.value.expose().bytes().all(|b| b.is_ascii_digit()),
        "(totp): expected a 6-digit code | received: {} characters",
        code.value.expose().len()
    );
    assert!(matches!(code.seconds_remaining, Some(1..=30)), "received: {code:?}");
    assert!(get("deploy", "public-key").value.expose().starts_with("ssh-ed25519 "));
    let audit = sandbox.audit();
    assert!(!audit.contains("correct horse"), "(audit): expected no secret | received: {audit}");
}

#[test]
fn a_login_created_over_the_control_channel_reads_back_and_goes_to_the_trash() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let mut written = |request: &Request| match control.call(request) {
        Ok(Response::VaultWritten(written)) => written,
        other => panic!("({}): expected vault-written | received: {other:?}", request.name()),
    };

    let login = VaultLogin {
        name: "Mail".into(),
        username: Some("ana".into()),
        password: Some(SecretText::new("correct horse".into())),
        uris: vec!["https://mail.example.com".into()],
        fields: vec![VaultCustomField {
            name: "pin".into(),
            value: SecretText::new("4729".into()),
            hidden: Some(true),
            kind: None,
        }],
        ..VaultLogin::default()
    };
    let created = written(&Request::VaultCreateLogin { login });
    assert_eq!((created.item.as_str(), created.sync_problem.as_deref()), ("Mail", None));

    let changes =
        VaultLoginChanges { username: Some("ana.new".into()), ..VaultLoginChanges::default() };
    let edited = written(&Request::VaultEditLogin { item: "mail".into(), changes });
    assert_eq!(edited.item_id, created.item_id);

    let mut control = sandbox.control();
    let mut get = |item: &str, field: &str| match control.call(&Request::VaultGet {
        item: item.into(),
        field: field.into(),
        prompt: true,
    }) {
        Ok(Response::VaultField(value)) => value,
        other => panic!("({item} {field}): expected the field | received: {other:?}"),
    };
    assert_eq!(get("Mail", "password").value.expose(), "correct horse");
    assert_eq!(get(&created.item_id, "username").value.expose(), "ana.new");
    assert_eq!(get("Mail", "pin").value.expose(), "4729");

    let mut control = sandbox.control();
    let trashed = match control.call(&Request::VaultTrash { item: created.item_id.clone() }) {
        Ok(Response::VaultWritten(written)) => written,
        other => panic!("(vault-trash): expected vault-written | received: {other:?}"),
    };
    assert_eq!(trashed.item, "Mail");
    let Response::VaultItems { items } =
        control.call(&Request::VaultItems { search: None, prompt: true }).unwrap()
    else {
        panic!("expected the items");
    };
    assert!(items.is_empty(), "(after the trash): expected no item listed | received: {items:?}");

    let audit = sandbox.audit();
    let writes = audit.lines().filter(|line| line.contains(r#""action":"write""#)).count();
    assert_eq!(writes, 3, "(audit): expected a record per write | received: {audit}");
    for secret in ["correct horse", "4729", seeded.password.as_str()] {
        assert!(!audit.contains(secret), "(audit): expected no secret | received: {audit}");
    }
}

#[test]
fn folders_of_an_account_are_made_renamed_and_deleted_keeping_their_items() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let mut folder = |request: &Request| match control.call(request) {
        Ok(Response::VaultFolderWritten(written)) => {
            assert_eq!(written.sync_problem, None, "({})", request.name());
            written
        }
        other => panic!("({}): expected it written | received: {other:?}", request.name()),
    };

    folder(&Request::VaultFolderCreate { name: "Work".into(), parent: None });
    folder(&Request::VaultFolderRename { folder: "Work".into(), name: "Work/Mail".into() });
    let login = VaultLogin {
        name: "Mail".into(),
        folder: Some("Work/Mail".into()),
        ..VaultLogin::default()
    };
    let mut control = sandbox.control();
    let created = control.call(&Request::VaultCreateLogin { login });
    assert!(matches!(created, Ok(Response::VaultWritten(_))), "{created:?}");
    let mut control = sandbox.control();
    let removed = control.call(&Request::VaultFolderRemove { folder: "Work/Mail".into() });

    let Ok(Response::VaultFolderWritten(removed)) = removed else {
        panic!("(vault-folder-remove): expected it written | received: {removed:?}");
    };
    assert_eq!((removed.items, removed.items_kept), (1, true), "{removed:?}");
    let mut control = sandbox.control();
    let Ok(Response::VaultItems { items }) =
        control.call(&Request::VaultItems { search: None, prompt: true })
    else {
        panic!("(vault-items): expected the items");
    };
    let kept: Vec<_> = items.iter().map(|item| (item.name.as_str(), &item.folder)).collect();
    assert_eq!(kept, [("Mail", &None)]);
    let mut control = sandbox.control();
    let listed = control.call(&Request::VaultFolders { prompt: false });
    assert!(
        matches!(&listed, Ok(Response::VaultFolders { folders }) if folders.is_empty()),
        "{listed:?}"
    );
}

#[test]
fn a_search_finds_words_in_the_notes_and_text_fields_the_server_holds() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let field = |name: &str, value: &str, hidden| VaultCustomField {
        name: name.into(),
        value: SecretText::new(value.into()),
        hidden: Some(hidden),
        kind: None,
    };
    let login = VaultLogin {
        name: "Forge".into(),
        notes: Some(SecretText::new("Spare token in the blue drawer".into())),
        fields: vec![field("team", "Platform", false), field("seed", "walrus", true)],
        ..VaultLogin::default()
    };
    control.call(&Request::VaultCreateLogin { login }).unwrap();

    let mut found = |search: &str| match control
        .call(&Request::VaultSearch { search: search.into(), prompt: true })
    {
        Ok(Response::VaultItems { items }) => {
            items.into_iter().map(|item| item.name).collect::<Vec<_>>()
        }
        other => panic!("(vault-search {search}): expected the items | received: {other:?}"),
    };
    assert_eq!(found("platform DRAWER forge"), ["Forge"]);
    assert!(found("walrus").is_empty(), "(hidden field): expected no match");
    assert!(!sandbox.audit().contains("drawer"), "(audit): expected no word of the search");
}

#[test]
fn an_ssh_key_made_over_the_control_channel_is_served_with_its_policy_and_trashed() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let new_key = |name: &str, material: SshKeyMaterial| Request::VaultCreateSshKey {
        key: VaultNewSshKey {
            name: name.into(),
            material,
            notes: None,
            favorite: false,
            policy: VaultSshKeyPolicy { gate: Some("none".into()), ..VaultSshKeyPolicy::default() },
            folder: None,
        },
    };

    let generate = SshKeyMaterial::Generate { algorithm: "ed25519".into() };
    let created = match control.call(&new_key("laptop", generate)) {
        Ok(Response::VaultSshKeyCreated(created)) => created,
        other => panic!("(vault-create-ssh-key): expected the new key | received: {other:?}"),
    };
    assert_eq!(created.sync_problem, None);
    let public = PublicKeyInfo::from_openssh_line(&created.public_key).unwrap();
    assert_eq!(public.fingerprint, created.fingerprint);

    // Served at once, with gate none read back from the item's field: no dialog to sign.
    let identities = sandbox.identities();
    assert_eq!(names(&identities), ["laptop"]);
    assert_eq!(identities[0].0, public.blob);
    assert_eq!(sandbox.sign_a_file_with(&identities[0].0), 14, "(gate none): expected a signature");

    // An imported key is saved once; the same key again is refused, naming its item.
    let import =
        || SshKeyMaterial::Import { private_key: SecretText::new(fixture("id_ed25519_plain")) };
    let first = control.call(&new_key("deploy", import()));
    assert!(matches!(first, Ok(Response::VaultSshKeyCreated(_))), "received: {first:?}");
    match control.call(&new_key("again", import())) {
        Err(CallError::Refused(refusal)) => {
            assert_eq!(refusal.reason.as_deref(), Some("duplicate-key"));
            assert!(refusal.message.ends_with("the key of \"deploy\""), "{}", refusal.message);
        }
        other => panic!("(duplicate import): expected a refusal | received: {other:?}"),
    }

    let trashed = match control.call(&Request::VaultTrash { item: created.item_id.clone() }) {
        Ok(Response::VaultWritten(written)) => written,
        other => panic!("(vault-trash): expected vault-written | received: {other:?}"),
    };
    assert_eq!(trashed.item, "laptop");
    assert_eq!(names(&sandbox.identities()), ["deploy"]);
    let audit = sandbox.audit();
    assert!(audit.contains(&created.fingerprint), "(audit): expected the fingerprint | {audit}");
    assert!(!audit.contains("PRIVATE KEY"), "(audit): expected no key material | {audit}");
}

/// The text of the EncString at `value` of a stored item, under the item key it carries.
fn stored_text(seeded: &seed::Seeded, item: &Value, value: &Value) -> String {
    use chaveiro_vault::crypto::cipher::decrypt_field;
    use chaveiro_vault::crypto::keys::SymmetricKey;
    let wrapped = seed::field(item, "key").as_str().unwrap().parse().unwrap();
    let item_key = SymmetricKey::unwrap_with(&seeded.user_key, &wrapped).unwrap();
    let text =
        value.as_str().unwrap_or_else(|| panic!("expected an EncString | received: {value}"));
    decrypt_field(&item_key, text).unwrap().to_string()
}

#[test]
fn notes_cards_and_identities_are_written_and_a_restored_key_is_served_again() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let free = [seed::text("chaveiro.gate", "none")];
    let key_id = seeded.create_item(5, &ssh_key_item("deploy", "id_ed25519_plain", &free));
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let mut written = |request: &Request| match control.call(request) {
        Ok(Response::VaultWritten(written)) => written,
        other => panic!("({}): expected vault-written | received: {other:?}", request.name()),
    };

    let note = written(&Request::VaultCreateNote {
        note: VaultNote {
            name: "Wifi".into(),
            notes: Some(SecretText::new("correct horse".into())),
            ..VaultNote::default()
        },
    });
    let card = written(&Request::VaultCreateCard {
        card: VaultCard {
            name: "Visa".into(),
            brand: Some("Visa".into()),
            number: Some(SecretText::new("4111111111111111".into())),
            exp_month: Some("3".into()),
            exp_year: Some("2031".into()),
            // Not digits alone: three digits turn up by chance in the ids and paths of the
            // audit log, which the test searches for every secret.
            code: Some(SecretText::new("Q7Z".into())),
            fields: vec![
                VaultCustomField::of_kind(
                    "bank".into(),
                    SecretText::new("Example".into()),
                    VaultFieldKind::Text,
                ),
                VaultCustomField::of_kind(
                    "PIN".into(),
                    SecretText::new("W2580".into()),
                    VaultFieldKind::Hidden,
                ),
            ],
            ..VaultCard::default()
        },
    });
    let identity = written(&Request::VaultCreateIdentity {
        identity: VaultIdentity {
            name: "Ana".into(),
            identity: VaultIdentityFields {
                first_name: Some("Ana".into()),
                ssn: Some(SecretText::new("123-45-6789".into())),
                passport_number: Some(SecretText::new("X1234567".into())),
                ..VaultIdentityFields::default()
            },
            ..VaultIdentity::default()
        },
    });
    // A new PIN, a new checkbox, and the checkbox first.
    written(&Request::VaultEditCard {
        item: "visa".into(),
        changes: VaultCardChanges {
            exp_year: Some("2035".into()),
            fields: vec![
                VaultCustomField {
                    name: "PIN".into(),
                    value: SecretText::new("W1357".into()),
                    hidden: None,
                    kind: None,
                },
                VaultCustomField::of_kind(
                    "contactless".into(),
                    SecretText::new("true".into()),
                    VaultFieldKind::Boolean,
                ),
            ],
            field_order: Some(vec!["contactless".into(), "bank".into(), "PIN".into()]),
            ..VaultCardChanges::default()
        },
    });
    written(&Request::VaultEditIdentity {
        item: "Ana".into(),
        changes: VaultIdentityChanges {
            identity: VaultIdentityFields {
                city: Some("Lisbon".into()),
                ..VaultIdentityFields::default()
            },
            ..VaultIdentityChanges::default()
        },
    });

    // The server holds each as written, the edits over the rest.
    let stored = seeded.cipher(&note.item_id);
    assert_eq!(seed::field(&stored, "type"), 2);
    assert_eq!(stored_text(&seeded, &stored, seed::field(&stored, "notes")), "correct horse");
    let stored = seeded.cipher(&card.item_id);
    let on_card = seed::field(&stored, "card");
    assert_eq!(stored_text(&seeded, &stored, seed::field(on_card, "expYear")), "2035");
    assert_eq!(stored_text(&seeded, &stored, seed::field(on_card, "code")), "Q7Z");
    let card_fields: Vec<(String, i64, String)> = seed::field(&stored, "fields")
        .as_array()
        .unwrap()
        .iter()
        .map(|on_server| {
            (
                stored_text(&seeded, &stored, seed::field(on_server, "name")),
                seed::field(on_server, "type").as_i64().unwrap(),
                stored_text(&seeded, &stored, seed::field(on_server, "value")),
            )
        })
        .collect();
    assert_eq!(
        card_fields,
        [
            ("contactless".to_owned(), 2, "true".to_owned()),
            ("bank".to_owned(), 0, "Example".to_owned()),
            ("PIN".to_owned(), 1, "W1357".to_owned()),
        ],
        "(card fields): expected the edit's values in its order, the PIN still hidden"
    );
    let history = seed::field(&stored, "passwordHistory").as_array().unwrap();
    assert_eq!(
        history
            .iter()
            .map(|entry| stored_text(&seeded, &stored, &entry["password"]))
            .collect::<Vec<_>>(),
        ["PIN: W2580"],
        "(card history): expected the old PIN"
    );
    let stored = seeded.cipher(&identity.item_id);
    let on_identity = seed::field(&stored, "identity");
    assert_eq!(stored_text(&seeded, &stored, seed::field(on_identity, "city")), "Lisbon");
    assert_eq!(stored_text(&seeded, &stored, seed::field(on_identity, "ssn")), "123-45-6789");

    // The listing carries their plain fields, edits included, and none of their secrets.
    let mut control = sandbox.control();
    let Response::VaultItems { items } =
        control.call(&Request::VaultItems { search: None, prompt: true }).unwrap()
    else {
        panic!("expected the items");
    };
    let listed = |id: &str| {
        items
            .iter()
            .find(|item| item.id == id)
            .unwrap_or_else(|| panic!("(vault-items): expected item {id} listed"))
    };
    assert_eq!(
        listed(&card.item_id).card,
        Some(VaultListedCard {
            brand: Some("Visa".into()),
            exp_month: Some("3".into()),
            exp_year: Some("2035".into()),
            ..VaultListedCard::default()
        })
    );
    assert_eq!(
        listed(&identity.item_id).identity,
        Some(VaultListedIdentity {
            first_name: Some("Ana".into()),
            city: Some("Lisbon".into()),
            ..VaultListedIdentity::default()
        })
    );
    assert_eq!(
        (listed(&note.item_id).card.as_ref(), listed(&note.item_id).identity.as_ref()),
        (None, None)
    );
    let kinds: Vec<(&str, VaultFieldKind)> = listed(&card.item_id)
        .custom_fields
        .iter()
        .flatten()
        .map(|field| (field.name.as_str(), field.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("contactless", VaultFieldKind::Boolean),
            ("bank", VaultFieldKind::Text),
            ("PIN", VaultFieldKind::Hidden)
        ],
        "(vault-items): expected the card's fields listed in their new order"
    );
    let wire = serde_json::to_string(&items).unwrap();
    for secret in
        ["4111111111111111", "Q7Z", "123-45-6789", "X1234567", "correct horse", "W2580", "W1357"]
    {
        assert!(
            !wire.contains(secret),
            "(vault-items): expected no secret | received: {secret} in the listing"
        );
    }

    // The key goes to the trash, is listed there, and comes back served.
    written(&Request::VaultTrash { item: key_id.clone() });
    assert!(sandbox.identities().is_empty(), "(trashed key): expected it no longer served");
    let mut control = sandbox.control();
    let Response::VaultItems { items } =
        control.call(&Request::VaultTrashed { search: None, prompt: true }).unwrap()
    else {
        panic!("expected the trashed items");
    };
    let trashed: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(trashed, ["deploy"]);
    let restored = match control.call(&Request::VaultRestore { item: "deploy".into() }) {
        Ok(Response::VaultWritten(written)) => written,
        other => panic!("(vault-restore): expected vault-written | received: {other:?}"),
    };
    assert_eq!(restored.item_id, key_id);
    assert!(seed::field(&seeded.cipher(&key_id), "deletedDate").is_null());
    assert_eq!(names(&sandbox.identities()), ["deploy"], "(restored key): expected it served");

    let audit = sandbox.audit();
    assert!(audit.contains(r#""purpose":"restore""#), "(audit): expected the restore | {audit}");
    assert!(
        audit.contains(r#""purpose":"edit exp_year, field_order, PIN, contactless""#),
        "(audit): expected the card edit by field names | {audit}"
    );
    assert_no_secret_in_audit(
        &audit,
        &[
            "correct horse",
            "4111111111111111",
            "4111 1111 1111 1111",
            "Q7Z",
            "123-45-6789",
            "X1234567",
            "W2580",
            "W1357",
        ],
    );
}

/// Fails when a text field of any record of `audit` contains one of `secrets`. The
/// record's time, the server's id, the calling process and the hash of the record before
/// (`prev`) are left out: they come from elsewhere, and short digit runs turn up in them
/// by chance.
fn assert_no_secret_in_audit(audit: &str, secrets: &[&str]) {
    fn texts<'a>(value: &'a Value, found: &mut Vec<(String, &'a str)>, at: &str) {
        match value {
            Value::String(text) => found.push((at.to_owned(), text)),
            Value::Array(items) => items.iter().for_each(|item| texts(item, found, at)),
            Value::Object(fields) => {
                for (key, field) in fields {
                    if !["time", "subject_id", "process", "prev"].contains(&key.as_str()) {
                        texts(field, found, key);
                    }
                }
            }
            _ => {}
        }
    }
    for record in audit.lines() {
        let parsed: Value = serde_json::from_str(record).unwrap_or_else(|error| {
            panic!("(audit record): expected JSON | received: {error}: {record}")
        });
        let mut found = Vec::new();
        texts(&parsed, &mut found, "");
        for (key, text) in found {
            for secret in secrets {
                assert!(
                    !text.contains(secret),
                    "(audit {key}): expected no secret | received: one in {text:?}"
                );
            }
        }
    }
}

/// The vault tokens the daemon of `sandbox` holds, read through the store it uses
/// ([`Sandbox::vault_tokens`]). Reading the files alone would find nothing on Windows
/// whatever is left behind.
fn stored_vault_tokens(sandbox: &Sandbox) -> Vec<&'static str> {
    let store = sandbox.vault_tokens();
    VAULT_TOKEN_NAMES.into_iter().filter(|name| store.get(name).unwrap().is_some()).collect()
}

#[test]
fn an_api_key_login_survives_a_restart_and_a_logout_wipes_the_key() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    seeded.create_item(
        1,
        &json!({"name": "GitHub", "login": {"username": "ana", "password": "correct horse"}}),
    );
    let free = [seed::text("chaveiro.gate", "none")];
    seeded.create_item(5, &ssh_key_item("deploy", "id_ed25519_plain", &free));
    let answer = seed::call_ok(
        &url,
        Method::Post,
        "/api/accounts/api-key",
        Some(&seeded.access_token),
        &json!({"masterPasswordHash": seeded.password_hash.as_str()}),
    );
    let client_id = format!("user.{}", seeded.user_id);
    let client_secret = seed::field(&answer, "apiKey").as_str().unwrap().to_owned();
    let login = Request::VaultLoginApiKey {
        client_id: SecretText::new(client_id.clone()),
        client_secret: SecretText::new(client_secret.clone()),
        accept_kdf_change: false,
    };

    // No email in the configuration: the key names the account.
    let config = format!("[vault]\nserver = \"{url}\"\n");
    let sandbox = Sandbox::new(&config);
    let start = || {
        let user = TypesTheMasterPassword(seeded.password.clone());
        let replacements =
            Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
        Daemon::start_replacing(&sandbox.options, replacements).unwrap()
    };
    let daemon = start();
    let mut control = sandbox.control();
    let logged_in = vault_of(control.call(&login));
    assert_eq!(
        (logged_in.state, logged_in.account.as_deref(), logged_in.login_method),
        (VaultState::Unlocked, Some(seeded.email.as_str()), Some(VaultLoginMethod::ApiKey))
    );
    let Response::VaultItems { items } =
        control.call(&Request::VaultItems { search: Some("git".into()), prompt: true }).unwrap()
    else {
        panic!("expected the items");
    };
    assert_eq!(items.iter().map(|item| item.name.as_str()).collect::<Vec<_>>(), ["GitHub"]);
    let identities = sandbox.identities();
    assert_eq!(sandbox.sign_a_file_with(&identities[0].0), 14, "(vault key): expected a signature");
    let audit = sandbox.audit();
    assert!(audit.contains(r#""approval":"api-key+master-password""#), "received: {audit}");
    for secret in [client_id.as_str(), client_secret.as_str(), seeded.password.as_str()] {
        assert!(!audit.contains(secret), "(audit): expected no secret | received: {audit}");
    }
    let stored = stored_vault_tokens(&sandbox);
    assert!(
        stored.contains(&"api-key"),
        "(credential store): expected the key stored | received: {stored:?}"
    );
    drop(control);
    // As at the end of a process: the keys are wiped and the sockets removed.
    daemon.stopper().stop(StopReason::Requested);
    let stopped = daemon.wait();
    assert!(matches!(stopped, StopReason::Requested), "received: {stopped:?}");

    // A new daemon: logged in by the key, locked; the master password unlocks it and a
    // sync goes through without the key being typed again.
    let _daemon = start();
    let mut control = sandbox.control();
    let restarted = vault_of(control.call(&Request::VaultStatus));
    assert_eq!(
        (restarted.state, restarted.login_required, restarted.login_method),
        (VaultState::Locked, false, Some(VaultLoginMethod::ApiKey))
    );
    assert_eq!(vault_of(control.call(&Request::VaultUnlock)).state, VaultState::Unlocked);
    let synced = vault_of(control.call(&Request::VaultSync));
    assert_eq!((synced.sync_problem, synced.login_required), (None, false));

    let logged_out = vault_of(control.call(&Request::VaultLogout));
    assert_eq!((logged_out.state, logged_out.login_method), (VaultState::LoggedOut, None));
    assert_eq!(
        stored_vault_tokens(&sandbox),
        Vec::<&str>::new(),
        "(logout): expected no vault credential left"
    );
}

#[test]
fn a_wrong_master_password_logs_nobody_in() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\n");
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword("not the password".to_owned());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();

    let login = Request::VaultLogin { email: Some(seeded.email.clone()), accept_kdf_change: false };
    match control.call(&login) {
        Err(CallError::Refused(refusal)) => {
            assert_eq!(refusal.code, ErrorCode::NotApproved, "received: {refusal}");
        }
        other => panic!("(wrong password): expected a refusal | received: {other:?}"),
    }
    assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
    let audit = sandbox.audit();
    assert!(audit.contains(r#""action":"login""#), "received: {audit}");
    assert!(!audit.contains(r#""outcome":"allowed""#), "received: {audit}");
}

#[test]
fn an_imported_file_is_stored_by_the_server_and_not_stored_again() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let file = sandbox.options.paths.audit_log().with_file_name("import.csv");
    fs::write(
        &file,
        "name,username,password,url,folder\n\
         Mail,ana,correct horse,https://mail.example.com,Imported\n\
         Bank,ana,pw-4729,https://bank.example.com,Imported\n",
    )
    .unwrap();
    let request = Request::VaultImport {
        file: file.to_string_lossy().into_owned(),
        format: VaultImportFormat::Csv,
        columns: Vec::new(),
        duplicates: false,
        dry_run: false,
        prompt: false,
    };
    let mut import = || match control.call(&request) {
        Ok(Response::VaultImport(report)) => report,
        other => panic!("(vault-import): expected a report | received: {other:?}"),
    };

    let first = import();
    assert!(first.imported && first.sync_problem.is_none(), "(first import): {first:?}");
    let second = import();

    assert_eq!((second.imported, second.counts.duplicates), (false, 2), "{second:?}");
    let mut control = sandbox.control();
    let Ok(Response::VaultField(password)) = control.call(&Request::VaultGet {
        item: "Bank".into(),
        field: "password".into(),
        prompt: true,
    }) else {
        panic!("(Bank password): expected the field");
    };
    assert_eq!(password.value.expose(), "pw-4729");

    let out = file.with_file_name("export.json");
    let exported = control.call(&Request::VaultExport {
        file: out.to_string_lossy().into_owned(),
        format: VaultExportFormat::BitwardenJson,
        unencrypted: true,
    });
    let Ok(Response::VaultExport(report)) = exported else {
        panic!("(vault-export): expected a report | received: {exported:?}");
    };
    assert_eq!((report.counts.logins, report.counts.new_folders), (2, 1), "{report:?}");
    let written = fs::read_to_string(&out).unwrap();
    assert!(written.contains("pw-4729") && written.contains("Imported"), "(export): {written}");
    let audit = sandbox.audit();
    assert_no_secret_in_audit(&audit, &["correct horse", "pw-4729", seeded.password.as_str()]);
}

#[test]
fn an_imported_password_history_is_stored_by_the_server_and_read_back() {
    let Some(url) = seed::server_url() else { return };
    let seeded = seed::register(&url);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let file = sandbox.options.paths.audit_log().with_file_name("history.json");
    let history = json!([
        {"password": "newer-one", "lastUsedDate": "2026-05-01T00:00:00.000Z"},
        {"password": "older-one", "lastUsedDate": "2026-01-01T00:00:00.000Z"}
    ]);
    let export = json!({"encrypted": false, "items": [{
        "type": 1, "name": "Mail", "login": {"password": "current"}, "passwordHistory": history
    }]});
    fs::write(&file, export.to_string()).unwrap();
    let imported = control.call(&Request::VaultImport {
        file: file.to_string_lossy().into_owned(),
        format: VaultImportFormat::BitwardenJson,
        columns: Vec::new(),
        duplicates: false,
        dry_run: false,
        prompt: false,
    });
    assert!(
        matches!(&imported, Ok(Response::VaultImport(report)) if report.imported),
        "(vault-import): expected it imported | received: {imported:?}"
    );

    let out = file.with_file_name("again.json");
    let exported = control.call(&Request::VaultExport {
        file: out.to_string_lossy().into_owned(),
        format: VaultExportFormat::BitwardenJson,
        unencrypted: true,
    });
    assert!(matches!(exported, Ok(Response::VaultExport(_))), "received: {exported:?}");
    let written: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    // The server writes the dates with microseconds.
    let stored: Vec<(&str, &str)> = written["items"][0]["passwordHistory"]
        .as_array()
        .unwrap()
        .iter()
        .map(|past| {
            let used = &past["lastUsedDate"].as_str().unwrap()[..10];
            (past["password"].as_str().unwrap(), used)
        })
        .collect();
    assert_eq!(stored, [("newer-one", "2026-05-01"), ("older-one", "2026-01-01")]);
}

/// The CBOR of a byte string under 256 bytes.
fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x58, u8::try_from(bytes.len()).unwrap()];
    out.extend_from_slice(bytes);
    out
}

/// Registers the credential of the scripted P-256 device for WebAuthn on `seeded`, as the web
/// vault would, with a "none" attestation.
fn register_security_key(seeded: &seed::Seeded) {
    let url = &seeded.url;
    let token = Some(seeded.access_token.as_str());
    let post = |path: &str, body: &Value| seed::call_ok(url, Method::Post, path, token, body);
    let password = json!({"masterPasswordHash": seeded.password_hash.as_str()});
    let verified = post("/api/two-factor/get-webauthn", &password);
    let verified = seed::field(&verified, "userVerificationToken").clone();
    let options =
        post("/api/two-factor/get-webauthn-challenge", &json!({"userVerificationToken": verified}));
    let challenge = options["options"]["challenge"].as_str().unwrap().to_owned();

    let line = fixture("id_ecdsa_p256.pub");
    let blob = STANDARD.decode(line.split_whitespace().nth(1).unwrap()).unwrap();
    let mut reader = Reader::new(&blob);
    reader.string("key type").unwrap();
    reader.string("curve").unwrap();
    let point = reader.string("point").unwrap();
    // COSE_Key: EC2, ES256, P-256, x, y.
    let mut key = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    key.extend(cbor_bytes(&point[1..33]));
    key.push(0x22);
    key.extend(cbor_bytes(&point[33..65]));

    let mut data = Sha256::digest(b"localhost").to_vec();
    // A touch, and attested credential data; counter 0 and no authenticator model.
    data.push(0x41);
    data.extend_from_slice(&[0; 4 + 16]);
    data.extend_from_slice(&u16::try_from(KEY_HANDLE.len()).unwrap().to_be_bytes());
    data.extend_from_slice(KEY_HANDLE);
    data.extend(key);
    let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData".to_vec();
    attestation.extend(cbor_bytes(&data));

    let client_data = json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": url,
        "crossOrigin": false,
    });
    post(
        "/api/two-factor/webauthn",
        &json!({
            "id": 1,
            "name": "scripted",
            "userVerificationToken": verified,
            "deviceResponse": {
                "id": URL_SAFE_NO_PAD.encode(KEY_HANDLE),
                "rawId": URL_SAFE_NO_PAD.encode(KEY_HANDLE),
                "type": "public-key",
                "response": {
                    "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.to_string()),
                },
            },
        }),
    );
}

#[test]
fn a_security_key_is_the_second_factor_of_a_login() {
    let Some(url) = seed::server_url() else {
        return;
    };
    // The compose file's DOMAIN is localhost, and the relying party has to be the server's host.
    let url = url.replace("//127.0.0.1", "//localhost");
    let seeded = seed::register(&url);
    register_security_key(&seeded);
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", seeded.email);
    let sandbox = Sandbox::new(&config);
    let device = Arc::new(ScriptedAuthenticator::ecdsa_p256());
    let user = TypesTheMasterPassword(seeded.password.clone());
    let replacements = Replacements {
        approver: Some(Box::new(user)),
        authenticator: Some(Arc::clone(&device) as Arc<dyn Authenticator>),
        ..Replacements::default()
    };
    let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();

    let logged_in = vault_of(
        sandbox.control().call(&Request::VaultLogin { email: None, accept_kdf_change: false }),
    );

    assert_eq!(logged_in.state, VaultState::Unlocked);
    let seen = device.seen();
    assert_eq!(seen.len(), 1, "(assertions): received: {seen:?}");
    assert_eq!(seen[0].application, "localhost");
    let audit = sandbox.audit();
    assert!(audit.contains("master-password+security-key"), "received: {audit}");
    drop(daemon);
}

/// The password of `item` as `owner` reads it back from the server, opened with the item's
/// own key when it has one.
fn shared_password(
    organization: &seed_org::Organization,
    owner: &seed::Seeded,
    item: &str,
) -> String {
    use chaveiro_vault::crypto::cipher::decrypt_field;
    use chaveiro_vault::crypto::keys::SymmetricKey;

    let stored = owner.cipher(item);
    let item_key = seed::field(&stored, "key").as_str().map(|wrapped| {
        SymmetricKey::unwrap_with(&organization.key, &wrapped.parse().unwrap()).unwrap()
    });
    let key = item_key.as_ref().unwrap_or(&organization.key);
    let password = seed::field(seed::field(&stored, "login"), "password").as_str().unwrap();
    decrypt_field(key, password).unwrap().to_string()
}

#[test]
fn organization_items_are_edited_and_trashed_as_far_as_the_member_may() {
    use chaveiro_vault::account::system_rng;
    use chaveiro_vault::crypto::keys::SymmetricKey;

    let Some(url) = seed::server_url() else { return };
    let owner = seed::register(&url);
    let organization = seed_org::Organization::create(&owner, "Acme");
    let own_key = SymmetricKey::generate_aes256_cbc_hmac(&mut system_rng());
    let plain = organization.create_login(&owner, "Plain", "first", None);
    let keyed = organization.create_login(&owner, "Keyed", "first", Some(&own_key));

    // (member, read only, hide passwords, may edit, may trash)
    for (who, read_only, hide, edits, trashes) in [
        ("editor", false, false, true, true),
        ("reader", true, false, false, false),
        ("editor without passwords", false, true, false, true),
    ] {
        let member = seed::register(&url);
        organization.add_member(&owner, &member, read_only, hide);
        let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", member.email);
        let sandbox = Sandbox::new(&config);
        let user = TypesTheMasterPassword(member.password.clone());
        let replacements =
            Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
        let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));

        for (name, item) in [("Plain", &plain), ("Keyed", &keyed)] {
            let before = shared_password(&organization, &owner, item);
            let changed = format!("by the {who}");
            let changes = VaultLoginChanges {
                password: Some(SecretText::new(changed.clone())),
                ..VaultLoginChanges::default()
            };
            let answer = control.call(&Request::VaultEditLogin { item: item.clone(), changes });
            let after = shared_password(&organization, &owner, item);
            if edits {
                assert!(
                    matches!(answer, Ok(Response::VaultWritten(_))),
                    "({who} edits {name}): expected vault-written | received: {answer:?}"
                );
                assert_eq!(after, changed, "({who} edits {name}): the owner reads it back");
                let stored = owner.cipher(item);
                assert_eq!(
                    seed::field(&stored, "organizationId").as_str(),
                    Some(organization.id.as_str()),
                    "({who} edits {name}): expected the item still the organization's"
                );
            } else {
                assert!(
                    matches!(answer, Err(CallError::Refused(ref error))
                        if error.message.contains(&organization.name)
                            || error.message.contains(&organization.id)),
                    "({who} edits {name}): expected a refusal | received: {answer:?}"
                );
                assert_eq!(after, before, "({who} edits {name}): expected no change");
            }
        }

        // Where the member may delete, the item goes to the trash and comes back.
        let answer = control.call(&Request::VaultTrash { item: plain.clone() });
        let deleted = || seed::field(&owner.cipher(&plain), "deletedDate").is_string();
        assert_eq!(
            (matches!(answer, Ok(Response::VaultWritten(_))), deleted()),
            (trashes, trashes),
            "({who} trashes): expected allowed = {trashes} | received: {answer:?}"
        );
        if trashes {
            let answer = control.call(&Request::VaultRestore { item: plain.clone() });
            assert!(
                matches!(answer, Ok(Response::VaultWritten(_))) && !deleted(),
                "({who} restores): expected the item back | received: {answer:?}"
            );
        }
    }

    // A reader brings nothing back from the trash.
    let reader = seed::register(&url);
    organization.add_member(&owner, &reader, true, false);
    seed::call_ok(
        &url,
        Method::Put,
        &format!("/api/ciphers/{plain}/delete"),
        Some(&owner.access_token),
        &Value::Null,
    );
    let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", reader.email);
    let sandbox = Sandbox::new(&config);
    let user = TypesTheMasterPassword(reader.password.clone());
    let replacements = Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
    let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
    let mut control = sandbox.control();
    vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
    let answer = control.call(&Request::VaultRestore { item: plain.clone() });
    assert!(
        matches!(answer, Err(CallError::Refused(ref error))
            if error.message.contains(&organization.id)),
        "(reader restores): expected a refusal | received: {answer:?}"
    );
    assert!(seed::field(&owner.cipher(&plain), "deletedDate").is_string(), "(reader restores)");
}

/// The owner of an organization and a member who may edit its collection each create an item
/// there, a member who may only read it is refused, and reads both items back.
#[test]
fn organization_items_are_created_by_those_who_may_and_read_by_the_others() {
    let Some(url) = seed::server_url() else { return };
    let owner = seed::register(&url);
    let organization = seed_org::Organization::create(&owner, "Acme");
    let editor = seed::register(&url);
    organization.add_member(&owner, &editor, false, false);
    let reader = seed::register(&url);
    organization.add_member(&owner, &reader, true, false);

    let start = |member: &seed::Seeded| {
        let config = format!("[vault]\nserver = \"{url}\"\nemail = \"{}\"\n", member.email);
        let sandbox = Sandbox::new(&config);
        let user = TypesTheMasterPassword(member.password.clone());
        let replacements =
            Replacements { approver: Some(Box::new(user)), ..Replacements::default() };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
        (sandbox, daemon, control)
    };
    let create = |item: VaultNewItem| Request::VaultCreateInCollections {
        organization: "Acme".into(),
        collections: vec!["Shared".into()],
        item,
    };
    let login = VaultNewItem::Login(VaultLogin {
        name: "By the owner".into(),
        password: Some(SecretText::new("owner's password".into())),
        ..VaultLogin::default()
    });
    let note = VaultNewItem::Note(VaultNote {
        name: "By the editor".into(),
        notes: Some(SecretText::new("editor's note".into())),
        ..VaultNote::default()
    });

    for (who, member, item) in [("owner", &owner, login), ("editor", &editor, note)] {
        let (_sandbox, _daemon, mut control) = start(member);
        let answer = control.call(&create(item));
        let Ok(Response::VaultWritten(written)) = answer else {
            panic!("({who} creates): expected vault-written | received: {answer:?}")
        };
        assert_eq!(written.sync_problem, None, "({who} creates): expected the sync after it");
        let stored = owner.cipher(&written.item_id);
        assert_eq!(
            seed::field(&stored, "organizationId").as_str(),
            Some(organization.id.as_str()),
            "({who} creates): expected the organization's item | received: {stored}"
        );
    }

    let (_sandbox, _daemon, mut control) = start(&reader);
    let listed = control.call(&Request::VaultCollections { prompt: true });
    assert!(
        matches!(listed, Ok(Response::VaultCollections { ref collections })
            if collections.is_empty()),
        "(reader's collections): expected none to add to | received: {listed:?}"
    );
    let refused = control.call(&create(VaultNewItem::Note(VaultNote {
        name: "By the reader".into(),
        ..VaultNote::default()
    })));
    assert!(
        matches!(refused, Err(CallError::Refused(ref error))
            if error.reason.as_deref() == Some("read-only-collection")),
        "(reader creates): expected a refusal | received: {refused:?}"
    );
    for (item, field, value) in [
        ("By the owner", "password", "owner's password"),
        ("By the editor", "notes", "editor's note"),
    ] {
        let answer = control.call(&Request::VaultGet {
            item: item.into(),
            field: field.into(),
            prompt: true,
        });
        let Ok(Response::VaultField(read)) = answer else {
            panic!("(reader reads {item}): expected the field | received: {answer:?}")
        };
        assert_eq!(read.value.expose(), value, "(reader reads {item})");
    }
}
