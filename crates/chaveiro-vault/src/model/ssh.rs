// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH key items: the shape checks of their public text, and a new item to write.
//!
//! The key itself is parsed by the SSH crate; here only the stored public key line and
//! fingerprint are checked, so a locked vault can list them with confidence. A new item is
//! written as the official clients write one (`CipherRequest`, `case CipherType.SshKey`,
//! in `bitwarden/clients` `libs/common/src/vault/models/request/cipher.request.ts`):
//! `sshKey` holds `privateKey`, `publicKey` and `keyFingerprint`, each an EncString under
//! the item key.

use std::fmt;

use rand_core::CryptoRng;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::login::{CustomField, encrypt_common};
use crate::crypto::CryptoError;
use crate::crypto::cipher::encrypt_field;
use crate::crypto::encoding::b64_decode;
use crate::crypto::keys::SymmetricKey;

/// The first line of the only private key format an item may store.
const OPENSSH_PRIVATE_KEY_HEADER: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";

/// The content of an SSH key item to create. The caller derives the public key line and
/// the fingerprint from the private key; this crate does not parse keys, and checks only
/// their shape.
///
/// The private key and the notes are wiped on drop and left out of `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SshKeyItem {
    /// The item name; must not be empty.
    pub name: String,
    /// The private key as an unencrypted OpenSSH PEM. It is stored encrypted under the
    /// item key, never under a passphrase of its own: the vault is what protects it.
    pub private_key: Zeroizing<String>,
    /// The public key line, `ssh-ed25519 AAAA…`, with the key's comment if it has one.
    pub public_key: String,
    /// The `SHA256:` fingerprint of the public key.
    pub fingerprint: String,
    /// Notes.
    pub notes: Option<Zeroizing<String>>,
    /// Custom fields, in order; the `chaveiro.*` ones carry the key's policy.
    pub fields: Vec<CustomField>,
    /// Shown among the favorites.
    pub favorite: bool,
    /// The id of the folder the item goes in, as the vault names it (for a KeePass database,
    /// the group's path); `None` for no folder.
    pub folder_id: Option<String>,
}

impl fmt::Debug for SshKeyItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyItem")
            .field("name", &self.name)
            .field("private_key", &"<redacted>")
            .field("public_key", &self.public_key)
            .field("fingerprint", &self.fingerprint)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("fields", &self.fields)
            .field("favorite", &self.favorite)
            .field("folder_id", &self.folder_id)
            .finish()
    }
}

/// Refuses an SSH key item whose texts do not have the shape the official clients store:
/// an unencrypted OpenSSH PEM, a public key line, a `SHA256:` fingerprint. The message
/// names the text, never its content.
pub(crate) fn check_ssh_key_item(item: &SshKeyItem) -> Result<(), String> {
    let pem = item.private_key.trim();
    if !pem.starts_with(OPENSSH_PRIVATE_KEY_HEADER) {
        return Err(
            "(SSH private key): expected an OpenSSH PEM (-----BEGIN OPENSSH PRIVATE KEY-----) \
             | received: another text"
                .to_owned(),
        );
    }
    check_public_key_line(&item.public_key)?;
    check_fingerprint(&item.fingerprint)?;
    Ok(())
}

/// The encrypted parts of a cipher request for `item`: `name`, `notes`, `fields` and
/// `sshKey`, every text an EncString under `key`, the item key.
pub(crate) fn encrypt_ssh_key(
    item: &SshKeyItem,
    key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> Result<Map<String, Value>, CryptoError> {
    let notes = item.notes.as_deref().map(String::as_str);
    let mut body = encrypt_common(&item.name, notes, &item.fields, key, rng)?;
    let private_key = encrypt_field(key, &item.private_key, rng)?;
    let public_key = encrypt_field(key, item.public_key.trim(), rng)?;
    let fingerprint = encrypt_field(key, item.fingerprint.trim(), rng)?;
    body.insert(
        "sshKey".into(),
        json!({"privateKey": private_key, "publicKey": public_key, "keyFingerprint": fingerprint}),
    );
    Ok(body)
}

const ALGORITHMS: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
];

/// Checks an OpenSSH public key line: `<algorithm> <base64 blob> [comment]`, with a known
/// algorithm, and a blob that starts with the same algorithm name, as the wire format
/// requires. Returns the trimmed line.
pub(crate) fn check_public_key_line(line: &str) -> Result<&str, String> {
    let line = line.trim();
    let mut parts = line.split_whitespace();
    let (Some(algorithm), Some(blob)) = (parts.next(), parts.next()) else {
        return Err(format!(
            "(SSH public key): expected <algorithm> <base64> [comment] | received: {} words",
            line.split_whitespace().count()
        ));
    };
    if !ALGORITHMS.contains(&algorithm) {
        return Err(format!(
            "(SSH public key): expected a known key algorithm | received: {:?}",
            algorithm.chars().take(40).collect::<String>()
        ));
    }
    let bytes = b64_decode("SSH public key blob", blob).map_err(|error| error.to_string())?;
    let name_length = bytes
        .get(..4)
        .and_then(|prefix| <[u8; 4]>::try_from(prefix).ok())
        .map(u32::from_be_bytes)
        .and_then(|length| usize::try_from(length).ok());
    let name =
        name_length.and_then(|length| length.checked_add(4)).and_then(|end| bytes.get(4..end));
    if name != Some(algorithm.as_bytes()) {
        return Err(format!(
            "(SSH public key blob): expected to start with the name {algorithm} | received: {} bytes that do not",
            bytes.len()
        ));
    }
    Ok(line)
}

/// Checks a fingerprint of the form `SHA256:` and 43 unpadded base64 characters.
pub(crate) fn check_fingerprint(text: &str) -> Result<&str, String> {
    let text = text.trim();
    let digest = text.strip_prefix("SHA256:").unwrap_or_default();
    let decoded = b64_decode("SSH fingerprint", digest).ok();
    if digest.len() == 43 && decoded.is_some_and(|bytes| bytes.len() == 32) {
        Ok(text)
    } else {
        Err(format!(
            "(SSH fingerprint): expected SHA256:<43 base64 characters> | received: {} characters",
            text.chars().count()
        ))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::cipher::decrypt_field;
    use crate::crypto::test_rng::HashRng;

    // A made-up Ed25519 public key: the blob has the real layout (name, then 32 bytes).
    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlVkXwN8YFfq+GJ5d3iGjc5dFTKDtTKSI3ef9wEj9rS test@chaveiro";
    /// A fingerprint of the right shape.
    pub(crate) const FINGERPRINT: &str = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
    /// Stands in for the private key, none of which may show up in a request.
    pub(crate) const PRIVATE_BODY: &str = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAprivate";

    /// An SSH key item with a policy field, as the agent writes one.
    pub(crate) fn sample_ssh_key() -> SshKeyItem {
        SshKeyItem {
            name: "deploy key".into(),
            private_key: Zeroizing::new(format!(
                "{OPENSSH_PRIVATE_KEY_HEADER}\n{PRIVATE_BODY}\n-----END OPENSSH PRIVATE KEY-----\n"
            )),
            public_key: ED25519.rsplit_once(' ').unwrap().0.to_owned(),
            fingerprint: FINGERPRINT.into(),
            notes: Some(Zeroizing::new("ssh notes".into())),
            fields: vec![CustomField::text("chaveiro.gate", "none")],
            favorite: true,
            folder_id: None,
        }
    }

    #[test]
    fn an_ssh_key_item_is_encrypted_as_the_official_clients_write_one() {
        let mut rng = HashRng::new(21);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let item = sample_ssh_key();
        let body = Value::Object(encrypt_ssh_key(&item, &key, &mut rng).unwrap());
        let serialized = body.to_string();
        for plain in
            [PRIVATE_BODY, "deploy key", "ssh notes", "chaveiro.gate", "AAAAC3Nza", "SHA256"]
        {
            assert!(
                !serialized.contains(plain),
                "(request body): expected no plaintext | received: {plain:?} in it"
            );
        }
        let text =
            |value: &Value| decrypt_field(&key, value.as_str().unwrap()).unwrap().to_string();
        let ssh = &body["sshKey"];
        assert_eq!(text(&ssh["privateKey"]), item.private_key.as_str());
        assert_eq!(text(&ssh["publicKey"]), item.public_key);
        assert_eq!(text(&ssh["keyFingerprint"]), FINGERPRINT);
        assert_eq!(text(&body["name"]), "deploy key");
        assert_eq!(text(&body["notes"]), "ssh notes");
        assert_eq!(text(&body["fields"][0]["name"]), "chaveiro.gate");
        assert_eq!(body["fields"][0]["type"], 0);
        assert!(body.get("login").is_none(), "(request body): expected no login object");
        let debug = format!("{item:?}");
        assert!(
            !debug.contains(PRIVATE_BODY) && !debug.contains("ssh notes"),
            "(Debug): expected no secret | received: {debug}"
        );
    }

    #[test]
    fn an_ssh_key_item_of_the_wrong_shape_is_named_without_its_content() {
        assert_eq!(check_ssh_key_item(&sample_ssh_key()), Ok(()));
        let rsa_pem = SshKeyItem {
            private_key: Zeroizing::new(format!("-----BEGIN RSA PRIVATE KEY-----\n{PRIVATE_BODY}")),
            ..sample_ssh_key()
        };
        let error = check_ssh_key_item(&rsa_pem).unwrap_err();
        assert!(!error.contains(PRIVATE_BODY), "(error): expected no key material | {error}");
        assert!(error.starts_with("(SSH private key): expected an OpenSSH PEM"), "{error}");
        let no_line = SshKeyItem { public_key: "ssh-ed25519".into(), ..sample_ssh_key() };
        assert!(check_ssh_key_item(&no_line).unwrap_err().starts_with("(SSH public key)"));
        let md5 = SshKeyItem { fingerprint: "MD5:aa:bb".into(), ..sample_ssh_key() };
        assert!(check_ssh_key_item(&md5).unwrap_err().starts_with("(SSH fingerprint)"));
    }

    #[test]
    fn accepts_a_well_formed_line_and_fingerprint() {
        assert_eq!(check_public_key_line(&format!("  {ED25519}\n")).unwrap(), ED25519);
        let without_comment = ED25519.rsplit_once(' ').unwrap().0;
        assert_eq!(check_public_key_line(without_comment).unwrap(), without_comment);
        let fingerprint = "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8";
        assert_eq!(check_fingerprint(fingerprint).unwrap(), fingerprint);
    }

    #[test]
    fn refuses_malformed_text() {
        assert_eq!(
            check_public_key_line("ssh-ed25519").unwrap_err(),
            "(SSH public key): expected <algorithm> <base64> [comment] | received: 1 words"
        );
        assert_eq!(
            check_public_key_line("ssh-foo AAAA").unwrap_err(),
            "(SSH public key): expected a known key algorithm | received: \"ssh-foo\""
        );
        let mismatched = ED25519.replace("ssh-ed25519 ", "ssh-rsa ");
        assert!(
            check_public_key_line(&mismatched)
                .unwrap_err()
                .starts_with("(SSH public key blob): expected to start with the name ssh-rsa"),
        );
        assert!(check_public_key_line("ssh-rsa !!!").unwrap_err().contains("standard base64"));
        for bad in
            ["MD5:aa:bb", "SHA256:short", "", "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8="]
        {
            assert!(
                check_fingerprint(bad).is_err(),
                "expected an error | received: Ok for {bad:?}"
            );
        }
    }
}
