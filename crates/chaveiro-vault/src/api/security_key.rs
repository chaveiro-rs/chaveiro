// SPDX-License-Identifier: GPL-3.0-or-later

//! A security key as the second step of a login: the server's WebAuthn challenge, the client
//! data the key signs and the answer the token endpoint takes.
//!
//! chaveiro is not a browser, so nothing but this module vouches for the origin the answer
//! names. It is the web vault of the server being logged into, and a challenge for any other
//! relying party is refused.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::ServerUrl;

/// The challenge of one login, for the keys the account registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityKeyChallenge {
    relying_party: String,
    /// The web vault of the server: `scheme://host[:port]`.
    origin: String,
    challenge: String,
    credential_ids: Vec<Vec<u8>>,
}

impl SecurityKeyChallenge {
    /// The challenge in `details`, the WebAuthn entry of a token error, from `server`.
    /// `None` when it does not name a relying party, a challenge and a credential.
    #[must_use]
    pub fn from_details(details: &Value, server: &ServerUrl) -> Option<Self> {
        let text = |name: &str| details.get(name).and_then(Value::as_str);
        let credential_ids: Vec<Vec<u8>> = details
            .get("allowCredentials")?
            .as_array()?
            .iter()
            .filter_map(|credential| credential.get("id")?.as_str())
            .filter_map(|id| URL_SAFE_NO_PAD.decode(id.trim_end_matches('=')).ok())
            .filter(|id| !id.is_empty())
            .collect();
        let challenge = text("challenge")?;
        if credential_ids.is_empty() || challenge.is_empty() {
            return None;
        }
        Some(Self {
            relying_party: text("rpId")?.to_owned(),
            origin: origin_of(server),
            challenge: challenge.to_owned(),
            credential_ids,
        })
    }

    /// The relying party the server names, for the dialog.
    #[must_use]
    pub fn relying_party(&self) -> &str {
        &self.relying_party
    }

    /// The ids of the account's credentials; never empty.
    #[must_use]
    pub fn credential_ids(&self) -> &[Vec<u8>] {
        &self.credential_ids
    }

    /// The client data the key is to sign.
    ///
    /// # Errors
    ///
    /// The relying party is not the host of the server: a key asked for it would answer a
    /// challenge that some other site can use.
    pub fn client_data(&self) -> Result<Vec<u8>, String> {
        let authority = self.origin.split_once("://").map_or("", |(_, rest)| rest);
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => host,
            _ => authority,
        };
        if !self.relying_party.eq_ignore_ascii_case(host) {
            return Err(format!(
                "(security key): expected the server to ask for its own host, {host} | received: \
                 the relying party {:?}",
                self.relying_party
            ));
        }
        // In the order the specification serializes it.
        let [challenge, origin] =
            [&self.challenge, &self.origin].map(|text| Value::from(text.as_str()));
        Ok(format!(
            r#"{{"type":"webauthn.get","challenge":{challenge},"origin":{origin},"crossOrigin":false}}"#
        )
        .into_bytes())
    }

    /// The second factor the token endpoint takes: the key's signature over `client_data`
    /// with the credential `credential_id`.
    #[must_use]
    pub fn answer(
        credential_id: &[u8],
        client_data: &[u8],
        authenticator_data: &[u8],
        signature: &[u8],
    ) -> String {
        let encoded = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        json!({
            "id": encoded(credential_id),
            "rawId": encoded(credential_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": encoded(authenticator_data),
                "clientDataJSON": encoded(client_data),
                "signature": encoded(signature),
            },
        })
        .to_string()
    }
}

/// The origin a browser gives the web vault at `server`.
fn origin_of(server: &ServerUrl) -> String {
    let text = server.as_str();
    let scheme = text.split_once("://").map_or("https", |(scheme, _)| scheme);
    let authority = server.authority().to_ascii_lowercase();
    let default_port = if scheme == "http" { ":80" } else { ":443" };
    format!("{scheme}://{}", authority.strip_suffix(default_port).unwrap_or(&authority))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(server: &str, relying_party: &str) -> SecurityKeyChallenge {
        let details = json!({
            "rpId": relying_party,
            "challenge": "c2VydmVyIGNoYWxsZW5nZQ",
            "allowCredentials": [{"type": "public-key", "id": "a2V5"}, {"id": "b3RoZXI="}],
        });
        SecurityKeyChallenge::from_details(&details, &ServerUrl::parse(server).unwrap()).unwrap()
    }

    #[test]
    fn the_client_data_names_the_web_vault_of_the_server() {
        for (server, origin) in [
            ("https://Vault.Example.com/", "https://vault.example.com"),
            ("https://vault.example.com:443/base", "https://vault.example.com"),
            ("https://vault.example.com:8443", "https://vault.example.com:8443"),
            ("http://localhost:8224", "http://localhost:8224"),
        ] {
            let relying_party =
                if server.contains("localhost") { "localhost" } else { "vault.example.com" };
            let data = challenge(server, relying_party).client_data().unwrap();
            let data: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(
                data,
                json!({
                    "type": "webauthn.get",
                    "challenge": "c2VydmVyIGNoYWxsZW5nZQ",
                    "origin": origin,
                    "crossOrigin": false,
                }),
                "({server})"
            );
        }
    }

    #[test]
    fn a_relying_party_that_is_not_the_server_is_refused() {
        for relying_party in ["example.com", "evil.example", "vault.example.com.evil.example", ""] {
            let error =
                challenge("https://vault.example.com", relying_party).client_data().unwrap_err();
            assert!(error.contains("its own host, vault.example.com"), "received: {error}");
        }
    }

    #[test]
    fn a_challenge_needs_a_relying_party_and_a_credential() {
        let server = ServerUrl::parse("https://a.example").unwrap();
        let whole = challenge("https://a.example", "a.example");
        assert_eq!(whole.relying_party(), "a.example");
        assert_eq!(whole.credential_ids(), [b"key".to_vec(), b"other".to_vec()]);
        for details in [
            json!({"challenge": "c", "allowCredentials": [{"id": "a2V5"}]}),
            json!({"rpId": "a.example", "allowCredentials": [{"id": "a2V5"}]}),
            json!({"rpId": "a.example", "challenge": "c", "allowCredentials": []}),
            json!({"rpId": "a.example", "challenge": "c", "allowCredentials": [{"id": "!"}]}),
        ] {
            let parsed = SecurityKeyChallenge::from_details(&details, &server);
            assert_eq!(parsed, None, "({details})");
        }
    }

    #[test]
    fn the_answer_carries_what_the_key_signed() {
        let answer = SecurityKeyChallenge::answer(b"key", b"{}", b"data", b"sig");
        let answer: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(answer["id"], "a2V5");
        assert_eq!(answer["rawId"], "a2V5");
        assert_eq!(answer["response"]["clientDataJSON"], "e30");
        assert_eq!(answer["response"]["authenticatorData"], "ZGF0YQ");
        assert_eq!(answer["response"]["signature"], "c2ln");
    }
}
