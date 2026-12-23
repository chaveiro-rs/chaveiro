// SPDX-License-Identifier: GPL-3.0-or-later

//! The portable core of chaveiro: configuration, the per-key policy and the decision for
//! each use of a secret.
//!
//! Nothing here touches the operating system or the network, and the one cryptographic
//! primitive is the AES-256-GCM that [`seal`] seals secrets in memory with. The daemon feeds
//! the engine what it observed (where a request came from, whether the key is unlocked, who
//! can be asked) and acts on the answer.
//!
//! - [`config`]: the TOML file and its validation.
//! - [`policy`]: gate, retention, origins and how a local entry tightens a synced policy.
//! - [`synced_policy`]: the policy an SSH key item carries in its `chaveiro.*` custom fields.
//! - [`policy_change`]: what a policy edit changes, and whether it loosens the key.
//! - [`config_edit`]: a policy edit written into the configuration text, layout kept.
//! - [`config_loosening`]: what a reload loosens beyond the policies of served keys.
//! - [`engine`]: [`engine::decide`], the single place where "sign, ask or deny" is decided.
//! - [`kdf`]: what a key derivation costs, and which costs a vault source accepts.
//! - [`burst`]: grants behind "allow this process for 30 s".
//! - [`sign_session`]: longer grants for the file signatures of one terminal.
//! - [`refusal_pause`]: the short pause after the user refuses a dialog.
//! - [`quick_unlock`]: the warning and the names quick unlock shares between its parts.
//! - [`audit`]: the record written for every use and refusal.
//! - [`display_text`]: the characters a name from another program may not carry into a dialog.
//! - [`source_words`]: a vault's server or database as the dialogs, the terminal and the
//!   audit log show it.
//! - [`server_host`]: which hosts a server URL may name, and which are loopback.
//! - [`server_url_shape`]: a server URL taken apart and checked in one place, for the
//!   configuration and the vault client alike.
//! - [`secret`]: buffers for key material.
//! - [`seal`]: secrets kept encrypted in memory under a key a platform backend holds.
//! - [`vault_item`]: the kind of a vault item, its custom fields and the names of its secrets.
//! - [`timestamp`]: the RFC 3339 times of the audit log, written and read back.
//! - [`version_skew`]: how far apart the agent and the WSL listener may be.
//! - [`wsl_hello`]: how the WSL relay names the client a connection speaks for.

#![forbid(unsafe_code)]

pub mod audit;
pub mod burst;
pub mod config;
pub mod config_edit;
pub mod config_loosening;
pub mod display_text;
pub mod duration;
pub mod engine;
pub mod explanation;
pub mod kdf;
pub mod policy;
pub mod policy_change;
pub mod quick_unlock;
pub mod refusal_pause;
pub mod seal;
pub mod secret;
pub mod server_host;
pub mod server_url_shape;
pub mod settings_edit;
pub mod shortcut;
pub mod sign_session;
pub mod source_words;
pub mod synced_policy;
pub mod timestamp;
pub mod vault_item;
pub mod version_skew;
pub mod wsl_hello;
