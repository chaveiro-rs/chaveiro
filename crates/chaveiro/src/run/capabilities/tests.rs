// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{Response, VaultState};

use super::*;
use crate::cli::Command;
use crate::render::Style;
use crate::run::execute;
use crate::run::test_support::ScriptedDaemon;
use crate::test_support::{sample_vault, status_with};

/// #208: `--vault` asks the agent whether it reads names, then sends the name with the
/// command's request; without `--vault` nothing extra is sent.
#[test]
fn a_named_vault_is_sent_with_the_request_to_an_agent_that_reads_names() {
    let status = status_with(Some(chaveiro_proto::capabilities()));
    let locked = Response::Vault(sample_vault(VaultState::Locked));
    let mut client = ScriptedDaemon::answering_each(&[status, locked.clone()]);
    name_the_vault(&mut client, Some("work")).unwrap();
    execute(&Command::VaultLock, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
    assert_eq!(
        String::from_utf8(client.into_inner().received).unwrap(),
        "{\"version\":1,\"request\":\"status\"}\n\
         {\"version\":1,\"vault\":\"work\",\"request\":\"vault-lock\"}\n"
    );

    let mut client = ScriptedDaemon::answering_each(&[locked]);
    name_the_vault(&mut client, None).unwrap();
    execute(&Command::VaultLock, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
    assert_eq!(
        String::from_utf8(client.into_inner().received).unwrap(),
        "{\"version\":1,\"request\":\"vault-lock\"}\n",
        "(no --vault): expected the request alone, for every vault"
    );
}

/// #208: an agent without `vault-names` answers for its one vault whatever the name,
/// so `--vault` naming another is refused before the command's request; naming
/// `default`, that one vault's, it goes ahead without the name.
#[test]
fn an_agent_that_does_not_read_names_is_refused_another_vault_before_anything_is_sent() {
    let older: Vec<String> = chaveiro_proto::capabilities()
        .into_iter()
        .filter(|name| name != capability::VAULT_NAMES)
        .collect();
    for capabilities in [Some(older), None] {
        let status = status_with(capabilities.clone());
        let mut client = ScriptedDaemon::answering_each(std::slice::from_ref(&status));
        let refused = name_the_vault(&mut client, Some("work")).unwrap_err();
        let message = refused.to_string();
        assert!(
            matches!(refused, Failure::OlderAgent(_))
                && message.starts_with(
                    "(--vault \"work\"): expected an agent that lists vault-names | \
                     received: one that does not, which serves one vault, called \
                     \"default\"; nothing was sent"
                ),
            "(agent listing {capabilities:?}): received {message}"
        );
        assert_eq!(
            String::from_utf8(client.into_inner().received).unwrap(),
            "{\"version\":1,\"request\":\"status\"}\n",
            "(agent listing {capabilities:?}): expected only the status asked"
        );

        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let mut client = ScriptedDaemon::answering_each(&[status, locked]);
        name_the_vault(&mut client, Some("default")).unwrap();
        execute(&Command::VaultLock, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        assert!(
            String::from_utf8(client.into_inner().received)
                .unwrap()
                .ends_with("{\"version\":1,\"request\":\"vault-lock\"}\n"),
            "(--vault default, agent listing {capabilities:?}): expected no name sent"
        );
    }
}
