// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_proto::{
    AuditChainBreak, AuditChainProblem, ControlError, DaemonStatus, ErrorCode, ProblemKind,
};

use super::*;
use crate::cli::Command;
use crate::run::test_support::{ScriptedDaemon, a_problem, converse, in_json};
use crate::test_support::sample_status;

/// An agent of version `agent` whose last WSL listener, in the distribution Ubuntu,
/// reported `listener` and stands to it as `compatibility`: the daemon's answer to
/// `chaveiro status`.
fn fake_agent_with_wsl_listener(
    agent: &str,
    listener: Option<&str>,
    compatibility: chaveiro_proto::WslCompatibility,
) -> Response {
    Response::Status(Box::new(DaemonStatus {
        version: agent.into(),
        wsl_listeners: vec![chaveiro_proto::WslListener {
            distribution: Some("Ubuntu".into()),
            version: listener.map(str::to_owned),
            compatibility,
        }],
        ..sample_status()
    }))
}

/// A refusal for its origin of a signature asked from `origin` with the key `work`.
fn refused_record(time: SystemTime, origin: &str) -> AuditRecord {
    serde_json::from_value(serde_json::json!({
        "time": chaveiro_core::timestamp::rfc3339_utc(time),
        "action": "sign",
        "outcome": "refused",
        "reason": "origin-not-allowed",
        "subject": "work",
        "origin": origin,
    }))
    .unwrap()
}

#[test]
fn only_recent_origin_refusals_from_wsl_count() {
    let now = SystemTime::now();
    let old = now - WSL_REFUSAL_WINDOW - Duration::from_secs(60);
    let found = |record| refused_from_wsl(&[record], now);

    assert_eq!(found(refused_record(now, "wsl:Ubuntu")), ["work"]);
    assert_eq!(found(refused_record(now, "wsl")), ["work"]);
    assert!(found(refused_record(now, "container")).is_empty(), "(container)");
    assert!(found(refused_record(old, "wsl")).is_empty(), "(a day old)");
}

#[test]
fn status_says_which_key_refused_wsl_and_how_to_allow_it() {
    let status = Response::Status(Box::new(DaemonStatus {
        wsl_endpoint: Some(r"\\.\pipe\chaveiro-wsl".into()),
        ..sample_status()
    }));
    let tail =
        Response::AuditTail { records: vec![refused_record(SystemTime::now(), "wsl:Ubuntu")] };
    let (result, _, _) = converse(&Command::Status, &[status, tail]);
    let text = result.unwrap();
    assert!(
        text.contains("do not allow it: work.") && text.contains(r#"["local", "wsl"]"#),
        "(status): expected the refusal and the setting | received:\n{text}"
    );
}

fn status_text_of(response: Response) -> String {
    let (result, _, _) = converse(&Command::Status, &[response]);
    result.unwrap()
}

#[test]
fn status_warns_of_a_listener_one_release_from_the_agent_and_says_it_works() {
    use chaveiro_proto::WslCompatibility::Compatible;
    let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", Some("0.5.0"), Compatible));
    assert!(
        text.contains(
            "  listener  WSL \u{b7} Ubuntu runs chaveiro-wsl 0.5.0, the agent is 0.4.2: within one release, so it \
             still works; update the older one\n"
        ),
        "(status, listener 0.5.0 against agent 0.4.2): expected a warning row | received:\n{text}"
    );
}

#[test]
fn status_names_both_versions_of_a_listener_the_agent_refuses() {
    use chaveiro_proto::WslCompatibility::Refused;
    let text = status_text_of(fake_agent_with_wsl_listener("0.6.0", Some("0.4.1"), Refused));
    assert!(
        text.contains("runs chaveiro-wsl 0.4.1, the agent is 0.6.0: more than one release apart")
            && text
                .contains("its connections are refused; run `chaveiro wsl install` to update it\n"),
        "(status, listener 0.4.1 against agent 0.6.0): expected the refusal with both versions | received:\n{text}"
    );
    // The agent is the older one: it is the one to update.
    let text = status_text_of(fake_agent_with_wsl_listener("0.4.1", Some("0.6.0"), Refused));
    assert!(text.contains("update chaveiro-agent on Windows\n"), "received:\n{text}");
}

#[test]
fn status_does_not_warn_of_a_listener_of_the_same_version() {
    use chaveiro_proto::WslCompatibility::Same;
    let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", Some("0.4.2"), Same));
    assert!(!text.contains("listener"), "(same version): expected no row | received:\n{text}");
    let none = status_text_of(Response::Status(Box::new(sample_status())));
    assert!(!none.contains("listener"), "(no listener yet): expected no row | received:\n{none}");
}

#[test]
fn status_says_that_a_listener_without_a_version_is_from_before_the_check() {
    use chaveiro_proto::WslCompatibility::Unknown;
    let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", None, Unknown));
    assert!(
        text.contains("runs a chaveiro-wsl that reports no version, the agent is 0.4.2"),
        "received:\n{text}"
    );
}

#[test]
fn status_says_that_a_version_it_cannot_read_is_not_a_missing_one() {
    use chaveiro_proto::WslCompatibility::Unknown;
    for unreadable in ["soon", "0.4"] {
        let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", Some(unreadable), Unknown));
        assert!(
            text.contains(&format!("reports the version {unreadable}, which cannot be read")),
            "(listener version {unreadable:?}): expected it named as unreadable | received:\n{text}"
        );
        assert!(!text.contains("reports no version"), "received:\n{text}");
    }
}

#[test]
fn status_json_carries_each_listener_with_its_version_and_compatibility() {
    use chaveiro_proto::WslCompatibility::{Compatible, Refused};
    for (listener, compatibility, word) in
        [("0.5.0", Compatible, "compatible"), ("0.2.0", Refused, "refused")]
    {
        let response = fake_agent_with_wsl_listener("0.4.2", Some(listener), compatibility);
        let (result, _, _) = converse(in_json(&Command::Status), &[response]);
        let json: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            json["wsl_listeners"],
            serde_json::json!([{
                "distribution": "Ubuntu",
                "version": listener,
                "compatibility": word,
            }]),
            "(status --json, listener {listener} against agent 0.4.2)"
        );
        assert_eq!(json["version"], "0.4.2");
    }
    // An agent that has seen no listener leaves the field out, like one from before it.
    let (result, _, _) =
        converse(in_json(&Command::Status), &[Response::Status(Box::new(sample_status()))]);
    let json: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
    assert!(json.get("wsl_listeners").is_none(), "received: {json}");
}

/// `chaveiro log` against a daemon that gives `responses` in turn: what it printed, what
/// the daemon was sent, and the status.
fn logged_with(json: bool, responses: &[Response]) -> (Result<Logged, Failure>, String) {
    let mut client = ScriptedDaemon::answering_each(responses);
    let result = log(&mut client, Style::PLAIN, 7, json);
    (result, String::from_utf8(client.into_inner().received).unwrap())
}

fn one_break() -> AuditChainBreak {
    AuditChainBreak {
        file: "audit.jsonl".into(),
        line: Some(3),
        problem: AuditChainProblem::Mismatch,
        expected: "aa".into(),
        found: Some("bb".into()),
    }
}

#[test]
fn log_asks_for_the_entries_and_then_for_the_check_of_the_chain() {
    let (result, sent) = logged_with(
        true,
        &[Response::AuditTail { records: Vec::new() }, Response::AuditChain { breaks: Vec::new() }],
    );
    assert_eq!(
        result.unwrap(),
        Logged { listing: String::new(), findings: String::new(), chain_broken: false }
    );
    assert_eq!(
        sent,
        "{\"version\":1,\"request\":\"audit-tail\",\"limit\":7}\n\
         {\"version\":1,\"request\":\"audit-verify\"}\n"
    );
}

#[test]
fn log_reports_a_broken_chain_and_still_lists_the_entries() {
    let (result, _) = logged_with(
        false,
        &[
            Response::AuditTail { records: Vec::new() },
            Response::AuditChain { breaks: vec![one_break()] },
        ],
    );
    let logged = result.unwrap();
    assert_eq!(logged.listing, "The audit log is empty.\n");
    assert!(logged.chain_broken, "(chain with a break): expected it reported as broken");
    assert!(
        logged
            .findings
            .contains("audit.jsonl line 3: expected the hash of the line before it to be aa"),
        "received: {}",
        logged.findings
    );
}

#[test]
fn log_lists_the_entries_of_an_agent_that_cannot_check_the_chain() {
    let older = Response::Error(ControlError::new(
        ErrorCode::UnknownRequest,
        "(request): expected one of the known | received: \"audit-verify\"",
    ));
    let (result, _) = logged_with(false, &[Response::AuditTail { records: Vec::new() }, older]);
    let logged = result.unwrap();
    assert_eq!(logged.listing, "The audit log is empty.\n");
    assert!(!logged.chain_broken, "(an agent that cannot check): expected no verdict");
    assert!(
        logged.findings.starts_with("The agent is older than the hash chain"),
        "received: {}",
        logged.findings
    );
}

#[test]
fn log_fails_on_an_answer_of_another_kind() {
    let (result, _) = logged_with(false, &[Response::Stopping]);
    assert!(
        matches!(result, Err(Failure::UnexpectedAnswer { request: "audit-tail" })),
        "received: {result:?}"
    );
    let (result, _) =
        logged_with(false, &[Response::AuditTail { records: Vec::new() }, Response::Stopping]);
    assert!(
        matches!(result, Err(Failure::UnexpectedAnswer { request: "audit-verify" })),
        "received: {result:?}"
    );
}

#[test]
fn reload_prints_a_refusal_whole() {
    let (result, _, notices) =
        converse(&Command::Reload, &[Response::Reloaded { keys: 1, problems: Vec::new() }]);
    assert_eq!(result.unwrap(), "Configuration reloaded: 1 key served.\n");
    // The notice is main's to print, once the file is known to read.
    assert!(notices.is_empty(), "received: {notices:?}");

    let refused = "(reload): expected an approval of what it loosens in the dialog | \
                   received: the dialog was denied\nThe agent keeps the configuration in force.";
    let (result, _, _) = converse(
        &Command::Reload,
        &[Response::Error(
            ControlError::new(ErrorCode::NotApproved, refused).with_reason("user-denied"),
        )],
    );
    assert_eq!(result.unwrap_err().to_string(), refused);
}

#[test]
fn a_reload_that_leaves_problems_says_so_for_the_exit_status() {
    let problem = a_problem(Some(ProblemKind::Key), "old");
    let mut client = ScriptedDaemon::answering_each(&[
        Response::Reloaded { keys: 1, problems: vec![problem] },
        Response::Reloaded { keys: 1, problems: Vec::new() },
    ]);

    let with_problem = reload(&mut client, Style::PLAIN).unwrap();
    assert!(with_problem.problems_left, "(problems left): expected true");
    assert_eq!(
        with_problem.report,
        "Configuration reloaded: 1 key served.\n\nproblems\n  old  not found\n"
    );

    let clean = reload(&mut client, Style::PLAIN).unwrap();
    assert!(!clean.problems_left, "(problems left): expected false");
    assert_eq!(clean.report, "Configuration reloaded: 1 key served.\n");

    let failure = reload(&mut ScriptedDaemon::answering(&Response::Stopping), Style::PLAIN);
    assert_eq!(
        failure.unwrap_err().to_string(),
        "(control response): expected the answer to \"reload\" | received: an answer of another kind"
    );
}

#[test]
fn the_reload_notice_waits_for_a_configuration_that_reads() {
    let directory = ScratchDirectory::created("reload-notice");
    let file = directory.path().join("config.toml");

    std::fs::write(&file, "[agent]\nprompt_timeout = \"30s\"\n").unwrap();
    let valid = reload_may_ask(&file);
    std::fs::write(&file, "[keys.work\npath = ").unwrap();
    let syntax_error = reload_may_ask(&file);
    std::fs::write(&file, "[keys.work]\npath = \"~/k\"\ngate = \"sometimes\"\n").unwrap();
    let bad_value = reload_may_ask(&file);
    std::fs::remove_file(&file).unwrap();
    let missing = reload_may_ask(&file);

    assert!(valid, "(valid file): expected the notice");
    assert!(!syntax_error, "(TOML syntax error): expected no notice");
    assert!(!bad_value, "(invalid gate): expected no notice");
    assert!(missing, "(no file): expected the notice, an empty configuration can loosen");
}

#[test]
fn the_reload_notice_is_judged_on_the_file_the_agent_reads() {
    let directory = ScratchDirectory::created("reload-notice-agent-file");
    let broken = directory.path().join("elsewhere.toml");
    std::fs::write(&broken, "[keys.work\npath = ").unwrap();
    let readable = directory.path().join("started-with.toml");
    std::fs::write(&readable, "[agent]\nprompt_timeout = \"30s\"\n").unwrap();
    let status_of = |file: &Path| {
        Response::Status(Box::new(DaemonStatus {
            config_file: file.display().to_string(),
            ..sample_status()
        }))
    };

    // The default file would not read, but this agent was started with another one.
    let mut client = ScriptedDaemon::answering(&status_of(&readable));
    let wanted = reload_notice_wanted(&mut client).unwrap();
    let sent = String::from_utf8(client.into_inner().received).unwrap();
    let mut client = ScriptedDaemon::answering(&status_of(&broken));
    let unwanted = reload_notice_wanted(&mut client).unwrap();
    let other = reload_notice_wanted(&mut ScriptedDaemon::answering(&Response::Stopping));

    assert!(wanted, "(agent's file {}): expected the notice", readable.display());
    assert_eq!(sent, "{\"version\":1,\"request\":\"status\"}\n");
    assert!(!unwanted, "(agent's file {}): expected no notice", broken.display());
    assert_eq!(
        other.unwrap_err().to_string(),
        "(control response): expected the answer to \"status\" | received: an answer of another kind"
    );
}
