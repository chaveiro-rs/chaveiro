// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_i18n::Language;
use chaveiro_proto::AuditEvent;

use super::*;
use crate::render::test_support::{
    SummerTimeAtSix, UnknownOffsets, assert_translated_around, records, rendered_in,
};

#[test]
fn audit_records_read_as_sentences_in_columns() {
    assert_eq!(
        audit_table(Style::PLAIN, &records(), &SummerTimeAtSix),
        "TIME                      RESULT   WHAT  KEY   FOR                               FROM                        HOW                 BY\n\
         12-07 14:36:40 UTC-03:00  allowed  sign  work  login tester at [localhost]:2222  local                       passphrase          ssh (46208)\n\
         12-07 14:36:41 UTC-03:00  refused  sign  work  signature git                     forwarded:[localhost]:2223  origin-not-allowed  -\n\
         12-07 16:00:00 UTC-02:00  allowed  lock  -     -                                 -                           screen-lock         -\n\
         12-07 16:05:00 UTC-02:00  allowed  lock  work  -                                 local                       user                chaveiro (5120)\n\
         12-07 16:10:00 UTC-02:00  allowed  lock  -     -                                 -                           expired             -\n"
    );
    assert_eq!(audit_table(Style::PLAIN, &[], &SummerTimeAtSix), "The audit log is empty.\n");
}

#[test]
fn a_log_with_signatures_refused_for_want_of_a_dialog_says_what_to_do() {
    let mut with_headless = records();
    with_headless[1].event.reason = Some("no-prompter".into());
    let text = audit_table(Style::PLAIN, &with_headless, &SummerTimeAtSix);
    assert!(
        text.ends_with(
            "\nno-prompter: no dialog could open. A key file: `chaveiro ssh unlock <key>` \
             asks for the passphrase in a terminal; a key with gate = \"none\" then signs \
             unattended. A key of the vault: `chaveiro vault unlock` asks for the master \
             password in a terminal; a key whose item says `chaveiro.gate` = `none` then \
             signs unattended.\n"
        ),
        "received:\n{text}"
    );
    // `ssh unlock` refuses a key of the vault (live run, issue 119): the hint names both.
    assert!(
        text.contains("A key of the vault: `chaveiro vault unlock`"),
        "(no-prompter footer): expected the way for a vault key | received:\n{text}"
    );
    assert!(!audit_table(Style::PLAIN, &records(), &SummerTimeAtSix).contains("no-prompter:"));
}

#[test]
fn a_log_time_is_local_with_its_offset_or_else_utc() {
    assert_eq!(
        short_time("2026-12-07T17:36:40.123Z", &SummerTimeAtSix),
        "12-07 14:36:40 UTC-03:00"
    );
    assert_eq!(short_time("2026-12-07T17:36:40.123Z", &UnknownOffsets), "12-07 17:36:40 UTC");
}

#[test]
fn time_of_another_shape_is_shown_as_it_is() {
    assert_eq!(short_time("yesterday", &SummerTimeAtSix), "yesterday");
    assert_eq!(short_time("", &SummerTimeAtSix), "");
}

#[test]
fn audit_json_is_one_record_per_line() {
    let lines = audit_json_lines(&records());
    assert_eq!(lines.lines().count(), records().len());
    assert!(
        lines.starts_with(
            r#"{"time":"2026-12-07T17:36:40.123Z","action":"sign","outcome":"allowed""#
        ),
        "received: {lines}"
    );
}

fn chain_break(problem: AuditChainProblem, line: Option<u64>) -> AuditChainBreak {
    AuditChainBreak {
        file: "audit.jsonl.1".into(),
        line,
        problem,
        expected: "3fa1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
        found: Some("99be01aa77665544".into()),
    }
}

#[test]
fn an_intact_chain_reports_nothing() {
    assert_eq!(audit_chain_report(Style::PLAIN, &[]), "");
}

#[test]
fn a_broken_chain_names_the_line_the_file_and_the_hashes() {
    let report = audit_chain_report(
        Style::PLAIN,
        &[
            chain_break(AuditChainProblem::Mismatch, Some(12)),
            chain_break(AuditChainProblem::Missing, Some(40)),
            chain_break(AuditChainProblem::Tail, None),
        ],
    );
    assert_eq!(
        report,
        "The audit log was changed after it was written: its hash chain breaks in 3 places.\n\
         \x20 audit.jsonl.1 line 12: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: 99be01aa77665544 (the line before it was edited, or lines between them were removed)\n\
         \x20 audit.jsonl.1 line 40: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: no hash (cut out: the lines before it carry one)\n\
         \x20 audit.jsonl.1 end: expected the newest line to hash to 3fa1c2d4e5f60718..., the one the agent wrote last | received: 99be01aa77665544 (lines were cut off the end of the log, or it was replaced)\n"
    );
}

#[test]
fn one_break_is_one_place_and_a_missing_hash_reads_as_none() {
    let tail = AuditChainBreak { found: None, ..chain_break(AuditChainProblem::Tail, None) };
    let report = audit_chain_report(Style::PLAIN, &[tail]);
    assert!(report.contains("breaks in 1 place.\n"), "received: {report}");
    assert!(report.contains("received: none ("), "received: {report}");
}

#[test]
fn every_outcome_and_action_has_a_word() {
    let outcomes = [
        (AuditOutcome::Allowed, "allowed"),
        (AuditOutcome::Denied, "denied"),
        (AuditOutcome::Refused, "refused"),
        (AuditOutcome::Failed, "failed"),
    ];
    for (outcome, word) in outcomes {
        assert_eq!(outcome_word(outcome).0, word);
    }
    let actions = [
        (AuditAction::Sign, "sign"),
        (AuditAction::Reveal, "reveal"),
        (AuditAction::Unlock, "unlock"),
        (AuditAction::Lock, "lock"),
        (AuditAction::Login, "login"),
        (AuditAction::Logout, "logout"),
        (AuditAction::Mutate, "mutate"),
        (AuditAction::Policy, "policy"),
        (AuditAction::Write, "write"),
        (AuditAction::Sync, "sync"),
        (AuditAction::Helper, "helper"),
        (AuditAction::Unknown, "unknown"),
    ];
    for (action, word) in actions {
        assert_eq!(action.as_str(), word);
    }
}

#[test]
fn a_record_from_a_newer_agent_is_listed_with_what_is_known() {
    let line = r#"{"time":"2026-12-08T10:00:00.000Z","action":"teleport","outcome":"postponed","subject":"work","purpose":"somewhere"}"#;
    let record: AuditRecord = serde_json::from_str(line).unwrap();
    let out = audit_table(Style::PLAIN, &[record], &SummerTimeAtSix);
    let row = out.lines().nth(1).unwrap_or_default();
    for part in ["unknown", "work", "somewhere"] {
        assert!(row.contains(part), "(log line): expected {part} | received: {row}");
    }
}

#[test]
fn a_policy_edit_shows_what_changed_and_how_it_was_approved() {
    let record = |outcome, approval: Option<&str>, reason: Option<&str>| AuditRecord {
        time: "2026-12-08T10:00:00.000Z".into(),
        event: AuditEvent {
            subject: Some("work".into()),
            purpose: Some("gate confirm → none; retain 8h → session".into()),
            origin: Some("local".into()),
            approval: approval.map(str::to_owned),
            reason: reason.map(str::to_owned),
            ..AuditEvent::new(AuditAction::Policy, outcome)
        },
    };
    let out = audit_table(
        Style::PLAIN,
        &[
            record(AuditOutcome::Allowed, Some("passphrase"), None),
            record(AuditOutcome::Denied, None, Some("user-denied")),
        ],
        &SummerTimeAtSix,
    );
    let lines: Vec<&str> = out.lines().collect();
    for (line, how) in [(lines[1], "passphrase"), (lines[2], "user-denied")] {
        for part in ["policy", "work", "gate confirm → none; retain 8h → session", how] {
            assert!(line.contains(part), "(log line): expected {part} | received: {line}");
        }
    }
}

#[test]
fn the_headline_of_a_broken_chain_counts_places_in_each_language() {
    let place = || chain_break(AuditChainProblem::Mismatch, Some(12));
    for (places, headline) in [(1, "se rompe em 1 ponto."), (2, "se rompe em 2 pontos.")] {
        let breaks: Vec<_> = (0..places).map(|_| place()).collect();
        let report = rendered_in(Language::BrazilianPortuguese, || {
            audit_chain_report(Style::PLAIN, &breaks)
        });
        assert!(
            report.lines().next().is_some_and(|first| first.ends_with(headline)),
            "(breaks {places}): expected a first line ending in {headline:?} | received:\n{report}"
        );
        // The line under it is a diagnostic, English in every language.
        assert!(
            report.contains("expected the hash of the line before it to be"),
            "(breaks {places}): expected the diagnostic line unchanged | received:\n{report}"
        );
    }
}

#[test]
fn the_audit_log_in_each_language_translates_the_frame_and_not_the_records() {
    assert_translated_around(
        "audit table",
        &["work", "sign", "allowed", "refused", "origin-not-allowed"],
        || audit_table(Style::PLAIN, &records(), &SummerTimeAtSix),
    );
    assert_translated_around("empty audit log", &[], || {
        audit_table(Style::PLAIN, &[], &SummerTimeAtSix)
    });
    let portuguese = rendered_in(Language::BrazilianPortuguese, || {
        audit_table(Style::PLAIN, &records(), &SummerTimeAtSix)
    });
    let header = portuguese.lines().next().unwrap_or_default();
    for title in ["HORA", "RESULTADO", "AÇÃO", "CHAVE", "PARA", "DE", "COMO", "POR"] {
        assert!(
            header.contains(title),
            "(audit header, pt-BR): expected {title:?} | received: {header}"
        );
    }
    assert!(
        portuguese.contains("login tester em [localhost]:2222"),
        "(audit row, pt-BR): expected the purpose and host joined in Portuguese | received:\n{portuguese}"
    );
}
