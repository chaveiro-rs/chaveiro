// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::{Duration, UNIX_EPOCH};

use chaveiro_proto::{AuditEvent, AuditProcess, ControlError, ErrorCode, rfc3339_utc};

use super::*;

/// 2026-12-07 17:09:14 UTC.
const BASE: u64 = 1_796_663_354;

fn at(seconds: u64) -> String {
    rfc3339_utc(UNIX_EPOCH + Duration::from_secs(seconds))
}

fn record(seconds: u64, event: AuditEvent) -> AuditRecord {
    AuditRecord { time: at(seconds), event }
}

fn signature(key: &str, outcome: AuditOutcome) -> AuditEvent {
    AuditEvent {
        subject: Some(key.to_owned()),
        subject_id: Some(format!("SHA256:{key}")),
        purpose: Some("login ana".to_owned()),
        host: Some("web1.example.com".to_owned()),
        origin: Some("local".to_owned()),
        process: Some(AuditProcess {
            pid: 4242,
            name: "ssh".to_owned(),
            executable: Some("/usr/bin/ssh".to_owned()),
            ancestors: vec!["zsh".to_owned()],
        }),
        ..AuditEvent::new(AuditAction::Sign, outcome)
    }
}

fn answer(records: Vec<AuditRecord>) -> Result<Response, DaemonError> {
    Ok(Response::AuditTail { records })
}

/// A zone 3 hours behind UTC that moves to 2 hours behind at `summer_from`, the way a
/// zone with summer time does. Records on either side read with their own offset.
struct SummerTimeOffsets {
    summer_from: u64,
}

impl UtcOffsets for SummerTimeOffsets {
    fn utc_offset_at(&self, unix_seconds: u64) -> Option<i32> {
        Some(if unix_seconds < self.summer_from { -3 * 3600 } else { -2 * 3600 })
    }
}

/// A system that cannot say what its offset is.
struct UnknownOffsets;

impl UtcOffsets for UnknownOffsets {
    fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
        None
    }
}

/// A log holding `records`, oldest first, as the agent answers, with times in a zone that
/// changes its offset an hour after `BASE`.
fn loaded(records: Vec<AuditRecord>) -> ActivityLog {
    loaded_with(records, Arc::new(SummerTimeOffsets { summer_from: BASE + 3600 }))
}

fn loaded_with(records: Vec<AuditRecord>, offsets: Arc<dyn UtcOffsets>) -> ActivityLog {
    let mut log = ActivityLog::with_utc_offsets(offsets);
    log.begin_fetch();
    log.finished(answer(records));
    log
}

fn titles(log: &ActivityLog, now: u64) -> Vec<String> {
    let rows = log.rows(now);
    log.visible().iter().filter_map(|index| rows.get(*index)).map(|row| row.title.clone()).collect()
}

#[test]
fn records_are_listed_newest_first() {
    let log = loaded(vec![
        record(BASE, signature("old", AuditOutcome::Allowed)),
        record(BASE + 10, signature("middle", AuditOutcome::Allowed)),
        record(BASE + 20, signature("new", AuditOutcome::Allowed)),
    ]);
    assert_eq!(
        titles(&log, BASE + 30),
        ["Sign with new", "Sign with middle", "Sign with old"],
        "(list order): expected newest first"
    );
}

#[test]
fn only_the_newest_five_hundred_are_kept_and_the_list_says_there_are_more() {
    let records: Vec<AuditRecord> = (0..REQUESTED_RECORDS as u64)
        .map(|index| {
            record(BASE + index, signature(&format!("key-{index}"), AuditOutcome::Allowed))
        })
        .collect();
    let log = loaded(records);
    let view = log.view(BASE + 1000);
    assert_eq!(view.total, LOADED_RECORDS, "(records kept)");
    assert!(view.older_exist, "(a 501st record came back): expected older_exist");
    // The oldest of the 501 is the one dropped.
    assert!(!titles(&log, BASE + 1000).contains(&"Sign with key-0".to_owned()));
    assert_eq!(titles(&log, BASE + 1000).first().map(String::as_str), Some("Sign with key-500"));

    let few = loaded(vec![record(BASE, signature("only", AuditOutcome::Allowed))]);
    assert!(!few.view(BASE).older_exist, "(one record): expected no older ones");
}

#[test]
fn the_refused_filter_keeps_everything_that_did_not_go_through() {
    let mut log = loaded(vec![
        record(BASE, signature("a", AuditOutcome::Allowed)),
        record(BASE + 1, signature("b", AuditOutcome::Refused)),
        record(BASE + 2, signature("c", AuditOutcome::Denied)),
        record(BASE + 3, signature("d", AuditOutcome::Failed)),
        record(BASE + 4, signature("e", AuditOutcome::Allowed)),
    ]);
    assert_eq!(log.view(BASE + 5).refused, 3, "(records not allowed)");
    log.set_filter(ActivityFilter::Refused);
    assert_eq!(titles(&log, BASE + 5), ["Sign with d", "Sign with c", "Sign with b"]);
    assert_eq!(log.view(BASE + 5).visible, 3);
    log.set_filter(ActivityFilter::All);
    assert_eq!(log.view(BASE + 5).visible, 5);
}

#[test]
fn the_search_reads_keys_items_programs_hosts_origins_and_the_words_on_screen() {
    let reveal = AuditEvent {
        subject: Some("AWS Console".to_owned()),
        purpose: Some("totp".to_owned()),
        approval: Some("window".to_owned()),
        origin: Some("local".to_owned()),
        process: Some(AuditProcess {
            pid: 2210,
            name: "chaveiro-gui".to_owned(),
            executable: None,
            ancestors: Vec::new(),
        }),
        ..AuditEvent::new(AuditAction::Reveal, AuditOutcome::Allowed)
    };
    let forwarded = AuditEvent {
        origin: Some("forwarded:bastion.example.com".to_owned()),
        reason: Some("origin-not-allowed".to_owned()),
        ..signature("deploy", AuditOutcome::Refused)
    };
    let mut log = loaded(vec![
        record(BASE, signature("infra", AuditOutcome::Allowed)),
        record(BASE + 1, reveal),
        record(BASE + 2, forwarded),
    ]);
    let found = |log: &mut ActivityLog, query: &str| {
        log.set_query(query);
        log.visible().len()
    };
    assert_eq!(found(&mut log, "infra"), 1, "(key name)");
    assert_eq!(found(&mut log, "aws"), 1, "(item name, any case)");
    assert_eq!(found(&mut log, "chaveiro-gui"), 1, "(program)");
    assert_eq!(found(&mut log, "web1.example"), 2, "(host of the two signatures)");
    assert_eq!(found(&mut log, "bastion"), 1, "(forwarding host)");
    assert_eq!(found(&mut log, "window"), 1, "(approval in words)");
    assert_eq!(found(&mut log, "origin-not-allowed"), 1, "(the reason as the log writes it)");
    assert_eq!(found(&mut log, "sha256:infra"), 1, "(the fingerprint)");
    assert_eq!(found(&mut log, "one-time"), 1, "(the field's words)");
    assert_eq!(found(&mut log, "refused bastion"), 1, "(two words must both match)");
    assert_eq!(found(&mut log, "refused infra"), 0, "(two words from different records)");
    assert_eq!(found(&mut log, "  "), 3, "(blank search lists everything)");
    log.set_query("nothing like this");
    assert!(
        log.view(BASE).empty_text.contains("No record matches “nothing like this”"),
        "received: {}",
        log.view(BASE).empty_text
    );
    log.set_filter(ActivityFilter::Refused);
    assert!(
        log.view(BASE).empty_text.contains("No refused record matches"),
        "received: {}",
        log.view(BASE).empty_text
    );
}

#[test]
fn the_selection_stays_on_its_record_while_newer_ones_arrive() {
    let mut log = loaded(vec![
        record(BASE, signature("a", AuditOutcome::Allowed)),
        record(BASE + 1, signature("b", AuditOutcome::Allowed)),
    ]);
    log.move_selection(1);
    log.move_selection(1);
    assert_eq!(log.selected_position(), Some(1), "(second row: the older record a)");
    log.begin_fetch();
    log.finished(answer(vec![
        record(BASE, signature("a", AuditOutcome::Allowed)),
        record(BASE + 1, signature("b", AuditOutcome::Allowed)),
        record(BASE + 2, signature("c", AuditOutcome::Allowed)),
    ]));
    assert_eq!(
        log.selected_position(),
        Some(2),
        "(a new record on top): expected the selection to follow record a down one row"
    );
}

#[test]
fn the_selection_goes_when_a_filter_hides_its_record() {
    let mut log = loaded(vec![
        record(BASE, signature("fine", AuditOutcome::Allowed)),
        record(BASE + 1, signature("bad", AuditOutcome::Refused)),
    ]);
    log.move_selection(1);
    log.move_selection(1);
    log.open_detail();
    assert!(log.view(BASE + 5).detail.is_some(), "(selected and opened): expected its detail");
    log.set_filter(ActivityFilter::Refused);
    assert_eq!(log.selected_position(), None, "(the allowed record is filtered out)");
    assert!(!log.close_detail(), "(its detail goes with it)");
}

#[test]
fn arrows_stop_at_the_ends_and_the_first_press_picks_an_end() {
    let records = (0..5)
        .map(|index| record(BASE + index, signature(&format!("k{index}"), AuditOutcome::Allowed)));
    let mut log = loaded(records.collect());
    log.move_selection(-1);
    assert_eq!(log.selected_position(), Some(4), "(up from nothing): expected the last row");
    log.move_selection(-100);
    assert_eq!(log.selected_position(), Some(0), "(far up): expected the first row");
    log.move_selection(2);
    assert_eq!(log.selected_position(), Some(2));
    log.move_selection(100);
    assert_eq!(log.selected_position(), Some(4), "(far down): expected the last row");

    let mut fresh = loaded(vec![record(BASE, signature("only", AuditOutcome::Allowed))]);
    fresh.move_selection(1);
    assert_eq!(fresh.selected_position(), Some(0), "(down from nothing): expected the first row");

    let mut empty = loaded(Vec::new());
    empty.move_selection(1);
    assert_eq!(empty.selected_position(), None, "(no rows)");
}

#[test]
fn enter_opens_the_selected_record_or_the_first_and_escape_closes_it() {
    let mut log = loaded(vec![
        record(BASE, signature("old", AuditOutcome::Allowed)),
        record(BASE + 1, signature("new", AuditOutcome::Allowed)),
    ]);
    log.open_detail();
    let view = log.view(BASE + 5);
    assert_eq!(
        view.detail.as_ref().map(|detail| detail.title.as_str()),
        Some("Sign with new"),
        "(nothing selected): expected the newest record"
    );
    assert!(log.close_detail(), "(close an open detail)");
    assert!(!log.close_detail(), "(close again): expected nothing was open");
    assert_eq!(log.view(BASE + 5).detail, None);
    // Opening an empty list opens nothing.
    let mut empty = loaded(Vec::new());
    empty.open_detail();
    assert!(!empty.close_detail(), "(empty list): expected nothing to close");
}

#[test]
fn a_row_reads_as_a_title_an_outcome_a_reason_and_who_asked() {
    let refused = AuditEvent {
        reason: Some("origin-not-allowed".to_owned()),
        origin: Some("forwarded:build-07.corp.example.net".to_owned()),
        ..signature("deploy", AuditOutcome::Refused)
    };
    let log = loaded(vec![
        record(BASE, signature("infra", AuditOutcome::Allowed)),
        record(BASE + 1, refused),
    ]);
    let rows = log.rows(BASE + 300);
    let refused_row = &rows[0];
    assert_eq!(refused_row.title, "Sign with deploy");
    assert_eq!(refused_row.outcome, "Refused");
    assert_eq!(refused_row.tone, Tone::Danger);
    assert_eq!(refused_row.how, "The key does not allow requests from there");
    assert_eq!(
        refused_row.context,
        "login ana at web1.example.com · ssh (4242) · Forwarded from build-07.corp.example.net"
    );
    assert_eq!(refused_row.when, "4m ago", "(299 seconds later)");
    let allowed_row = &rows[1];
    assert_eq!(
        (allowed_row.outcome.as_str(), allowed_row.tone, allowed_row.how.as_str()),
        ("", Tone::Neutral, ""),
        "(an allowed signature with no approval says nothing of one)"
    );
}

#[test]
fn quick_unlock_turned_on_names_the_account_and_says_the_change_in_its_title_only() {
    let turned_on = AuditEvent {
        subject: Some("ana@example.com".to_owned()),
        purpose: Some("quick-unlock on".to_owned()),
        approval: Some("master-password".to_owned()),
        origin: Some("local".to_owned()),
        ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Allowed)
    };
    let mut log = loaded(vec![record(BASE, turned_on)]);
    let row = log.rows(BASE + 5).remove(0);
    assert_eq!(
        (row.title.as_str(), row.how.as_str(), row.context.as_str()),
        ("Turn quick unlock on", "Master password typed in the dialog", "Local"),
        "(quick unlock row): expected the title, the approval and no raw purpose in the context"
    );
    log.open_detail();
    let detail = log.view(BASE + 5).detail.unwrap();
    let labels: Vec<&str> = detail.facts.iter().map(|fact| fact.label.as_str()).collect();
    assert_eq!(
        labels,
        ["When", "Result", "Approval", "Account", "From"],
        "(facts of quick unlock turned on): expected the account, and no key or changes"
    );
}

#[test]
fn a_denied_or_failed_record_is_amber_and_a_refused_one_red() {
    for (outcome, tone) in [
        (AuditOutcome::Allowed, Tone::Neutral),
        (AuditOutcome::Denied, Tone::Caution),
        (AuditOutcome::Failed, Tone::Caution),
        (AuditOutcome::Refused, Tone::Danger),
    ] {
        assert_eq!(outcome_tone(outcome), tone, "(outcome {outcome:?})");
    }
}

#[test]
fn the_detail_lists_what_the_log_holds_and_the_raw_names_under_the_words() {
    let event = AuditEvent {
        reason: Some("user-denied".to_owned()),
        origin: Some("wsl:Ubuntu-24.04".to_owned()),
        ..signature("infra", AuditOutcome::Denied)
    };
    let mut log = loaded(vec![record(BASE, event)]);
    log.open_detail();
    let detail = log.view(BASE + 7200).detail.unwrap();
    let fact = |label: &str| detail.facts.iter().find(|fact| fact.label == label).cloned();
    let when = fact("When").unwrap();
    assert_eq!(
        (when.value.as_str(), when.note.as_str()),
        ("2026-12-07 14:09:14 UTC-03:00", "2026-12-07 17:09:14 UTC · 2h ago"),
        "(when): expected local time first, then UTC and the age"
    );
    assert_eq!(fact("Result").unwrap().value, "Denied");
    let reason = fact("Reason").unwrap();
    assert_eq!(
        (reason.value.as_str(), reason.note.as_str()),
        ("You said no in the dialog", "user-denied")
    );
    let from = fact("From").unwrap();
    assert_eq!((from.value.as_str(), from.note.as_str()), ("WSL Ubuntu-24.04", "wsl:Ubuntu-24.04"));
    assert_eq!(fact("Program").unwrap().value, "ssh (4242)");
    assert_eq!(fact("Started from").unwrap().value, "zsh");
    assert!(fact("Fingerprint").unwrap().mono, "(a fingerprint reads in the fixed-width face)");
    assert_eq!(fact("Approval"), None, "(a denied record has no approval)");
    assert_eq!(fact("Item id"), None);
}

#[test]
fn the_detail_of_a_logout_says_who_logged_out_and_not_who_locked() {
    let event = AuditEvent {
        reason: Some("user".to_owned()),
        ..AuditEvent::new(AuditAction::Logout, AuditOutcome::Allowed)
    };
    let mut log = loaded(vec![record(BASE, event)]);
    log.open_detail();
    let detail = log.view(BASE + 5).detail.unwrap();
    let because = detail.facts.iter().find(|fact| fact.label == "Because").unwrap();
    assert_eq!((because.value.as_str(), because.note.as_str()), ("You logged out", "user"));
}

#[test]
fn a_reveal_names_its_field_and_never_holds_a_value() {
    let event = AuditEvent {
        subject: Some("GitHub".to_owned()),
        subject_id: Some("0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".to_owned()),
        purpose: Some("totp".to_owned()),
        approval: Some("confirm".to_owned()),
        ..AuditEvent::new(AuditAction::Reveal, AuditOutcome::Allowed)
    };
    let mut log = loaded(vec![record(BASE, event)]);
    log.open_detail();
    let detail = log.view(BASE + 5).detail.unwrap();
    assert_eq!(detail.title, "One-time code of GitHub");
    let labels: Vec<&str> = detail.facts.iter().map(|fact| fact.label.as_str()).collect();
    assert_eq!(
        labels,
        ["When", "Result", "Approval", "Item", "Item id", "Field"],
        "(facts of a reveal): expected names and ids only"
    );
    let approval = detail.facts.iter().find(|fact| fact.label == "Approval").unwrap();
    assert_eq!(
        (approval.value.as_str(), approval.note.as_str()),
        ("Approved in the dialog", "confirm")
    );
}

fn when_of(log: &mut ActivityLog, now: u64) -> (String, String) {
    log.open_detail();
    let detail = log.view(now).detail.unwrap();
    let when = detail.facts.into_iter().find(|fact| fact.label == "When").unwrap();
    (when.value, when.note)
}

#[test]
fn each_record_reads_with_the_offset_of_its_own_instant() {
    // One second before the zone moves its clock, and one second after.
    let before = BASE + 3599;
    let mut log = loaded(vec![
        record(before, signature("winter", AuditOutcome::Allowed)),
        record(before + 2, signature("summer", AuditOutcome::Allowed)),
    ]);
    // Newest first: the summer record is at the top.
    log.select_visible(0);
    assert_eq!(
        when_of(&mut log, BASE + 7200).0,
        "2026-12-07 16:09:15 UTC-02:00",
        "(after the change): expected the new offset"
    );
    log.select_visible(1);
    assert_eq!(
        when_of(&mut log, BASE + 7200).0,
        "2026-12-07 15:09:13 UTC-03:00",
        "(before the change): expected the old offset, though it is read after"
    );
}

#[test]
fn without_an_offset_the_detail_says_utc() {
    let mut log = loaded_with(
        vec![record(BASE, signature("infra", AuditOutcome::Allowed))],
        Arc::new(UnknownOffsets),
    );
    assert_eq!(
        when_of(&mut log, BASE + 60),
        ("2026-12-07 17:09:14 UTC".to_owned(), "1m ago".to_owned())
    );
}

#[test]
fn an_old_record_lists_its_local_date() {
    // 23:30 UTC is 20:30 three hours west, still the 7th.
    let late = BASE + 6 * 3600 + 20 * 60 + 46;
    let log = loaded_with(
        vec![record(late, signature("infra", AuditOutcome::Allowed))],
        Arc::new(SummerTimeOffsets { summer_from: u64::MAX }),
    );
    assert_eq!(log.rows(late + 30 * 86_400)[0].when, "2026-12-07");
}

#[test]
fn a_time_of_another_shape_is_shown_as_the_log_wrote_it() {
    let odd = AuditRecord {
        time: "2026-12-07 17:09".to_owned(),
        event: signature("infra", AuditOutcome::Allowed),
    };
    let log = loaded(vec![odd]);
    assert_eq!(log.rows(BASE)[0].when, "2026-12-07 17:09");
}

#[test]
fn the_screens_follow_what_was_read() {
    let mut log = ActivityLog::default();
    assert_eq!(log.view(BASE).screen, ActivityScreen::Loading, "(nothing read yet)");
    log.begin_fetch();
    log.finished(answer(Vec::new()));
    assert_eq!(log.view(BASE).screen, ActivityScreen::Empty, "(an answer with no records)");
    log.begin_fetch();
    log.finished(answer(vec![record(BASE, signature("a", AuditOutcome::Allowed))]));
    assert_eq!(log.view(BASE).screen, ActivityScreen::List);
    log.begin_fetch();
    log.finished(Err(DaemonError::NotRunning { endpoint: "e".to_owned() }));
    let failed = log.view(BASE);
    assert_eq!(failed.screen, ActivityScreen::Failed, "(the read failed)");
    assert!(failed.problem.contains("the agent is not running"), "received: {}", failed.problem);
    assert_eq!(failed.total, 0, "(what was listed before goes with a failed read)");
}

#[test]
fn an_agent_that_does_not_know_audit_tail_is_named_not_retried_in_a_loop() {
    let mut log = ActivityLog::default();
    assert!(log.wants_fetch(), "(nothing read yet)");
    log.begin_fetch();
    assert!(!log.wants_fetch(), "(a fetch is out)");
    log.finished(Err(DaemonError::Refused(ControlError::new(
        ErrorCode::UnknownRequest,
        "(control request): expected one this daemon knows | received: \"audit-tail\"",
    ))));
    assert!(log.view(BASE).problem.contains("older than this window"));
    assert!(!log.wants_fetch(), "(a failed read): expected no fetch until the user asks");
    assert!(log.failed());
    log.mark_stale();
    assert!(log.wants_fetch(), "(asked again)");
}

#[test]
fn growth_while_a_fetch_is_out_leaves_another_due() {
    let mut log = ActivityLog::default();
    log.begin_fetch();
    log.mark_stale();
    assert!(!log.wants_fetch(), "(a fetch is out)");
    log.finished(answer(Vec::new()));
    assert!(log.wants_fetch(), "(the log grew while the answer was on its way)");
    log.begin_fetch();
    log.finished(answer(Vec::new()));
    assert!(!log.wants_fetch(), "(nothing since)");
}

#[test]
fn forgetting_keeps_the_filter_and_the_search_but_no_record() {
    let mut log = loaded(vec![record(BASE, signature("a", AuditOutcome::Refused))]);
    log.set_filter(ActivityFilter::Refused);
    log.set_query("a");
    let before = log.generation();
    log.forget();
    assert!(log.is_empty());
    assert_eq!((log.filter(), log.query()), (ActivityFilter::Refused, "a"));
    assert!(log.generation() > before, "(rows are rebuilt)");
    assert!(log.wants_fetch());
    assert_eq!(log.view(BASE).screen, ActivityScreen::Loading);
}

/// Runs `work` with the process language set to Brazilian Portuguese.
fn in_portuguese<R>(work: impl FnOnce() -> R) -> R {
    chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
}

#[test]
fn the_outcome_pill_and_the_detail_labels_read_in_portuguese() {
    let event = AuditEvent {
        reason: Some("user-denied".to_owned()),
        ..signature("infra", AuditOutcome::Denied)
    };
    let (pill, labels, result) = in_portuguese(|| {
        let mut log = loaded(vec![record(BASE, event.clone())]);
        let pill = log.rows(BASE).remove(0).outcome;
        log.open_detail();
        let facts = log.view(BASE).detail.unwrap().facts;
        let result = facts.iter().find(|fact| fact.label == "Resultado").map(|f| f.value.clone());
        (pill, facts.into_iter().map(|fact| fact.label).collect::<Vec<_>>(), result)
    });
    assert_eq!(pill, "Negado", "(pill of a denied record in pt-BR)");
    assert_eq!(
        labels,
        [
            "Quando",
            "Resultado",
            "Motivo",
            "Chave",
            "Impressão digital",
            "Para",
            "Host",
            "De",
            "Programa",
            "Caminho",
            "Iniciado a partir de"
        ],
        "(facts of a denied signature in pt-BR)"
    );
    assert_eq!(result.as_deref(), Some("Negado"), "(the Result fact says the outcome in pt-BR)");
}

#[test]
fn every_outcome_word_differs_between_the_languages() {
    for outcome in [
        AuditOutcome::Allowed,
        AuditOutcome::Refused,
        AuditOutcome::Denied,
        AuditOutcome::Failed,
        AuditOutcome::Unknown,
    ] {
        let english = outcome_word(outcome);
        let portuguese = in_portuguese(|| outcome_word(outcome));
        assert_ne!(
            english, portuguese,
            "(outcome {outcome:?}): expected a Portuguese word | received: {portuguese:?}"
        );
    }
}

#[test]
fn the_search_finds_a_record_by_the_outcome_word_in_use() {
    let found = in_portuguese(|| {
        let mut log = loaded(vec![
            record(BASE, signature("a", AuditOutcome::Refused)),
            record(BASE + 1, signature("b", AuditOutcome::Allowed)),
        ]);
        log.set_query("recusado");
        log.visible().len()
    });
    assert_eq!(found, 1, "(search for the pt-BR outcome word): expected the refused record only");
}

#[test]
fn the_empty_lines_and_the_failed_read_speak_portuguese() {
    let (nothing, none_refused, no_match, problem) = in_portuguese(|| {
        let mut log = loaded(Vec::new());
        let nothing = log.view(BASE).empty_text;
        log.finished(Ok(Response::SshLocked { locked: 0 }));
        let problem = log.view(BASE).problem;
        let mut log = loaded(vec![record(BASE, signature("a", AuditOutcome::Allowed))]);
        log.set_filter(ActivityFilter::Refused);
        let none_refused = log.view(BASE).empty_text;
        log.set_query("zzz");
        (nothing, none_refused, log.view(BASE).empty_text, problem)
    });
    assert_eq!(
        nothing,
        "Nada usou suas chaves ou seu cofre desde que o agente começou a manter este registro."
    );
    assert_eq!(none_refused, "Nada foi recusado no que está carregado.");
    assert_eq!(
        no_match,
        "Nenhum registro recusado corresponde a “zzz”. A busca olha chaves, itens, programas e hosts."
    );
    assert_eq!(problem, "O agente respondeu com outra coisa.");
}

#[test]
fn a_refused_read_of_the_log_names_the_action_in_portuguese() {
    let problem = in_portuguese(|| {
        let mut log = ActivityLog::default();
        log.begin_fetch();
        log.finished(Err(DaemonError::NotRunning { endpoint: "e".to_owned() }));
        log.view(BASE).problem
    });
    assert!(
        problem.contains("ler o registro de atividade"),
        "(read of the log, agent absent, pt-BR): expected the action in Portuguese | received: {problem}"
    );
}
