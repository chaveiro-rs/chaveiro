// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{SshKeyPolicyEdit, SshKeyState};

use super::*;

fn file_key() -> SshKey {
    SshKey {
        name: "work".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        public_key: "ssh-ed25519 AAAA work".into(),
        source: SshKeySource::File,
        state: SshKeyState::Locked,
        passphrase: Some(true),
        policy: SshKeyPolicy {
            gate: "confirm".into(),
            retain: "8h".into(),
            max_retain: "8h".into(),
            relock_on: vec!["screen-lock".into()],
            origins: vec!["local".into()],
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: Some(SshKeyPolicyEdit::default()),
        certificate: None,
    }
}

fn vault_key() -> SshKey {
    let carried = SshKeyPolicy { max_retain: "8h".into(), ..file_key().policy };
    SshKey {
        name: "deploy".into(),
        source: SshKeySource::Vault,
        policy_edit: Some(SshKeyPolicyEdit { ceiling: Some(carried), blocked: None }),
        ..file_key()
    }
}

fn editor(key: &SshKey) -> PolicyEditor {
    PolicyEditor::open(key).expect("(editor): expected one for an editable key")
}

#[test]
fn an_older_agent_or_a_blocked_key_opens_no_editor() {
    let older = SshKey { policy_edit: None, ..file_key() };
    assert_eq!(PolicyEditor::open(&older), None);
    let blocked = SshKey {
        policy_edit: Some(SshKeyPolicyEdit { ceiling: None, blocked: Some("locked".into()) }),
        ..vault_key()
    };
    assert_eq!(PolicyEditor::open(&blocked), None);
}

#[test]
fn an_untouched_editor_cannot_save() {
    let mut editor = editor(&file_key());
    let view = editor.view();
    assert!(!view.can_save);
    assert_eq!(view.summary, []);
    assert_eq!(editor.save(), None);
}

#[test]
fn a_tightening_edit_is_summarized_without_a_loosening_mark() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::Retain(2));
    let view = editor.view();
    assert_eq!(
        view.summary,
        [SummaryLine { text: "Kept for: 8 hours → 1 hour".into(), loosens: false }]
    );
    assert!(view.can_save && !view.loosens);
}

#[test]
fn a_loosening_edit_is_marked() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::Gate(0));
    let view = editor.view();
    assert_eq!(
        view.summary,
        [SummaryLine { text: "Approval: one click per use → no approval".into(), loosens: true }]
    );
    assert!(view.loosens);
}

fn open_key() -> SshKey {
    SshKey {
        policy: SshKeyPolicy {
            gate: "none".into(),
            retain: "session".into(),
            max_retain: "session".into(),
            burst: false,
            ..file_key().policy
        },
        ..file_key()
    }
}

/// Issue: a key that goes from no approval to a click, with its burst on, is stricter.
#[test]
fn asking_for_a_click_with_a_burst_is_not_marked_as_loosening() {
    let mut editor = editor(&open_key());
    editor.apply(PolicyEdit::Gate(1));
    editor.apply(PolicyEdit::Burst(true));
    let view = editor.view();
    assert_eq!(
        view.summary.iter().map(|line| (line.text.as_str(), line.loosens)).collect::<Vec<_>>(),
        [
            ("Approval: no approval → one click per use", false),
            ("Burst: not offered → offered", false),
        ],
        "(none → confirm, burst on): expected both changes listed, none marked"
    );
    assert!(view.can_save && !view.loosens);

    // The same burst turned on while the key already asked is a loosening.
    let mut asking = self::editor(&SshKey {
        policy: SshKeyPolicy { burst: false, ..file_key().policy },
        ..file_key()
    });
    asking.apply(PolicyEdit::Burst(true));
    assert!(asking.view().loosens, "(confirm, burst off → on): expected loosening");
}

#[test]
fn a_vault_item_with_no_gate_does_not_hold_the_burst_back() {
    let carried = SshKeyPolicy {
        gate: "none".into(),
        retain: "8h".into(),
        max_retain: "8h".into(),
        burst: false,
        ..file_key().policy
    };
    let key = SshKey {
        policy: SshKeyPolicy { gate: "none".into(), burst: false, ..file_key().policy },
        policy_edit: Some(SshKeyPolicyEdit { ceiling: Some(carried), blocked: None }),
        ..vault_key()
    };
    let mut editor = editor(&key);
    editor.apply(PolicyEdit::Gate(1));
    editor.apply(PolicyEdit::Burst(true));
    let view = editor.view();
    assert!(view.problems.is_empty(), "(problems): expected none | received: {}", view.problems);
    assert!(view.can_save && !view.loosens, "(none → confirm with a burst, under a none ceiling)");
}

#[test]
fn an_invalid_duration_names_the_value_and_blocks_save() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::Retain(RETENTION_PRESETS.len()));
    editor.apply(PolicyEdit::RetainText("8 hours".into()));
    let view = editor.view();
    assert!(!view.can_save);
    assert!(
        view.problems.contains("(keys.work.retain)") && view.problems.contains("\"8 hours\""),
        "(problems): expected the setting and the value | received: {}",
        view.problems
    );
    assert_eq!(editor.save(), None);
}

#[test]
fn a_strict_gate_keeps_nothing_and_disables_the_retentions() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::Gate(2));
    let draft = editor.draft();
    assert_eq!((draft.retain.as_str(), draft.max_retain.as_str()), ("never", "never"));
    assert!(!draft.burst);
    let view = editor.view();
    assert!(view.retain.iter().all(|choice| !choice.enabled));
    assert!(view.can_save, "(problems): {}", view.problems);
}

#[test]
fn a_vault_key_offers_only_what_the_item_allows() {
    let mut editor = editor(&vault_key());
    let view = editor.view();
    let enabled: Vec<(&str, bool)> =
        view.gates.iter().map(|gate| (gate.label.as_str(), gate.enabled)).collect();
    assert_eq!(enabled, [("No approval", false), ("Confirm", true), ("Master password", true)]);
    let session = view.max_retain.iter().find(|choice| choice.label == "Session").unwrap();
    assert!(!session.enabled, "(session): expected disabled past the item's 8h");
    assert!(!view.relock[0].enabled, "(screen lock): expected locked on by the item");
    assert!(!view.ceiling.is_empty());

    // Disabled choices do nothing; a typed duration past the item is a problem.
    editor.apply(PolicyEdit::Gate(0));
    assert_eq!(editor.draft().gate, "confirm");
    editor.apply(PolicyEdit::Relock(0, false));
    assert_eq!(editor.draft().relock_on, ["screen-lock"]);
    editor.apply(PolicyEdit::MaxRetain(RETENTION_PRESETS.len()));
    editor.apply(PolicyEdit::MaxRetainText("12h".into()));
    let view = editor.view();
    assert!(
        view.problems.contains("expected at most what the vault item allows"),
        "{}",
        view.problems
    );
    assert!(!view.can_save);
}

#[test]
fn origins_are_checked_before_they_are_added() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::OriginText("remote".into()));
    assert!(editor.view().origin_problem.contains("\"remote\""));
    editor.apply(PolicyEdit::AddOrigin);
    assert_eq!(editor.draft().origins, ["local"]);

    editor.apply(PolicyEdit::OriginText("local".into()));
    assert!(editor.view().origin_problem.contains("already listed"));

    editor.apply(PolicyEdit::OriginText("wsl".into()));
    editor.apply(PolicyEdit::AddOrigin);
    assert_eq!(editor.draft().origins, ["local", "wsl"]);
    assert!(editor.view().loosens);

    editor.apply(PolicyEdit::RemoveOrigin(0));
    editor.apply(PolicyEdit::RemoveOrigin(0));
    assert!(editor.view().problems.contains("expected at least one origin"));
}

#[test]
fn a_vault_key_cannot_add_an_origin_the_item_lacks() {
    let mut editor = editor(&vault_key());
    editor.apply(PolicyEdit::OriginText("wsl".into()));
    assert!(editor.view().origin_problem.contains("vault item allows"));
}

#[test]
fn saving_waits_freezes_the_draft_and_a_failure_keeps_it() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::Burst(false));
    let sent = editor.save().expect("(save): expected a draft to send");
    assert!(!sent.burst);
    assert!(editor.view().waiting && !editor.view().can_save);
    editor.apply(PolicyEdit::Burst(true));
    assert!(!editor.draft().burst, "(waiting): expected the draft frozen");
    assert_eq!(editor.save(), None, "(waiting): expected no second save");

    editor.failed("Denied in the dialog.".into());
    assert_eq!(editor.view().failure, "Denied in the dialog.");
    assert!(editor.view().can_save);
    editor.apply(PolicyEdit::GuiOnly(true));
    assert_eq!(editor.phase(), &EditorPhase::Editing);
}

#[test]
fn a_typed_duration_is_shown_as_typed_and_sent_trimmed() {
    let mut editor = editor(&file_key());
    editor.apply(PolicyEdit::Retain(RETENTION_PRESETS.len()));
    editor.apply(PolicyEdit::RetainText("2h ".into()));
    assert_eq!(editor.view().retain_text, "2h ", "(field): expected the space kept while typing");
    assert_eq!(editor.draft().retain, "2h");
}

#[test]
fn every_label_has_words() {
    assert_eq!(gate_label("master"), "Master password");
    assert_eq!(retention_label("15m"), "15 min");
    assert_eq!(retention_label("90m"), "90m");
}

#[test]
fn a_new_key_starts_from_the_vault_default_and_sends_only_what_differs() {
    let mut editor = PolicyEditor::for_new_key();
    let view = editor.view();
    let gates: Vec<(&str, bool)> =
        view.gates.iter().map(|gate| (gate.label.as_str(), gate.selected)).collect();
    assert_eq!(
        gates,
        [("No approval", false), ("Confirm", true), ("Master password", false)],
        "(new vault key): expected the vault's gates with Confirm chosen"
    );
    assert!(view.can_save && view.summary.is_empty(), "(defaults kept): expected Save on");
    assert_eq!(view.ceiling, "", "(new key): expected no ceiling");
    assert_eq!(editor.new_key_policy(), Ok(VaultSshKeyPolicy::default()));

    editor.apply(PolicyEdit::Gate(0));
    editor.apply(PolicyEdit::OriginText("wsl".into()));
    editor.apply(PolicyEdit::AddOrigin);
    editor.apply(PolicyEdit::GuiOnly(true));
    let sent = editor.new_key_policy().expect("(changed policy): expected it valid");
    assert_eq!(
        sent,
        VaultSshKeyPolicy {
            gate: Some("none".into()),
            origins: Some(vec!["local".into(), "wsl".into()]),
            prompt: Some("gui-only".into()),
            ..VaultSshKeyPolicy::default()
        }
    );

    editor.apply(PolicyEdit::Retain(RETENTION_PRESETS.len()));
    editor.apply(PolicyEdit::RetainText("soon".into()));
    let problems = editor.new_key_policy().expect_err("(retain \"soon\"): expected a problem");
    assert!(problems.iter().any(|problem| problem.contains("soon")), "{problems:?}");

    editor.hold(true);
    editor.apply(PolicyEdit::Gate(1));
    assert!(editor.view().waiting, "(held): expected the draft kept as it was");
    editor.hold(false);
    assert!(!editor.view().waiting);
}

/// #208: a key whose entry names no `relock_on` locks with the system, and the editor shows
/// those events on; turning one off is a loosening.
#[test]
fn a_key_that_sets_no_relock_events_shows_the_default_ones_on() {
    let defaults: Vec<String> =
        chaveiro_core::policy::RelockEvent::defaults().iter().map(ToString::to_string).collect();
    let unset = SshKey {
        policy: wire_policy(&chaveiro_core::config::default_file_key_policy()),
        ..file_key()
    };
    for (case, mut editor) in [
        ("file key with no relock_on", editor(&unset)),
        ("new vault key", PolicyEditor::for_new_key()),
    ] {
        let on: Vec<&str> = RELOCK_EVENTS
            .iter()
            .zip(&editor.view().relock)
            .filter(|(_, choice)| choice.selected)
            .map(|(event, _)| *event)
            .collect();
        assert_eq!(on, defaults, "({case}): expected the default relock events on");

        editor.apply(PolicyEdit::Relock(0, false));
        let view = editor.view();
        assert!(
            view.loosens,
            "({case}, screen lock off): expected a loosening | received: {view:?}"
        );
    }
}

/// Runs `work` with the window's text in Brazilian Portuguese.
fn in_portuguese<T>(work: impl FnOnce() -> T) -> T {
    chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
}

fn labels(choices: &[ChoiceView]) -> Vec<&str> {
    choices.iter().map(|choice| choice.label.as_str()).collect()
}

#[test]
fn the_choices_of_the_editor_are_in_portuguese() {
    in_portuguese(|| {
        let view = editor(&file_key()).view();
        assert_eq!(labels(&view.gates), ["Sem aprovação", "Confirmar", "Frase secreta"]);
        let explanations: Vec<&str> =
            view.gates.iter().map(|gate| gate.explanation.as_str()).collect();
        assert_eq!(
            explanations,
            [
                "Qualquer programa permitido assina sem um diálogo.",
                "Um clique no diálogo; a aprovação é mantida por um tempo.",
                "A frase secreta da chave a cada uso; nada é mantido.",
            ]
        );
        let kept = ["Nunca", "15 min", "1 hora", "8 horas", "Sessão", "Personalizado"];
        assert_eq!(labels(&view.retain), kept);
        assert_eq!(labels(&view.max_retain), kept);
        assert_eq!(labels(&view.relock), ["Bloqueio de tela", "Suspensão", "Sair da sessão"]);
        assert_eq!(view.gui_only.label, "Somente no diálogo, nunca em um terminal");
        assert_eq!(view.burst.label, "Oferecer “permitir este processo” para uma rajada de usos");

        let vault = editor(&vault_key()).view();
        assert_eq!(vault.gates[2].label, "Senha mestra");
        assert_eq!(
            vault.gates[2].explanation,
            "A senha mestra do cofre a cada uso; nada é mantido."
        );
    });
}

#[test]
fn every_choice_of_the_editor_differs_from_its_english_in_portuguese() {
    for key in [file_key(), vault_key()] {
        let english = editor(&key).view();
        let portuguese = in_portuguese(|| editor(&key).view());
        let all = |view: &PolicyEditorView| -> Vec<String> {
            [&view.gates, &view.retain, &view.max_retain, &view.relock]
                .into_iter()
                .flatten()
                .map(|choice| format!("{}|{}", choice.label, choice.explanation))
                .chain([view.gui_only.label.clone(), view.burst.label.clone()])
                .collect()
        };
        for (en, pt) in all(&english).iter().zip(&all(&portuguese)) {
            // Only the 15 minute preset is spelled alike in both languages.
            if en != "15 min|" {
                assert_ne!(en, pt, "({:?}): expected Portuguese wording", key.name);
            }
        }
    }
}

#[test]
fn the_summary_of_a_change_is_in_portuguese_and_still_marks_a_loosening() {
    in_portuguese(|| {
        let mut tightening = editor(&file_key());
        tightening.apply(PolicyEdit::Retain(2));
        assert_eq!(
            tightening.view().summary,
            [SummaryLine { text: "Mantida por: 8 horas → 1 hora".into(), loosens: false }]
        );

        let mut loosening = editor(&file_key());
        loosening.apply(PolicyEdit::Gate(0));
        let view = loosening.view();
        assert_eq!(
            view.summary,
            [SummaryLine {
                text: "Aprovação: um clique por uso → sem aprovação".into(),
                loosens: true
            }]
        );
        assert!(view.loosens);

        let mut open = editor(&open_key());
        open.apply(PolicyEdit::Gate(1));
        open.apply(PolicyEdit::Burst(true));
        let lines: Vec<String> = open.view().summary.into_iter().map(|line| line.text).collect();
        assert_eq!(
            lines,
            ["Aprovação: sem aprovação → um clique por uso", "Rajada: não oferecida → oferecida"]
        );
    });
}

/// The changes read as the agent's dialog words them, not as the configuration does.
#[test]
fn the_changes_of_a_policy_read_in_words_in_each_language() {
    let changed = || {
        let policy = SshKeyPolicy {
            relock_on: vec!["screen-lock".into(), "suspend".into()],
            origins: vec!["local".into(), "forwarded:*.example.com".into()],
            gui_only: false,
            burst: false,
            ..file_key().policy
        };
        let mut editor = editor(&SshKey { policy, ..file_key() });
        editor.apply(PolicyEdit::Relock(0, false));
        editor.apply(PolicyEdit::Relock(1, false));
        editor.apply(PolicyEdit::RemoveOrigin(1));
        editor.apply(PolicyEdit::GuiOnly(true));
        editor.apply(PolicyEdit::Burst(true));
        editor.view().summary.into_iter().map(|line| line.text).collect::<Vec<_>>()
    };
    assert_eq!(
        changed(),
        [
            "Locks on: screen lock, suspend → nothing",
            "Answers: this computer, forwarded from *.example.com → this computer",
            "Dialog: dialog or terminal → dialog only",
            "Burst: not offered → offered",
        ]
    );
    assert_eq!(
        in_portuguese(changed),
        [
            "Bloqueia em caso de: bloqueio de tela, suspensão → nada",
            "Responde a: este computador, encaminhado de *.example.com → este computador",
            "Diálogo: diálogo ou terminal → somente diálogo",
            "Rajada: não oferecida → oferecida",
        ]
    );
}

#[test]
fn the_ceiling_and_what_goes_past_it_are_worded_in_portuguese() {
    in_portuguese(|| {
        let mut editor = editor(&vault_key());
        assert_eq!(
            editor.view().ceiling,
            "O item do cofre permite no máximo: um clique por uso, mantida por 8 horas, com origem em: este computador. As escolhas mais permissivas ficam desativadas."
        );
        editor.apply(PolicyEdit::MaxRetain(RETENTION_PRESETS.len()));
        editor.apply(PolicyEdit::MaxRetainText("12h".into()));
        let problems = editor.view().problems;
        assert!(
            problems
                .contains("esperado no máximo o que o item do cofre permite, 8h | recebido: 12h"),
            "(max_retain 12h past 8h): expected the problem in Portuguese | received: {problems}"
        );
        assert!(!editor.view().can_save);

        let mut origins = self::editor(&vault_key());
        origins.apply(PolicyEdit::OriginText("wsl".into()));
        assert_eq!(
            origins.view().origin_problem,
            "esperada uma origem que o item do cofre permite | recebido: \"wsl\""
        );
        let mut listed = self::editor(&file_key());
        listed.apply(PolicyEdit::OriginText("local".into()));
        assert_eq!(
            listed.view().origin_problem,
            "esperada uma origem nova | recebido: \"local\", já listada"
        );
    });
}

#[test]
fn a_ceiling_that_keeps_nothing_or_the_session_reads_in_portuguese() {
    in_portuguese(|| {
        for (retain, kept) in
            [("never", "nada mantido desbloqueado"), ("session", "mantida durante a sessão")]
        {
            let carried = SshKeyPolicy {
                retain: retain.into(),
                max_retain: retain.into(),
                burst: false,
                ..file_key().policy
            };
            let key = SshKey {
                policy: carried.clone(),
                policy_edit: Some(SshKeyPolicyEdit { ceiling: Some(carried), blocked: None }),
                ..vault_key()
            };
            let ceiling = editor(&key).view().ceiling;
            assert!(ceiling.contains(kept), "({retain}): expected {kept:?} | received: {ceiling}");
        }
    });
}

/// The configuration entry of the security key in these tests, as the agent loads it.
const SECURITY_KEY_ENTRY: &str =
    "[keys.fido]\nsource = \"security-key\"\npath = \"~/.ssh/id_ed25519_sk\"\n";

/// The security key as the agent serves it: the policy its entry gives, on its device.
fn security_key() -> SshKey {
    let config: chaveiro_core::config::Config =
        SECURITY_KEY_ENTRY.parse().expect("(security key entry): expected a valid configuration");
    let policy = config.keys[0]
        .source
        .own_policy()
        .expect("(security key entry): expected a policy of its own");
    SshKey {
        name: "fido".into(),
        algorithm: "ED25519-SK".into(),
        source: SshKeySource::SecurityKey,
        state: SshKeyState::OnDevice,
        passphrase: None,
        policy: wire_policy(policy),
        ..file_key()
    }
}

/// Writes `draft` into the entry as the agent does, and returns what the file refuses with,
/// or `None` when it takes the draft.
fn agent_refusal(key: &SshKey, draft: &SshKeyPolicy) -> Option<String> {
    let current = parse(&key.name, &key.policy).expect("(key policy): expected it valid");
    let requested = parse(&key.name, draft).expect("(draft): expected it valid");
    chaveiro_core::config_edit::rewrite_policy(
        SECURITY_KEY_ENTRY,
        &chaveiro_core::config_edit::EditedKey::File { name: "fido" },
        &current,
        &requested,
    )
    .err()
    .map(|error| error.to_string())
}

#[test]
fn a_security_key_offers_the_gates_and_settings_that_apply_and_no_others() {
    let view = editor(&security_key()).view();
    assert_eq!(
        labels(&view.gates),
        ["No approval", "Confirm"],
        "(gates of a security key): expected the ones the configuration takes"
    );
    // The editor reads the table the configuration's parser reads.
    let gates: Vec<&str> = view.gates.iter().map(|gate| gate.label.as_str()).collect();
    let table: Vec<&str> = Gate::SECURITY_KEY.map(|gate| gate_label(gate.as_str())).to_vec();
    assert_eq!(gates, table, "(gates): expected Gate::SECURITY_KEY");
    for setting in PolicySetting::ALL {
        assert_eq!(
            view.offers(setting),
            setting.applies_to_security_key(),
            "({setting}): expected a control exactly when it applies to a security key"
        );
    }
    // The window keeps a control of its own for the gate, the origins, the dialog, the
    // burst and the signing session, whatever the kind of key: the settings that apply must
    // stay among them, or the window needs one more control.
    let always_on = [
        PolicySetting::Gate,
        PolicySetting::Origins,
        PolicySetting::Prompt,
        PolicySetting::Burst,
        PolicySetting::SignSession,
    ];
    let applying: Vec<PolicySetting> =
        PolicySetting::ALL.into_iter().filter(|s| s.applies_to_security_key()).collect();
    assert_eq!(
        applying, always_on,
        "(settings that apply to a security key): expected the controls the window always shows"
    );
    assert!(
        view.device_note.contains("nothing is kept unlocked"),
        "(device note): expected the reason in words | received: {:?}",
        view.device_note
    );
}

#[test]
fn a_secure_enclave_key_offers_what_a_security_key_does_and_names_the_enclave() {
    let key = SshKey {
        algorithm: "ECDSA P-256".into(),
        source: SshKeySource::SecureEnclave,
        ..security_key()
    };
    let view = editor(&key).view();
    assert_eq!(
        labels(&view.gates),
        ["No approval", "Confirm"],
        "(gates of a Secure Enclave key): expected the ones the configuration takes"
    );
    for setting in PolicySetting::ALL {
        assert_eq!(
            view.offers(setting),
            setting.applies_to_security_key(),
            "({setting}): expected a control exactly when it applies to a device key"
        );
    }
    assert!(
        view.device_note.contains("Secure Enclave signs")
            && view.device_note.contains("nothing is kept unlocked"),
        "(device note): expected the Secure Enclave named | received: {:?}",
        view.device_note
    );
}

#[test]
fn the_other_keys_offer_every_setting_and_say_nothing_of_a_device() {
    for key in [file_key(), vault_key()] {
        let view = editor(&key).view();
        assert_eq!(
            view.offered,
            PolicySetting::ALL,
            "({:?}): expected every setting offered",
            key.source
        );
        assert_eq!(view.device_note, "", "({:?}): expected no device note", key.source);
    }
    assert_eq!(PolicyEditor::for_new_key().view().offered, PolicySetting::ALL);
}

/// Issue #358: the editor offered retention and relock for a security key, and saving what
/// the user picked failed with the configuration error naming the field.
#[test]
fn edits_to_what_a_security_key_does_not_take_change_nothing() {
    let key = security_key();
    let mut editor = editor(&key);
    // Unreachable through the window now: nothing is shown to pick.
    editor.apply(PolicyEdit::Retain(3));
    editor.apply(PolicyEdit::Retain(RETENTION_PRESETS.len()));
    editor.apply(PolicyEdit::RetainText("8h".into()));
    editor.apply(PolicyEdit::MaxRetain(3));
    editor.apply(PolicyEdit::MaxRetainText("8h".into()));
    editor.apply(PolicyEdit::Relock(0, false));
    editor.apply(PolicyEdit::Relock(1, true));
    // The gates of a key file and a vault key are not a security key's.
    editor.apply(PolicyEdit::Gate(2));
    assert_eq!(editor.draft(), key.policy, "(draft): expected it as the agent reported it");
    let view = editor.view();
    assert!(!view.can_save && view.problems.is_empty(), "(draft): received: {view:?}");
    assert_eq!(editor.save(), None, "(save): expected nothing to send");
}

#[test]
fn every_change_a_security_key_editor_can_make_is_one_the_agent_writes() {
    let key = security_key();
    let edits = [
        ("no approval", vec![PolicyEdit::Gate(0)]),
        ("no burst", vec![PolicyEdit::Burst(false)]),
        ("dialog only", vec![PolicyEdit::GuiOnly(true)]),
        ("another origin", vec![PolicyEdit::OriginText("wsl".into()), PolicyEdit::AddOrigin]),
        ("no approval and no burst", vec![PolicyEdit::Gate(0), PolicyEdit::Burst(false)]),
    ];
    for (name, steps) in edits {
        let mut editor = editor(&key);
        for step in steps {
            editor.apply(step);
        }
        let draft = editor.save().unwrap_or_else(|| {
            panic!("({name}): expected a draft to send | received: {:?}", editor.view())
        });
        assert_eq!(
            agent_refusal(&key, &draft),
            None,
            "({name}): expected the agent to write what the editor sent"
        );
    }
    // What the editor no longer lets through is what the agent refuses.
    let kept = SshKeyPolicy { retain: "8h".into(), max_retain: "8h".into(), ..key.policy.clone() };
    let refusal =
        agent_refusal(&key, &kept).expect("(retain on a security key): expected a refusal");
    assert!(refusal.contains("keys.fido.retain"), "(refusal): received: {refusal}");
}

#[test]
fn a_security_key_editor_reads_in_portuguese() {
    in_portuguese(|| {
        let view = editor(&security_key()).view();
        assert_eq!(labels(&view.gates), ["Sem aprovação", "Confirmar"]);
        assert_eq!(
            view.device_note,
            "O dispositivo assina a cada toque, então nada fica desbloqueado e nada volta a \
             bloquear. Só valem as configurações abaixo."
        );
    });
}

#[test]
fn a_signing_session_is_chosen_only_under_confirm_and_saved() {
    let mut editor = PolicyEditor::for_new_key();
    editor.apply(PolicyEdit::SignSession(1));
    assert_eq!(editor.draft().sign_session, "1h");
    assert_eq!(editor.new_key_policy().map(|p| p.sign_session), Ok(Some("1h".to_owned())));
    // "master" keeps nothing and turns the session off.
    editor.apply(PolicyEdit::Gate(2));
    assert_eq!(editor.draft().sign_session, "off");
    editor.apply(PolicyEdit::SignSession(1));
    assert_eq!(editor.draft().sign_session, "off", "(master): expected no session");
    assert!(!editor.view().sign_session[1].enabled);
}
