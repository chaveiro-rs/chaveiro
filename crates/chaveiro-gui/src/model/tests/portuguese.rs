// SPDX-License-Identifier: GPL-3.0-or-later

//! The wording the model puts in its view, in Brazilian Portuguese: each test renders a
//! representative text of an area in both languages and checks that Portuguese is not English
//! left behind by a missing catalog entry.

use chaveiro_i18n::{Language, with_language};

use super::*;

/// Runs `work` in Brazilian Portuguese.
fn in_portuguese<R>(work: impl FnOnce() -> R) -> R {
    with_language(Language::BrazilianPortuguese, work)
}

/// Renders `render` in every language and returns the pair `(English, Portuguese)`, so a
/// test can say that a text exists in both and differs.
fn both_languages(render: impl Fn() -> String) -> (String, String) {
    let english = with_language(Language::English, &render);
    let portuguese = in_portuguese(&render);
    (english, portuguese)
}

#[test]
fn a_notice_of_the_keys_reads_in_portuguese_with_the_plural_of_the_count() {
    let render = |locked: u32, key: Option<&str>| {
        let (mut model, _, now) = unlocked_model();
        let job = Job::LockKeys { key: key.map(str::to_owned) };
        model.apply(
            Event::Finished { vault: None, job, outcome: Ok(Response::SshLocked { locked }) },
            now,
        );
        model.view(now).keys.notice.map(|(_, text)| text).unwrap_or_default()
    };
    in_portuguese(|| {
        assert_eq!(render(1, None), "1 chave bloqueada.");
        assert_eq!(render(2, None), "2 chaves bloqueadas.");
        assert_eq!(render(0, None), "Todas as chaves já estavam bloqueadas.");
        assert_eq!(render(1, Some("infra")), "Chave infra bloqueada.");
        assert_eq!(render(0, Some("infra")), "A chave infra já estava bloqueada.");
    });
    assert_eq!(render(2, None), "Locked 2 keys.", "(English): expected the source text");
}

#[test]
fn a_copied_value_is_named_in_the_toast_and_the_countdown_in_portuguese() {
    let render = || {
        let (mut model, _, now) = unlocked_model();
        select_named(&mut model, "fastmail");
        model.copy_field_named("username", now);
        model.view(now).toast.1
    };
    let (english, portuguese) = both_languages(render);
    assert_eq!(english, "Copied user name");
    assert_eq!(portuguese, "Copiado: nome de usuário");

    let countdown = || {
        let (mut model, _, now) = unlocked_model();
        select_named(&mut model, "fastmail");
        fetch_field(
            &mut model,
            "password",
            FieldPurpose::Copy,
            "fastmail-quiet-lake",
            None,
            Duration::ZERO,
            now,
        );
        model.view(now).toast.1
    };
    let (english, portuguese) = both_languages(countdown);
    assert!(english.starts_with("Copied password · clears in "), "(English): {english:?}");
    assert!(
        portuguese.starts_with("Copiado: senha · limpa em ") && portuguese.ends_with(" s"),
        "(countdown): expected \"Copiado: senha · limpa em N s\" | received: {portuguese:?}"
    );
}

#[test]
fn the_agent_down_screens_and_the_tray_read_in_portuguese() {
    let down = |error: DaemonError| {
        let (mut model, _, now) = new_model();
        model.apply(Event::Unreachable { error }, now);
        let view = model.view(now);
        let ConnectionView::Down { title, detail, note } = view.connection else {
            panic!("(unreachable): expected the agent down");
        };
        (title, detail, note, view.footer.agent.text, model.tray_view().status)
    };
    let not_running = || DaemonError::NotRunning { endpoint: "/run/chaveiro.sock".into() };
    let (title, detail, note, footer, tray) = in_portuguese(|| down(not_running()));
    assert_eq!(title, "O agente não está em execução");
    assert!(
        detail.ends_with("Procurado em /run/chaveiro.sock."),
        "(detail): expected the endpoint in the Portuguese sentence | received: {detail:?}"
    );
    assert_eq!(note, "Verificando de novo a cada poucos segundos");
    assert_eq!((footer.as_str(), tray.as_str()), ("Agente parado", "Agente parado"));

    let (title, _, note, footer, _) =
        in_portuguese(|| down(DaemonError::NoAnswer("timed out".into())));
    assert_eq!(
        (title.as_str(), note.as_str(), footer.as_str()),
        ("O agente não responde", "Aguardando a resposta dele", "Agente não responde")
    );

    let (english_title, ..) = with_language(Language::English, || down(not_running()));
    assert_eq!(english_title, "The agent is not running");
}

#[test]
fn an_installed_update_is_said_in_portuguese_in_the_footer_and_the_tray() {
    let words = || {
        let (model, _, now) = unlocked_model();
        let model = with_update_installed(model);
        (model.view(now).footer.agent.detail, model.tray_view().status)
    };
    let (english_detail, english_tray) = with_language(Language::English, words);
    assert_eq!(english_detail, "Update installed, restart needed");
    assert!(english_tray.ends_with(" · update installed, restart needed"), "{english_tray}");

    let (detail, tray) = in_portuguese(words);
    assert_eq!(detail, "Atualização instalada, reinício necessário");
    assert!(
        tray.ends_with(" · atualização instalada, reinício necessário"),
        "(tray line): expected the update part in Portuguese | received: {tray:?}"
    );
}

#[test]
fn the_tray_line_keeps_a_capital_in_portuguese_with_the_keys_in_the_plural() {
    let line = || {
        let (model, _, _) = unlocked_model();
        model.tray_view().status
    };
    let (english, portuguese) = both_languages(line);
    assert!(english.starts_with("Vault unlocked · "), "(English): {english:?}");
    assert!(
        portuguese.starts_with("Cofre desbloqueado · ")
            && (portuguese.ends_with(" chave desbloqueada")
                || portuguese.ends_with(" chaves desbloqueadas")),
        "(tray line): expected \"Cofre desbloqueado · N chave(s) desbloqueada(s)\" | received: {portuguese:?}"
    );

    let bare = || {
        let (mut model, _, now) = new_model();
        model.apply(poll_once(&fixture("no-vault")), now);
        model.tray_view().status
    };
    let (english, portuguese) = both_languages(bare);
    assert_eq!(
        (english.as_str(), portuguese.as_str()),
        ("No vault or keys", "Nenhum cofre ou chave")
    );
}

#[test]
fn the_empty_list_says_where_nothing_matched_in_a_whole_portuguese_sentence() {
    let render = |folder: Option<usize>| {
        let (mut model, _, now) = unlocked_model();
        if let Some(choice) = folder {
            model.choose_folder(choice);
        }
        model.set_query("zzz");
        model.view(now).vault.empty_text
    };
    in_portuguese(|| {
        assert_eq!(
            render(None),
            "Nenhum item corresponde a “zzz”. A busca olha nomes, nomes de usuário e sites."
        );
        // The folder is the fifth choice of the standard fixture: Work.
        assert_eq!(
            render(Some(4)),
            "Nenhum item em Work corresponde a “zzz”. A busca olha nomes, nomes de usuário e sites."
        );
        // And "No folder" after it.
        assert_eq!(
            render(Some(5)),
            "Nenhum item fora das pastas corresponde a “zzz”. A busca olha nomes, nomes de usuário e sites."
        );
    });
}

#[test]
fn the_folder_choices_and_the_footer_read_in_portuguese() {
    let (model, _, now) = unlocked_model();
    in_portuguese(|| {
        let view = model.view(now);
        assert_eq!(
            view.vault.folder_choices,
            ["Todos os itens", "Finance", "Home", "Personal", "Work", "Sem pasta", "Lixeira"]
        );
        assert_eq!(view.footer.vault.text, "Cofre desbloqueado");
        assert!(
            view.footer.agent.text.starts_with("Agente ")
                && view.footer.agent.text.ends_with(" em execução"),
            "(footer agent): expected \"Agente … em execução\" | received: {:?}",
            view.footer.agent.text
        );
    });

    let mut locked = AppModel::new(Box::new(SharedFakeClipboard::default()));
    locked.apply(poll_once(&fixture("locked")), now);
    let (english, portuguese) = both_languages(|| {
        let view = locked.view(now);
        format!("{} / {}", view.vault.heading, view.vault.explanation)
    });
    assert_eq!(
        portuguese,
        "O cofre está bloqueado / O agente pede a senha mestra em um diálogo próprio; esta janela nunca a vê."
    );
    assert_ne!(english, portuguese, "(locked screen): expected Portuguese to differ from English");
}

#[test]
fn what_blocks_a_write_reads_in_portuguese_and_keeps_the_agents_reason() {
    in_portuguese(|| {
        assert_eq!(
            AppModel::write_block_words(Some(&WriteBlock::Trashed), None, false),
            "Este item está na lixeira: restaure-o para alterá-lo."
        );
        let refused = WriteBlock::Refused("use the web vault".to_owned());
        assert_eq!(
            AppModel::write_block_words(Some(&refused), Some(&WriteBlock::Trashed), false),
            "O agente não vai alterar este item nem movê-lo para a lixeira aqui: use the web vault",
            "(refused edit and trash): expected one sentence that keeps the agent's reason"
        );
        assert_eq!(
            AppModel::write_block_words(None, Some(&refused), false),
            "O agente não vai mover este item para a lixeira aqui: use the web vault"
        );
        // A vault with no trash to move the item to: the same refusals, as a delete.
        assert_eq!(
            AppModel::write_block_words(None, Some(&refused), true),
            "O agente não vai apagar este item de vez aqui: use the web vault"
        );
        assert_eq!(
            AppModel::write_block_words(Some(&refused), Some(&WriteBlock::Trashed), true),
            "O agente não vai alterar este item nem apagá-lo de vez aqui: use the web vault"
        );
        assert_eq!(
            writes_unsupported_words(),
            "Este agente é mais antigo que a janela e não pode alterar o cofre. Reinicie-o com a nova versão para criar e editar logins aqui."
        );
    });
}

#[test]
fn a_write_that_waits_for_the_dialog_says_what_it_waits_for_in_portuguese() {
    let render = || {
        let daemon = fixture_with(|_| {});
        let (mut model, now) = writing_model(&daemon);
        select_named(&mut model, "git");
        model.trash_selected();
        model.view(now).vault.writes.wait_text
    };
    let (english, portuguese) = both_languages(render);
    assert!(
        english.starts_with("Approve in the chaveiro dialog to move "),
        "(English): {english:?}"
    );
    assert!(
        portuguese.starts_with("Aprove no diálogo do chaveiro para mover ")
            && portuguese.ends_with(" para a lixeira…"),
        "(wait text): expected the Portuguese sentence | received: {portuguese:?}"
    );
}

#[test]
fn a_refused_action_names_what_was_attempted_in_portuguese() {
    let render = |job: Job| {
        let (mut model, _, now) = unlocked_model();
        let error = DaemonError::NotRunning { endpoint: "e".into() };
        model.apply(Event::Finished { vault: None, job, outcome: Err(error) }, now);
        model.view(now).vault.notice.map(|(_, text)| text).unwrap_or_default()
    };
    in_portuguese(|| {
        assert_eq!(
            render(Job::Sync),
            "Não foi possível sincronizar: o agente não está em execução."
        );
        assert_eq!(render(Job::Lock), "Não foi possível bloquear: o agente não está em execução.");
    });
}

#[test]
fn a_quick_unlock_toggle_is_labelled_in_portuguese() {
    let (model, _, now) = unlocked_model();
    let (english, portuguese) = both_languages(|| model.view(now).vault.quick_unlock.label);
    assert!(english.starts_with("Quick unlock: "), "(English): {english:?}");
    assert!(
        portuguese.starts_with("Desbloqueio rápido: "),
        "(toggle label): expected \"Desbloqueio rápido: …\" | received: {portuguese:?}"
    );
}
