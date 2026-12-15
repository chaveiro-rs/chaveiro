// SPDX-License-Identifier: GPL-3.0-or-later

use chaveiro_proto::{ControlError, VaultSshKeyPolicy};

use super::owner_only_keys::OwnerOnlyKeys;
use super::*;

fn typed(creator: &mut KeyCreator, edits: Vec<NewKeyEdit>) {
    for edit in edits {
        creator.apply(edit);
    }
}

fn created(item: &str, served: bool, not_served: Option<&str>) -> VaultSshKeyCreated {
    VaultSshKeyCreated {
        item: item.into(),
        item_id: "c0ffee01".into(),
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJAk deploy".into(),
        fingerprint: "SHA256:Qm7w".into(),
        algorithm: "ED25519".into(),
        sync_problem: None,
        served,
        not_served: not_served.map(str::to_owned),
    }
}

#[test]
fn a_generated_key_needs_a_name_and_sends_only_the_policy_that_differs() {
    let mut creator = KeyCreator::new();
    let view = creator.view();
    assert!(!view.import && !view.can_save, "(empty form): expected Generate, Create off");
    assert_eq!(view.problems, "", "(empty form): expected no problem shown before typing");
    typed(&mut creator, vec![NewKeyEdit::Name("  ".into())]);
    assert!(creator.view().problems.contains("(name): expected a name"));
    assert!(creator.save(1).is_none(), "(blank name): expected nothing sent");

    typed(
        &mut creator,
        vec![NewKeyEdit::Name(" deploy ".into()), NewKeyEdit::Policy(PolicyEdit::Gate(2))],
    );
    assert!(creator.view().summary.contains("generate an Ed25519 key named deploy"));
    let job = creator.save(3).expect("(named key): expected a job");
    assert_eq!(job.name, "deploy");
    assert_eq!(job.source, NewKeySource::Generate);
    assert_eq!(
        job.policy,
        VaultSshKeyPolicy {
            gate: Some("master".into()),
            retain: Some("never".into()),
            max_retain: Some("never".into()),
            burst: Some(false),
            ..VaultSshKeyPolicy::default()
        },
        "(master gate): expected the gate and what it forces, nothing else"
    );
    assert_eq!(creator.waiting_write(), Some(3));
    let view = creator.view();
    assert!(view.waiting && !view.can_save && view.policy.waiting);
    creator.apply(NewKeyEdit::Name("other".into()));
    assert_eq!(creator.view().name, " deploy ", "(waiting): expected edits ignored");
}

#[test]
fn the_folder_input_shows_only_for_an_agent_that_takes_one_and_goes_into_the_job() {
    let mut creator = KeyCreator::new();
    assert!(!creator.view().folder_shown, "(agent without the capability): expected no input");
    typed(&mut creator, vec![NewKeyEdit::Name("deploy".into())]);
    assert_eq!(creator.save(1).expect("(named key): expected a job").folder, None);

    let mut creator = KeyCreator::new().taking_folders(true);
    let view = creator.view();
    assert!(view.folder_shown, "(agent with the capability): expected the input");
    assert!(!view.folder_placeholder.is_empty(), "(empty input): expected a placeholder");
    typed(
        &mut creator,
        vec![NewKeyEdit::Name("deploy".into()), NewKeyEdit::Folder(" Work/Servers ".into())],
    );
    assert_eq!(creator.view().folder, " Work/Servers ");
    let job = creator.save(2).expect("(named key): expected a job");
    assert_eq!(job.folder.as_deref(), Some("Work/Servers"), "(typed folder): expected it trimmed");
    assert_eq!(NewKeyEdit::typed("folder", "Work".into()), Some(NewKeyEdit::Folder("Work".into())));
}

#[test]
fn an_import_checks_the_path_and_hands_the_passphrase_to_the_job_once() {
    let mut creator = KeyCreator::new();
    typed(&mut creator, vec![NewKeyEdit::Source(1), NewKeyEdit::Path("id_ed25519".into())]);
    let view = creator.view();
    assert!(view.import);
    assert!(
        view.problems.contains("(key file): expected a full path")
            && view.problems.contains("\"id_ed25519\""),
        "(relative path): {}",
        view.problems
    );
    let keys = OwnerOnlyKeys::new("key-creator");
    let path = keys.fixture("id_ed25519");
    typed(
        &mut creator,
        vec![NewKeyEdit::Path(path.clone()), NewKeyEdit::Passphrase("secret words".into())],
    );
    assert!(creator.view().can_save, "(full path, no name): expected Create on");
    let job = creator.save(4).expect("(import): expected a job");
    assert_eq!(job.name, "", "(no name typed): the job takes the key's comment");
    let NewKeySource::Import { path: sent_path, passphrase } = &job.source else {
        panic!("(import): expected an import job | received: {job:?}");
    };
    assert_eq!(sent_path, &path);
    assert_eq!(passphrase.as_ref().map(SecretText::expose), Some("secret words"));
    assert!(creator.view().passphrase.is_empty(), "(sent): expected the passphrase gone");
    assert!(!format!("{job:?} {:?} {creator:?}", creator.view()).contains("secret words"));
}

#[test]
fn the_answer_shows_the_key_line_and_whether_it_is_served_or_why_not() {
    let mut creator = KeyCreator::new();
    creator.apply(NewKeyEdit::Name("deploy".into()));
    creator.save(1);
    creator.finished(Ok(created("deploy", true, None)));
    let view = creator.view();
    let shown = view.created.expect("(created): expected the key shown");
    assert_eq!(shown.title, "Created deploy");
    assert_eq!(shown.authorized_key, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJAk deploy");
    assert_eq!(
        (shown.served.as_str(), shown.served_tone),
        ("The agent serves it now.", Tone::Good)
    );
    assert!(!view.can_save && creator.created());

    let mut shadowed = KeyCreator::new();
    shadowed.apply(NewKeyEdit::Name("deploy".into()));
    shadowed.save(2);
    shadowed.finished(Ok(created("deploy", false, Some("the same key as file key \"work\""))));
    let shown = shadowed.view().created.expect("(created): expected the key shown");
    assert_eq!(shown.served_tone, Tone::Caution);
    assert!(shown.served.contains("does not serve it yet: the same key as file key"));
}

#[test]
fn a_denial_or_a_withdrawal_keeps_the_draft_for_another_try() {
    let mut creator = KeyCreator::new();
    creator.apply(NewKeyEdit::Name("deploy".into()));
    creator.save(1);
    let denied = ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied");
    creator.finished(Err(DaemonError::Refused(denied)));
    let view = creator.view();
    assert_eq!(view.outcome, Some((Tone::Neutral, "Not created: denied in the dialog.".into())));
    assert!(view.can_save && !view.waiting, "(denied): expected the draft ready again");

    creator.save(2);
    creator.withdrawn();
    let (tone, text) = creator.view().outcome.unwrap_or_default();
    assert!(tone == Tone::Neutral && text.starts_with("Withdrawn"), "{text}");
    creator.apply(NewKeyEdit::Name("deploy2".into()));
    assert_eq!(creator.view().outcome, None, "(next edit): expected the outcome cleared");
}

#[test]
fn a_wrong_or_missing_passphrase_keeps_the_form_to_type_it_again() {
    let mut creator = KeyCreator::new();
    let keys = OwnerOnlyKeys::new("key-creator-wrong");
    typed(&mut creator, vec![NewKeyEdit::Source(1), NewKeyEdit::Path(keys.fixture("id_ed25519"))]);
    for (received, said) in [
        ("one that does not decrypt it", "the passphrase does not decrypt the key file"),
        ("none", "the key file has a passphrase"),
    ] {
        creator.save(1);
        let wrong = ControlError::new(
            ErrorCode::WrongPassphrase,
            format!("(ssh import): expected the passphrase of the key file | received: {received}"),
        )
        .with_reason("wrong-passphrase");
        creator.finished(Err(DaemonError::Refused(wrong)));
        let view = creator.view();
        let (tone, text) = view.outcome.clone().unwrap_or_default();
        assert!(tone == Tone::Caution && text.contains(said), "({received}): {text}");
        assert!(view.can_save, "({received}): expected Create on again");
    }
}

#[test]
fn an_agent_that_takes_no_key_file_offers_generate_only() {
    let mut creator = KeyCreator::new().importing_files(false);
    creator.apply(NewKeyEdit::Source(1));
    let view = creator.view();
    assert!(!view.import, "(older agent): expected Import refused");
    assert!(!view.sources[1].enabled && view.sources[1].explanation.contains("older"));
}

#[test]
fn reading_a_key_file_sends_it_as_read_and_names_what_is_wrong_without_its_content() {
    let keys = OwnerOnlyKeys::new("key-creator-read");
    let path = keys.fixture("id_ed25519");
    let contents = read_key_file(&path).expect("(owner-only key file): expected its text");
    assert_eq!(contents.expose(), std::fs::read_to_string(&path).unwrap());
    assert_eq!(key_file_name(&path).as_deref(), Some("id_ed25519"));
    assert_eq!(key_file_name(&format!("{path}.key")).as_deref(), Some("id_ed25519"));

    let absent = format!("{path}-absent");
    let unread = read_key_file(&absent).expect_err("(absent file)");
    assert!(unread.starts_with(&format!("(key file {absent}): expected a readable")), "{unread}");
    let directory = Path::new(&path).parent().unwrap().display().to_string();
    let folder = read_key_file(&directory).expect_err("(directory)");
    assert!(folder.contains("not a regular file"), "{folder}");
    let large = keys.write("large", &vec![b'a'; 64 * 1024 + 1]);
    let large = read_key_file(&large).expect_err("(too large)");
    assert!(large.contains("more than the 65536 byte limit"), "{large}");
    let binary = keys.write("binary", &[0xff, 0xfe, 0x00, 0x01]);
    let binary = read_key_file(&binary).expect_err("(not text)");
    assert!(binary.contains("not text") && !binary.contains('\u{fffd}'), "{binary}");
}

#[test]
fn a_path_must_be_full_and_the_windows_callback_names_read_as_edits() {
    assert!(path_problem("").is_some_and(|problem| problem.contains("an empty one")));
    assert!(path_problem("keys/id").is_some_and(|problem| problem.contains("\"keys/id\"")));
    assert_eq!(path_problem(PATH_EXAMPLE), None, "(the example): expected it accepted");
    assert_eq!(NewKeyEdit::typed("path", "p".into()), Some(NewKeyEdit::Path("p".into())));
    assert_eq!(NewKeyEdit::typed("colour", "p".into()), None);
    assert_eq!(
        format!("{:?}", NewKeyEdit::typed("passphrase", "hunter2".into())),
        "Some(Passphrase(<secret>))"
    );
}

/// Runs `work` with the window's text in Brazilian Portuguese.
fn in_portuguese<T>(work: impl FnOnce() -> T) -> T {
    chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
}

#[test]
fn the_form_of_a_new_key_speaks_portuguese() {
    in_portuguese(|| {
        let mut creator = KeyCreator::new();
        let view = creator.view();
        let sources: Vec<&str> = view.sources.iter().map(|source| source.label.as_str()).collect();
        assert_eq!(sources, ["Gerar uma nova chave", "Importar um arquivo de chave"]);
        assert_eq!(view.summary, "Dê um nome à chave para criá-la.");
        assert_eq!(view.name_placeholder, "Exibido no cofre e na lista de chaves");
        creator.apply(NewKeyEdit::Name(" ".into()));
        assert_eq!(
            creator.view().problems,
            "(nome): esperado um nome para a nova chave | recebido: um nome vazio"
        );
        creator.apply(NewKeyEdit::Name("deploy".into()));
        assert_eq!(
            creator.view().summary,
            "Criar pede ao agente que gere uma chave Ed25519 chamada deploy e a mantenha no cofre."
        );

        creator.apply(NewKeyEdit::Source(1));
        creator.apply(NewKeyEdit::Path(" ".into()));
        let view = creator.view();
        assert_eq!(view.name_placeholder, "O comentário da chave ou o nome do arquivo");
        assert_eq!(view.summary, "Informe o caminho completo de um arquivo de chave privada.");
        assert!(
            view.problems.starts_with("(arquivo de chave): esperado o caminho completo de um"),
            "(empty path): expected the problem in Portuguese | received: {}",
            view.problems
        );
        creator.apply(NewKeyEdit::Path("keys/id".into()));
        assert!(
            creator.view().problems.contains("recebido: \"keys/id\""),
            "(relative path): received: {}",
            creator.view().problems
        );
    });
}

#[test]
fn an_older_agent_and_a_withdrawn_create_are_explained_in_portuguese() {
    in_portuguese(|| {
        let older = KeyCreator::new().importing_files(false).view();
        assert!(
            older.sources[1].explanation.starts_with("Este agente é mais antigo que a janela"),
            "(older agent): received: {}",
            older.sources[1].explanation
        );

        let mut creator = KeyCreator::new();
        creator.apply(NewKeyEdit::Name("deploy".into()));
        creator.save(1);
        creator.withdrawn();
        let (tone, text) = creator.view().outcome.unwrap_or_default();
        assert!(tone == Tone::Neutral && text.starts_with("Retirada:"), "{text}");
    });
}

#[test]
fn a_missing_or_wrong_passphrase_is_explained_in_portuguese() {
    in_portuguese(|| {
        let mut creator = KeyCreator::new();
        let keys = OwnerOnlyKeys::new("key-creator-wrong-pt");
        typed(
            &mut creator,
            vec![NewKeyEdit::Source(1), NewKeyEdit::Path(keys.fixture("id_ed25519"))],
        );
        for (received, said) in [
            (
                "one that does not decrypt it",
                "Não criada: a frase secreta não descriptografa o arquivo de chave.",
            ),
            ("none", "Não criada: o arquivo de chave tem uma frase secreta."),
        ] {
            creator.save(1);
            let wrong = ControlError::new(
                ErrorCode::WrongPassphrase,
                format!("(ssh import): expected the passphrase | received: {received}"),
            )
            .with_reason("wrong-passphrase");
            creator.finished(Err(DaemonError::Refused(wrong)));
            let (_, text) = creator.view().outcome.unwrap_or_default();
            assert!(text.starts_with(said), "({received}): received: {text}");
        }
    });
}

#[test]
fn the_answer_of_the_agent_is_worded_in_portuguese() {
    in_portuguese(|| {
        let mut creator = KeyCreator::new();
        creator.apply(NewKeyEdit::Name("deploy".into()));
        creator.save(1);
        creator.finished(Ok(created("deploy", true, None)));
        let shown = creator.view().created.expect("(created): expected the key shown");
        assert_eq!(shown.title, "Chave criada: deploy");
        assert_eq!(shown.served, "O agente a oferece agora.");

        let mut shadowed = KeyCreator::new();
        shadowed.apply(NewKeyEdit::Name("deploy".into()));
        shadowed.save(2);
        let mut made = created("deploy", false, Some("the same key as file key \"work\""));
        made.sync_problem = Some("offline".into());
        shadowed.finished(Ok(made));
        let shown = shadowed.view().created.expect("(created): expected the key shown");
        assert_eq!(
            shown.served,
            "O agente ainda não a oferece: the same key as file key \"work\". A sincronização depois disso não foi concluída: offline"
        );
    });
}

#[test]
fn a_key_file_that_cannot_be_read_is_named_in_portuguese() {
    in_portuguese(|| {
        let keys = OwnerOnlyKeys::new("key-creator-read-pt");
        let path = keys.fixture("id_ed25519");
        let absent = format!("{path}-absent");
        let unread = read_key_file(&absent).expect_err("(absent file)");
        assert!(
            unread.starts_with(&format!(
                "(arquivo de chave {absent}): esperado um arquivo de chave privada legível"
            )),
            "{unread}"
        );
        let directory = Path::new(&path).parent().unwrap().display().to_string();
        let folder = read_key_file(&directory).expect_err("(directory)");
        assert!(folder.contains("não um arquivo comum"), "{folder}");
        let large = keys.write("large", &vec![b'a'; 64 * 1024 + 1]);
        let large = read_key_file(&large).expect_err("(too large)");
        assert!(large.contains("mais que o limite de 65536 bytes"), "{large}");
        let binary = keys.write("binary", &[0xff, 0xfe, 0x00, 0x01]);
        let binary = read_key_file(&binary).expect_err("(not text)");
        assert!(binary.contains("bytes que não são texto"), "{binary}");
    });
}

#[test]
fn only_a_typed_passphrase_counts_as_a_secret_typed() {
    let typing = [
        (NewKeyEdit::Passphrase("correct horse".into()), true),
        (NewKeyEdit::Passphrase(String::new()), false),
        (NewKeyEdit::Name("deploy".into()), false),
        (NewKeyEdit::Path("/home/ana/.ssh/id_ed25519".into()), false),
        (NewKeyEdit::Source(1), false),
    ];
    for (edit, secret) in typing {
        assert_eq!(edit.types_a_secret(), secret, "({edit:?}): expected types_a_secret {secret}");
    }
}
