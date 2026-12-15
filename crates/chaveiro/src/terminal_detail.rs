// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines of the agent's question, in the language of the command.
//!
//! The agent has no catalog and sends each line it wants read as a
//! [`TerminalDetail`] message, with its English words beside it. The message is worded here,
//! from the catalog of this program, so a user who set `language = "pt-BR"` reads the lines
//! in it. A message this program does not know is shown by its English line.

use chaveiro_i18n::tr;
use chaveiro_proto::{TerminalAsk, TerminalDetail, TerminalNotMoved, TerminalPolicySetting};

/// The lines `ask` wants read before its question, in the language of the process.
///
/// The English `details` are the fallback for each line: of an agent older than the
/// messages, which sends none, and of a message from a newer agent that this program does
/// not know. A line the agent sent as a message only, with no English beside it, is dropped
/// when it cannot be worded: the agent always sends both.
#[must_use]
pub fn detail_lines(ask: &TerminalAsk) -> Vec<String> {
    let count = ask.details.len().max(ask.detail_messages.len());
    (0..count)
        .filter_map(|position| {
            ask.detail_messages
                .get(position)
                .and_then(detail_line)
                .or_else(|| ask.details.get(position).cloned())
        })
        .collect()
}

/// `text` as the agent's English quotes it: between straight quotes, with what a terminal
/// would act on escaped, so a name cannot paint over the lines around it.
fn quoted(text: &str) -> String {
    format!("{text:?}")
}

/// `detail` in the language of the process, or `None` for a kind this program does not know.
#[must_use]
pub fn detail_line(detail: &TerminalDetail) -> Option<String> {
    let line = match detail {
        TerminalDetail::Policy { settings } => {
            tr!("Policy: {settings}", settings = policy_settings(settings))
        }
        TerminalDetail::Folder { folder } => tr!("Folder: {folder}.", folder = quoted(folder)),
        TerminalDetail::Key { algorithm, fingerprint } => {
            tr!("Key: {algorithm} {fingerprint}", algorithm = algorithm, fingerprint = fingerprint)
        }
        TerminalDetail::KeyFile { path, made_now: true } => tr!(
            "Key file: {path} (made now: keep a copy, the database opens only with it)",
            path = path
        ),
        TerminalDetail::KeyFile { path, made_now: false } => tr!("Key file: {path}", path = path),
        TerminalDetail::KeyDerivation { key_derivation } => {
            tr!("Key derivation: {key_derivation}", key_derivation = key_derivation)
        }
        TerminalDetail::MasterPasswordStays => tr!("The master password stays.").to_owned(),
        TerminalDetail::NoKeyFileNeeded => tr!("The database will need no key file.").to_owned(),
        TerminalDetail::ApprovalTrusts => tr!(
            "Approving these makes the agent trust them, and send them the secrets of the vault \
             that reads them."
        )
        .to_owned(),
        TerminalDetail::VaultWouldRead { vault, identity } => {
            tr!("Vault {vault} would read {identity}", vault = vault, identity = identity)
        }
        // The two spaces set the baseline lines under the vault they are about.
        TerminalDetail::BaselineNames { approved } => {
            format!("  {}", tr!("the baseline you approved names {approved}", approved = approved))
        }
        TerminalDetail::BaselineLacksVault => {
            format!("  {}", tr!("the baseline you approved does not name this vault"))
        }
        TerminalDetail::ApprovalPassword => {
            tr!("Type the master password of the vault that checks the baseline, only if you made \
             this change yourself.")
            .to_owned()
        }
        TerminalDetail::MoveBetween { from, to } => {
            tr!("From vault {from} to vault {to}.", from = quoted(from), to = quoted(to))
        }
        TerminalDetail::MergedInto { item } => {
            tr!("Merged into the item {item}.", item = quoted(item))
        }
        TerminalDetail::MergeChanges { changes } => {
            tr!("Changes in it: {changes}.", changes = changes.join(", "))
        }
        TerminalDetail::MasterPasswordOf { vault } => {
            tr!("The master password of vault {vault} approves it.", vault = quoted(vault))
        }
        TerminalDetail::LooserVault { from, to } => tr!(
            "Vault {to} asks less before it releases a secret than {from}.",
            to = quoted(to),
            from = quoted(from)
        ),
        TerminalDetail::NotMoved { part } => not_moved_line(part)?,
        TerminalDetail::NoTrash { vault } => tr!(
            "Vault {vault} has no trash: the original is deleted for good once the copy reads \
             back.",
            vault = quoted(vault)
        ),
        TerminalDetail::NewName { name } => tr!("New name: {name}.", name = quoted(name)),
        TerminalDetail::IntoFolder { folder } => {
            tr!("Into the folder {folder}.", folder = quoted(folder))
        }
        TerminalDetail::ToTopLevel => tr!("To the top level.").to_owned(),
        TerminalDetail::FolderHolds { items } => {
            tr!("The folder holds {items} item(s).", items = items)
        }
        TerminalDetail::FolderDeletedForGood => {
            tr!("The database has no recycle bin turned on: the folder and everything in it are \
             deleted for good.")
            .to_owned()
        }
        TerminalDetail::RecycleBinHolds { items, folders } => tr!(
            "The recycle bin holds {items} item(s) and {folders} folder(s).",
            items = items,
            folders = folders
        ),
        TerminalDetail::RecycleBinDeletedForGood => {
            tr!("All of it is deleted for good: nothing can restore it afterwards.").to_owned()
        }
        TerminalDetail::VersionRestored { number, saved, fields } => match saved {
            Some(saved) => tr!(
                "Version {number}, saved {saved}, changes: {fields}.",
                number = number,
                saved = saved,
                fields = fields.join(", ")
            ),
            None => tr!(
                "Version {number}, changes: {fields}.",
                number = number,
                fields = fields.join(", ")
            ),
        },
        TerminalDetail::CurrentGoesToHistory => {
            tr!("The item as it is now goes into its history.").to_owned()
        }
        TerminalDetail::SettingChanged { setting, from, to, loosens: true } => {
            tr!("{setting}: {from} -> {to} (loosens)", setting = setting, from = from, to = to)
        }
        TerminalDetail::SettingChanged { setting, from, to, loosens: false } => {
            tr!("{setting}: {from} -> {to}", setting = setting, from = from, to = to)
        }
        TerminalDetail::VersionRemoved { number, saved: Some(saved) } => {
            tr!("Version {number}, saved {saved}.", number = number, saved = saved)
        }
        TerminalDetail::VersionRemoved { number, saved: None } => {
            tr!("Version {number}.", number = number)
        }
        TerminalDetail::VersionsRemoved { versions } => {
            tr!("All {versions} earlier version(s).", versions = versions)
        }
        TerminalDetail::VersionsDeletedForGood => {
            tr!("Deleted for good, with the passwords in them: nothing can restore them.")
                .to_owned()
        }
        TerminalDetail::SourceChanged { source, approved } => tr!(
            "Warning: this vault now reads {source}. The configuration you last approved had it \
             read {approved}.",
            source = source,
            approved = approved
        ),
        TerminalDetail::SourceUnverified { source } => tr!(
            "Warning: the configuration file names this vault, which reads {source}, but the \
             agent has not yet checked that you approved it, and a program could have written \
             it.",
            source = source
        ),
        TerminalDetail::SourceUnapproved { source } => tr!(
            "Warning: no configuration you approved names this vault, which reads {source}.",
            source = source
        ),
        TerminalDetail::TypeIfYouChangedIt => {
            tr!("Type the secret only if you made this change yourself.").to_owned()
        }
        TerminalDetail::TypeIfExpected => {
            tr!("Type the secret only if you expected to type it here.").to_owned()
        }
        TerminalDetail::TypeIfYouAddedIt => {
            tr!("Type the secret only if you added this vault yourself.").to_owned()
        }
        TerminalDetail::Other => return None,
    };
    Some(line)
}

/// The settings of a key's policy on one line, each looser than the default marked.
fn policy_settings(settings: &[TerminalPolicySetting]) -> String {
    settings
        .iter()
        .map(|setting| {
            if setting.caution {
                tr!(
                    "{setting} {value} (looser than the default)",
                    setting = setting.setting,
                    value = setting.value
                )
            } else {
                tr!("{setting} {value}", setting = setting.setting, value = setting.value)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// `Not moved: ...` for a part a move leaves behind; `None` for one this program does not know.
fn not_moved_line(part: &TerminalNotMoved) -> Option<String> {
    let line = match part {
        TerminalNotMoved::History { count, kept: true } => {
            tr!("Not moved: {count} earlier version(s), kept with the original.", count = count)
        }
        TerminalNotMoved::History { count, kept: false } => {
            tr!("Not moved: {count} earlier version(s).", count = count)
        }
        TerminalNotMoved::Tags { count, kept: true } => {
            tr!("Not moved: {count} tag(s), kept with the original.", count = count)
        }
        TerminalNotMoved::Tags { count, kept: false } => {
            tr!("Not moved: {count} tag(s).", count = count)
        }
        TerminalNotMoved::Folder { folder } => {
            tr!("Not moved: the folder {folder}; the new item is in none.", folder = quoted(folder))
        }
        TerminalNotMoved::Passphrase => {
            tr!("Not moved: the key's passphrase; the key arrives without one.").to_owned()
        }
        TerminalNotMoved::Expiry => tr!("Not moved: the expiry date.").to_owned(),
        TerminalNotMoved::AutoType => tr!("Not moved: the auto-type settings.").to_owned(),
        TerminalNotMoved::AutofillOnPageLoad => tr!("Not moved: autofill on page load.").to_owned(),
        TerminalNotMoved::PasswordDate => {
            tr!("Not moved: when the password last changed; the new item dates none.").to_owned()
        }
        TerminalNotMoved::Icon => tr!("Not moved: the icon.").to_owned(),
        TerminalNotMoved::References { count } => tr!(
            "Not moved: {count} entr(ies) that refer to this one, which will point at the \
             original in the trash.",
            count = count
        ),
        TerminalNotMoved::Colours => tr!("Not moved: the colours.").to_owned(),
        TerminalNotMoved::PluginData => {
            tr!("Not moved: the data plugins keep on the entry.").to_owned()
        }
        TerminalNotMoved::QualityCheckOff => {
            tr!("Not moved: the password quality check, turned off; the new entry has it on.")
                .to_owned()
        }
        TerminalNotMoved::Protection { string } => tr!(
            "Not moved: the protection of {string}; the new entry keeps it unprotected.",
            string = string
        ),
        TerminalNotMoved::LeftOut { what } => {
            tr!("Not moved: the {what}; the item it merges into keeps its own.", what = what)
        }
        TerminalNotMoved::Replaced { what } => tr!(
            "Replaced in the item it merges into: {what}; the old value is not kept anywhere.",
            what = what
        ),
        TerminalNotMoved::Other => return None,
    };
    Some(line)
}

#[cfg(test)]
mod tests {
    use chaveiro_i18n::{Language, with_language};
    use chaveiro_proto::TerminalSecret;

    use super::*;

    fn own(text: &str) -> String {
        text.to_owned()
    }

    fn setting(setting: &str, value: &str, caution: bool) -> TerminalPolicySetting {
        TerminalPolicySetting { setting: own(setting), value: own(value), caution }
    }

    fn not_moved(part: TerminalNotMoved) -> TerminalDetail {
        TerminalDetail::NotMoved { part }
    }

    /// Every kind of message, with its line in Brazilian Portuguese.
    fn every_kind_in_portuguese() -> Vec<(TerminalDetail, &'static str)> {
        vec![
            (
                TerminalDetail::Policy {
                    settings: vec![
                        setting("gate", "none", true),
                        setting("retain", "never", false),
                    ],
                },
                "Política: gate none (mais permissivo que o padrão); retain never",
            ),
            (TerminalDetail::Folder { folder: own("Work/Servers") }, "Pasta: \"Work/Servers\"."),
            (
                TerminalDetail::Key { algorithm: own("ED25519"), fingerprint: own("SHA256:abc") },
                "Chave: ED25519 SHA256:abc",
            ),
            (
                TerminalDetail::KeyFile { path: own("/k.keyx"), made_now: true },
                "Arquivo de chave: /k.keyx (criado agora: guarde uma cópia, o banco de dados só \
                 abre com ele)",
            ),
            (
                TerminalDetail::KeyFile { path: own("/k.keyx"), made_now: false },
                "Arquivo de chave: /k.keyx",
            ),
            (
                TerminalDetail::KeyDerivation { key_derivation: own("Argon2id") },
                "Derivação de chave: Argon2id",
            ),
            (TerminalDetail::MasterPasswordStays, "A senha mestra continua a mesma."),
            (
                TerminalDetail::NoKeyFileNeeded,
                "O banco de dados não precisará de arquivo de chave.",
            ),
            (
                TerminalDetail::ApprovalTrusts,
                "Aprovar estas fontes faz o agente confiar nelas e enviar a elas os segredos do \
                 cofre que as lê.",
            ),
            (
                TerminalDetail::VaultWouldRead { vault: own("work"), identity: own("~/w.kdbx") },
                "O cofre work leria ~/w.kdbx",
            ),
            (
                TerminalDetail::BaselineNames { approved: own("~/old.kdbx") },
                "  a base que você aprovou cita ~/old.kdbx",
            ),
            (TerminalDetail::BaselineLacksVault, "  a base que você aprovou não cita este cofre"),
            (
                TerminalDetail::ApprovalPassword,
                "Digite a senha mestra do cofre que confere a base, somente se você mesmo fez \
                 esta mudança.",
            ),
            (
                TerminalDetail::MoveBetween { from: own("home"), to: own("work") },
                "Do cofre \"home\" para o cofre \"work\".",
            ),
            (
                TerminalDetail::MergedInto { item: own("GitHub (work)") },
                "Mesclado no item \"GitHub (work)\".",
            ),
            (
                TerminalDetail::MergeChanges { changes: vec![own("password"), own("notes")] },
                "Mudanças nele: password, notes.",
            ),
            (
                TerminalDetail::MasterPasswordOf { vault: own("home") },
                "A senha mestra do cofre \"home\" aprova isto.",
            ),
            (
                TerminalDetail::LooserVault { from: own("home"), to: own("work") },
                "O cofre \"work\" pede menos aprovação antes de liberar um segredo do que \
                 \"home\".",
            ),
            (
                not_moved(TerminalNotMoved::History { count: 2, kept: true }),
                "Não movido: 2 versão(ões) anterior(es), mantida(s) com o original.",
            ),
            (
                not_moved(TerminalNotMoved::History { count: 2, kept: false }),
                "Não movido: 2 versão(ões) anterior(es).",
            ),
            (
                not_moved(TerminalNotMoved::Tags { count: 1, kept: true }),
                "Não movido: 1 etiqueta(s), mantida(s) com o original.",
            ),
            (
                not_moved(TerminalNotMoved::Tags { count: 1, kept: false }),
                "Não movido: 1 etiqueta(s).",
            ),
            (
                not_moved(TerminalNotMoved::Folder { folder: own("Servers") }),
                "Não movido: a pasta \"Servers\"; o novo item fica sem pasta.",
            ),
            (
                not_moved(TerminalNotMoved::Passphrase),
                "Não movido: a frase secreta da chave; a chave chega sem ela.",
            ),
            (not_moved(TerminalNotMoved::Expiry), "Não movido: a data de expiração."),
            (
                not_moved(TerminalNotMoved::AutoType),
                "Não movido: as configurações de digitação automática.",
            ),
            (
                not_moved(TerminalNotMoved::AutofillOnPageLoad),
                "Não movido: o preenchimento automático ao carregar a página.",
            ),
            (
                not_moved(TerminalNotMoved::PasswordDate),
                "Não movido: quando a senha mudou pela última vez; o novo item não guarda essa \
                 data.",
            ),
            (not_moved(TerminalNotMoved::Icon), "Não movido: o ícone."),
            (
                not_moved(TerminalNotMoved::References { count: 3 }),
                "Não movido: 3 entrada(s) que se refere(m) a esta e apontará(ão) para o original \
                 na lixeira.",
            ),
            (not_moved(TerminalNotMoved::Colours), "Não movido: as cores."),
            (
                not_moved(TerminalNotMoved::PluginData),
                "Não movido: os dados que plugins guardam na entrada.",
            ),
            (
                not_moved(TerminalNotMoved::QualityCheckOff),
                "Não movido: a verificação de qualidade da senha, desligada; a nova entrada a \
                 tem ligada.",
            ),
            (
                not_moved(TerminalNotMoved::Protection { string: own("Notes") }),
                "Não movido: a proteção de Notes; a nova entrada a guarda sem proteção.",
            ),
            (
                not_moved(TerminalNotMoved::LeftOut { what: own("notes") }),
                "Não movido: notes; o item em que é mesclado mantém o seu.",
            ),
            (
                not_moved(TerminalNotMoved::Replaced { what: own("card number") }),
                "Substituído no item em que é mesclado: card number; o valor antigo não é \
                 guardado em lugar nenhum.",
            ),
            (
                TerminalDetail::NoTrash { vault: own("home") },
                "O cofre \"home\" não tem lixeira: o original é apagado de vez depois que a \
                 cópia for lida de volta.",
            ),
            (TerminalDetail::NewName { name: own("Money") }, "Novo nome: \"Money\"."),
            (TerminalDetail::IntoFolder { folder: own("Home") }, "Para dentro da pasta \"Home\"."),
            (TerminalDetail::ToTopLevel, "Para o nível principal."),
            (TerminalDetail::FolderHolds { items: 3 }, "A pasta guarda 3 item(ns)."),
            (
                TerminalDetail::FolderDeletedForGood,
                "O banco de dados não tem lixeira ligada: a pasta e tudo o que há nela são \
                 apagados de vez.",
            ),
            (
                TerminalDetail::RecycleBinHolds { items: 4, folders: 1 },
                "A lixeira guarda 4 item(ns) e 1 pasta(s).",
            ),
            (
                TerminalDetail::RecycleBinDeletedForGood,
                "Tudo isso é apagado de vez: nada poderá restaurar depois.",
            ),
            (
                TerminalDetail::VersionRestored {
                    number: 2,
                    saved: Some(own("2026-12-01 10:00:00 UTC")),
                    fields: vec![own("password"), own("notes")],
                },
                "Versão 2, salva em 2026-12-01 10:00:00 UTC, mudanças: password, notes.",
            ),
            (
                TerminalDetail::VersionRestored {
                    number: 2,
                    saved: None,
                    fields: vec![own("password")],
                },
                "Versão 2, mudanças: password.",
            ),
            (
                TerminalDetail::CurrentGoesToHistory,
                "O item como está agora vai para o histórico dele.",
            ),
            (
                TerminalDetail::SettingChanged {
                    setting: own("key-derivation"),
                    from: own("Argon2id, 64 MiB"),
                    to: own("Argon2id, 16 MiB"),
                    loosens: true,
                },
                "key-derivation: Argon2id, 64 MiB -> Argon2id, 16 MiB (enfraquece)",
            ),
            (
                TerminalDetail::SettingChanged {
                    setting: own("name"),
                    from: own("Home"),
                    to: own("Work"),
                    loosens: false,
                },
                "name: Home -> Work",
            ),
            (
                TerminalDetail::VersionRemoved {
                    number: 2,
                    saved: Some(own("2026-12-01 10:00:00 UTC")),
                },
                "Versão 2, salva em 2026-12-01 10:00:00 UTC.",
            ),
            (TerminalDetail::VersionRemoved { number: 2, saved: None }, "Versão 2."),
            (
                TerminalDetail::VersionsRemoved { versions: 5 },
                "Todas as 5 versão(ões) anterior(es).",
            ),
            (
                TerminalDetail::VersionsDeletedForGood,
                "Apagadas de vez, com as senhas que há nelas: nada poderá restaurá-las.",
            ),
            (
                TerminalDetail::SourceChanged { source: own("/b.kdbx"), approved: own("/a.kdbx") },
                "Aviso: este cofre agora lê /b.kdbx. A configuração que você aprovou por último \
                 o fazia ler /a.kdbx.",
            ),
            (
                TerminalDetail::SourceUnverified { source: own("https://v") },
                "Aviso: o arquivo de configuração cita este cofre, que lê https://v, mas o agente \
                 ainda não conferiu que você o aprovou, e um programa pode tê-lo escrito.",
            ),
            (
                TerminalDetail::SourceUnapproved { source: own("https://v") },
                "Aviso: nenhuma configuração que você aprovou cita este cofre, que lê https://v.",
            ),
            (
                TerminalDetail::TypeIfYouChangedIt,
                "Digite o segredo somente se você mesmo fez esta mudança.",
            ),
            (
                TerminalDetail::TypeIfExpected,
                "Digite o segredo somente se você esperava digitá-lo aqui.",
            ),
            (
                TerminalDetail::TypeIfYouAddedIt,
                "Digite o segredo somente se você mesmo adicionou este cofre.",
            ),
        ]
    }

    /// #394: each kind is worded in the language of the user.
    #[test]
    fn every_kind_is_worded_in_portuguese() {
        with_language(Language::BrazilianPortuguese, || {
            for (detail, expected) in every_kind_in_portuguese() {
                assert_eq!(
                    detail_line(&detail).as_deref(),
                    Some(expected),
                    "(pt-BR line of {detail:?})"
                );
            }
        });
    }

    /// #394: in English the client's words are the agent's, so what the user read before
    /// the messages is what they read now.
    #[test]
    fn every_kind_in_english_is_the_line_the_agent_sends_beside_it() {
        with_language(Language::English, || {
            for (detail, _) in every_kind_in_portuguese() {
                assert_eq!(
                    detail_line(&detail),
                    Some(detail.english()),
                    "(English line of {detail:?})"
                );
            }
        });
    }

    /// #394: a name between the quotes is escaped, so one with a control character cannot
    /// rewrite the lines around it.
    #[test]
    fn a_name_with_a_control_character_is_escaped_in_both_languages() {
        let detail = TerminalDetail::MergedInto { item: own("a\u{1b}[2Jb\nc") };
        for language in Language::ALL {
            let line = with_language(language, || detail_line(&detail)).unwrap();
            assert!(
                !line.contains('\u{1b}') && !line.contains('\n'),
                "({language:?}): expected the escape and the newline written out | received: {line:?}"
            );
        }
    }

    /// An ask whose details are the English lines and, when `messages`, the messages.
    fn ask_with(details: &[&str], messages: Vec<TerminalDetail>) -> TerminalAsk {
        TerminalAsk {
            ask: TerminalSecret::MasterPassword,
            action: chaveiro_proto::TerminalAction::Move,
            subject: chaveiro_proto::TerminalSubject::Other,
            code_source: None,
            rejected: None,
            details: details.iter().map(|line| (*line).to_owned()).collect(),
            detail_messages: messages,
            vault: None,
            confirm_word: None,
        }
    }

    /// #394, a new client with an agent older than the messages: only the English lines
    /// come, and they are shown as they are, in any language.
    #[test]
    fn an_agent_older_than_the_messages_has_its_english_lines_shown_as_they_are() {
        let ask = ask_with(&["To the top level.", "Not moved: the icon."], Vec::new());
        for language in Language::ALL {
            assert_eq!(
                with_language(language, || detail_lines(&ask)),
                ["To the top level.", "Not moved: the icon."],
                "({language:?}): expected the lines of an older agent unchanged"
            );
        }
    }

    /// #394, a new client with a new agent: the messages are worded in the user's language.
    #[test]
    fn an_agent_with_messages_has_them_worded_in_the_users_language() {
        let ask = ask_with(
            &["To the top level.", "Not moved: the icon."],
            vec![TerminalDetail::ToTopLevel, not_moved(TerminalNotMoved::Icon)],
        );
        assert_eq!(
            with_language(Language::BrazilianPortuguese, || detail_lines(&ask)),
            ["Para o nível principal.", "Não movido: o ícone."]
        );
        assert_eq!(
            with_language(Language::English, || detail_lines(&ask)),
            ["To the top level.", "Not moved: the icon."]
        );
    }

    /// #394, a new client with a newer agent: a message it does not know, or a part of one,
    /// is shown by the English line beside it, in the place it came.
    #[test]
    fn a_message_from_a_newer_agent_is_shown_by_its_english_line() {
        let ask = ask_with(
            &["To the top level.", "A line of the future.", "Not moved: the attachments."],
            vec![
                TerminalDetail::ToTopLevel,
                TerminalDetail::Other,
                not_moved(TerminalNotMoved::Other),
            ],
        );
        assert_eq!(
            with_language(Language::BrazilianPortuguese, || detail_lines(&ask)),
            ["Para o nível principal.", "A line of the future.", "Not moved: the attachments."]
        );
    }
}
