// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::cli::test_support::{parse_all, parse_line, secret};

#[test]
fn vault_add_takes_an_organization_and_its_collections() {
    let place = |organization: &str, collections: &[&str]| {
        Some(ItemPlace {
            organization: organization.into(),
            collections: collections.iter().map(|&name| name.into()).collect(),
        })
    };
    let login =
        parse_line("vault add Mail --organization Acme --collection Shared --collection Ops");
    let Ok(Command::VaultAdd { place: of_login, .. }) = login else {
        panic!("(vault add): expected a login | received: {login:?}")
    };
    assert_eq!(of_login, place("Acme", &["Shared", "Ops"]));
    let note = parse_line("vault add Wifi --type note --organization org-1 --collection col-1");
    let Ok(Command::VaultAddItem { place: of_note, .. }) = note else {
        panic!("(vault add --type note): expected a note | received: {note:?}")
    };
    assert_eq!(of_note, place("org-1", &["col-1"]));
    for (line, words) in [
        ("vault add Mail --collection Shared", "expected --organization"),
        ("vault add Mail --organization Acme", "expected --collection"),
        ("vault edit Mail --collection Shared", "expected it with vault add"),
        ("vault rm Mail --organization Acme", "expected it with vault add"),
    ] {
        let error = parse_line(line).unwrap_err();
        assert!(error.contains(words), "({line}): expected {words:?} | received: {error}");
    }
}

#[test]
fn vault_add_takes_the_login_and_asks_for_the_password_by_default() {
    let added = parse_all(&[
        "vault",
        "add",
        "Mail",
        "--username",
        "ana",
        "--uri",
        "https://mail.example.com",
        "--uri=https://webmail.example.com",
        "--notes",
        "recovery codes in the safe",
        "--field",
        "account=1=2",
        "--favorite",
        "--folder",
        "Work/Mail",
        "--json",
    ]);
    let login = VaultLogin {
        name: "Mail".into(),
        username: Some("ana".into()),
        password: None,
        totp: None,
        uris: vec!["https://mail.example.com".into(), "https://webmail.example.com".into()],
        notes: Some(secret("recovery codes in the safe")),
        // Split at the first `=`: a value may hold one.
        fields: vec![VaultCustomField {
            name: "account".into(),
            value: secret("1=2"),
            hidden: None,
            kind: None,
        }],
        favorite: true,
        folder: Some("Work/Mail".into()),
    };
    assert_eq!(
        added,
        Ok(Command::VaultAdd {
            login,
            password: PasswordSource::Prompt,
            asked: Vec::new(),
            secrets_stdin: false,
            place: None,
        })
    );
    let stdin = parse_line("vault add Mail --password-stdin").unwrap();
    assert!(
        matches!(stdin, Command::VaultAdd { password: PasswordSource::Stdin, .. }),
        "received: {stdin:?}"
    );
}

#[test]
fn vault_edit_changes_only_what_is_given() {
    let edited = parse_all(&[
        "vault",
        "edit",
        "GitHub",
        "--name",
        "GitHub (work)",
        "--username",
        "",
        "--remove-field",
        "pin",
        "--no-favorite",
        "--password",
    ]);
    let changes = VaultLoginChanges {
        name: Some("GitHub (work)".into()),
        username: Some(String::new()),
        remove_fields: vec!["pin".into()],
        favorite: Some(false),
        ..VaultLoginChanges::default()
    };
    assert_eq!(
        edited,
        Ok(Command::VaultEdit {
            item: "GitHub".into(),
            changes,
            password: Some(PasswordSource::Prompt),
            asked: Vec::new(),
            secrets_stdin: false,
        })
    );
    assert_eq!(
        parse_line("vault edit GitHub").unwrap_err(),
        "(vault edit GitHub): expected a field to change, such as --username or --password \
         | received: none"
    );
}

#[test]
fn secret_options_without_a_value_are_typed_when_the_command_runs() {
    let added =
        parse_line("vault add Mail --field team=infra --hidden-field pin --totp --username ana")
            .unwrap();
    let Command::VaultAdd { login, asked, .. } = added else {
        panic!("(vault add): expected the add command | received: {added:?}");
    };
    assert_eq!(
        asked,
        [AskedSecret::HiddenField { name: "pin".into(), index: 1 }, AskedSecret::Totp]
    );
    // The bare --totp did not take the next option as its value.
    assert_eq!((login.totp, login.username.as_deref()), (None, Some("ana")));
    assert_eq!(
        login.fields[1],
        VaultCustomField { name: "pin".into(), value: secret(""), hidden: Some(true), kind: None }
    );

    // An edit with only a secret to type changes something.
    let edited = parse_line("vault edit GitHub --totp").unwrap();
    assert!(
        matches!(&edited, Command::VaultEdit { asked, .. } if asked == &[AskedSecret::Totp]),
        "(vault edit --totp): expected the TOTP asked for | received: {edited:?}"
    );
    assert_eq!(
        parse_all(&["vault", "add", "Mail", "--hidden-field", " "]).unwrap_err(),
        "(--hidden-field): expected a name | received: an empty name"
    );
    // --field has no secret to type: its value is still required.
    assert_eq!(
        parse_line("vault add Mail --field team").unwrap_err(),
        "(--field): expected name=value, with a name | received: no ="
    );
}

/// A hidden field's value is typed after a prompt that names the field, or read from a
/// line `hidden-field <name>=` whose name is trimmed. A name that two prompts or two
/// lines would share, or that no line can carry, is refused before anything is asked.
#[test]
fn a_hidden_field_name_is_refused_when_no_prompt_or_line_could_name_it_alone() {
    let cases: [(&[&str], &str); 4] = [
        (
            &["--hidden-field", "pin", "--hidden-field", "pin"],
            "(--hidden-field): expected each name once | received: \"pin\" again",
        ),
        (
            &["--hidden-field", " pin"],
            "(--hidden-field): expected a name without blanks around it or line breaks | \
             received: \" pin\"",
        ),
        (
            &["--hidden-field", "pin\t"],
            "(--hidden-field): expected a name without blanks around it or line breaks | \
             received: \"pin\\t\"",
        ),
        (
            &["--hidden-field", "p\nin"],
            "(--hidden-field): expected a name without blanks around it or line breaks | \
             received: \"p\\nin\"",
        ),
    ];
    for (options, expected) in cases {
        for (command, item) in [("add", "Mail"), ("edit", "GitHub")] {
            let mut words = vec!["vault", command, item];
            words.extend_from_slice(options);
            assert_eq!(parse_all(&words).unwrap_err(), expected, "(vault {command} {options:?})");
        }
    }
    // A name with a blank inside, and two different names, are fine.
    let added =
        parse_all(&["vault", "add", "Mail", "--hidden-field", "card pin", "--hidden-field", "pin"])
            .unwrap();
    let Command::VaultAdd { asked, .. } = added else {
        panic!("(vault add): expected the add command | received: {added:?}");
    };
    assert_eq!(
        asked,
        [
            AskedSecret::HiddenField { name: "card pin".into(), index: 0 },
            AskedSecret::HiddenField { name: "pin".into(), index: 1 },
        ]
    );
}

#[test]
fn vault_rm_and_generate_are_recognized() {
    assert_eq!(parse_line("vault rm GitHub"), Ok(Command::VaultRm { item: "GitHub".into() }));
    assert_eq!(
        parse_line("vault generate"),
        Ok(Command::VaultGenerate { rules: PasswordRules::default() })
    );
}

#[test]
fn password_rules_come_from_generate_then_the_flags() {
    let rules = |arguments: &str| match parse_line(arguments) {
        Ok(Command::VaultGenerate { rules }) => rules,
        Ok(Command::VaultAdd { password: PasswordSource::Generate(rules), .. }) => rules,
        other => panic!("({arguments:?}): expected password rules | received: {other:?}"),
    };
    let expected = PasswordRules {
        length: 32,
        symbols: false,
        avoid_ambiguous: true,
        ..PasswordRules::default()
    };
    assert_eq!(rules("vault generate --length 32 --no-symbols --avoid-ambiguous"), expected);
    assert_eq!(rules("vault add Mail --generate=32,no-symbols,avoid-ambiguous"), expected);
    // A flag after the rules wins.
    assert_eq!(
        rules("vault add Mail --generate=16,no-symbols --length 32 --avoid-ambiguous"),
        expected
    );
    assert_eq!(
        rules("vault add Mail --generate"),
        PasswordRules::default(),
        "(--generate without rules): expected the default"
    );
    assert_eq!(
        parse_line("vault add Mail --generate=32,short").unwrap_err(),
        "(--generate rule): expected a length or no-lowercase | no-uppercase | no-digits | \
         no-symbols | avoid-ambiguous | received: \"short\""
    );
    assert_eq!(
        parse_line("vault generate --length many").unwrap_err(),
        "(--length): expected a number of characters | received: \"many\""
    );
}

#[test]
fn write_options_belong_to_the_commands_that_take_them() {
    assert_eq!(
        parse_line("vault add Mail --password-stdin --generate").unwrap_err(),
        "(--password-stdin, --generate): expected one source of the password | received: 2"
    );
    assert_eq!(
        parse_line("vault add Mail --remove-field pin").unwrap_err(),
        "(--remove-field): expected it with vault edit | received: it with vault add"
    );
    assert_eq!(
        parse_line("vault add Mail --length 32").unwrap_err(),
        "(--length): expected it with vault generate, or --generate | received: it with \
         vault add"
    );
    assert_eq!(
        parse_line("vault generate --username ana").unwrap_err(),
        "(--username): expected it with vault add or vault edit | received: it with \
         vault generate"
    );
    assert_eq!(
        parse_line("vault get Mail --favorite").unwrap_err(),
        "(--favorite): expected it with vault add, vault edit, ssh new or ssh import | \
         received: it with vault get"
    );
    assert!(parse_line("vault generate --json").unwrap_err().starts_with("(--json)"));
    // The value of a custom field may be a secret: an error leaves it out.
    assert_eq!(
        parse_line("vault add Mail --field =hunter2").unwrap_err(),
        "(--field): expected name=value, with a name | received: an empty name"
    );
    assert_eq!(
        parse_line("vault add Mail --field hunter2").unwrap_err(),
        "(--field): expected name=value, with a name | received: no ="
    );
    assert_eq!(
        parse_line("vault add Mail --username").unwrap_err(),
        "(--username): expected a user name after it | received: nothing"
    );
}

#[test]
fn vault_add_with_a_type_builds_a_note_a_card_or_an_identity() {
    assert_eq!(
        parse_all(&["vault", "add", "Wifi", "--type", "note", "--notes", "pass: x"]),
        Ok(Command::VaultAddItem {
            item: NewItem::Note(VaultNote {
                name: "Wifi".into(),
                notes: Some(SecretText::new("pass: x".into())),
                ..VaultNote::default()
            }),
            asked: Vec::new(),
            secrets_stdin: false,
            place: None,
        })
    );
    let card = parse_line(
        "vault add Visa --type=card --brand Visa --number --exp-month 3 --exp-year 2031 --code --json",
    );
    assert_eq!(
        card,
        Ok(Command::VaultAddItem {
            item: NewItem::Card(VaultCard {
                name: "Visa".into(),
                brand: Some("Visa".into()),
                exp_month: Some("3".into()),
                exp_year: Some("2031".into()),
                ..VaultCard::default()
            }),
            asked: vec![AskedSecret::CardNumber, AskedSecret::CardCode],
            secrets_stdin: false,
            place: None,
        })
    );
    let identity = parse_line(
        "vault add Ana --type identity --identity first-name=Ana --identity email=ana@example.com --identity ssn",
    );
    assert_eq!(
        identity,
        Ok(Command::VaultAddItem {
            item: NewItem::Identity(Box::new(VaultIdentity {
                name: "Ana".into(),
                identity: VaultIdentityFields {
                    first_name: Some("Ana".into()),
                    email: Some("ana@example.com".into()),
                    ..VaultIdentityFields::default()
                },
                ..VaultIdentity::default()
            })),
            asked: vec![AskedSecret::IdentityField(IdentitySecret::Ssn)],
            secrets_stdin: false,
            place: None,
        })
    );
}

#[test]
fn vault_edit_with_a_type_changes_only_what_is_given() {
    assert_eq!(
        parse_line("vault edit Visa --type card --exp-year 2035 --code"),
        Ok(Command::VaultEditItem {
            item: "Visa".into(),
            changes: ItemChanges::Card(VaultCardChanges {
                exp_year: Some("2035".into()),
                ..VaultCardChanges::default()
            }),
            asked: vec![AskedSecret::CardCode],
            secrets_stdin: false,
        })
    );
    assert_eq!(
        parse_line("vault edit Ana --type identity --identity city="),
        Ok(Command::VaultEditItem {
            item: "Ana".into(),
            changes: ItemChanges::Identity(Box::new(VaultIdentityChanges {
                identity: VaultIdentityFields {
                    city: Some(String::new()),
                    ..VaultIdentityFields::default()
                },
                ..VaultIdentityChanges::default()
            })),
            asked: Vec::new(),
            secrets_stdin: false,
        })
    );
    assert_eq!(
        parse_all(&["vault", "edit", "Wifi", "--type", "note", "--name", "Home wifi"]),
        Ok(Command::VaultEditItem {
            item: "Wifi".into(),
            changes: ItemChanges::Note(VaultNoteChanges {
                name: Some("Home wifi".into()),
                ..VaultNoteChanges::default()
            }),
            asked: Vec::new(),
            secrets_stdin: false,
        })
    );
    assert_eq!(
        parse_line("vault edit Visa --type card").unwrap_err(),
        "(vault edit Visa --type card): expected a field to change, such as --exp-year or \
         --code | received: none"
    );
}

#[test]
fn field_order_lists_the_custom_fields_in_turn_on_every_kind_of_edit() {
    let order = || Some(vec!["PIN".to_owned(), "bank".to_owned()]);
    assert_eq!(
        parse_line(
            "vault edit Visa --type card --field bank=Example --field-order PIN --field-order=bank"
        ),
        Ok(Command::VaultEditItem {
            item: "Visa".into(),
            changes: ItemChanges::Card(VaultCardChanges {
                fields: vec![VaultCustomField {
                    name: "bank".into(),
                    value: SecretText::new("Example".into()),
                    hidden: None,
                    kind: None,
                }],
                field_order: order(),
                ..VaultCardChanges::default()
            }),
            asked: Vec::new(),
            secrets_stdin: false,
        })
    );
    // An order alone is a change.
    let Ok(Command::VaultEdit { changes, .. }) =
        parse_line("vault edit GitHub --field-order PIN --field-order bank")
    else {
        panic!("(vault edit --field-order): expected a login edit");
    };
    assert_eq!(changes.field_order, order());
    for kind in ["note", "identity"] {
        let parsed = parse_all(&["vault", "edit", "X", "--type", kind, "--field-order", "a"]);
        assert!(parsed.is_ok(), "(--type {kind} --field-order): received {parsed:?}");
    }
    assert_eq!(
        parse_line("vault add Wifi --type note --field-order a").unwrap_err(),
        "(--field-order): expected it with vault edit | received: it with vault add"
    );
    assert_eq!(
        parse_line("vault edit GitHub --field-order").unwrap_err(),
        "(--field-order): expected the name of a custom field after it | received: nothing"
    );
}

#[test]
fn an_option_of_another_type_is_named_with_the_type_that_takes_it() {
    for (words, error) in [
        (
            "vault add Visa --type card --username ana",
            "(--username): expected it with --type login | received: it with --type card",
        ),
        (
            "vault add Mail --number",
            "(--number): expected it with --type card | received: it with --type login",
        ),
        (
            "vault edit Ana --type note --identity city=Lisbon",
            "(--identity): expected it with --type identity | received: it with --type note",
        ),
        (
            "vault add Visa --type card --remove-field pin",
            "(--remove-field): expected it with vault edit | received: it with vault add",
        ),
        (
            "vault list --trash --type card",
            "(--type): expected it with ssh new, vault add or vault edit | received: it with \
             vault list",
        ),
        (
            "vault get Mail --trash",
            "(--trash): expected it with vault list or vault folder list | received: it with \
             vault get",
        ),
    ] {
        assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
    }
}

#[test]
fn a_secret_given_after_a_bare_secret_option_is_refused_unseen() {
    const NUMBER: &str = "4111111111111111";
    for (words, error) in [
        (
            &["vault", "add", "Visa", "--type", "card", "--number", NUMBER][..],
            "(--number): expected --number alone to type it, or --secrets-stdin with a line \
             number=<value> | received: a word right after it, not shown here",
        ),
        (
            &["vault", "add", "Visa", "--type", "card", "--code", "737"],
            "(--code): expected --code alone to type it, or --secrets-stdin with a line \
             code=<value> | received: a word right after it, not shown here",
        ),
        (
            &["vault", "add", "--type", "card", "--number", "--favorite", "Visa", NUMBER],
            "(vault add): expected <name> | received: 2 more arguments; a card number is \
             typed after --number alone, or read with --secrets-stdin with a line \
             number=<value>",
        ),
        (
            &["vault", "add", "Ana", "--type", "identity", "--identity", "123-45-6789"],
            "(--identity): expected field=value, or ssn | passport-number | license-number \
             alone | received: a word without =, not shown here",
        ),
        // Regression: the SSN after a bare `--identity ssn` became the item's name.
        (
            &["vault", "add", "--type", "identity", "--identity", "ssn", "123-45-6789"],
            "(--identity): expected --identity ssn alone to type it, or --secrets-stdin with a \
             line identity ssn=<value> | received: a word right after it, not shown here",
        ),
        (
            &["vault", "add", "Mail", "--hidden-field", "pin", "6789"],
            "(--hidden-field): expected --hidden-field pin alone to type it, or --secrets-stdin \
             with a line hidden-field pin=<value> | received: a word right after it, not \
             shown here",
        ),
        // A bare option given twice still guards the word after it.
        (
            &["vault", "add", "Visa", "--type", "card", "--code", "--code", "6789"],
            "(--code): expected --code alone to type it, or --secrets-stdin with a line \
             code=<value> | received: a word right after it, not shown here",
        ),
        (
            &[
                "vault",
                "add",
                "--type",
                "identity",
                "--identity",
                "ssn",
                "--favorite",
                "Ana",
                "123-45-6789",
            ],
            "(vault add): expected <name> | received: 2 more arguments; a social security \
             number is typed after --identity ssn alone, or read with --secrets-stdin with a \
             line identity ssn=<value>",
        ),
    ] {
        let message = parse_all(words).unwrap_err();
        assert_eq!(message, error, "({words:?})");
        assert!(!message.contains(NUMBER) && !message.contains("6789"), "{message}");
    }
}

#[test]
fn a_secret_given_as_an_option_value_is_refused_unseen() {
    // The value each case gives.
    const VALUE: &str = "JBSWY3DPEHPK3PXP";
    for (words, error) in [
        (
            "vault add Mail --totp=JBSWY3DPEHPK3PXP",
            "(--totp): expected --totp alone to type it, or --secrets-stdin with a line \
             totp=<value> | received: a value on the command line, not shown here",
        ),
        (
            "vault edit Mail --hidden-field pin=JBSWY3DPEHPK3PXP",
            "(--hidden-field): expected --hidden-field <name> alone to type it, or \
             --secrets-stdin with a line hidden-field <name>=<value> | received: a value on \
             the command line, not shown here",
        ),
        (
            "vault add Visa --type card --number=JBSWY3DPEHPK3PXP",
            "(--number): expected --number alone to type it, or --secrets-stdin with a line \
             number=<value> | received: a value on the command line, not shown here",
        ),
        (
            "vault add Visa --type card --code=JBSWY3DPEHPK3PXP",
            "(--code): expected --code alone to type it, or --secrets-stdin with a line \
             code=<value> | received: a value on the command line, not shown here",
        ),
        (
            "vault add Ana --type identity --identity ssn=JBSWY3DPEHPK3PXP",
            "(--identity): expected --identity ssn alone to type it, or --secrets-stdin with a \
             line identity ssn=<value> | received: a value on the command line, not shown here",
        ),
        // The ones that take no value, and are typed or read later.
        (
            "vault add Mail --password=JBSWY3DPEHPK3PXP",
            "(--password): expected it without a value | received: a value on the command \
             line, not shown here",
        ),
        (
            "vault login --api-key=JBSWY3DPEHPK3PXP",
            "(--api-key): expected it without a value | received: a value on the command \
             line, not shown here",
        ),
        (
            "ssh new laptop --source tpm --pin=JBSWY3DPEHPK3PXP",
            "(--pin): expected it without a value | received: a value on the command line, \
             not shown here",
        ),
    ] {
        let message = parse_line(words).unwrap_err();
        assert_eq!(message, error, "({words:?})");
        assert!(!message.contains(VALUE), "(message): expected no value | received: {message}");
    }
    // A field of the identity that is not a secret still takes its value.
    assert!(parse_line("vault add Ana --type identity --identity city=Rio").is_ok());
}

#[test]
fn secrets_stdin_names_each_line_the_command_reads() {
    let names = |words: &str| parse_line(words).unwrap().secrets_stdin_names();
    assert_eq!(
        names("vault add Mail --secrets-stdin --totp --hidden-field pin"),
        Some(vec!["password".into(), "totp".into(), "hidden-field pin".into()])
    );
    // A generated password is not read; a typed one is.
    assert_eq!(
        names("vault add Mail --generate --totp --secrets-stdin"),
        Some(vec!["totp".into()])
    );
    assert_eq!(names("vault edit Mail --password --secrets-stdin"), Some(vec!["password".into()]));
    assert_eq!(
        names("vault add Visa --type card --number --code --secrets-stdin"),
        Some(vec!["number".into(), "code".into()])
    );
    assert_eq!(names("vault add Mail --totp"), None);
}

#[test]
fn secrets_stdin_needs_a_secret_and_replaces_password_stdin() {
    assert_eq!(
        parse_line("vault add Mail --secrets-stdin --password-stdin").unwrap_err(),
        "(--password-stdin, --secrets-stdin): expected one of them; with --secrets-stdin the \
         password is its line password=<value> | received: both"
    );
    assert_eq!(
        parse_line("vault edit Mail --username ana --secrets-stdin").unwrap_err(),
        "(--secrets-stdin): expected a secret to read, such as --password, --totp or \
         --hidden-field <name> | received: none"
    );
    assert_eq!(
        parse_line("ssh new laptop --secrets-stdin").unwrap_err(),
        "(--secrets-stdin): expected it with vault add or vault edit | received: it with \
         ssh new"
    );
}

#[test]
fn bare_notes_are_typed_and_notes_with_a_word_still_take_it() {
    let note = |words: &[&str]| match parse_all(words) {
        Ok(Command::VaultAddItem { item: NewItem::Note(note), asked, .. }) => {
            (note.notes.map(|notes| notes.expose().to_owned()), asked)
        }
        other => panic!("({words:?}): expected a note | received: {other:?}"),
    };
    assert_eq!(
        note(&["vault", "add", "Wifi", "--type", "note", "--notes"]),
        (None, vec![AskedSecret::Notes])
    );
    assert_eq!(
        note(&["vault", "add", "Wifi", "--notes", "--type", "note"]),
        (None, vec![AskedSecret::Notes])
    );
    assert_eq!(
        note(&["vault", "add", "Wifi", "--type", "note", "--notes", "pass: x"]),
        (Some("pass: x".to_owned()), Vec::new())
    );
    assert_eq!(
        note(&["vault", "add", "Wifi", "--type", "note", "--notes=-x"]),
        (Some("-x".to_owned()), Vec::new())
    );
    assert_eq!(
        parse_line("ssh new laptop --notes").unwrap_err(),
        "(--notes): expected --notes=<text> or --notes <text> | received: --notes alone, \
         which only vault add and vault edit type at the terminal, with ssh new"
    );
}

#[test]
fn identity_fields_are_set_by_name_and_an_unknown_one_is_named() {
    let mut fields = VaultIdentityFields::default();
    for name in IDENTITY_FIELDS {
        set_identity_field(&mut fields, name, format!("{name} value")).unwrap();
    }
    assert!(fields.named().iter().all(|(_, value)| value.is_some()), "{fields:?}");
    assert_eq!(
        fields.passport_number.as_ref().map(SecretText::expose),
        Some("passport-number value")
    );
    assert_eq!(
        set_identity_field(&mut fields, "nickname", "x".into()).unwrap_err(),
        format!(
            "(--identity): expected a field of {} | received: \"nickname\"",
            IDENTITY_FIELDS.join(" | ")
        )
    );
}

#[test]
fn each_item_kind_has_its_type_word_and_options() {
    for word in ["login", "note", "card", "identity"] {
        assert_eq!(ItemKind::from_type(word).unwrap().word(), word);
    }
    assert_eq!(ItemKind::of_option("--number"), Some(ItemKind::Card));
    assert_eq!(ItemKind::of_option("--totp"), Some(ItemKind::Login));
    assert_eq!(ItemKind::of_option("--notes"), None, "(--notes): every kind takes it");
    assert_eq!(IdentitySecret::LicenseNumber.label(), "License number");
    assert_eq!(
        bare_secret_error(&AskedSecret::Totp).split(" | ").next(),
        Some(
            "(--totp): expected --totp alone to type it, or --secrets-stdin with a line \
              totp=<value>"
        )
    );
}
