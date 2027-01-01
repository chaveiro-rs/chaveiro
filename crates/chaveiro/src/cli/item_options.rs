// SPDX-License-Identifier: GPL-3.0-or-later

//! The options of `vault add`, `vault edit` and `vault generate`, and the commands they
//! make.

use chaveiro_proto::{
    PasswordRules, SecretText, VaultCard, VaultCardChanges, VaultCustomField, VaultIdentity,
    VaultIdentityChanges, VaultIdentityFields, VaultLogin, VaultLoginChanges, VaultNote,
    VaultNoteChanges,
};
use zeroize::Zeroizing;

use super::options::{option_misplaced, option_value};
use super::parse::command_error;
use super::ssh_key_options::SSH_KEY_ITEM_OPTIONS;
use super::{
    AskedSecret, Command, IdentitySecret, ItemChanges, ItemPlace, NewItem, PasswordSource,
};

/// The fields `--identity` sets, by the name it takes.
pub(super) const IDENTITY_FIELDS: [&str; 18] = [
    "title",
    "first-name",
    "middle-name",
    "last-name",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postal-code",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passport-number",
    "license-number",
];

/// Sets field `name` of `fields`, one of [`IDENTITY_FIELDS`], to `value`.
fn set_identity_field(
    fields: &mut VaultIdentityFields,
    name: &str,
    value: String,
) -> Result<(), String> {
    if let Some(secret) = IdentitySecret::named(name) {
        *secret.slot(fields) = Some(SecretText::new(value));
        return Ok(());
    }
    let slot = match name {
        "title" => &mut fields.title,
        "first-name" => &mut fields.first_name,
        "middle-name" => &mut fields.middle_name,
        "last-name" => &mut fields.last_name,
        "address1" => &mut fields.address1,
        "address2" => &mut fields.address2,
        "address3" => &mut fields.address3,
        "city" => &mut fields.city,
        "state" => &mut fields.state,
        "postal-code" => &mut fields.postal_code,
        "country" => &mut fields.country,
        "company" => &mut fields.company,
        "email" => &mut fields.email,
        "phone" => &mut fields.phone,
        "username" => &mut fields.username,
        _ => {
            return Err(format!(
                "(--identity): expected a field of {} | received: {name:?}",
                IDENTITY_FIELDS.join(" | ")
            ));
        }
    };
    *slot = Some(value);
    Ok(())
}

/// The kind of item `vault add` and `vault edit` write, from `--type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
}

impl ItemKind {
    fn from_type(text: &str) -> Result<Self, String> {
        match text {
            "login" => Ok(Self::Login),
            "note" => Ok(Self::Note),
            "card" => Ok(Self::Card),
            "identity" => Ok(Self::Identity),
            other => Err(format!(
                "(--type): expected login | note | card | identity | ssh-key | received: \
                 {other:?}"
            )),
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Note => "note",
            Self::Card => "card",
            Self::Identity => "identity",
        }
    }

    /// The options only this kind takes.
    const fn own_options(self) -> &'static [&'static str] {
        match self {
            Self::Login => &LOGIN_OPTIONS,
            Self::Note => &[],
            Self::Card => &CARD_OPTIONS,
            Self::Identity => &IDENTITY_OPTIONS,
        }
    }

    /// The kind that takes option `option`, when only one does.
    fn of_option(option: &str) -> Option<Self> {
        [Self::Login, Self::Card, Self::Identity]
            .into_iter()
            .find(|kind| kind.own_options().contains(&option))
    }
}

/// The error for a word right after an option that asked for `secret`: most likely the
/// secret, meant as its value, so it is not shown.
pub(super) fn bare_secret_error(secret: &AskedSecret) -> String {
    format!(
        "({}): expected {} alone to type it, or {} | received: a word right after it, not \
         shown here",
        secret.option(),
        secret.bare_form(),
        secret.stdin_form()
    )
}

/// The error for secret `secret` given as an option's value, which would show in the
/// process list and the shell's history. The value is not repeated.
fn given_secret_error(secret: &AskedSecret) -> String {
    format!(
        "({}): expected {} alone to type it, or {} | received: a value on the command line, \
         not shown here",
        secret.option(),
        secret.bare_form(),
        secret.stdin_form()
    )
}

/// The options of `vault add`, `vault edit` and `vault generate`, as given.
#[derive(Default)]
pub(super) struct WriteOptions {
    /// Each option given, by name, to say which one a command does not take.
    pub(super) given: Vec<&'static str>,
    pub(super) name: Option<String>,
    username: Option<String>,
    uris: Option<Vec<String>>,
    pub(super) notes: Option<SecretText>,
    fields: Vec<VaultCustomField>,
    /// The secrets given without a value, to type later.
    pub(super) asked: Vec<AskedSecret>,
    remove_fields: Vec<String>,
    /// `--field-order`, each name in turn.
    field_order: Option<Vec<String>>,
    pub(super) favorite: Option<bool>,
    /// `--folder <path>`, or `--no-folder` as an empty one.
    pub(super) folder: Option<String>,
    organization: Option<String>,
    /// Each `--collection`, in turn.
    collections: Vec<String>,
    password_prompt: bool,
    password_stdin: bool,
    /// `--secrets-stdin`.
    secrets_stdin: bool,
    /// `--generate`, with its rules when it has some.
    generate: Option<Option<String>>,
    /// The rules flags, applied in order over the rules of `--generate` or the default.
    rule_flags: Vec<RuleFlag>,
    cardholder: Option<String>,
    brand: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    identity: VaultIdentityFields,
    /// The secret the option just taken asked for, if it did, for the parser to refuse a
    /// word right after it.
    pub(super) just_asked: Option<AskedSecret>,
}

/// One flag that changes the password rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFlag {
    Length(u32),
    NoLowercase,
    NoUppercase,
    NoDigits,
    NoSymbols,
    AvoidAmbiguous,
}

impl RuleFlag {
    fn apply(self, rules: &mut PasswordRules) {
        match self {
            Self::Length(length) => rules.length = length,
            Self::NoLowercase => rules.lowercase = false,
            Self::NoUppercase => rules.uppercase = false,
            Self::NoDigits => rules.digits = false,
            Self::NoSymbols => rules.symbols = false,
            Self::AvoidAmbiguous => rules.avoid_ambiguous = true,
        }
    }

    /// The flag a word of `--generate=<rules>` names: a length, or a flag's name without
    /// its dashes.
    fn from_rule(word: &str) -> Result<Self, String> {
        match word {
            "no-lowercase" => Ok(Self::NoLowercase),
            "no-uppercase" => Ok(Self::NoUppercase),
            "no-digits" => Ok(Self::NoDigits),
            "no-symbols" => Ok(Self::NoSymbols),
            "avoid-ambiguous" => Ok(Self::AvoidAmbiguous),
            length => length.parse().map(Self::Length).map_err(|_| {
                format!(
                    "(--generate rule): expected a length or no-lowercase | no-uppercase | \
                     no-digits | no-symbols | avoid-ambiguous | received: {length:?}"
                )
            }),
        }
    }
}

/// A shown custom field given as `--field name=value`. A hidden one takes no value on the
/// command line.
fn custom_field(option: &str, text: &str) -> Result<VaultCustomField, String> {
    match text.split_once('=') {
        Some((name, value)) if !name.trim().is_empty() => Ok(VaultCustomField {
            name: name.to_owned(),
            value: SecretText::new(value.to_owned()),
            hidden: None,
            kind: None,
        }),
        // The value is left out: it may be a secret.
        _ => Err(format!(
            "({option}): expected name=value, with a name | received: {}",
            if text.contains('=') { "an empty name" } else { "no =" }
        )),
    }
}

impl WriteOptions {
    /// The option `--<long>` among these, as it is named in errors.
    pub(super) fn named(long: &str) -> Option<&'static str> {
        COMMON_ITEM_OPTIONS
            .iter()
            .chain(&LOGIN_OPTIONS)
            .chain(&CARD_OPTIONS)
            .chain(&IDENTITY_OPTIONS)
            .chain(&EDIT_ONLY_OPTIONS)
            .chain(&PLACE_OPTIONS)
            .chain(&RULE_OPTIONS)
            .find(|option| option.strip_prefix("--") == Some(long))
            .copied()
    }

    /// A secret option, which takes no value: bare, it adds `asked` to the secrets to
    /// type or read from standard input. The word after it is never taken for its value.
    ///
    /// # Errors
    /// The option was given as `--option=<value>`, which would put the secret in the process
    /// list and the shell's history.
    fn secret_option(
        &mut self,
        parser: &mut lexopt::Parser,
        asked: AskedSecret,
    ) -> Result<(), String> {
        if parser.optional_value().is_some() {
            return Err(given_secret_error(&asked));
        }
        self.ask(asked);
        Ok(())
    }

    /// Adds `secret` to the secrets to type, once, and notes that this option asked.
    fn ask(&mut self, secret: AskedSecret) {
        if !self.asked.contains(&secret) {
            self.asked.push(secret.clone());
        }
        self.just_asked = Some(secret);
    }

    /// `--notes`: its value, or bare when nothing follows or an option does, so that
    /// `--notes <text>` still takes the next word. Bare, the notes are typed later.
    fn notes_value(&mut self, parser: &mut lexopt::Parser) -> Result<(), String> {
        if let Some(value) = parser.optional_value() {
            let value = value.into_string().map_err(|_| {
                "(--notes): expected text | received: a value that is not UTF-8".to_owned()
            })?;
            self.notes = Some(SecretText::new(value));
            return Ok(());
        }
        let next_is_value = parser.raw_args().is_ok_and(|raw| {
            raw.peek().is_some_and(|next| !next.to_string_lossy().starts_with('-'))
        });
        if next_is_value {
            self.notes = Some(SecretText::new(option_value(parser, "--notes", "text")?));
        } else {
            self.ask(AskedSecret::Notes);
        }
        Ok(())
    }

    /// Takes option `name`, one of [`WriteOptions::named`], and its value from `parser`.
    pub(super) fn take(
        &mut self,
        name: &'static str,
        parser: &mut lexopt::Parser,
    ) -> Result<(), String> {
        self.given.push(name);
        match name {
            "--name" => self.name = Some(option_value(parser, name, "a name")?),
            "--username" => self.username = Some(option_value(parser, name, "a user name")?),
            "--uri" => self.uris.get_or_insert_default().push(option_value(parser, name, "a URI")?),
            "--notes" => self.notes_value(parser)?,
            "--totp" => self.secret_option(parser, AskedSecret::Totp)?,
            "--number" => self.secret_option(parser, AskedSecret::CardNumber)?,
            "--code" => self.secret_option(parser, AskedSecret::CardCode)?,
            "--cardholder" => self.cardholder = Some(option_value(parser, name, "a name")?),
            "--brand" => self.brand = Some(option_value(parser, name, "a brand")?),
            "--exp-month" => self.exp_month = Some(option_value(parser, name, "a month")?),
            "--exp-year" => self.exp_year = Some(option_value(parser, name, "a year")?),
            "--identity" => {
                let text = Zeroizing::new(option_value(parser, name, "field=value")?);
                match text.split_once('=') {
                    Some((field, value)) => {
                        // A secret field takes no value here, as `--totp` does not.
                        if let Some(secret) = IdentitySecret::named(field) {
                            return Err(given_secret_error(&AskedSecret::IdentityField(secret)));
                        }
                        set_identity_field(&mut self.identity, field, value.to_owned())?;
                    }
                    // A secret field named alone is typed later.
                    None => match IdentitySecret::named(&text) {
                        Some(secret) => self.ask(AskedSecret::IdentityField(secret)),
                        // Not shown: it may be a secret given without its field's name.
                        None => {
                            return Err("(--identity): expected field=value, or ssn | \
                                        passport-number | license-number alone | received: a \
                                        word without =, not shown here"
                                .to_owned());
                        }
                    },
                }
            }
            "--field" => {
                let text = Zeroizing::new(option_value(parser, name, "name=value")?);
                self.fields.push(custom_field(name, &text)?);
            }
            "--hidden-field" => {
                let text = Zeroizing::new(option_value(parser, name, "a name")?);
                // The name alone: the value is typed or read from standard input.
                if text.contains('=') {
                    return Err(given_secret_error(&AskedSecret::HiddenField {
                        name: "<name>".to_owned(),
                        index: 0,
                    }));
                } else if text.trim().is_empty() {
                    return Err(
                        "(--hidden-field): expected a name | received: an empty name".to_owned()
                    );
                } else if text.trim() != text.as_str() || text.contains(['\n', '\r']) {
                    // Its line under --secrets-stdin is matched by its trimmed name, and a
                    // line cannot hold a line break: such a name could never be read there.
                    return Err(format!(
                        "(--hidden-field): expected a name without blanks around it or line \
                         breaks | received: {:?}",
                        text.as_str()
                    ));
                } else if self.asked.iter().any(|asked| {
                    matches!(asked, AskedSecret::HiddenField { name, .. } if *name == *text)
                }) {
                    // Two values of one name could not be told apart: the prompts would read
                    // the same, and so would the lines under --secrets-stdin.
                    return Err(format!(
                        "(--hidden-field): expected each name once | received: {:?} again",
                        text.as_str()
                    ));
                } else {
                    self.ask(AskedSecret::HiddenField {
                        name: text.to_string(),
                        index: self.fields.len(),
                    });
                    self.fields.push(VaultCustomField {
                        name: text.to_string(),
                        value: SecretText::new(String::new()),
                        hidden: Some(true),
                        kind: None,
                    });
                }
            }
            "--remove-field" => self.remove_fields.push(option_value(parser, name, "a name")?),
            "--field-order" => self.field_order.get_or_insert_default().push(option_value(
                parser,
                name,
                "the name of a custom field",
            )?),
            "--favorite" => self.favorite = Some(true),
            "--no-favorite" => self.favorite = Some(false),
            "--folder" => self.folder = Some(option_value(parser, name, "a folder")?),
            "--no-folder" => self.folder = Some(String::new()),
            "--organization" => {
                self.organization = Some(option_value(parser, name, "an organization")?);
            }
            "--collection" => {
                self.collections.push(option_value(parser, name, "a collection")?);
            }
            "--password" => self.password_prompt = true,
            "--password-stdin" => self.password_stdin = true,
            "--secrets-stdin" => self.secrets_stdin = true,
            "--generate" => {
                let rules =
                    parser.optional_value().map(|rules| rules.to_string_lossy().into_owned());
                self.generate = Some(rules);
            }
            "--length" => {
                let text = option_value(parser, name, "a number")?;
                let length = text.parse().map_err(|_| {
                    format!("(--length): expected a number of characters | received: {text:?}")
                })?;
                self.rule_flags.push(RuleFlag::Length(length));
            }
            "--no-lowercase" => self.rule_flags.push(RuleFlag::NoLowercase),
            "--no-uppercase" => self.rule_flags.push(RuleFlag::NoUppercase),
            "--no-digits" => self.rule_flags.push(RuleFlag::NoDigits),
            "--no-symbols" => self.rule_flags.push(RuleFlag::NoSymbols),
            _ => self.rule_flags.push(RuleFlag::AvoidAmbiguous),
        }
        Ok(())
    }

    /// The rules of `--generate` and the rules flags, over the default ones.
    fn rules(&self) -> Result<PasswordRules, String> {
        let mut rules = PasswordRules::default();
        let spec = self.generate.clone().flatten().unwrap_or_default();
        for word in spec.split(',').map(str::trim).filter(|word| !word.is_empty()) {
            RuleFlag::from_rule(word)?.apply(&mut rules);
        }
        for flag in &self.rule_flags {
            flag.apply(&mut rules);
        }
        Ok(rules)
    }

    /// Where the password comes from: one of `--password`, `--password-stdin` and
    /// `--generate`, or none.
    fn password(&self) -> Result<Option<PasswordSource>, String> {
        let given: Vec<&str> = [
            ("--password", self.password_prompt),
            ("--password-stdin", self.password_stdin),
            ("--generate", self.generate.is_some()),
        ]
        .iter()
        .filter(|(_, given)| *given)
        .map(|(name, _)| *name)
        .collect();
        match given.as_slice() {
            [] => Ok(None),
            ["--password"] => Ok(Some(PasswordSource::Prompt)),
            ["--password-stdin"] => Ok(Some(PasswordSource::Stdin)),
            ["--generate"] => Ok(Some(PasswordSource::Generate(self.rules()?))),
            several => Err(format!(
                "({}): expected one source of the password | received: {}",
                several.join(", "),
                several.len()
            )),
        }
    }

    /// Whether the secrets come from standard input, given where the password comes from
    /// (`password`).
    ///
    /// # Errors
    /// `--secrets-stdin` with `--password-stdin`, which would read the same input twice, or
    /// with no secret to read.
    pub(super) fn secrets_stdin(&self, password: Option<&PasswordSource>) -> Result<bool, String> {
        if !self.secrets_stdin {
            return Ok(false);
        }
        if self.password_stdin {
            return Err("(--password-stdin, --secrets-stdin): expected one of them; with \
                        --secrets-stdin the password is its line password=<value> | received: \
                        both"
                .to_owned());
        }
        if self.asked.is_empty() && password != Some(&PasswordSource::Prompt) {
            return Err("(--secrets-stdin): expected a secret to read, such as --password, \
                        --totp or --hidden-field <name> | received: none"
                .to_owned());
        }
        Ok(true)
    }

    /// Takes `--folder` and `--no-folder` out of the options given, for `vault list`, which
    /// lists the items of a folder: `Some("")` for the items in none.
    pub(super) fn take_folder_filter(&mut self) -> Option<String> {
        self.given.retain(|option| !matches!(*option, "--folder" | "--no-folder"));
        self.folder.take()
    }

    /// Where `--organization` and `--collection` put a new item; `None` without either.
    fn place(&self) -> Result<Option<ItemPlace>, String> {
        match (&self.organization, self.collections.is_empty()) {
            (None, true) => Ok(None),
            (Some(organization), false) => Ok(Some(ItemPlace {
                organization: organization.clone(),
                collections: self.collections.clone(),
            })),
            (Some(_), true) => Err("(--organization): expected --collection <name> with it, \
                                    once per collection | received: none"
                .to_owned()),
            (None, false) => Err("(--collection): expected --organization <name> with it | \
                                  received: none"
                .to_owned()),
        }
    }

    /// Refuses the first option given that is not in `takes`, naming the commands that
    /// take it.
    pub(super) fn refuse_others(&self, takes: &[&str], words: &[String]) -> Result<(), String> {
        match self.given.iter().find(|option| !takes.contains(option)) {
            Some(option) => Err(option_misplaced(option, write_option_commands(option), words)),
            None => Ok(()),
        }
    }
}

/// The options `vault add` and `vault edit` take for every type of item.
pub(super) const COMMON_ITEM_OPTIONS: [&str; 6] =
    ["--notes", "--field", "--hidden-field", "--favorite", "--folder", "--secrets-stdin"];

/// The options only a login takes.
pub(super) const LOGIN_OPTIONS: [&str; 6] =
    ["--username", "--uri", "--totp", "--password", "--password-stdin", "--generate"];

/// The options only a card takes.
pub(super) const CARD_OPTIONS: [&str; 6] =
    ["--cardholder", "--brand", "--number", "--exp-month", "--exp-year", "--code"];

/// The options only an identity takes.
pub(super) const IDENTITY_OPTIONS: [&str; 1] = ["--identity"];

/// The options only `vault add` takes, which save an organization's item.
const PLACE_OPTIONS: [&str; 2] = ["--organization", "--collection"];

/// The options only `vault edit` takes.
pub(super) const EDIT_ONLY_OPTIONS: [&str; 5] =
    ["--name", "--remove-field", "--field-order", "--no-favorite", "--no-folder"];

/// The rules flags.
pub(super) const RULE_OPTIONS: [&str; 6] = [
    "--length",
    "--no-lowercase",
    "--no-uppercase",
    "--no-digits",
    "--no-symbols",
    "--avoid-ambiguous",
];

/// `vault add`, `vault edit` or `vault generate`, from `words`, `options` and the `--type`
/// given, if any. `all_words` are the words as typed, for errors.
pub(super) fn write_command(
    options: WriteOptions,
    item_type: Option<&str>,
    words: &[&str],
    all_words: &[String],
) -> Result<Command, String> {
    let kind = item_type.map_or(Ok(ItemKind::Login), ItemKind::from_type)?;
    let is_generate = matches!(words, ["vault", "generate"]);
    // An option of another type: named with the type that takes it.
    if let Some((option, its_kind)) = options
        .given
        .iter()
        .find_map(|option| ItemKind::of_option(option).map(|of| (option, of)))
        .filter(|(_, of)| *of != kind && !is_generate)
    {
        return Err(format!(
            "({option}): expected it with --type {} | received: it with --type {}",
            its_kind.word(),
            kind.word()
        ));
    }
    if kind != ItemKind::Login {
        return other_item_command(options, kind, words, all_words);
    }
    let with_rules = |extra: &[&'static str]| -> Vec<&'static str> {
        let mut takes: Vec<&'static str> =
            COMMON_ITEM_OPTIONS.iter().chain(&LOGIN_OPTIONS).chain(extra).copied().collect();
        // The rules belong to a password that is generated.
        if options.generate.is_some() {
            takes.extend(RULE_OPTIONS);
        }
        takes
    };
    match words {
        ["vault", "add", name] => {
            options.refuse_others(&with_rules(&PLACE_OPTIONS), all_words)?;
            let place = options.place()?;
            let password = options.password()?.unwrap_or(PasswordSource::Prompt);
            let secrets_stdin = options.secrets_stdin(Some(&password))?;
            let login = VaultLogin {
                name: (*name).to_owned(),
                username: options.username,
                password: None,
                totp: None,
                uris: options.uris.unwrap_or_default(),
                notes: options.notes,
                fields: options.fields,
                favorite: options.favorite.unwrap_or(false),
                folder: options.folder,
            };
            Ok(Command::VaultAdd { login, password, asked: options.asked, secrets_stdin, place })
        }
        ["vault", "edit", item] => {
            options.refuse_others(&with_rules(&EDIT_ONLY_OPTIONS), all_words)?;
            let password = options.password()?;
            let secrets_stdin = options.secrets_stdin(password.as_ref())?;
            let changes = VaultLoginChanges {
                name: options.name,
                username: options.username,
                password: None,
                totp: None,
                notes: options.notes,
                uris: options.uris,
                fields: options.fields,
                remove_fields: options.remove_fields,
                field_order: options.field_order,
                favorite: options.favorite,
                folder: options.folder,
            };
            let nothing = changes == VaultLoginChanges::default()
                && password.is_none()
                && options.asked.is_empty();
            if nothing {
                return Err(format!(
                    "(vault edit {item}): expected a field to change, such as --username or \
                     --password | received: none"
                ));
            }
            Ok(Command::VaultEdit {
                item: (*item).to_owned(),
                changes,
                password,
                asked: options.asked,
                secrets_stdin,
            })
        }
        // `vault generate`, which takes the rules only.
        _ => {
            options.refuse_others(&RULE_OPTIONS, all_words)?;
            Ok(Command::VaultGenerate { rules: options.rules()? })
        }
    }
}

/// `vault add` or `vault edit` of a secure note, card or identity (`kind`), from `words`
/// and `options`. `all_words` are the words as typed, for errors.
fn other_item_command(
    options: WriteOptions,
    kind: ItemKind,
    words: &[&str],
    all_words: &[String],
) -> Result<Command, String> {
    let (favorite, folder) = (options.favorite, options.folder.clone());
    match words {
        ["vault", "add", name] => {
            let takes: Vec<&str> = COMMON_ITEM_OPTIONS
                .iter()
                .chain(kind.own_options())
                .chain(&PLACE_OPTIONS)
                .copied()
                .collect();
            options.refuse_others(&takes, all_words)?;
            let place = options.place()?;
            let secrets_stdin = options.secrets_stdin(None)?;
            let name = (*name).to_owned();
            let (notes, fields, favorite) =
                (options.notes, options.fields, favorite.unwrap_or(false));
            let item = match kind {
                ItemKind::Card => NewItem::Card(VaultCard {
                    name,
                    cardholder_name: options.cardholder,
                    brand: options.brand,
                    number: None,
                    exp_month: options.exp_month,
                    exp_year: options.exp_year,
                    code: None,
                    notes,
                    fields,
                    favorite,
                    folder,
                }),
                ItemKind::Identity => NewItem::Identity(Box::new(VaultIdentity {
                    name,
                    identity: options.identity,
                    notes,
                    fields,
                    favorite,
                    folder,
                })),
                ItemKind::Note | ItemKind::Login => {
                    NewItem::Note(VaultNote { name, notes, fields, favorite, folder })
                }
            };
            Ok(Command::VaultAddItem { item, asked: options.asked, secrets_stdin, place })
        }
        ["vault", "edit", item] => {
            let takes: Vec<&str> = COMMON_ITEM_OPTIONS
                .iter()
                .chain(kind.own_options())
                .chain(&EDIT_ONLY_OPTIONS)
                .copied()
                .collect();
            options.refuse_others(&takes, all_words)?;
            let secrets_stdin = options.secrets_stdin(None)?;
            let (name, notes, fields, remove_fields, field_order) = (
                options.name,
                options.notes,
                options.fields,
                options.remove_fields,
                options.field_order,
            );
            let (changes, nothing, example) = match kind {
                ItemKind::Card => {
                    let changes = VaultCardChanges {
                        name,
                        cardholder_name: options.cardholder,
                        brand: options.brand,
                        number: None,
                        exp_month: options.exp_month,
                        exp_year: options.exp_year,
                        code: None,
                        notes,
                        fields,
                        remove_fields,
                        field_order,
                        favorite,
                        folder,
                    };
                    let nothing = changes == VaultCardChanges::default();
                    (ItemChanges::Card(changes), nothing, "--exp-year or --code")
                }
                ItemKind::Identity => {
                    let changes = VaultIdentityChanges {
                        name,
                        identity: options.identity,
                        notes,
                        fields,
                        remove_fields,
                        field_order,
                        favorite,
                        folder,
                    };
                    let nothing = changes == VaultIdentityChanges::default();
                    (ItemChanges::Identity(Box::new(changes)), nothing, "--identity email=<email>")
                }
                ItemKind::Note | ItemKind::Login => {
                    let changes = VaultNoteChanges {
                        name,
                        notes,
                        fields,
                        remove_fields,
                        field_order,
                        favorite,
                        folder,
                    };
                    let nothing = changes == VaultNoteChanges::default();
                    (ItemChanges::Note(changes), nothing, "--notes or --name")
                }
            };
            if nothing && options.asked.is_empty() {
                return Err(format!(
                    "(vault edit {item} --type {}): expected a field to change, such as \
                     {example} | received: none",
                    kind.word()
                ));
            }
            Ok(Command::VaultEditItem {
                item: (*item).to_owned(),
                changes,
                asked: options.asked,
                secrets_stdin,
            })
        }
        _ => Err(command_error(all_words, None)),
    }
}

/// The commands that take write option `option`.
pub(super) fn write_option_commands(option: &str) -> &'static str {
    if let Some(commands) =
        SSH_KEY_ITEM_OPTIONS.iter().find(|(name, _)| *name == option).map(|(_, commands)| *commands)
    {
        commands
    } else if RULE_OPTIONS.contains(&option) {
        "vault generate, or --generate"
    } else if option == "--no-folder" {
        "vault edit or vault list"
    } else if PLACE_OPTIONS.contains(&option) {
        "vault add"
    } else if EDIT_ONLY_OPTIONS.contains(&option) {
        "vault edit"
    } else {
        "vault add or vault edit"
    }
}

#[cfg(test)]
mod tests;
