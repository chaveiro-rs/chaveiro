// SPDX-License-Identifier: GPL-3.0-or-later

//! The form of a secure note, a card or an identity: a new one, or the changes to one the
//! vault holds.
//!
//! One form serves the three types. Each type is a list of [`FieldSpec`]s (the field's
//! name on the wire, its label, its group, its input and whether it is a secret), and the
//! form holds one `Value` per field. The name and the favorite mark sit above the list, as
//! in the login form, whose secret handling, phases and words this form shares.
//!
//! As with a login, the window never writes the vault: Save sends the item, or only what
//! changed, to the agent, which asks in its own dialog. An edit starts from what the item
//! list carries, which is the name, the favorite mark, the plain fields of a card or an
//! identity and the names of the filled secrets, and never fetches a value. A plain field
//! starts with its value, and emptying it clears it. A secret, and a plain field an older
//! agent does not list, is empty and reads "Unchanged"; typing replaces its value. A
//! secret the list names as filled offers Remove, which empties it on save.
//!
//! Custom fields follow the fields of the type, edited as in the login form by
//! [`crate::custom_fields`].
//!
//! Every value typed here is held in a [`Zeroizing`] buffer and wiped when the form goes.

use std::fmt;

use chaveiro_i18n::tr;
use chaveiro_proto::{
    SecretText, VaultCard, VaultCardChanges, VaultFieldKind, VaultIdentity, VaultIdentityChanges,
    VaultIdentityFields, VaultItem, VaultItemType, VaultNote, VaultNoteChanges, VaultSshKeyChanges,
    VaultSshKeyPolicy,
};
use zeroize::Zeroizing;

use crate::custom_fields::{CustomEdit, CustomFieldView, CustomFields};
use crate::folder_draft::FolderDraft;
use crate::login_editor::{Phase, Secret, changes_words};
use crate::view::Tone;
use crate::worker::{ItemWrite, TypedChanges, TypedItem};

/// The item types this form writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    /// A secure note.
    Note,
    /// A payment card.
    Card,
    /// An identity.
    Identity,
    /// An SSH key item, edited only: its name, notes, folder and the policy it carries in
    /// `chaveiro.*` fields. `chaveiro ssh new` and `ssh import` make one.
    SshKey,
}

impl ItemKind {
    /// Every kind the New menu offers, in its order after a login.
    pub const ALL: [Self; 3] = [Self::Note, Self::Card, Self::Identity];

    /// The kind of a listed item; `None` for a login or a type this form does not write.
    #[must_use]
    pub const fn of(item_type: VaultItemType) -> Option<Self> {
        match item_type {
            VaultItemType::SecureNote => Some(Self::Note),
            VaultItemType::Card => Some(Self::Card),
            VaultItemType::Identity => Some(Self::Identity),
            VaultItemType::SshKey => Some(Self::SshKey),
            _ => None,
        }
    }

    /// The form makes a new item of this kind. An SSH key comes from `ssh new`.
    #[must_use]
    pub const fn creates(self) -> bool {
        !matches!(self, Self::SshKey)
    }

    /// The kind the window names `name`: "note", "card" or "identity".
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.word() == name)
    }

    /// The word the window's callbacks name it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Card => "card",
            Self::Identity => "identity",
            Self::SshKey => "ssh-key",
        }
    }

    /// The request that creates one, as the agent's capabilities list it.
    #[must_use]
    pub const fn create_request(self) -> &'static str {
        match self {
            Self::Note => "vault-create-note",
            Self::Card => "vault-create-card",
            Self::Identity => "vault-create-identity",
            Self::SshKey => "vault-create-ssh-key",
        }
    }

    /// The request that edits one.
    #[must_use]
    pub const fn edit_request(self) -> &'static str {
        match self {
            Self::Note => "vault-edit-note",
            Self::Card => "vault-edit-card",
            Self::Identity => "vault-edit-identity",
            Self::SshKey => "vault-edit-ssh-key",
        }
    }

    /// Its fields, in the order and the groups the official clients show them; for an SSH
    /// key, its policy as `chaveiro ssh-set-policy` names it, then its notes.
    #[must_use]
    pub const fn fields(self) -> &'static [FieldSpec] {
        match self {
            Self::Note => &NOTE_FIELDS,
            Self::Card => &CARD_FIELDS,
            Self::Identity => &IDENTITY_FIELDS,
            Self::SshKey => &SSH_KEY_FIELDS,
        }
    }

    /// The item has a favorite mark and custom fields the form edits. An SSH key item's
    /// custom fields carry its policy, which the form edits setting by setting instead.
    #[must_use]
    pub const fn has_custom_fields(self) -> bool {
        !matches!(self, Self::SshKey)
    }
}

/// How a field is typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// One line.
    Line,
    /// Several lines.
    Lines,
    /// One of these, each as the value the vault stores; the label shown is
    /// [`choice_label`]. None is a choice too.
    Choice(&'static [&'static str]),
}

/// The light check a field's value gets: a hint under the input, never a reason to refuse
/// the save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// None.
    None,
    /// Digits only, and a Luhn check digit that matches.
    CardNumber,
    /// A month, 1 to 12.
    Month,
    /// A year of four digits.
    Year,
}

/// One field of a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// Its name in the type's changes, which `touched` returns: `exp_month`, `ssn`.
    pub key: &'static str,
    /// The name `vault-items` lists it by among the filled fields, for a secret; `None`
    /// for a field the list says nothing of.
    pub listed: Option<&'static str>,
    /// The group it heads, for the first field of a group; empty otherwise. The name is the
    /// English one, as an identifier; [`FieldSpec::heading`] gives the words shown.
    pub group: &'static str,
    /// How it is typed.
    pub input: Input,
    /// Typed blind and sent as a [`SecretText`].
    pub secret: bool,
    /// What its empty input says on a new item.
    pub placeholder: Placeholder,
    /// The check its value gets.
    pub check: Check,
}

/// What the empty input of a field says on a new item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placeholder {
    /// The field may stay empty.
    Optional,
    /// The text of a secure note.
    NoteText,
    /// A card number.
    DigitsOnly,
    /// An expiry month.
    MonthRange,
    /// An expiry year.
    FourDigitYear,
}

impl Placeholder {
    /// The words, in the language in use.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Optional => tr!("Optional"),
            Self::NoteText => tr!("The note's text"),
            Self::DigitsOnly => tr!("Digits only"),
            Self::MonthRange => tr!("1 to 12"),
            Self::FourDigitYear => tr!("Four digits, as 2031"),
        }
    }
}

impl FieldSpec {
    /// Its label, in the language in use.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self.key {
            "notes" => tr!("Notes"),
            "cardholder_name" => tr!("Cardholder name"),
            "brand" => tr!("Brand"),
            "number" => tr!("Number"),
            "exp_month" => tr!("Expiry month"),
            "exp_year" => tr!("Expiry year"),
            "code" => tr!("Security code"),
            "title" => tr!("honorific" => "Title"),
            "first_name" => tr!("First name"),
            "middle_name" => tr!("Middle name"),
            "last_name" => tr!("Last name"),
            "username" => tr!("User name"),
            "company" => tr!("Company"),
            "email" => tr!("Email"),
            "phone" => tr!("Phone"),
            "address1" => tr!("Address line 1"),
            "address2" => tr!("Address line 2"),
            "address3" => tr!("Address line 3"),
            "city" => tr!("City or town"),
            "state" => tr!("State or province"),
            "postal_code" => tr!("Postal code"),
            "country" => tr!("Country"),
            "ssn" => tr!("Social security number"),
            "passport_number" => tr!("Passport number"),
            "license_number" => tr!("Licence number"),
            // The words the agent's dialog gives each setting.
            "gate" => tr!("Approval"),
            "retain" => tr!("Kept for"),
            "max_retain" => tr!("At most"),
            "relock_on" => tr!("Locks on"),
            "origins" => tr!("Answers"),
            "prompt" => tr!("Dialog"),
            "burst" => tr!("Burst"),
            other => other,
        }
    }

    /// The heading of the group it heads, in the language in use; empty for a field inside
    /// a group.
    #[must_use]
    pub fn heading(&self) -> &'static str {
        match self.group {
            "Card" => tr!("Card"),
            "Notes" => tr!("Notes"),
            "Name" => tr!("Name"),
            "Contact" => tr!("Contact"),
            "Address" => tr!("Address"),
            "IDs" => tr!("IDs"),
            "Policy" => tr!("Policy"),
            other => other,
        }
    }
}

/// What a choice is called in the form: a card brand or a title, as stored, in words.
#[must_use]
pub fn choice_label(stored: &'static str) -> &'static str {
    match stored {
        "Amex" => "American Express",
        "Other" => tr!("card brand" => "Other"),
        "Mr" => tr!("Mr"),
        "Mrs" => tr!("Mrs"),
        "Ms" => tr!("Ms"),
        "Dr" => tr!("Dr"),
        "none" => tr!("no approval"),
        "confirm" => tr!("one click per use"),
        "master" => tr!("master password every use"),
        "any" => tr!("any dialog"),
        "gui-only" => tr!("window dialog only"),
        "true" => tr!("on"),
        "false" => tr!("off"),
        other => other,
    }
}

const fn field(key: &'static str) -> FieldSpec {
    FieldSpec {
        key,
        listed: None,
        group: "",
        input: Input::Line,
        secret: false,
        placeholder: Placeholder::Optional,
        check: Check::None,
    }
}

const fn heading(spec: FieldSpec, group: &'static str) -> FieldSpec {
    FieldSpec { group, ..spec }
}

const fn secret(spec: FieldSpec, listed: &'static str) -> FieldSpec {
    FieldSpec { secret: true, listed: Some(listed), ..spec }
}

const fn hinted(spec: FieldSpec, placeholder: Placeholder, check: Check) -> FieldSpec {
    FieldSpec { placeholder, check, ..spec }
}

/// The notes every type carries, which the agent guards as a secret.
const NOTES: FieldSpec = secret(FieldSpec { input: Input::Lines, ..field("notes") }, "notes");

/// The card brands the official clients offer, as they store them.
pub const CARD_BRANDS: [&str; 10] = [
    "Visa",
    "Mastercard",
    "Amex",
    "Discover",
    "Diners Club",
    "JCB",
    "Maestro",
    "UnionPay",
    "RuPay",
    "Other",
];

/// The titles the official clients offer an identity.
pub const IDENTITY_TITLES: [&str; 5] = ["Mr", "Mrs", "Ms", "Mx", "Dr"];

const NOTE_FIELDS: [FieldSpec; 1] = [FieldSpec { placeholder: Placeholder::NoteText, ..NOTES }];

const CARD_FIELDS: [FieldSpec; 7] = [
    heading(field("cardholder_name"), "Card"),
    FieldSpec { input: Input::Choice(&CARD_BRANDS), ..field("brand") },
    hinted(secret(field("number"), "card-number"), Placeholder::DigitsOnly, Check::CardNumber),
    hinted(field("exp_month"), Placeholder::MonthRange, Check::Month),
    hinted(field("exp_year"), Placeholder::FourDigitYear, Check::Year),
    secret(field("code"), "card-code"),
    heading(NOTES, "Notes"),
];

const IDENTITY_FIELDS: [FieldSpec; 19] = [
    heading(FieldSpec { input: Input::Choice(&IDENTITY_TITLES), ..field("title") }, "Name"),
    field("first_name"),
    field("middle_name"),
    field("last_name"),
    field("username"),
    field("company"),
    heading(field("email"), "Contact"),
    field("phone"),
    heading(field("address1"), "Address"),
    field("address2"),
    field("address3"),
    field("city"),
    field("state"),
    field("postal_code"),
    field("country"),
    heading(secret(field("ssn"), "ssn"), "IDs"),
    secret(field("passport_number"), "passport-number"),
    secret(field("license_number"), "license-number"),
    heading(NOTES, "Notes"),
];

/// The gates a vault key takes, as `chaveiro.gate` stores them.
pub const SSH_KEY_GATES: [&str; 3] = ["none", "confirm", "master"];

/// The dialogs a key may ask in, as `chaveiro.prompt` stores them.
pub const SSH_KEY_PROMPTS: [&str; 2] = ["any", "gui-only"];

/// Burst on or off, as `chaveiro.burst` stores it.
pub const SSH_KEY_BURST: [&str; 2] = ["true", "false"];

/// A policy setting of an SSH key item: never shown, as the list does not carry it, and
/// offering Remove, which takes the field off so the key gets the default, when the item
/// carries the `chaveiro.*` field `listed`.
const fn policy(spec: FieldSpec, listed: &'static str) -> FieldSpec {
    FieldSpec { listed: Some(listed), ..spec }
}

const SSH_KEY_FIELDS: [FieldSpec; 8] = [
    heading(
        policy(
            FieldSpec { input: Input::Choice(&SSH_KEY_GATES), ..field("gate") },
            "chaveiro.gate",
        ),
        "Policy",
    ),
    policy(field("retain"), "chaveiro.retain"),
    policy(field("max_retain"), "chaveiro.max_retain"),
    policy(field("origins"), "chaveiro.origins"),
    policy(field("relock_on"), "chaveiro.relock_on"),
    policy(
        FieldSpec { input: Input::Choice(&SSH_KEY_PROMPTS), ..field("prompt") },
        "chaveiro.prompt",
    ),
    policy(FieldSpec { input: Input::Choice(&SSH_KEY_BURST), ..field("burst") }, "chaveiro.burst"),
    heading(NOTES, "Notes"),
];

/// The settings of the policy an SSH key item carries, as each field's key names them.
const SSH_KEY_SETTINGS: [&str; 7] =
    ["gate", "retain", "max_retain", "origins", "relock_on", "prompt", "burst"];

/// The policy fields `item` carries, by their `chaveiro.*` names in lower case, as the
/// agent's reader matches them.
fn carried_policy(item: &VaultItem) -> Vec<String> {
    item.custom_fields
        .iter()
        .flatten()
        .filter(|field| field.kind != VaultFieldKind::Linked)
        .filter_map(|field| {
            let name = field.name.trim().to_ascii_lowercase();
            let setting = name.strip_prefix("chaveiro.")?.trim();
            SSH_KEY_SETTINGS.contains(&setting).then(|| format!("chaveiro.{setting}"))
        })
        .collect()
}

/// A field's value as the form holds it.
#[derive(Clone, PartialEq, Eq)]
enum Value {
    /// The form knows the item's value, empty for a new item: `text` is what the input
    /// holds, and a save sends it when it differs.
    Known { original: String, text: Zeroizing<String> },
    /// The list does not carry the value: the input starts empty, and only what is typed,
    /// or Remove, changes it.
    Blind(Secret),
}

impl Value {
    /// What the input shows.
    fn shown(&self) -> Zeroizing<String> {
        match self {
            Self::Known { text, .. } => text.clone(),
            Self::Blind(secret) => secret.shown(),
        }
    }

    /// The value a new item gets: what was typed, unless empty.
    fn created(&self) -> Option<SecretText> {
        match self {
            Self::Known { text, .. } => {
                let trimmed = text.trim();
                (!trimmed.is_empty()).then(|| SecretText::new(trimmed.to_owned()))
            }
            Self::Blind(secret) => secret.created(),
        }
    }

    /// The value an edit sends: none to keep, an empty one to clear.
    fn changed(&self) -> Option<SecretText> {
        match self {
            Self::Known { original, text } => {
                let trimmed = text.trim();
                (trimmed != original).then(|| SecretText::new(trimmed.to_owned()))
            }
            Self::Blind(secret) => secret.changed(),
        }
    }

    /// The text a check reads: what was typed, if anything.
    fn typed(&self) -> Option<&str> {
        match self {
            Self::Known { text, .. } => Some(text.as_str()),
            Self::Blind(Secret::Typed(text)) => Some(text.as_str()),
            Self::Blind(_) => None,
        }
    }
}

/// What the user changes in the form.
#[derive(Clone, PartialEq, Eq)]
pub enum ItemEdit {
    /// The item's name.
    Name(String),
    /// Favorite or not.
    Favorite(bool),
    /// The folder typed.
    Folder(String),
    /// What is typed in the field at this index of [`ItemKind::fields`].
    Text(usize, String),
    /// The choice at this index of the field's choices, as [`ItemFieldView::choices`]
    /// lists them.
    Choose(usize, usize),
    /// Empties a secret the item holds.
    Clear(usize),
    /// A change to the custom fields.
    Custom(CustomEdit),
}

impl fmt::Debug for ItemEdit {
    /// Names the edit, never what was typed into a field.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(f, "Name({name:?})"),
            Self::Favorite(on) => write!(f, "Favorite({on})"),
            Self::Folder(folder) => write!(f, "Folder({folder:?})"),
            Self::Text(index, _) => write!(f, "Text({index}, <typed>)"),
            Self::Choose(index, choice) => write!(f, "Choose({index}, {choice})"),
            Self::Clear(index) => write!(f, "Clear({index})"),
            Self::Custom(edit) => write!(f, "Custom({edit:?})"),
        }
    }
}

impl ItemEdit {
    /// The edit of the window's `item-text(key, text)` for a form of `kind`: "name", or
    /// the key of one of its fields. `None` for a key the kind does not have.
    #[must_use]
    pub fn typed(kind: ItemKind, key: &str, text: String) -> Option<Self> {
        if key == "name" {
            return Some(Self::Name(text));
        }
        Some(Self::Text(field_index(kind, key)?, text))
    }

    /// The edit of the window's `item-choose(key, choice)`.
    #[must_use]
    pub fn chosen(kind: ItemKind, key: &str, choice: i32) -> Option<Self> {
        Some(Self::Choose(field_index(kind, key)?, usize::try_from(choice).ok()?))
    }

    /// The edit of the window's `item-clear(key)`.
    #[must_use]
    pub fn cleared(kind: ItemKind, key: &str) -> Option<Self> {
        Some(Self::Clear(field_index(kind, key)?))
    }

    /// Whether the edit, in a form of `kind`, types a secret: a field typed blind, such as
    /// a card's number or the notes, or the value of a custom field.
    #[must_use]
    pub fn types_a_secret(&self, kind: ItemKind) -> bool {
        match self {
            Self::Text(index, text) => {
                !text.is_empty() && kind.fields().get(*index).is_some_and(|spec| spec.secret)
            }
            Self::Custom(edit) => edit.types_a_secret(),
            _ => false,
        }
    }
}

/// The index of the field `key` among the fields of `kind`.
fn field_index(kind: ItemKind, key: &str) -> Option<usize> {
    kind.fields().iter().position(|spec| spec.key == key)
}

/// What an edit starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Original {
    item_id: String,
    name: String,
    favorite: bool,
    /// The fields that hold a value, as `vault-items` names them; `None` from an agent
    /// that does not say.
    filled: Option<Vec<String>>,
}

/// One field as the window shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemFieldView {
    /// Its key, which the window's callbacks name it by.
    pub key: String,
    /// The group it heads; empty for a field inside a group.
    pub group: String,
    /// Its label.
    pub label: String,
    /// What was typed for it here, or the item's value the list carries; never a secret
    /// of the item.
    pub value: Zeroizing<String>,
    /// What the empty input says.
    pub placeholder: String,
    /// Typed blind.
    pub secret: bool,
    /// Several lines.
    pub multiline: bool,
    /// The labels of a choice, its first one "None" or "Unchanged"; empty for typed text.
    pub choices: Vec<String>,
    /// The index of the chosen label.
    pub choice: usize,
    /// It offers Remove: a secret the item holds.
    pub can_clear: bool,
    /// What the check says of the value; empty when nothing.
    pub hint: String,
}

impl fmt::Debug for ItemFieldView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemFieldView")
            .field("key", &self.key)
            .field("placeholder", &self.placeholder)
            .field("hint", &self.hint)
            .finish_non_exhaustive()
    }
}

/// The form as the window shows it. Typed values are in [`Zeroizing`] buffers, and `Debug`
/// leaves them out.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemEditorView {
    /// The type.
    pub kind: ItemKind,
    /// "New card", or "Edit" and the item's name.
    pub title: String,
    /// It edits an item of the vault, rather than creating one.
    pub editing: bool,
    /// The name typed.
    pub name: String,
    /// Favorite.
    pub favorite: bool,
    /// The favorite checkbox shows: not for an SSH key, whose edit leaves the mark alone.
    pub favorite_shown: bool,
    /// The custom fields show: not for an SSH key, whose fields carry its policy.
    pub custom_shown: bool,
    /// The folder typed.
    pub folder: String,
    /// The folder input shows.
    pub folder_shown: bool,
    /// What the empty folder input says.
    pub folder_placeholder: String,
    /// The type's fields, in order.
    pub fields: Vec<ItemFieldView>,
    /// The custom fields.
    pub custom: Vec<CustomFieldView>,
    /// What is wrong with the draft, one problem per line; empty when nothing is.
    pub problems: String,
    /// What Save would do, in words.
    pub summary: String,
    /// Save does something and is allowed.
    pub can_save: bool,
    /// The agent's dialog is up.
    pub waiting: bool,
    /// How the last Save ended, when it did not save.
    pub outcome: Option<(Tone, String)>,
}

impl fmt::Debug for ItemEditorView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemEditorView")
            .field("kind", &self.kind)
            .field("title", &self.title)
            .field("can_save", &self.can_save)
            .field("waiting", &self.waiting)
            .field("problems", &self.problems)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// The form of one note, card or identity. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq)]
pub struct ItemEditor {
    kind: ItemKind,
    original: Option<Original>,
    name: String,
    /// The name was typed in: an empty one is then a problem worth showing.
    name_touched: bool,
    favorite: bool,
    folder: FolderDraft,
    /// One per field of [`ItemKind::fields`].
    values: Vec<Value>,
    custom: CustomFields,
    phase: Phase,
}

impl fmt::Debug for ItemEditor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemEditor")
            .field("kind", &self.kind)
            .field("item", &self.original.as_ref().map(|original| &original.item_id))
            .field("name", &self.name)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// An empty value the form knows.
fn known(original: &str) -> Value {
    Value::Known { original: original.to_owned(), text: Zeroizing::new(original.to_owned()) }
}

/// Whether `value` is a value the item holds that none of `offered` stores.
fn unoffered(offered: &[&str], value: &str) -> bool {
    !value.is_empty() && offered.iter().all(|stored| *stored != value)
}

/// The value of the plain field `key` of `item` as the list carries it: `Some` of the value,
/// or of an empty one for a field that holds none, when the list carries the item's plain
/// fields; `None` when it does not, as from an agent older than them.
fn listed_value<'item>(item: &'item VaultItem, key: &str) -> Option<&'item str> {
    let value = match (&item.card, &item.identity) {
        (Some(card), _) => match key {
            "cardholder_name" => card.cardholder_name.as_deref(),
            "brand" => card.brand.as_deref(),
            "exp_month" => card.exp_month.as_deref(),
            "exp_year" => card.exp_year.as_deref(),
            _ => return None,
        },
        (None, Some(identity)) => identity.named().into_iter().find(|(name, _)| *name == key)?.1,
        (None, None) => return None,
    };
    Some(value.unwrap_or_default())
}

/// The brand a card's subtitle starts with ("Visa, *1234"), as stored; `None` for none the
/// form offers.
fn listed_brand(subtitle: Option<&str>) -> Option<&'static str> {
    let subtitle = subtitle?;
    // The last digits follow the brand; a card without a brand lists them alone.
    let brand = subtitle.split(", *").next().filter(|brand| !brand.starts_with('*'))?;
    CARD_BRANDS.iter().copied().find(|stored| *stored == brand)
}

impl ItemEditor {
    /// An empty form for a new item of `kind`.
    #[must_use]
    pub fn new_item(kind: ItemKind) -> Self {
        Self {
            kind,
            original: None,
            name: String::new(),
            name_touched: false,
            favorite: false,
            folder: FolderDraft::default(),
            values: kind.fields().iter().map(|_| known("")).collect(),
            custom: CustomFields::default(),
            phase: Phase::Editing,
        }
    }

    /// The same form, offering a checkbox for a new custom field when `taken`: the agent
    /// takes a kind for a written field. An older agent would write a checkbox as text.
    #[must_use]
    pub fn taking_kinds(mut self, taken: bool) -> Self {
        self.custom = std::mem::take(&mut self.custom).taking_kinds(taken);
        self
    }

    /// The same form, letting the custom fields of an edit move when `taken`: the agent
    /// takes a new order of them.
    #[must_use]
    pub fn taking_order(mut self, taken: bool) -> Self {
        self.custom = std::mem::take(&mut self.custom).taking_order(taken);
        self
    }

    /// The same form, showing the folder input when `taken`: the agent takes a folder.
    #[must_use]
    pub fn taking_folders(mut self, taken: bool) -> Self {
        self.folder = std::mem::take(&mut self.folder).offering(taken);
        self
    }

    /// The form of an edit of `item`, filled with what the list says of it, or `None` for
    /// an item of a type this form does not write.
    #[must_use]
    pub fn edit(item: &VaultItem) -> Option<Self> {
        let kind = ItemKind::of(item.item_type)?;
        let brand = listed_brand(item.subtitle.as_deref());
        let values = kind
            .fields()
            .iter()
            .map(|spec| {
                if spec.secret {
                    return Value::Blind(Secret::Unchanged);
                }
                match (listed_value(item, spec.key), spec.key, brand) {
                    (Some(value), _, _) => known(value),
                    // An agent older than the plain fields: the brand is in the subtitle.
                    (None, "brand", Some(brand)) => known(brand),
                    (None, _, _) => Value::Blind(Secret::Unchanged),
                }
            })
            .collect();
        // An SSH key's policy fields count as filled when the item carries them, so each
        // offers Remove; its custom fields are not edited as such.
        let (filled, custom) = if kind.has_custom_fields() {
            (item.filled_fields.clone(), CustomFields::listed(item))
        } else {
            let filled = item.filled_fields.clone().map(|mut filled| {
                filled.extend(carried_policy(item));
                filled
            });
            (filled, CustomFields::default())
        };
        Some(Self {
            kind,
            original: Some(Original {
                item_id: item.id.clone(),
                name: item.name.clone(),
                favorite: item.favorite,
                filled,
            }),
            name: item.name.clone(),
            name_touched: true,
            favorite: item.favorite,
            folder: FolderDraft::listed(item),
            values,
            custom,
            phase: Phase::Editing,
        })
    }

    /// The type.
    #[must_use]
    pub const fn kind(&self) -> ItemKind {
        self.kind
    }

    /// The id of the edited item; `None` for a new one.
    #[must_use]
    pub fn item_id(&self) -> Option<&str> {
        self.original.as_ref().map(|original| original.item_id.as_str())
    }

    /// The write whose dialog the form waits for.
    #[must_use]
    pub const fn waiting_write(&self) -> Option<u64> {
        match self.phase {
            Phase::Waiting { write } => Some(write),
            _ => None,
        }
    }

    /// Whether the item holds the secret `spec`, as the list says. A list that names no
    /// fields says nothing, and every secret may hold a value.
    fn holds(&self, spec: &FieldSpec) -> bool {
        let (Some(original), Some(listed)) = (&self.original, spec.listed) else { return false };
        original.filled.as_ref().is_none_or(|filled| filled.iter().any(|held| held == listed))
    }

    /// Takes in what the user changed. Nothing changes while the dialog is up.
    pub fn apply(&mut self, edit: ItemEdit) {
        if self.waiting_write().is_some() {
            return;
        }
        if matches!(self.phase, Phase::Outcome { .. }) {
            self.phase = Phase::Editing;
        }
        let specs = self.kind.fields();
        match edit {
            ItemEdit::Name(name) => {
                self.name = name;
                self.name_touched = true;
            }
            ItemEdit::Favorite(on) => self.favorite = on,
            ItemEdit::Folder(text) => self.folder.type_text(text),
            ItemEdit::Text(index, typed) => {
                if specs.get(index).is_some_and(|spec| matches!(spec.input, Input::Choice(_))) {
                    return;
                }
                if let Some(value) = self.values.get_mut(index) {
                    set_text(value, typed);
                }
            }
            ItemEdit::Choose(index, choice) => {
                let Some(Input::Choice(choices)) = specs.get(index).map(|spec| spec.input) else {
                    return;
                };
                // The first label is "None" or "Unchanged", then the choices in order.
                let stored = match choice.checked_sub(1) {
                    None => String::new(),
                    Some(at) => match choices.get(at) {
                        Some(stored) => (*stored).to_owned(),
                        // Past them, the item's own value, when the list offers it not.
                        None => match self.values.get(index) {
                            Some(Value::Known { original, .. })
                                if at == choices.len() && unoffered(choices, original) =>
                            {
                                original.clone()
                            }
                            _ => return,
                        },
                    },
                };
                if let Some(value) = self.values.get_mut(index) {
                    set_text(value, stored);
                }
            }
            ItemEdit::Clear(index) => {
                let Some(spec) = specs.get(index) else { return };
                if self.holds(spec)
                    && let Some(value @ Value::Blind(_)) = self.values.get_mut(index)
                {
                    *value = Value::Blind(Secret::Cleared);
                }
            }
            ItemEdit::Custom(edit) => self.custom.apply(edit),
        }
    }

    /// What is wrong with the draft, one line each.
    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name_touched && self.name.trim().is_empty() {
            problems.push(
                match self.kind {
                    ItemKind::Note => {
                        tr!("(name): expected a name for the secure note | received: an empty one")
                    }
                    ItemKind::Card => {
                        tr!("(name): expected a name for the card | received: an empty one")
                    }
                    ItemKind::Identity => {
                        tr!("(name): expected a name for the identity | received: an empty one")
                    }
                    ItemKind::SshKey => {
                        tr!("(name): expected a name for the SSH key | received: an empty one")
                    }
                }
                .to_owned(),
            );
        }
        problems.extend(self.custom.problems());
        problems
    }

    /// The value of the field `key` for the write: what a new item gets, or what an edit
    /// changes.
    fn value_of(&self, key: &str) -> Option<SecretText> {
        let index = field_index(self.kind, key)?;
        let value = self.values.get(index)?;
        if self.original.is_some() { value.changed() } else { value.created() }
    }

    /// The same, as plain text, for a field that is not a secret.
    fn text_of(&self, key: &str) -> Option<String> {
        self.value_of(key).map(|value| value.expose().to_owned())
    }

    /// The identity's own fields, as a create or an edit sends them.
    fn identity_fields(&self) -> VaultIdentityFields {
        VaultIdentityFields {
            title: self.text_of("title"),
            first_name: self.text_of("first_name"),
            middle_name: self.text_of("middle_name"),
            last_name: self.text_of("last_name"),
            address1: self.text_of("address1"),
            address2: self.text_of("address2"),
            address3: self.text_of("address3"),
            city: self.text_of("city"),
            state: self.text_of("state"),
            postal_code: self.text_of("postal_code"),
            country: self.text_of("country"),
            company: self.text_of("company"),
            email: self.text_of("email"),
            phone: self.text_of("phone"),
            ssn: self.value_of("ssn"),
            username: self.text_of("username"),
            passport_number: self.value_of("passport_number"),
            license_number: self.value_of("license_number"),
        }
    }

    /// The new item a save creates.
    fn created(&self) -> TypedItem {
        let name = self.name.trim().to_owned();
        let favorite = self.favorite;
        let folder = self.folder.created();
        let notes = self.value_of("notes");
        let fields = self.custom.written();
        match self.kind {
            // Never sent for an SSH key: [`ItemEditor::write`] creates none.
            ItemKind::Note | ItemKind::SshKey => {
                TypedItem::Note(VaultNote { name, notes, fields, favorite, folder })
            }
            ItemKind::Card => TypedItem::Card(VaultCard {
                name,
                cardholder_name: self.text_of("cardholder_name"),
                brand: self.text_of("brand"),
                number: self.value_of("number"),
                exp_month: self.text_of("exp_month"),
                exp_year: self.text_of("exp_year"),
                code: self.value_of("code"),
                notes,
                fields,
                favorite,
                folder,
            }),
            ItemKind::Identity => TypedItem::Identity(VaultIdentity {
                name,
                identity: self.identity_fields(),
                notes,
                fields,
                favorite,
                folder,
            }),
        }
    }

    /// What an edit changes, compared with what the form started from.
    fn changes(&self, original: &Original) -> TypedChanges {
        let name = self.name.trim();
        let name = (name != original.name).then(|| name.to_owned());
        let favorite = (self.favorite != original.favorite).then_some(self.favorite);
        let folder = self.folder.changed();
        let notes = self.value_of("notes");
        let fields = self.custom.written();
        let remove_fields = self.custom.removed();
        let field_order = self.custom.order();
        match self.kind {
            ItemKind::Note => TypedChanges::Note(VaultNoteChanges {
                name,
                notes,
                fields,
                remove_fields,
                field_order,
                favorite,
                folder,
            }),
            ItemKind::Card => TypedChanges::Card(VaultCardChanges {
                name,
                cardholder_name: self.text_of("cardholder_name"),
                brand: self.text_of("brand"),
                number: self.value_of("number"),
                exp_month: self.text_of("exp_month"),
                exp_year: self.text_of("exp_year"),
                code: self.value_of("code"),
                notes,
                fields,
                remove_fields,
                field_order,
                favorite,
                folder,
            }),
            ItemKind::Identity => TypedChanges::Identity(VaultIdentityChanges {
                name,
                identity: self.identity_fields(),
                notes,
                fields,
                remove_fields,
                field_order,
                favorite,
                folder,
            }),
            ItemKind::SshKey => {
                let (policy, reset_policy) = self.policy_changes();
                TypedChanges::SshKey(VaultSshKeyChanges {
                    name,
                    notes,
                    folder,
                    policy,
                    reset_policy,
                })
            }
        }
    }

    /// The policy settings an SSH key edit sets, and those it resets: a setting typed or
    /// chosen is set, one removed is reset, the rest stay as the item carries them.
    fn policy_changes(&self) -> (VaultSshKeyPolicy, Vec<String>) {
        let mut policy = VaultSshKeyPolicy::default();
        let mut reset = Vec::new();
        for setting in SSH_KEY_SETTINGS {
            let Some(value) = self.text_of(setting) else { continue };
            if value.is_empty() {
                reset.push(setting.to_owned());
                continue;
            }
            let list = || -> Vec<String> {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect()
            };
            match setting {
                "gate" => policy.gate = Some(value.clone()),
                "retain" => policy.retain = Some(value.clone()),
                "max_retain" => policy.max_retain = Some(value.clone()),
                "origins" => policy.origins = Some(list()),
                "relock_on" => policy.relock_on = Some(list()),
                "prompt" => policy.prompt = Some(value.clone()),
                _ => policy.burst = Some(value == "true"),
            }
        }
        (policy, reset)
    }

    /// What Save would write, or `None` when it would write nothing or the draft has a
    /// problem.
    fn write(&self) -> Option<ItemWrite> {
        if self.name.trim().is_empty() || !self.problems().is_empty() {
            return None;
        }
        match &self.original {
            None if !self.kind.creates() => None,
            None => Some(ItemWrite::CreateTyped(Box::new(self.created()))),
            Some(original) => {
                let changes = self.changes(original);
                (!changes.touched().is_empty()).then(|| ItemWrite::EditTyped {
                    item_id: original.item_id.clone(),
                    changes: Box::new(changes),
                })
            }
        }
    }

    /// Starts a save as write number `write`: what to send, or `None` when Save has nothing
    /// to do.
    pub fn save(&mut self, write: u64) -> Option<ItemWrite> {
        if self.waiting_write().is_some() {
            return None;
        }
        let what = self.write()?;
        self.phase = Phase::Waiting { write };
        Some(what)
    }

    /// The agent did not save the draft: `text` says why, in `tone`.
    pub fn failed(&mut self, tone: Tone, text: String) {
        self.phase = Phase::Outcome { tone, text };
    }

    /// One field as the window shows it.
    fn field_view(&self, spec: &FieldSpec, value: &Value) -> ItemFieldView {
        let blind = |unchanged: &str| match value {
            Value::Blind(Secret::Cleared) => tr!("Removed on save").to_owned(),
            _ => unchanged.to_owned(),
        };
        let placeholder = match (value, &self.original) {
            (Value::Known { .. }, None) => spec.placeholder.words().to_owned(),
            (Value::Known { .. }, Some(_)) => tr!("Not set").to_owned(),
            // A secret the list names as empty; any other field the list does not carry.
            (Value::Blind(_), _) if spec.listed.is_some() && !self.holds(spec) => {
                blind(tr!("Not set"))
            }
            (Value::Blind(_), _) => blind(tr!("Unchanged")),
        };
        let (choices, choice) = match spec.input {
            Input::Choice(offered) => {
                let first = match value {
                    Value::Blind(_) => tr!("Unchanged"),
                    Value::Known { .. } => tr!("None"),
                };
                let mut labels = vec![first.to_owned()];
                labels
                    .extend(offered.iter().copied().map(|stored| choice_label(stored).to_owned()));
                // A value the item holds that the list does not offer, typed in another
                // client: shown last, as stored, so that keeping it is a choice too.
                if let Value::Known { original, .. } = value
                    && unoffered(offered, original)
                {
                    labels.push(original.clone());
                }
                let typed = value.typed().unwrap_or_default();
                let chosen = offered.iter().position(|stored| *stored == typed);
                let kept = (labels.len() > offered.len() + 1
                    && labels.last().is_some_and(|last| last == typed))
                .then_some(offered.len() + 1);
                (labels, chosen.map(|at| at + 1).or(kept).unwrap_or(0))
            }
            _ => (Vec::new(), 0),
        };
        ItemFieldView {
            key: spec.key.to_owned(),
            group: spec.heading().to_owned(),
            label: spec.label().to_owned(),
            value: value.shown(),
            placeholder,
            secret: spec.secret && spec.input == Input::Line,
            multiline: spec.input == Input::Lines,
            choices,
            choice,
            can_clear: self.holds(spec) && !matches!(value, Value::Blind(Secret::Cleared)),
            hint: value.typed().and_then(|typed| check_hint(spec, typed)).unwrap_or_default(),
        }
    }

    /// The form as the window shows it.
    #[must_use]
    pub fn view(&self) -> ItemEditorView {
        let write = self.write();
        let summary = match (&write, &self.original) {
            (Some(ItemWrite::EditTyped { changes, .. }), _) => {
                tr!("Save changes to: {changes}.", changes = changes_words(&changes.touched()))
            }
            (Some(_), _) => match self.kind {
                ItemKind::Note => tr!("Save adds this secure note to the vault.").to_owned(),
                ItemKind::Card => tr!("Save adds this card to the vault.").to_owned(),
                ItemKind::Identity => tr!("Save adds this identity to the vault.").to_owned(),
                // An SSH key form is always an edit.
                ItemKind::SshKey => String::new(),
            },
            (None, Some(_)) => tr!("Nothing changed yet.").to_owned(),
            (None, None) => match self.kind {
                ItemKind::Note => tr!("Give the secure note a name to save it.").to_owned(),
                ItemKind::Card => tr!("Give the card a name to save it.").to_owned(),
                ItemKind::Identity => tr!("Give the identity a name to save it.").to_owned(),
                ItemKind::SshKey => {
                    tr!("chaveiro ssh new makes an SSH key; this form edits one.").to_owned()
                }
            },
        };
        let waiting = self.waiting_write().is_some();
        ItemEditorView {
            kind: self.kind,
            title: match (&self.original, self.kind) {
                (Some(original), _) => tr!("Edit {item}", item = original.name),
                (None, ItemKind::Note) => tr!("New secure note").to_owned(),
                (None, ItemKind::Card) => tr!("New card").to_owned(),
                (None, ItemKind::Identity) => tr!("New identity").to_owned(),
                (None, ItemKind::SshKey) => tr!("New SSH key").to_owned(),
            },
            editing: self.original.is_some(),
            name: self.name.clone(),
            favorite: self.favorite,
            favorite_shown: self.kind.has_custom_fields(),
            custom_shown: self.kind.has_custom_fields(),
            folder: self.folder.text().to_owned(),
            folder_shown: self.folder.shown(),
            folder_placeholder: self.folder.placeholder().to_owned(),
            fields: self
                .kind
                .fields()
                .iter()
                .zip(&self.values)
                .map(|(spec, value)| self.field_view(spec, value))
                .collect(),
            custom: self.custom.views(waiting),
            problems: self.problems().join("\n"),
            summary,
            can_save: write.is_some() && !waiting,
            waiting,
            outcome: match &self.phase {
                Phase::Outcome { tone, text } => Some((*tone, text.clone())),
                _ => None,
            },
        }
    }
}

/// Puts `typed` in `value`. An empty input of a value the list does not carry goes back to
/// "unchanged".
fn set_text(value: &mut Value, typed: String) {
    match value {
        Value::Known { text, .. } => *text = Zeroizing::new(typed),
        Value::Blind(secret) => {
            *secret = if typed.is_empty() {
                Secret::Unchanged
            } else {
                Secret::Typed(Zeroizing::new(typed))
            };
        }
    }
}

/// What the check of `spec` says of `typed`; `None` when nothing, or for an empty value.
/// Never repeats a secret.
fn check_hint(spec: &FieldSpec, typed: &str) -> Option<String> {
    let typed = typed.trim();
    if typed.is_empty() {
        return None;
    }
    match spec.check {
        Check::None => None,
        Check::CardNumber => {
            if !typed.bytes().all(|byte| byte.is_ascii_digit()) {
                Some(
                    tr!("(card number): expected digits only | received: other characters")
                        .to_owned(),
                )
            } else if typed.len() >= 12 && !luhn_valid(typed) {
                Some(
                    tr!(
                        "(card number): expected a matching check digit | received: one that does not match; look for a typo"
                    )
                    .to_owned(),
                )
            } else {
                None
            }
        }
        Check::Month => match typed.parse::<u8>() {
            Ok(1..=12) => None,
            _ => Some(tr!(
                "(expiry month): expected 1 to 12 | received: {typed}",
                typed = format!("{typed:?}")
            )),
        },
        Check::Year => {
            let four_digits = typed.len() == 4 && typed.bytes().all(|byte| byte.is_ascii_digit());
            (!four_digits).then(|| {
                tr!(
                    "(expiry year): expected four digits, as 2031 | received: {typed}",
                    typed = format!("{typed:?}")
                )
            })
        }
    }
}

/// Whether `digits`, ASCII digits only, end in a Luhn check digit that matches.
fn luhn_valid(digits: &str) -> bool {
    let sum: u32 = digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(position, byte)| {
            let digit = u32::from(byte - b'0');
            // Every second digit from the right is doubled, and a two-digit result adds
            // its digits.
            if position % 2 == 1 {
                let doubled = digit * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                digit
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests;
