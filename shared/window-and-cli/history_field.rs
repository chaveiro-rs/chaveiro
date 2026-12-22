// SPDX-License-Identifier: GPL-3.0-or-later

//! The name of a field of an item's earlier version, for the window and the command line.
//! Each includes this file by path, as it does `duration.rs`.

use chaveiro_i18n::tr;
use chaveiro_proto::VaultHistoryField;

/// A field of a version, in words. Names, never values: the answer holds none.
#[must_use]
pub(crate) fn history_field_words(field: &VaultHistoryField) -> String {
    match field {
        VaultHistoryField::Title => tr!("title").to_owned(),
        VaultHistoryField::UserName => tr!("user name").to_owned(),
        VaultHistoryField::Password => tr!("password").to_owned(),
        VaultHistoryField::Url => tr!("URL").to_owned(),
        VaultHistoryField::Notes => tr!("notes").to_owned(),
        VaultHistoryField::Custom { name } => tr!("field {name}", name = name),
        VaultHistoryField::Attachment { name } => tr!("attachment {name}", name = name),
        VaultHistoryField::Tags => tr!("tags").to_owned(),
        VaultHistoryField::Other => tr!("other settings").to_owned(),
    }
}
