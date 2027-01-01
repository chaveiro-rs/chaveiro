// SPDX-License-Identifier: GPL-3.0-or-later

//! What an import or an export does not carry, for the approval dialog and the command line.
//!
//! Each of them includes this file by path: the text goes through the catalog of the
//! program that compiles it, so it cannot live in a library crate.

use chaveiro_i18n::tr;
use chaveiro_prompt_proto::TransferLoss;

/// `what` in the language of the process.
pub(crate) fn transfer_loss_words(what: TransferLoss) -> &'static str {
    match what {
        TransferLoss::Attachments => tr!("attachments"),
        TransferLoss::Passkeys => tr!("passkeys"),
        TransferLoss::PasswordHistory => tr!("password history"),
        TransferLoss::Reprompt => tr!("the master password re-prompt"),
        TransferLoss::LinkedField => tr!("linked custom fields"),
        TransferLoss::CheckboxAsText => tr!("checkbox fields, kept as text"),
        TransferLoss::Favorite => tr!("the favorite mark"),
        TransferLoss::UriMatch => tr!("URI match types"),
        TransferLoss::Organization => tr!("organization ownership"),
        TransferLoss::Trashed => tr!("items in the trash"),
        TransferLoss::UnsupportedType => tr!("items of an unsupported type"),
        TransferLoss::Column => tr!("CSV columns"),
        TransferLoss::FieldReference => tr!("items holding a field reference"),
        TransferLoss::Refused => tr!("items the vault does not take"),
        TransferLoss::LooserPolicy => tr!("SSH key settings looser than the default"),
        TransferLoss::OrganizationItem => tr!("items of an organization"),
        TransferLoss::SharedId => tr!("items with the id of another item"),
        TransferLoss::Other => tr!("something a newer agent names"),
    }
}
