// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: what the user typed, as a [`Command`].

use std::ffi::OsString;

use chaveiro_core::config::UpdateChannel;
use chaveiro_core::policy::Retention;
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::tr;
use chaveiro_proto::{
    KeepassSettingsChanges, PasswordRules, SecretText, SshEnclaveAccess, SshKeyMaterial, VaultCard,
    VaultCardChanges, VaultCustomField, VaultExportFormat, VaultIdentity, VaultIdentityChanges,
    VaultIdentityFields, VaultImportColumn, VaultImportFormat, VaultLogin, VaultLoginChanges,
    VaultMergeKeep, VaultMergePick, VaultNewSshKey, VaultNote, VaultNoteChanges,
    VaultSshKeyChanges, VaultSshKeyPolicy,
};
use lexopt::prelude::*;
use zeroize::Zeroizing;

/// The column where the description of a command or an option starts in [`usage`].
const USAGE_DESCRIPTION_COLUMN: usize = 22;

/// One command or option of the usage text: its `name` as written in the first column,
/// with its indent, and its `description`, whose lines are separated by `\n`.
///
/// The description sits at [`USAGE_DESCRIPTION_COLUMN`] after the name, or on the next
/// line when the name leaves no room for two spaces. The layout is made here and not in
/// the translated text, so that a translation cannot break the columns: it only chooses
/// where its lines end.
fn push_usage_entry(out: &mut String, name: &str, description: &str) {
    let indent = " ".repeat(USAGE_DESCRIPTION_COLUMN);
    let mut lines = description.lines();
    if name.chars().count() + 2 <= USAGE_DESCRIPTION_COLUMN {
        out.push_str(&format!("{name:<USAGE_DESCRIPTION_COLUMN$}"));
    } else {
        out.push_str(name);
        out.push('\n');
        out.push_str(&indent);
    }
    out.push_str(lines.next().unwrap_or_default());
    out.push('\n');
    for line in lines {
        out.push_str(&indent);
        out.push_str(line);
        out.push('\n');
    }
}

/// The usage text, in the language of the process.
#[must_use]
pub fn usage() -> String {
    let mut out = String::new();
    out.push_str(tr!("chaveiro: talk to the chaveiro agent"));
    out.push_str("\n\n");
    out.push_str(tr!("Usage: chaveiro <command> [options]"));
    out.push_str("\n\n");
    out.push_str(tr!("Commands:"));
    out.push('\n');
    // What this system opens the vault with, named in the three quick unlock commands.
    let mechanism = Mechanism::of_this_system().name();
    let quick_unlock_status =
        tr!("Whether the vault unlocks with {mechanism}, and why not", mechanism = mechanism);
    let quick_unlock_enable = tr!(
        "Unlock the vault with {mechanism} from now on; it turns off at\n\
         quick_unlock_max_age. Says what that gives up and asks first;\n\
         the agent then asks for the master password",
        mechanism = mechanism
    );
    let quick_unlock_disable = tr!("Stop it and delete the {mechanism} key", mechanism = mechanism);
    let commands = [
        ("  status", tr!("How the agent is doing: endpoints, keys, problems")),
        ("  ssh keys", tr!("The SSH keys with their state and policy")),
        ("  ssh status", tr!("The same as ssh keys")),
        ("  ssh lock [<key>]", tr!("Lock one SSH key, or all of them")),
        (
            "  ssh unlock <key>",
            tr!("Unlock an SSH key now and keep it as its policy allows; the\n\
                 agent asks for the passphrase"),
        ),
        (
            "  ssh new <name>",
            tr!("Make a new Ed25519 key in the vault, approved in the agent's\n\
                 dialog, and serve it now. RSA and ECDSA keys are imported instead"),
        ),
        (
            "  ssh import <file>",
            tr!("Save an OpenSSH private key file in the vault and serve it now.\n\
                 An encrypted file is decrypted here, its passphrase typed without\n\
                 echo; the vault keeps the key under its own encryption"),
        ),
        (
            "  ssh new <name> --source tpm",
            tr!("Make an ECDSA P-256 key in the computer's TPM (Windows, Linux), approved\n\
                 in the agent's dialog, and serve it now. The key cannot leave the\n\
                 TPM; with --pin, each signature asks for a PIN typed in the dialog"),
        ),
        (
            "  ssh new <name> --source secure-enclave",
            tr!("Make an ECDSA P-256 key in this Mac's Secure Enclave, approved in\n\
                 the agent's dialog, and serve it now. The key cannot leave the\n\
                 chip; each signature asks for Touch ID or the login password, or\n\
                 with --access biometry for Touch ID alone"),
        ),
        (
            "  ssh add <file>",
            tr!("Serve a key file by writing its entry into the configuration,\n\
                 with --name, --gate, --retain and --origins. A file without a\n\
                 passphrase needs --allow-unencrypted"),
        ),
        (
            "  ssh rm <name>",
            tr!("Delete a TPM key from the TPM, approved in the agent's dialog, or\n\
                 remove the entry of a Secure Enclave key or a key file"),
        ),
        ("  ssh setup", tr!("How to point ssh at the agent")),
        (
            "  ssh setup --apply",
            tr!("Write those settings, after showing them and asking once;\n\
                 --signing-key <name> picks the key git signs with and --yes\n\
                 does not ask"),
        ),
        ("  ssh setup --undo", tr!("Put back what ssh setup --apply replaced")),
        ("  vault", tr!("How the vault is doing: account, state, keys")),
        ("  vault status", tr!("The same as vault")),
        ("  vault unlock", tr!("Unlock the vault; the agent asks for the master password")),
        ("  vault lock", tr!("Lock the vault and every key it holds")),
        ("  vault sync", tr!("Bring the vault from the server now")),
        (
            "  vault approve [<vault>]",
            tr!("Approve a changed vault source at this terminal, on a device\n\
                 with no dialog; asks for the master password of the vault that\n\
                 checked the configuration baseline"),
        ),
        (
            "  vault list [<search>]",
            tr!("The items of the vault, without their secrets; with --trash,\n\
                 the items in the trash. With --in-notes, the search reads notes\n\
                 and text fields too, and asks as vault get does"),
        ),
        (
            "  vault get <item> [<field>]",
            tr!("Print one field of an item: password unless named. A secret\n\
                 field is printed to a pipe or a file, and to a terminal only\n\
                 with --show; --copy puts it on the clipboard instead"),
        ),
        (
            "  run --env NAME=<item>/<field> -- <program>",
            tr!("Start a program with vault fields in its environment; the agent\n\
                 names the program and every field, and asks once. --env repeats,\n\
                 and --env-file reads NAME=<item>/<field> lines from a file"),
        ),
        (
            "  vault attachment get <item> <name>",
            tr!("Save a file attached to an item to --output, as vault get releases a\n\
                 secret; an existing file needs --force"),
        ),
        (
            "  vault add <name>",
            tr!("Save a new login; the agent asks you to approve it. The password\n\
                 is typed here without echo, unless read by --secrets-stdin or\n\
                 --password-stdin, or made by --generate. With --type, a secure\n\
                 note, card or identity"),
        ),
        (
            "  vault edit <item>",
            tr!("Change the fields given and keep the rest; asks as vault add.\n\
                 An item other than a login needs its --type"),
        ),
        ("  vault rm <item>", tr!("Move an item to the trash")),
        (
            "  vault import <file>",
            tr!("Add the items of a Bitwarden JSON export or a CSV file, approved\n\
                 once; --dry-run only shows what it would add. Items the vault has\n\
                 already are left out"),
        ),
        (
            "  vault export <file>",
            tr!("Write the items to a new file: a protected Bitwarden JSON export\n\
                 or a new KeePass database. The agent asks for the master password"),
        ),
        (
            "  vault move <item> --to <vault>",
            tr!("Move an item to another vault, approved once; the original goes\n\
                 to its vault's trash once the copy reads back. With --into, merge it\n\
                 into an item there instead"),
        ),
        ("  vault restore <item>", tr!("Bring an item back from the trash; asks as vault add")),
        (
            "  vault folder list",
            tr!("The folders of the vault and how many items each holds; with\n\
                 --trash, the folders in a KeePass database's recycle bin"),
        ),
        (
            "  vault folder create <name>",
            tr!("Make a folder, inside another of a KeePass database with\n\
                 --into <folder>; the agent asks first"),
        ),
        (
            "  vault folder rename <folder> <name>",
            tr!("Rename a folder; the agent asks first. A folder is named by\n\
                 its path, such as Work/Servers, or its id"),
        ),
        (
            "  vault folder move <folder>",
            tr!("Move a folder into another with --into <folder>, or to the top\n\
                 level with --top-level; the agent asks first"),
        ),
        (
            "  vault folder remove <folder>",
            tr!("Remove a folder; the agent asks first. A Bitwarden account keeps\n\
                 its items; a KeePass database takes them to the recycle bin, or\n\
                 deletes them where it has none"),
        ),
        (
            "  vault folder restore <folder>",
            tr!("Bring a folder back from the recycle bin; the agent asks first"),
        ),
        (
            "  vault trash empty",
            tr!("Delete everything in the trash for good; the agent asks first, saying\n\
                 how much goes. An organization's items stay"),
        ),
        (
            "  vault trash delete <item>",
            tr!("Delete a trashed item of a Bitwarden account for good; the agent\n\
                 asks first"),
        ),
        (
            "  vault history <item>",
            tr!("List the earlier versions of a KeePass entry, with the fields each\n\
                 differs in; never their values"),
        ),
        (
            "  vault history show <item> <number>",
            tr!("Release a password an item of a server vault had before, as vault get\n\
                 releases one; takes --copy and --show"),
        ),
        (
            "  vault history restore <item> <number>",
            tr!("Bring an earlier version back; the item as it is now goes into its\n\
                 history, and the agent asks first"),
        ),
        (
            "  vault history remove <item> [<number>]",
            tr!("Delete one earlier version, or all of them, for good; the agent asks\n\
                 first"),
        ),
        ("  vault generate", tr!("Print a new random password; needs no agent")),
        (
            "  vault login [<email>]",
            tr!("Log in on this device; the agent asks for the master password"),
        ),
        (
            "  vault login --api-key",
            tr!("Log in with the account's personal API key, typed here or given\n\
                 as two lines on standard input; no second step is asked, the\n\
                 master password still is"),
        ),
        (
            "  vault login --sso [<identifier>]",
            tr!("Log in with single sign-on: the agent opens your web browser,\n\
                 then asks for the master password. The official server\n\
                 needs the organization's identifier"),
        ),
        ("  vault logout", tr!("Remove the account, its session and API key from this device")),
        ("  vault quick-unlock", quick_unlock_status.as_str()),
        ("  vault quick-unlock enable", quick_unlock_enable.as_str()),
        ("  vault quick-unlock disable", quick_unlock_disable.as_str()),
        (
            "  vault keepass create <file>",
            tr!("Make a new KeePass database (KDBX 4, Argon2id). The agent asks\n\
                 for its master password, twice; --key-file adds a key file,\n\
                 made now if it does not exist"),
        ),
        (
            "  vault keepass change-key",
            tr!("Change the master key of the KeePass database the agent serves.\n\
                 The agent asks for the current password, then the new one\n\
                 twice unless --keep-password; quick unlock turns off"),
        ),
        (
            "  vault keepass settings",
            tr!("Show the KeePass database's key derivation, cipher, compression,\n\
                 name, description, recycle bin and history limits. With an\n\
                 option below, change them: the agent asks first, and for the\n\
                 master password when the key derivation gets cheaper to guess"),
        ),
        ("  gui", tr!("Open the agent's password manager window, or bring it forward")),
        ("  log", tr!("The latest entries of the audit log")),
        ("  reload", tr!("Read the configuration and the keys again")),
        ("  stop", tr!("Lock every key and stop the agent")),
        (
            "  stop --force",
            tr!("The same, and end the agent's process if it does not answer\n\
                 within 5s, or is still running 10s after it said it stops"),
        ),
        ("  autostart", tr!("Whether the agent starts at login")),
        ("  autostart enable", tr!("Start the agent at login, and now")),
        ("  autostart disable", tr!("Stop starting it at login (a running agent keeps running)")),
        (
            "  wsl install [<distribution>]",
            tr!("Put the listener of this release into a WSL distribution, the\n\
                 default one unless named, and start it (Windows only)"),
        ),
        ("  wsl status [<distribution>]", tr!("How that listener is doing")),
        ("  wsl uninstall [<distribution>]", tr!("Stop it and remove it")),
        ("  update check", tr!("Look for a newer release in the signed feed")),
        (
            "  update stage",
            tr!("Check, then download the newer release of this install, verified\n\
                 against the signed manifest, without installing it"),
        ),
        (
            "  update apply",
            tr!("Install the downloaded release: check it again, stop the agent,\n\
                 replace the programs, start the agent again, which comes up locked"),
        ),
    ];
    for (name, description) in commands {
        push_usage_entry(&mut out, name, description);
    }
    out.push('\n');
    out.push_str(tr!(
        "The agent asks in its dialog. With no graphical session it asks in this terminal\n\
         instead, for a passphrase, the master password or a login code."
    ));
    out.push_str("\n\n");
    out.push_str(tr!(
        "A KeePass database has no account to log in to, so vault login and logout do not\n\
         apply. vault add, edit, rm, restore, folder rename, move, remove and restore, trash\n\
         empty, ssh new and ssh import write to the file. The agent reads it again by itself when it\n\
         changes, and a save that meets another program's save keeps both or says why it\n\
         cannot."
    ));
    out.push_str("\n\n");
    out.push_str(tr!("Options:"));
    out.push('\n');
    let options = [
        (
            "      --vault <name>",
            tr!("The vault a vault command, ssh new or ssh import acts on, by its\n\
                 name in the configuration; without it, the vault called default,\n\
                 or the only one. vault lock without it locks every vault"),
        ),
        (
            "  browser list",
            tr!("The browser profiles paired with the vault, whose extension may\n\
                 fill logins"),
        ),
        (
            "  browser revoke <name>",
            tr!("End the pairing of a browser profile, by the name you gave it"),
        ),
        ("  browser setup", tr!("Which of your browsers can start chaveiro for the extension")),
        (
            "  browser setup --apply",
            tr!("Register chaveiro with them, for your user only, after showing\n\
                 the changes and asking once; --yes does not ask"),
        ),
        ("  browser setup --undo", tr!("Take back what browser setup --apply did")),
        (
            "  git-credential get|store|erase",
            tr!("Git's credential helper: get hands Git the login that matches the\n\
                 address; store and erase do nothing"),
        ),
        (
            "      --json",
            tr!("Print machine-readable JSON (status, ssh keys, ssh new, ssh import,\n\
                 ssh add, ssh rm, vault, vault quick-unlock, vault list, vault get,\n\
                 vault add, vault edit, vault rm, vault move, vault import,\n\
                 vault export, vault restore, vault folder, vault trash empty,\n\
                 vault history, vault keepass, browser, log)"),
        ),
        (
            "      --yes",
            tr!("Turn quick unlock on without asking here (vault quick-unlock\n\
                 enable); the agent's dialog still asks. Install the update without\n\
                 asking first (update apply)"),
        ),
        (
            "      --trash",
            tr!("List the items in the trash (vault list), or the folders in the\n\
                 recycle bin (vault folder list)"),
        ),
        (
            "      --in-notes",
            tr!("Search the notes and the custom fields shown as text too (vault\n\
                 list <search>)"),
        ),
        (
            "      --into <folder|item>",
            tr!("The folder a folder goes into (vault folder create and move), or\n\
                 the item of the other vault a moved item merges into (vault move)"),
        ),
        (
            "      --keep <field=side>",
            tr!("What a merge keeps of a field the two items hold differently: source,\n\
                 target or both; repeats, one per field (vault move --into)"),
        ),
        (
            "      --format <format>",
            tr!("What vault import reads: bitwarden-json or csv; by default what\n\
                 the file's extension says"),
        ),
        (
            "      --column <field=header>",
            tr!("The CSV column a field comes from, when its header is not the\n\
                 usual one; repeats, one per field (vault import)"),
        ),
        ("      --duplicates", tr!("Import also the items the vault has already (vault import)")),
        (
            "      --unencrypted",
            tr!("Export a Bitwarden JSON file that anyone who can read it can read\n\
                 every secret of (vault export)"),
        ),
        ("      --dry-run", tr!("Show what an import would add and write nothing (vault import)")),
        (
            "      --top-level",
            tr!("Move the folder to the top level, out of any folder (vault folder move)"),
        ),
        (
            "      --copy",
            tr!("Put the field on the clipboard, out of its history where the\n\
                 system allows, instead of printing it; the command then waits\n\
                 and takes it off after clipboard_clear (vault get)"),
        ),
        (
            "      --show",
            tr!("Print a secret field although standard output is a terminal,\n\
                 where it stays in the scrollback (vault get)"),
        ),
        (
            "      --type <type>",
            tr!("What vault add saves or vault edit changes: login (the default),\n\
                 note, card or identity; vault edit also ssh-key, for the name,\n\
                 notes, folder and policy of a key in a KeePass database. For\n\
                 ssh new, the type of the key"),
        ),
        (
            "      --source <source>, --pin",
            tr!("Where ssh new makes the key: vault (the default), tpm, an ECDSA\n\
                 P-256 key made in the TPM, or secure-enclave, one made in this\n\
                 Mac's Secure Enclave. --pin, with tpm, asks for a PIN typed\n\
                 in the agent's dialog, and again at each signature"),
        ),
        (
            "      --access <access>",
            tr!("What each signature of a secure-enclave key asks: presence (the\n\
                 default), Touch ID or the login password; or biometry, Touch ID\n\
                 alone, with the fingers enrolled when the key was made"),
        ),
        (
            "      --username <name>, --uri <uri>, --notes <text>",
            tr!("Fields of the login (vault add, vault edit). --uri repeats; in\n\
                 an edit it replaces the list, and an empty value clears a field.\n\
                 --notes goes with every type, and with ssh new and ssh import;\n\
                 in vault add and vault edit, --notes alone, or followed by\n\
                 another option, is typed here without echo"),
        ),
        (
            "      --cardholder <name>, --brand <brand>, --exp-month <month>, --exp-year <year>",
            tr!("Fields of the card (--type card)"),
        ),
        (
            "      --number, --code",
            tr!("The card number and security code, typed here without echo\n\
                 (--type card)"),
        ),
        (
            "      --identity <field=value>",
            tr!("A field of the identity; repeats (--type identity). The fields:\n\
                 title, first-name, middle-name, last-name, address1, address2,\n\
                 address3, city, state, postal-code, country, company, email,\n\
                 phone, ssn, username, passport-number, license-number. ssn,\n\
                 passport-number and license-number take no value: named alone,\n\
                 they are typed here without echo"),
        ),
        (
            "      --totp",
            tr!("The TOTP secret, base32 or an otpauth:// URI, typed here without\n\
                 echo (vault add, vault edit)"),
        ),
        (
            "      --field <name=value>, --hidden-field <name>",
            tr!("A custom field, shown or hidden; repeats (vault add, vault edit).\n\
                 The value of a hidden field is typed here without echo; in an\n\
                 edit a field keeps its kind. The value of --field shows in the\n\
                 process list"),
        ),
        ("      --remove-field <name>", tr!("Remove a custom field (vault edit)")),
        (
            "      --field-order <name>",
            tr!("The custom fields in their new order, one option per field,\n\
                 each once, new ones included (vault edit)"),
        ),
        (
            "      --name <name>",
            tr!("Rename the item (vault edit), or name the new key (ssh import;\n\
                 default: the key's comment, else the file name)"),
        ),
        (
            "      --favorite, --no-favorite",
            tr!("Mark the item as a favorite, or not (vault add, vault edit;\n\
                 --favorite also ssh new, ssh import)\n\
                 --field, --hidden-field, --remove-field, --field-order, --name\n\
                 and the favorite flags go with every type"),
        ),
        (
            "      --folder <folder>, --no-folder",
            tr!("Put the item in a folder, or in none (vault add, vault edit,\n\
                 ssh new, ssh import; --no-folder vault edit only). For a\n\
                 KeePass database the folder is a group path such as\n\
                 Work/Servers, its missing groups made. With vault list, list\n\
                 the items of that folder and those under it, or with\n\
                 --no-folder those in none"),
        ),
        (
            "      --organization <name>",
            tr!("With --collection, save the new item in an organization\n\
                 instead of your own vault (vault add); a name or an id"),
        ),
        (
            "      --collection <name>",
            tr!("A collection of --organization for the new item, one option\n\
                 each (vault add); everybody with access to it sees the item"),
        ),
        (
            "      --password",
            tr!("Type a new password (vault edit; vault add asks unless told\n\
                 otherwise)"),
        ),
        (
            "      --password-stdin",
            tr!("Read the password from the first line of standard input\n\
                 (vault add, vault edit)"),
        ),
        (
            "      --secrets-stdin",
            tr!("Read every secret the command would have typed here from\n\
                 standard input instead, one name=value per line: password,\n\
                 totp, notes, number, code, hidden-field <name>, identity <field>\n\
                 (vault add, vault edit)"),
        ),
        (
            "      --generate[=<rules>]",
            tr!("Make the password, to rules such as 32,no-symbols,avoid-ambiguous\n\
                 (vault add, vault edit)"),
        ),
        (
            "      --length <n>, --no-lowercase, --no-uppercase, --no-digits, --no-symbols,\n      --avoid-ambiguous",
            tr!("Password rules (vault generate, --generate); by default 20\n\
                 characters of all four classes"),
        ),
        ("      --public", tr!("Print the public keys as authorized_keys lines (ssh keys)")),
        (
            "      --gate <gate>, --retain <time>, --max-retain <time>, --origins <list>,\n      --relock-on <list>, --prompt <prompter>, --burst, --no-burst,\n      --sign-session <time>",
            tr!("The key's policy, saved in its item as chaveiro.* fields and\n\
                 read as the configuration reads them (ssh new, ssh import,\n\
                 vault edit --type ssh-key); a list is comma-separated"),
        ),
        (
            "      --reset-policy <setting>",
            tr!("Remove the chaveiro.* field of a policy setting, such as gate or\n\
                 max-retain, so the key takes the default; repeats or takes a\n\
                 comma-separated list (vault edit --type ssh-key)"),
        ),
        (
            "      --key-file <file>",
            tr!("The key file the database opens with, besides the password;\n\
                 made now when it does not exist (vault keepass create,\n\
                 change-key)"),
        ),
        (
            "      --save",
            tr!("Add the new database to the configuration as the vault, when\n\
                 it names none; the agent's dialog asks first (vault keepass\n\
                 create)"),
        ),
        (
            "      --no-key-file",
            tr!("Open the database with the password alone from now on\n\
                 (vault keepass change-key)"),
        ),
        (
            "      --keep-password",
            tr!("Keep the master password and change the key file only\n\
                 (vault keepass change-key)"),
        ),
        ("      --description <text>", tr!("The database's description (vault keepass settings)")),
        ("      --cipher <name>", tr!("aes256, chacha20 or twofish (vault keepass settings)")),
        ("      --compression <name>", tr!("gzip or none (vault keepass settings)")),
        (
            "      --kdf <name>",
            tr!("argon2id, argon2d or aes-kdf (vault keepass settings). Moving to\n\
                 a cheaper function, or lowering a number below, asks for the\n\
                 master password"),
        ),
        (
            "      --kdf-memory <size>",
            tr!(
                "Argon2 memory, 1 to 1024 MiB; 64 is MiB, 1536KiB is KiB\n(vault keepass settings)"
            ),
        ),
        (
            "      --kdf-iterations <n>",
            tr!("Argon2 passes, 1 to 1024; memory times passes is at most\n\
                 32768 MiB (vault keepass settings)"),
        ),
        ("      --kdf-parallelism <n>", tr!("Argon2 lanes, 1 to 64 (vault keepass settings)")),
        (
            "      --kdf-rounds <n>",
            tr!("AES-KDF rounds, 60000 to 1000000000 (vault keepass settings)"),
        ),
        (
            "      --kdf-defaults",
            tr!("Start from the KeePassXC defaults: Argon2id, 64 MiB, 10\n\
                 passes, 2 lanes (vault keepass settings)"),
        ),
        (
            "      --recycle-bin <on|off>",
            tr!("Whether deleting moves an item to the recycle bin (vault\n\
                 keepass settings)"),
        ),
        (
            "      --recycle-bin-group <path>",
            tr!("The folder that is the recycle bin from now on, as vault\n\
                 folder list shows it. What the old bin holds stays there, out\n\
                 of the bin (vault keepass settings)"),
        ),
        (
            "      --history-max-items <n>",
            tr!("How many earlier versions an entry keeps, 0 to 100000, or\n\
                 none (vault keepass settings)"),
        ),
        (
            "      --history-max-size <MiB>",
            tr!("How many MiB of earlier versions an entry keeps, 0 to 1024,\n\
                 or none (vault keepass settings)"),
        ),
        ("  -n, --lines <n>", tr!("How many log entries to show (log; default 20)")),
        (
            "      --channel <stable | beta>",
            tr!("Look in this channel and not the one in config.toml, whose\n\
                 [update] table is then not read (update check)"),
        ),
        (
            "      --for <time>",
            tr!("Keep the key unlocked this long at most: 15m, 8h, session\n\
                 (ssh unlock; default: as its policy says)"),
        ),
        (
            "      --accept-kdf-change",
            tr!("Log in although the server offers weaker key derivation\n\
                 settings than this device knows (vault login)"),
        ),
        (
            "      --api-key",
            tr!("Log in with a personal API key instead of the email (vault login)"),
        ),
        ("      --sso", tr!("Log in with single sign-on in the web browser (vault login)")),
        (
            "      --force",
            tr!("End the agent's process if it does not stop when asked (stop),\n\
                 or overwrite a file (vault attachment get)"),
        ),
        ("      --output <file>", tr!("The file to write (vault attachment get)")),
        (
            "      --ansi-code-page",
            tr!("Print in the Windows ANSI code page, which the installer's log\n\
                 reads, instead of UTF-8 (stop --force)"),
        ),
        ("  -V, --version", tr!("Print the version")),
        ("  -h, --help", tr!("Print this help")),
    ];
    for (name, description) in options {
        push_usage_entry(&mut out, name, description);
    }
    out
}

/// How many log entries `chaveiro log` shows unless told otherwise.
pub const DEFAULT_LOG_LINES: u32 = 20;

/// The field `chaveiro vault get` prints unless told otherwise.
pub const DEFAULT_VAULT_FIELD: &str = "password";

/// What the user asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print the usage text.
    Help,
    /// Print the version.
    Version,
    /// `chaveiro status`.
    Status,
    /// `chaveiro ssh keys`.
    SshKeys {
        /// How to print the keys.
        format: KeysFormat,
    },
    /// `chaveiro ssh lock [<key>]`.
    SshLock {
        /// The key to lock. `None` locks all.
        key: Option<String>,
    },
    /// `chaveiro ssh unlock <key> [--for <time>]`.
    SshUnlock {
        /// The key to unlock.
        key: String,
        /// How long to keep it at most, as the configuration writes it. `None` keeps it
        /// as its policy says.
        keep_for: Option<String>,
    },
    /// `chaveiro ssh new <name> [--folder <path>]`.
    SshNew {
        /// The key to make, with its name and policy.
        key: VaultNewSshKey,
    },
    /// `chaveiro ssh import <file>`. The file is read when the command runs.
    SshImport {
        /// The private key file, as given.
        file: String,
        /// The item's name. `None` takes the key's comment, else the file's name.
        name: Option<String>,
        /// The item's notes.
        notes: Option<SecretText>,
        /// Mark the item as a favorite.
        favorite: bool,
        /// The key's policy.
        policy: VaultSshKeyPolicy,
        /// The folder the item goes in; `None` for no folder.
        folder: Option<String>,
    },
    /// `chaveiro ssh new <name> --source tpm [--pin]`: an ECDSA P-256 key made in the TPM.
    SshTpmNew {
        /// The configuration name of the key.
        name: String,
        /// Protect the key with a PIN, typed in the agent's dialog.
        pin: bool,
    },
    /// `chaveiro ssh new <name> --source secure-enclave [--access <access>]`: an ECDSA P-256
    /// key made in this Mac's Secure Enclave.
    SshEnclaveNew {
        /// The configuration name of the key.
        name: String,
        /// What each signature asks of the person.
        access: SshEnclaveAccess,
    },
    /// `chaveiro ssh add <file>`: serves a key file by writing its entry into the
    /// configuration.
    SshAdd(KeyFileToAdd),
    /// `chaveiro ssh rm <name>`: deletes a TPM key from the TPM, or removes a Secure Enclave
    /// key's or a key file's entry, and the configuration's entry.
    SshTpmRemove {
        /// The configuration name of the key.
        name: String,
    },
    /// `chaveiro browser list`: the browser profiles paired with the vault.
    BrowserList,
    /// `chaveiro browser revoke <name>`: ends the pairing of a browser profile.
    BrowserRevoke {
        /// What the user calls the profile.
        profile: String,
    },
    /// `chaveiro browser setup`.
    BrowserSetup,
    /// `chaveiro browser setup --apply`.
    BrowserSetupApply {
        /// Change the settings without asking here.
        yes: bool,
    },
    /// `chaveiro browser setup --undo`.
    BrowserSetupUndo {
        /// Change the settings without asking here.
        yes: bool,
    },
    /// `chaveiro ssh setup`.
    SshSetup,
    /// `chaveiro ssh setup --apply`.
    SshSetupApply {
        /// Do not ask.
        yes: bool,
        /// `--signing-key`: the served key git signs with.
        signing_key: Option<String>,
    },
    /// `chaveiro ssh setup --undo`.
    SshSetupUndo {
        /// Do not ask.
        yes: bool,
    },
    /// `chaveiro vault`.
    VaultStatus,
    /// `chaveiro vault unlock`.
    VaultUnlock,
    /// `chaveiro vault lock`.
    VaultLock,
    /// `chaveiro vault login [<email>]`.
    VaultLogin {
        /// The account. `None` leaves the choice to the agent.
        email: Option<String>,
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault login --api-key`. The key is read when the command runs, never
    /// from the arguments.
    VaultLoginApiKey {
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault login --sso [<identifier>]`.
    VaultLoginSso {
        /// The organization's SSO identifier.
        organization: Option<String>,
        /// Go on past changed key derivation settings.
        accept_kdf_change: bool,
    },
    /// `chaveiro vault logout`.
    VaultLogout,
    /// `chaveiro vault sync`.
    VaultSync,
    /// `chaveiro vault approve [<vault>]`: approve at this terminal the vault sources the
    /// baseline of the configuration does not name, on a device with no dialog. The vault
    /// is the invocation's, as for every command that acts on one.
    VaultApproveSource,
    /// `chaveiro vault quick-unlock [status | enable [--yes] | disable]`.
    VaultQuickUnlock(QuickUnlockAction),
    /// `chaveiro vault list [<search>] [--in-notes] [--trash] [--folder <path> |
    /// --no-folder]`.
    VaultList {
        /// Words the name, the subtitle or the URIs have to hold.
        search: Option<String>,
        /// `--in-notes`: the words may be in the notes and text fields too.
        in_notes: bool,
        /// List the items in the trash instead.
        trash: bool,
        /// The folder whose items to list, its subfolders' included; empty for the items in
        /// no folder.
        folder: Option<String>,
    },
    /// `chaveiro vault get <item> [<field>]`.
    VaultGet {
        /// The item's id or name.
        item: String,
        /// The field to print.
        field: String,
        /// `--copy`: put the value on the clipboard instead of printing it.
        copy: bool,
        /// `--show`: print a secret field although standard output is a terminal.
        show: bool,
        /// `chaveiro vault history show <item> <number>`: the entry of the password
        /// history to release instead of the field.
        previous: Option<u32>,
    },
    /// `chaveiro run --env NAME=<item>/<field> -- <program> [args]`.
    Run {
        /// Each `--env`, as typed; checked already.
        env: Vec<String>,
        /// Each `--env-file`.
        env_files: Vec<String>,
        /// The program to start, then its arguments; never empty.
        program: Vec<OsString>,
    },
    /// `chaveiro git-credential <operation>`, as Git runs a credential helper.
    GitCredential {
        /// `get`, `store`, `erase`, or an operation of a later Git, which does nothing.
        operation: String,
    },
    /// `chaveiro vault attachment get <item> <name> --output <file> [--force]`.
    VaultAttachmentGet {
        /// The item's id or name.
        item: String,
        /// The attachment's name or id.
        attachment: String,
        /// `--output`: the file to write.
        output: String,
        /// `--force`: overwrite a file that is there.
        force: bool,
    },
    /// `chaveiro vault add <name>`.
    VaultAdd {
        /// The new login, without its password.
        login: VaultLogin,
        /// Where the password comes from.
        password: PasswordSource,
        /// The other secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
        /// `--organization` and `--collection`; `None` for the user's own item.
        place: Option<ItemPlace>,
    },
    /// `chaveiro vault edit <item>`.
    VaultEdit {
        /// The item's id or name.
        item: String,
        /// What changes, without the password.
        changes: VaultLoginChanges,
        /// Where a new password comes from; `None` keeps the password.
        password: Option<PasswordSource>,
        /// The other secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
    },
    /// `chaveiro vault add <name> --type note | card | identity`.
    VaultAddItem {
        /// The new item, without the secrets to type.
        item: NewItem,
        /// The secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
        /// `--organization` and `--collection`; `None` for the user's own item.
        place: Option<ItemPlace>,
    },
    /// `chaveiro vault edit <item> --type note | card | identity`.
    VaultEditItem {
        /// The item's id or name.
        item: String,
        /// What changes, without the secrets to type.
        changes: ItemChanges,
        /// The secrets to type when the command runs.
        asked: Vec<AskedSecret>,
        /// `--secrets-stdin`: the secrets come from standard input, one `name=value`
        /// per line, instead of the terminal.
        secrets_stdin: bool,
    },
    /// `chaveiro vault rm <item>`.
    VaultRm {
        /// The item's id or name.
        item: String,
    },
    /// `chaveiro vault move <item> --to <vault> [--into <item> [--keep field=source|target|both]...]`:
    /// the item goes to another vault as a new item, or merged into an item there, and the
    /// original to its vault's trash.
    VaultMove {
        /// The item's id or name, in the vault `--vault` names.
        item: String,
        /// The vault it goes to.
        to: String,
        /// `--into`: the item of that vault it merges into; `None` for a new item.
        into: Option<String>,
        /// `--keep`: what to keep of each field the two items hold differently.
        keep: Vec<VaultMergePick>,
    },
    /// `chaveiro vault import <file> [--format bitwarden-json|csv] [--column field=header]...
    /// [--duplicates] [--dry-run]`.
    VaultImport {
        /// The file, as given.
        file: String,
        /// How to read it.
        format: VaultImportFormat,
        /// `--column`: the CSV column each field comes from.
        columns: Vec<VaultImportColumn>,
        /// `--duplicates`: create what the vault has already, too.
        duplicates: bool,
        /// `--dry-run`: report and write nothing.
        dry_run: bool,
    },
    /// `chaveiro vault export <file> [--format bitwarden-json|keepass] [--unencrypted]`.
    VaultExport {
        /// The file, as given.
        file: String,
        /// What to write.
        format: VaultExportFormat,
        /// `--unencrypted`: a Bitwarden JSON export that anyone can read.
        unencrypted: bool,
    },
    /// `chaveiro vault restore <item>`.
    VaultRestore {
        /// The id or name of an item in the trash.
        item: String,
    },
    /// `chaveiro vault folder list [--trash]`.
    VaultFolderList {
        /// `--trash`: the folders in the recycle bin instead of the others.
        trash: bool,
    },
    /// `chaveiro vault folder create <name> [--into <folder>]`.
    VaultFolderCreate {
        /// The new folder's name.
        name: String,
        /// The folder it goes into; `None` for the top level.
        into: Option<String>,
    },
    /// `chaveiro vault folder rename <folder> <name>`.
    VaultFolderRename {
        /// The folder's path or id.
        folder: String,
        /// Its new name, a single path segment.
        name: String,
    },
    /// `chaveiro vault folder move <folder> --into <parent> | --top-level`.
    VaultFolderMove {
        /// The folder's path or id.
        folder: String,
        /// The folder it goes into; `None` for the top level.
        into: Option<String>,
    },
    /// `chaveiro vault folder remove <folder>`.
    VaultFolderRemove {
        /// The folder's path or id.
        folder: String,
    },
    /// `chaveiro vault folder restore <folder>`.
    VaultFolderRestore {
        /// The folder's path below the recycle bin, or its id.
        folder: String,
    },
    /// `chaveiro vault trash empty`.
    VaultTrashEmpty,
    /// `chaveiro vault trash delete <item>`.
    VaultTrashDelete {
        /// The trashed item, named as `vault get` names one.
        item: String,
    },
    /// `chaveiro vault history <item>`.
    VaultHistory {
        /// The id or name of the item.
        item: String,
    },
    /// `chaveiro vault history restore <item> <number>`.
    VaultHistoryRestore {
        /// The id or name of the item.
        item: String,
        /// The version to bring back, 1 for the oldest.
        number: u32,
    },
    /// `chaveiro vault history remove <item> [<number>]`.
    VaultHistoryRemove {
        /// The id or name of the item.
        item: String,
        /// The version to delete, 1 for the oldest; `None` for every version.
        number: Option<u32>,
    },
    /// `chaveiro vault keepass create <file> [--key-file <file>] [--save]`.
    VaultKeepassCreate {
        /// The new database's file, as given.
        path: String,
        /// The key file, as given: used when it exists, made when it does not.
        key_file: Option<String>,
        /// Add the database to a configuration that names no vault: `--save`.
        save: bool,
    },
    /// `chaveiro vault keepass change-key [--key-file <file> | --no-key-file]
    /// [--keep-password]`.
    VaultKeepassChangeKey {
        /// The key file from now on, as given: used when it exists, made when it does not.
        key_file: Option<String>,
        /// Open with the password alone from now on: `--no-key-file`.
        remove_key_file: bool,
        /// Keep the master password: `--keep-password`.
        keep_password: bool,
    },
    /// `chaveiro vault keepass settings`: show the database's settings.
    VaultKeepassSettings,
    /// `chaveiro vault keepass settings <option>...`: change them.
    VaultKeepassSettingsSet {
        /// What to change, as the options gave it.
        changes: KeepassSettingsChanges,
    },
    /// `chaveiro vault generate`.
    VaultGenerate {
        /// What the password is made of.
        rules: PasswordRules,
    },
    /// `chaveiro gui`.
    Gui,
    /// `chaveiro log`.
    Log {
        /// How many entries.
        lines: u32,
    },
    /// `chaveiro reload`.
    Reload,
    /// `chaveiro stop`.
    Stop,
    /// `chaveiro stop --force`.
    ForceStop {
        /// Write the text in the system's ANSI code page instead of UTF-8, for the reader of
        /// a pipe that decodes it so: the MSI's install log (`--ansi-code-page`).
        ansi_code_page: bool,
    },
    /// `chaveiro autostart [enable | disable]`.
    Autostart(AutostartAction),
    /// `chaveiro wsl install | status | uninstall [<distribution>]`.
    Wsl(WslAction),
    /// `chaveiro update check`, `update stage` and `update apply`.
    Update {
        /// What to do.
        action: UpdateAction,
    },
}

/// What `chaveiro update` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateAction {
    /// Look at the feed and say whether a newer release is out.
    Check {
        /// The channel to look at in place of the configuration file's `[update]` table, as
        /// the agent gives the one it has in effect (`--channel`).
        channel: Option<UpdateChannel>,
    },
    /// Check, and download the newer release for this install, checked against the signed
    /// manifest, without installing it.
    Stage,
    /// Install the staged release: checked again, the agent stopped, the programs replaced,
    /// the agent started again. Asks first unless `yes`.
    Apply {
        /// Ask nothing at the terminal first: `--yes`.
        yes: bool,
    },
}

/// What `chaveiro autostart` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartAction {
    /// Say whether the agent starts at login.
    Status,
    /// Start the agent at login, and now.
    Enable,
    /// Stop starting the agent at login.
    Disable,
}

/// What `chaveiro wsl` does, in the distribution named or in the default one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WslAction {
    /// Put the listener there and start it.
    Install {
        /// The distribution, as `wsl --list` names it.
        distribution: Option<String>,
    },
    /// Say how it is doing.
    Status {
        /// See [`WslAction::Install`].
        distribution: Option<String>,
    },
    /// Stop and remove it.
    Uninstall {
        /// See [`WslAction::Install`].
        distribution: Option<String>,
    },
}

/// What `chaveiro vault quick-unlock` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickUnlockAction {
    /// Say whether quick unlock is on, and whether it can run here.
    Status,
    /// Turn it on.
    Enable {
        /// Ask nothing at the terminal first: `--yes`.
        yes: bool,
    },
    /// Turn it off.
    Disable,
}

impl Command {
    /// Under `--secrets-stdin`, the name of each line standard input holds: `password` for
    /// a password that would be typed, then each secret asked for, by
    /// [`AskedSecret::stdin_name`]. `None` without `--secrets-stdin`.
    #[must_use]
    pub fn secrets_stdin_names(&self) -> Option<Vec<String>> {
        let (password, asked) = match self {
            Self::VaultAdd { password, asked, secrets_stdin: true, .. } => (Some(*password), asked),
            Self::VaultEdit { password, asked, secrets_stdin: true, .. } => (*password, asked),
            Self::VaultAddItem { asked, secrets_stdin: true, .. }
            | Self::VaultEditItem { asked, secrets_stdin: true, .. } => (None, asked),
            _ => return None,
        };
        let typed_password = (password == Some(PasswordSource::Prompt)).then(|| "password".into());
        Some(typed_password.into_iter().chain(asked.iter().map(AskedSecret::stdin_name)).collect())
    }
}

/// Where `vault add` puts an organization's item, as given: names or ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemPlace {
    /// `--organization`.
    pub organization: String,
    /// Each `--collection`, at least one.
    pub collections: Vec<String>,
}

/// Where the password of a login written to the vault comes from. Never an argument:
/// other users can read those in the process list, and the shell keeps them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSource {
    /// Typed at the terminal without echo.
    Prompt,
    /// The first line of standard input.
    Stdin,
    /// Made here, to these rules.
    Generate(PasswordRules),
}

/// A secret option given without its value, typed without echo when the command runs, so
/// that it stays out of the process list and the shell's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskedSecret {
    /// `--totp`: the TOTP secret.
    Totp,
    /// `--hidden-field <name>`: the value of the custom field at `index` of the fields
    /// the command sets, which waits with an empty value.
    HiddenField {
        /// The field's name.
        name: String,
        /// Its place among the fields.
        index: usize,
    },
    /// `--number`: the card number.
    CardNumber,
    /// `--code`: the card's security code.
    CardCode,
    /// `--identity <field>`, for a field of the identity that is a secret.
    IdentityField(IdentitySecret),
    /// `--notes`: the item's notes, which for a secure note are its secret.
    Notes,
}

impl AskedSecret {
    /// The option that asked for it.
    #[must_use]
    pub const fn option(&self) -> &'static str {
        match self {
            Self::Totp => "--totp",
            Self::HiddenField { .. } => "--hidden-field",
            Self::CardNumber => "--number",
            Self::CardCode => "--code",
            Self::IdentityField(_) => "--identity",
            Self::Notes => "--notes",
        }
    }

    /// How it is given bare, to be typed: `--identity ssn`.
    #[must_use]
    pub fn bare_form(&self) -> String {
        match self {
            Self::HiddenField { name, .. } => format!("--hidden-field {name}"),
            Self::IdentityField(field) => format!("--identity {}", field.name()),
            other => other.option().to_owned(),
        }
    }

    /// The name of its line under `--secrets-stdin`: the bare form without its dashes,
    /// such as `identity ssn`.
    #[must_use]
    pub fn stdin_name(&self) -> String {
        self.bare_form().trim_start_matches('-').to_owned()
    }

    /// How a script gives it: `--secrets-stdin` and a line `totp=<value>`.
    #[must_use]
    pub fn stdin_form(&self) -> String {
        format!("--secrets-stdin with a line {}=<value>", self.stdin_name())
    }

    /// What it is, for a hint: `a card number`.
    fn what(&self) -> String {
        match self {
            Self::Totp => "a TOTP secret".to_owned(),
            Self::HiddenField { .. } => "a hidden field".to_owned(),
            Self::CardNumber => "a card number".to_owned(),
            Self::CardCode => "a security code".to_owned(),
            Self::IdentityField(field) => format!("a {}", field.label().to_lowercase()),
            Self::Notes => "the notes".to_owned(),
        }
    }
}

/// A secure note, card or identity that `vault add` saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewItem {
    /// `--type note`.
    Note(VaultNote),
    /// `--type card`.
    Card(VaultCard),
    /// `--type identity`. Boxed: its eighteen fields dwarf the other kinds.
    Identity(Box<VaultIdentity>),
}

impl NewItem {
    /// The item's name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Note(note) => &note.name,
            Self::Card(card) => &card.name,
            Self::Identity(identity) => &identity.name,
        }
    }

    /// The folder `--folder` puts the item in.
    #[must_use]
    pub fn folder(&self) -> Option<&str> {
        match self {
            Self::Note(note) => note.folder.as_deref(),
            Self::Card(card) => card.folder.as_deref(),
            Self::Identity(identity) => identity.folder.as_deref(),
        }
    }
}

/// What `vault edit` changes in a secure note, card or identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemChanges {
    /// `--type note`.
    Note(VaultNoteChanges),
    /// `--type card`.
    Card(VaultCardChanges),
    /// `--type identity`.
    Identity(Box<VaultIdentityChanges>),
    /// `--type ssh-key`: the name, notes, folder and policy of an SSH key item.
    SshKey(VaultSshKeyChanges),
}

impl ItemChanges {
    /// The new order of the custom fields, if `--field-order` gave one.
    #[must_use]
    pub fn field_order(&self) -> Option<&[String]> {
        match self {
            Self::Note(changes) => changes.field_order.as_deref(),
            Self::Card(changes) => changes.field_order.as_deref(),
            Self::Identity(changes) => changes.field_order.as_deref(),
            Self::SshKey(_) => None,
        }
    }

    /// The folder `--folder` or `--no-folder` moves the item to: empty for none.
    #[must_use]
    pub fn folder(&self) -> Option<&str> {
        match self {
            Self::Note(changes) => changes.folder.as_deref(),
            Self::Card(changes) => changes.folder.as_deref(),
            Self::Identity(changes) => changes.folder.as_deref(),
            Self::SshKey(changes) => changes.folder.as_deref(),
        }
    }
}

/// The fields of an identity that are secrets: typed without echo when named alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySecret {
    /// `ssn`.
    Ssn,
    /// `passport-number`.
    PassportNumber,
    /// `license-number`.
    LicenseNumber,
}

impl IdentitySecret {
    /// The secret field `--identity` names `name`, if it is one.
    fn named(name: &str) -> Option<Self> {
        match name {
            "ssn" => Some(Self::Ssn),
            "passport-number" => Some(Self::PassportNumber),
            "license-number" => Some(Self::LicenseNumber),
            _ => None,
        }
    }

    /// The field's name as `--identity` takes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssn => "ssn",
            Self::PassportNumber => "passport-number",
            Self::LicenseNumber => "license-number",
        }
    }

    /// What the field holds, in English, as an error message names it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ssn => "Social security number",
            Self::PassportNumber => "Passport number",
            Self::LicenseNumber => "License number",
        }
    }

    /// The question that asks for the value of the field of the item named `item`, in the
    /// language of the process.
    #[must_use]
    pub fn prompt(self, item: &str) -> String {
        match self {
            Self::Ssn => tr!("Social security number for {item}: ", item = item),
            Self::PassportNumber => tr!("Passport number for {item}: ", item = item),
            Self::LicenseNumber => tr!("License number for {item}: ", item = item),
        }
    }

    /// Where the value of the field goes in `fields`.
    pub const fn slot(self, fields: &mut VaultIdentityFields) -> &mut Option<SecretText> {
        match self {
            Self::Ssn => &mut fields.ssn,
            Self::PassportNumber => &mut fields.passport_number,
            Self::LicenseNumber => &mut fields.license_number,
        }
    }
}

/// The fields `--identity` sets, by the name it takes.
const IDENTITY_FIELDS: [&str; 18] = [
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
fn bare_secret_error(secret: &AskedSecret) -> String {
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

/// How `chaveiro ssh keys` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysFormat {
    /// A table for people.
    Table,
    /// JSON.
    Json,
    /// `authorized_keys` lines.
    Public,
}

/// What `ssh add` adds, as typed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyFileToAdd {
    /// The key file.
    pub file: String,
    /// `--name`; from the file's name without it.
    pub name: Option<String>,
    /// `--gate`.
    pub gate: Option<String>,
    /// `--retain`.
    pub retain: Option<String>,
    /// `--origins`.
    pub origins: Vec<String>,
    /// `--allow-unencrypted`: serve a file without a passphrase.
    pub allow_unencrypted: bool,
}

/// Every command, for the error that answers an unknown one.
const COMMANDS: &str = "status | ssh keys | ssh status | ssh lock [<key>] | ssh unlock <key> | \
                        ssh new <name> | ssh import <file> | ssh add <file> | ssh rm <name> | ssh setup | \
                        vault [status | unlock | lock | sync | list [<search>] | get <item> [<field>] | \
                        add <name> | edit <item> | rm <item> | restore <item> | \
                        folder [list | rename <folder> <name> | move <folder> | remove <folder> | \
                        restore <folder>] | trash [empty | delete <item>] | \
                        history [<item> | restore <item> <number> | remove <item> [<number>]] | \
                        generate | \
                        login [<email>] | logout | quick-unlock [status | enable | disable] | \
                        keepass [create <file> | change-key | settings]] | \
                        browser list | browser revoke <name> | browser setup | gui | log | reload | stop | \
                        autostart [enable | disable] | \
                        wsl install [<distribution>] | wsl status [<distribution>] | \
                        wsl uninstall [<distribution>] | update check | update stage | update apply";

/// `ssh setup` with `--apply`, `--undo` or neither.
fn ssh_setup_command(
    apply: bool,
    undo: bool,
    yes: bool,
    signing_key: Option<String>,
) -> Result<Command, String> {
    match (apply, undo) {
        (true, true) => Err("(--apply, --undo): expected one of them | received: both".to_owned()),
        (true, false) => Ok(Command::SshSetupApply { yes, signing_key }),
        (false, _) if signing_key.is_some() => {
            Err("(--signing-key): expected it with ssh setup --apply | received: it without"
                .to_owned())
        }
        (false, true) => Ok(Command::SshSetupUndo { yes }),
        (false, false) if yes => {
            Err("(--yes): expected it with --apply or --undo | received: it without".to_owned())
        }
        (false, false) => Ok(Command::SshSetup),
    }
}

/// `browser setup` with `--apply`, `--undo` or neither.
fn browser_setup_command(apply: bool, undo: bool, yes: bool) -> Result<Command, String> {
    match (apply, undo) {
        (true, true) => Err("(--apply, --undo): expected one of them | received: both".to_owned()),
        (true, false) => Ok(Command::BrowserSetupApply { yes }),
        (false, true) => Ok(Command::BrowserSetupUndo { yes }),
        (false, false) if yes => {
            Err("(--yes): expected it with --apply or --undo | received: it without".to_owned())
        }
        (false, false) => Ok(Command::BrowserSetup),
    }
}

/// The number of a history version in `word`, counted from 1 as `vault history` lists them.
fn version_number(command: &str, word: &str) -> Result<u32, String> {
    match word.parse::<u32>() {
        Ok(number) if number >= 1 => Ok(number),
        // The word is not quoted back: it was given where a number goes, and may be anything.
        _ => Err(format!(
            "({command}): expected a version number from 1, as `chaveiro vault history` lists \
             them | received: a word that is not one"
        )),
    }
}

fn option_misplaced(option: &str, belongs_to: &str, words: &[String]) -> String {
    let (command, _) = command_words(words);
    let command = if command.is_empty() { "an unknown command" } else { command.as_str() };
    format!("({option}): expected it with {belongs_to} | received: it with {command}")
}

/// The words of `words` that name a command, joined, and how many words follow them.
/// Errors name a command by these and count the rest, never quote them: the rest may be
/// a secret given where an option's value was meant to go.
fn command_words(words: &[String]) -> (String, usize) {
    let subcommands: &[&str] = match words.first().map(String::as_str) {
        Some("ssh") => &["keys", "status", "lock", "unlock", "new", "import", "add", "rm", "setup"],
        Some("vault") => &[
            "status",
            "unlock",
            "lock",
            "sync",
            "approve",
            "list",
            "get",
            "add",
            "edit",
            "rm",
            "restore",
            "folder",
            "trash",
            "history",
            "generate",
            "login",
            "logout",
            "quick-unlock",
            "keepass",
        ],
        Some("browser") => &["list", "revoke", "setup"],
        Some("autostart") => &["enable", "disable"],
        Some("wsl") => &["install", "status", "uninstall"],
        Some("update") => &["check", "stage", "apply"],
        Some("status" | "gui" | "log" | "reload" | "stop" | "help") => &[],
        _ => return (String::new(), words.len()),
    };
    let named = match (words.get(1).map(String::as_str), words.get(2).map(String::as_str)) {
        // The groups of three words.
        (Some("keepass"), Some("create" | "change-key" | "settings"))
        | (Some("folder"), Some("list" | "create" | "rename" | "move" | "remove" | "restore"))
        | (Some("trash"), Some("empty" | "delete"))
        | (Some("history"), Some("show" | "restore" | "remove"))
            if words.first().is_some_and(|word| word == "vault") =>
        {
            3
        }
        (Some(word), _) if subcommands.contains(&word) => 2,
        _ => 1,
    };
    (words.get(..named).unwrap_or_default().join(" "), words.len().saturating_sub(named))
}

/// What command `words` names expects after its name, for the error about the rest; `None`
/// for nothing.
fn arguments_expected(command: &str) -> Option<&'static str> {
    match command {
        "ssh lock" => Some("at most one key"),
        "ssh unlock" => Some("one key"),
        "ssh new" => Some("one name"),
        "ssh import" => Some("one key file"),
        "ssh add" => Some("one key file"),
        "ssh rm" => Some("one key"),
        "browser" => Some("list, revoke <name> or setup"),
        "browser revoke" => Some("one paired browser"),
        "vault list" => Some("at most one search"),
        "vault get" => Some("one item and at most one field"),
        "vault add" => Some("one name"),
        "vault attachment" => Some("get <item> <name>"),
        "vault edit" | "vault rm" | "vault restore" => Some("one item"),
        "vault login" => Some("at most one email"),
        "vault approve" => Some("at most one vault"),
        "vault keepass" => Some("create <file>, change-key or settings"),
        "vault folder" => Some(
            "list, create <name>, rename <folder> <name>, move <folder>, remove <folder> or \
                 restore <folder>",
        ),
        "vault folder create" => Some("one folder name"),
        "vault trash" => Some("empty or delete <item>"),
        "vault trash delete" => Some("one item"),
        "vault history" => Some("one item"),
        "vault history show" | "vault history restore" => Some("one item and a version number"),
        "vault history remove" => Some("one item and at most one version number"),
        "vault folder rename" => Some("one folder and its new name"),
        "vault folder move" | "vault folder remove" | "vault folder restore" => Some("one folder"),
        "vault keepass create" => Some("one database file"),
        "vault keepass settings" => Some("no word, only options"),
        _ => None,
    }
}

/// The error for `words`, which name no command in the shape it takes. `bare_secret` is
/// the last secret asked for by an option given without its value: a word left over was
/// then most likely that value.
fn command_error(words: &[String], bare_secret: Option<&AskedSecret>) -> String {
    let (command, rest) = command_words(words);
    if command.is_empty() {
        return format!(
            "(command): expected {COMMANDS} | received: an unknown command{}",
            match words.len() {
                0 => String::new(),
                1 => " of 1 word".to_owned(),
                count => format!(" of {count} words"),
            }
        );
    }
    let expected = arguments_expected(&command);
    // A group name alone, or followed by a word that is not one of its commands.
    if expected.is_none() && rest > 0 && !command.contains(' ') {
        return format!(
            "({command}): expected {COMMANDS} | received: {rest} more {} no command",
            if rest == 1 { "word that names" } else { "words that name" }
        );
    }
    if rest == 0 {
        return format!(
            "({command}): expected {} | received: none",
            expected.unwrap_or("a command after it")
        );
    }
    let hint = match bare_secret {
        Some(secret) => format!(
            "; {} is typed after {} alone, or read with {}",
            secret.what(),
            secret.bare_form(),
            secret.stdin_form()
        ),
        None => "; options that carry a value take it as --option=value".to_owned(),
    };
    format!(
        "({command}): expected {} | received: {rest} more argument{}{hint}",
        expected.unwrap_or("nothing after it"),
        if rest == 1 { "" } else { "s" },
    )
}

/// The options of `vault add`, `vault edit` and `vault generate`, as given.
#[derive(Default)]
struct WriteOptions {
    /// Each option given, by name, to say which one a command does not take.
    given: Vec<&'static str>,
    name: Option<String>,
    username: Option<String>,
    uris: Option<Vec<String>>,
    notes: Option<SecretText>,
    fields: Vec<VaultCustomField>,
    /// The secrets given without a value, to type later.
    asked: Vec<AskedSecret>,
    remove_fields: Vec<String>,
    /// `--field-order`, each name in turn.
    field_order: Option<Vec<String>>,
    favorite: Option<bool>,
    /// `--folder <path>`, or `--no-folder` as an empty one.
    folder: Option<String>,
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
    just_asked: Option<AskedSecret>,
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

/// The value after `option`.
fn option_value(parser: &mut lexopt::Parser, option: &str, what: &str) -> Result<String, String> {
    let value = parser
        .value()
        .map_err(|_| format!("({option}): expected {what} after it | received: nothing"))?;
    value.into_string().map_err(|value| {
        format!("({option}): expected text | received: {value:?}, which is not UTF-8")
    })
}

/// The options of `vault import` and `vault export`.
#[derive(Debug, Default)]
struct TransferOptions {
    format: Option<String>,
    columns: Vec<VaultImportColumn>,
    duplicates: bool,
    dry_run: bool,
    unencrypted: bool,
}

impl TransferOptions {
    /// The first option given and the commands it goes with, for one given to another.
    fn given(&self) -> Option<(&'static str, &'static str)> {
        [
            (self.format.is_some(), "--format", "vault import or vault export"),
            (!self.columns.is_empty(), "--column", "vault import"),
            (self.duplicates, "--duplicates", "vault import"),
            (self.dry_run, "--dry-run", "vault import"),
            (self.unencrypted, "--unencrypted", "vault export"),
        ]
        .into_iter()
        .find_map(|(given, option, command)| given.then_some((option, command)))
    }

    /// The command that exports to `file` as these options say.
    fn into_export(self, file: &str) -> Result<Command, String> {
        for (given, option) in [
            (!self.columns.is_empty(), "--column"),
            (self.duplicates, "--duplicates"),
            (self.dry_run, "--dry-run"),
        ] {
            if given {
                return Err(format!(
                    "({option}): expected it with vault import | received: it with vault export"
                ));
            }
        }
        let format = match (self.format.as_deref(), extension_of(file).as_deref()) {
            (Some("bitwarden-json"), _) | (None, Some("json")) => VaultExportFormat::BitwardenJson,
            (Some("keepass"), _) | (None, Some("kdbx")) => VaultExportFormat::Keepass,
            (Some(other), _) => {
                return Err(format!(
                    "(--format): expected bitwarden-json | keepass | received: {other:?}"
                ));
            }
            (None, _) => {
                return Err(format!(
                    "(vault export {file}): expected a .json or .kdbx file, or --format | \
                     received: neither"
                ));
            }
        };
        if self.unencrypted && format != VaultExportFormat::BitwardenJson {
            return Err("(--unencrypted): expected it with a Bitwarden JSON export | received: \
                        a KeePass database, which is always encrypted"
                .to_owned());
        }
        Ok(Command::VaultExport { file: file.to_owned(), format, unencrypted: self.unencrypted })
    }

    /// The command that imports `file` as these options say.
    fn into_import(self, file: &str) -> Result<Command, String> {
        if self.unencrypted {
            return Err("(--unencrypted): expected it with vault export | received: it with \
                        vault import"
                .to_owned());
        }
        let extension = extension_of(file);
        let format = match (self.format.as_deref(), extension.as_deref()) {
            (Some("bitwarden-json"), _) | (None, Some("json")) => VaultImportFormat::BitwardenJson,
            (Some("csv"), _) | (None, Some("csv")) => VaultImportFormat::Csv,
            (Some(other), _) => {
                return Err(format!(
                    "(--format): expected bitwarden-json | csv | received: {other:?}"
                ));
            }
            (None, _) => {
                return Err(format!(
                    "(vault import {file}): expected a .json or .csv file, or --format | \
                     received: neither"
                ));
            }
        };
        if format != VaultImportFormat::Csv && !self.columns.is_empty() {
            return Err("(--column): expected it with a CSV file | received: a Bitwarden \
                        JSON export"
                .to_owned());
        }
        Ok(Command::VaultImport {
            file: file.to_owned(),
            format,
            columns: self.columns,
            duplicates: self.duplicates,
            dry_run: self.dry_run,
        })
    }
}

/// The extension of `file`, lowercased.
fn extension_of(file: &str) -> Option<String> {
    std::path::Path::new(file).extension()?.to_str().map(str::to_ascii_lowercase)
}

/// `field=header` as `--column` takes it.
fn parse_column(text: &str) -> Result<VaultImportColumn, String> {
    match text.split_once('=') {
        Some((field, header)) if !field.is_empty() && !header.is_empty() => {
            Ok(VaultImportColumn { field: field.to_owned(), header: header.to_owned() })
        }
        _ => Err(format!(
            "(--column): expected field=header, such as name=Title | received: {text:?}"
        )),
    }
}

/// What `--keep field=source|target|both` says: the field, as the agent names it (`password`,
/// `notes`, `field:<name>`...), and which value stays. The split is at the last `=`, so a
/// field name may hold one.
fn parse_keep(text: &str) -> Result<VaultMergePick, String> {
    let Some((field, word)) = text.rsplit_once('=') else {
        return Err(format!(
            "(--keep): expected field=source, field=target or field=both | received: {text:?}"
        ));
    };
    let keep = match word {
        "source" => VaultMergeKeep::Source,
        "target" => VaultMergeKeep::Target,
        "both" => VaultMergeKeep::Both,
        _ => {
            return Err(format!(
                "(--keep {field}): expected source, target or both after the = | received: \
                 {word:?}"
            ));
        }
    };
    if field.is_empty() {
        return Err(format!(
            "(--keep): expected a field name before the =, such as password | received: {text:?}"
        ));
    }
    Ok(VaultMergePick { field: field.to_owned(), keep })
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
    fn named(long: &str) -> Option<&'static str> {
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
    fn take(&mut self, name: &'static str, parser: &mut lexopt::Parser) -> Result<(), String> {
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
    fn secrets_stdin(&self, password: Option<&PasswordSource>) -> Result<bool, String> {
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
    fn take_folder_filter(&mut self) -> Option<String> {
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
    fn refuse_others(&self, takes: &[&str], words: &[String]) -> Result<(), String> {
        match self.given.iter().find(|option| !takes.contains(option)) {
            Some(option) => Err(option_misplaced(option, write_option_commands(option), words)),
            None => Ok(()),
        }
    }
}

/// The options `vault add` and `vault edit` take for every type of item.
const COMMON_ITEM_OPTIONS: [&str; 6] =
    ["--notes", "--field", "--hidden-field", "--favorite", "--folder", "--secrets-stdin"];

/// The options only a login takes.
const LOGIN_OPTIONS: [&str; 6] =
    ["--username", "--uri", "--totp", "--password", "--password-stdin", "--generate"];

/// The options only a card takes.
const CARD_OPTIONS: [&str; 6] =
    ["--cardholder", "--brand", "--number", "--exp-month", "--exp-year", "--code"];

/// The options only an identity takes.
const IDENTITY_OPTIONS: [&str; 1] = ["--identity"];

/// The options only `vault add` takes, which save an organization's item.
const PLACE_OPTIONS: [&str; 2] = ["--organization", "--collection"];

/// The options only `vault edit` takes.
const EDIT_ONLY_OPTIONS: [&str; 5] =
    ["--name", "--remove-field", "--field-order", "--no-favorite", "--no-folder"];

/// The rules flags.
const RULE_OPTIONS: [&str; 6] = [
    "--length",
    "--no-lowercase",
    "--no-uppercase",
    "--no-digits",
    "--no-symbols",
    "--avoid-ambiguous",
];

/// `vault add`, `vault edit` or `vault generate`, from `words`, `options` and the `--type`
/// given, if any. `all_words` are the words as typed, for errors.
fn write_command(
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
        _ => Err(format!(
            "(--type): expected it with vault add, vault edit or ssh new | received: it with {}",
            command_words(all_words).0
        )),
    }
}

/// The commands that take write option `option`.
fn write_option_commands(option: &str) -> &'static str {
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

/// The write options a new SSH key item takes, and the commands that take each.
const SSH_KEY_ITEM_OPTIONS: [(&str, &str); 4] = [
    ("--name", "vault edit or ssh import"),
    ("--notes", "vault add, vault edit, ssh new or ssh import"),
    ("--favorite", "vault add, vault edit, ssh new or ssh import"),
    ("--folder", "vault add, vault edit, vault list, ssh new or ssh import"),
];

/// The options of a key's type and policy: `ssh new` and `ssh import` take all but
/// `--reset-policy`, `vault edit --type ssh-key` all but `--type`, which names the item type
/// there.
const SSH_KEY_OPTIONS: [&str; 11] = [
    "--type",
    "--gate",
    "--retain",
    "--max-retain",
    "--origins",
    "--relock-on",
    "--prompt",
    "--burst",
    "--no-burst",
    "--sign-session",
    "--reset-policy",
];

/// The options `vault keepass settings` takes besides `--name`, which it shares with
/// `vault edit`.
const SETTINGS_OPTIONS: [&str; 13] = [
    "--description",
    "--cipher",
    "--compression",
    "--kdf",
    "--kdf-memory",
    "--kdf-iterations",
    "--kdf-parallelism",
    "--kdf-rounds",
    "--kdf-defaults",
    "--recycle-bin",
    "--recycle-bin-group",
    "--history-max-items",
    "--history-max-size",
];

/// The settings options, as given. The values are checked against their ranges by the
/// agent, which names the range; here a word that is no number or no choice is refused.
#[derive(Default)]
struct SettingsOptions {
    /// Each option given, by name, to say which one a command does not take.
    given: Vec<&'static str>,
    changes: KeepassSettingsChanges,
}

impl SettingsOptions {
    /// The option `--<long>` among these.
    fn named(long: &str) -> Option<&'static str> {
        SETTINGS_OPTIONS.iter().find(|option| option.strip_prefix("--") == Some(long)).copied()
    }

    /// Takes option `name`, one of [`SettingsOptions::named`], and its value from `parser`.
    fn take(&mut self, name: &'static str, parser: &mut lexopt::Parser) -> Result<(), String> {
        self.given.push(name);
        let changes = &mut self.changes;
        match name {
            "--description" => changes.description = Some(option_value(parser, name, "a text")?),
            "--cipher" => changes.cipher = Some(option_value(parser, name, "a cipher")?),
            "--compression" => {
                changes.compression = Some(option_value(parser, name, "gzip or none")?);
            }
            "--kdf" => changes.kdf = Some(option_value(parser, name, "a function")?),
            "--kdf-memory" => {
                changes.kdf_memory_kib = Some(memory_option(parser, name)?);
            }
            "--kdf-iterations" => {
                changes.kdf_iterations = Some(number_option(parser, name, "a number of passes")?);
            }
            "--kdf-parallelism" => {
                changes.kdf_parallelism = Some(
                    u32::try_from(number_option(parser, name, "a number of lanes")?)
                        .unwrap_or(u32::MAX),
                );
            }
            "--kdf-rounds" => {
                changes.kdf_rounds = Some(number_option(parser, name, "a number of rounds")?);
            }
            "--kdf-defaults" => changes.kdf_defaults = true,
            "--recycle-bin" => {
                let word = option_value(parser, name, "on or off")?;
                changes.recycle_bin = Some(match word.as_str() {
                    "on" => true,
                    "off" => false,
                    other => {
                        return Err(format!("({name}): expected on | off | received: {other:?}"));
                    }
                });
            }
            "--recycle-bin-group" => {
                changes.recycle_bin_group = Some(option_value(parser, name, "a folder path")?);
            }
            "--history-max-items" => {
                changes.history_max_items = Some(limit_option(parser, name, 1)?);
            }
            // The size is given in MiB and travels in bytes, as the file holds it.
            _ => changes.history_max_size = Some(limit_option(parser, name, 1024 * 1024)?),
        }
        Ok(())
    }
}

/// The value of a number option, whole and not negative.
fn number_option(parser: &mut lexopt::Parser, option: &str, what: &str) -> Result<u64, String> {
    let text = option_value(parser, option, what)?;
    text.parse().map_err(|_| format!("({option}): expected {what} | received: {text:?}"))
}

/// The value of `--kdf-memory`, in KiB: a number of MiB (`64`), or of KiB with a suffix
/// (`1536KiB`), so that a size the file holds in KiB, which `vault keepass settings` prints
/// as it is, can be given back without rounding.
fn memory_option(parser: &mut lexopt::Parser, option: &str) -> Result<u64, String> {
    let text = option_value(parser, option, "a size in MiB, or in KiB with a KiB suffix")?;
    let (digits, unit) = match text.strip_suffix("KiB") {
        Some(digits) => (digits, 1),
        None => (text.strip_suffix("MiB").unwrap_or(&text), 1024),
    };
    digits.parse::<u64>().ok().and_then(|size| size.checked_mul(unit)).ok_or_else(|| {
        format!(
            "({option}): expected a size in MiB, or in KiB with a KiB suffix | received: {text:?}"
        )
    })
}

/// The value of a history limit option: a count (times `unit`) or `none` for no limit, which
/// the file holds as -1.
fn limit_option(parser: &mut lexopt::Parser, option: &str, unit: i64) -> Result<i64, String> {
    let text = option_value(parser, option, "a number or none")?;
    if text == "none" {
        return Ok(-1);
    }
    text.parse::<i64>()
        .ok()
        .filter(|count| *count >= 0)
        .and_then(|count| count.checked_mul(unit))
        .ok_or_else(|| format!("({option}): expected a number from 0 or none | received: {text:?}"))
}

/// The key type and policy options, as given.
#[derive(Default)]
struct SshKeyOptions {
    /// Each option given, by name, to say which one a command does not take.
    given: Vec<&'static str>,
    algorithm: Option<String>,
    policy: VaultSshKeyPolicy,
    /// The settings `--reset-policy` takes off an SSH key item, in the order given.
    reset: Vec<String>,
}

impl SshKeyOptions {
    /// The option `--<long>` among these.
    fn named(long: &str) -> Option<&'static str> {
        SSH_KEY_OPTIONS.iter().find(|option| option.strip_prefix("--") == Some(long)).copied()
    }

    /// The value of `--type`, taken out as the type of a vault item rather than of a key.
    fn take_item_type(&mut self) -> Option<String> {
        self.given.retain(|option| *option != "--type");
        self.algorithm.take()
    }

    /// Takes option `name`, one of [`SshKeyOptions::named`], and its value from `parser`.
    /// The values are checked by the agent, with the reader a sync uses, so that what is
    /// saved reads back as given.
    fn take(&mut self, name: &'static str, parser: &mut lexopt::Parser) -> Result<(), String> {
        self.given.push(name);
        let list = |text: String| -> Vec<String> {
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(String::from)
                .collect()
        };
        let policy = &mut self.policy;
        match name {
            "--type" => self.algorithm = Some(option_value(parser, name, "a key type")?),
            "--gate" => policy.gate = Some(option_value(parser, name, "a gate")?),
            "--retain" => policy.retain = Some(option_value(parser, name, "a time")?),
            "--max-retain" => policy.max_retain = Some(option_value(parser, name, "a time")?),
            "--origins" => policy.origins = Some(list(option_value(parser, name, "a list")?)),
            "--relock-on" => policy.relock_on = Some(list(option_value(parser, name, "a list")?)),
            "--prompt" => policy.prompt = Some(option_value(parser, name, "a prompter")?),
            "--burst" => policy.burst = Some(true),
            "--no-burst" => policy.burst = Some(false),
            "--sign-session" => {
                policy.sign_session = Some(option_value(parser, name, "a time or off")?);
            }
            // Repeated or a comma list; `max-retain` and `relock-on` as the options name them.
            _ => self.reset.extend(
                list(option_value(parser, name, "a policy setting")?)
                    .into_iter()
                    .map(|setting| setting.replace('-', "_")),
            ),
        }
        Ok(())
    }
}

/// `vault edit <item> --type ssh-key`: the name, notes, folder and policy of an SSH key
/// item, from the write options and the policy options. `all_words` are the words as typed,
/// for errors.
fn ssh_key_edit_command(
    write: WriteOptions,
    key: SshKeyOptions,
    item: &str,
    all_words: &[String],
) -> Result<Command, String> {
    write.refuse_others(
        &["--name", "--notes", "--folder", "--no-folder", "--secrets-stdin"],
        all_words,
    )?;
    let secrets_stdin = write.secrets_stdin(None)?;
    let changes = VaultSshKeyChanges {
        name: write.name,
        notes: write.notes,
        folder: write.folder,
        policy: key.policy,
        reset_policy: key.reset,
    };
    if changes == VaultSshKeyChanges::default() && write.asked.is_empty() {
        return Err(format!(
            "(vault edit {item} --type ssh-key): expected a field to change, such as --gate, \
             --reset-policy or --name | received: none"
        ));
    }
    Ok(Command::VaultEditItem {
        item: item.to_owned(),
        changes: ItemChanges::SshKey(changes),
        asked: write.asked,
        secrets_stdin,
    })
}

/// `ssh add <file>` with its options: the name, and the gate, retention and origins.
fn add_command(
    file: String,
    write: WriteOptions,
    key: SshKeyOptions,
    all_words: &[String],
) -> Result<Command, String> {
    write.refuse_others(&["--name"], all_words)?;
    let others =
        key.given.iter().find(|option| !["--gate", "--retain", "--origins"].contains(option));
    if let Some(option) = others {
        return Err(option_misplaced(option, "ssh new, ssh import or vault edit", all_words));
    }
    Ok(Command::SshAdd(KeyFileToAdd {
        file,
        name: write.name,
        gate: key.policy.gate,
        retain: key.policy.retain,
        origins: key.policy.origins.unwrap_or_default(),
        // Set by the caller, which holds the flag.
        allow_unencrypted: false,
    }))
}

/// `ssh new` or `ssh import`, from `words`, the write options and the key options.
/// `all_words` are the words as typed, for errors.
fn ssh_key_command(
    write: WriteOptions,
    key: SshKeyOptions,
    words: &[&str],
    all_words: &[String],
) -> Result<Command, String> {
    if key.given.contains(&"--reset-policy") {
        return Err(option_misplaced("--reset-policy", "vault edit --type ssh-key", all_words));
    }
    let favorite = write.favorite.unwrap_or(false);
    // A key's notes are not typed later: only the vault commands ask for secrets.
    if write.asked.contains(&AskedSecret::Notes) {
        return Err(format!(
            "(--notes): expected --notes=<text> or --notes <text> | received: --notes alone, \
             which only vault add and vault edit type at the terminal, with {}",
            command_words(all_words).0
        ));
    }
    match words {
        ["ssh", "import", file] => {
            write.refuse_others(&["--name", "--notes", "--favorite", "--folder"], all_words)?;
            if key.algorithm.is_some() {
                return Err("(--type): expected it with ssh new | received: it with ssh import, \
                            where the file says the type"
                    .to_owned());
            }
            Ok(Command::SshImport {
                file: (*file).to_owned(),
                name: write.name,
                notes: write.notes,
                favorite,
                policy: key.policy,
                folder: write.folder,
            })
        }
        // `ssh new <name>`.
        [_, _, name, ..] => {
            write.refuse_others(&["--notes", "--favorite", "--folder"], all_words)?;
            let algorithm = key.algorithm.unwrap_or_else(|| "ed25519".to_owned());
            Ok(Command::SshNew {
                key: VaultNewSshKey {
                    name: (*name).to_owned(),
                    material: SshKeyMaterial::Generate { algorithm },
                    notes: write.notes,
                    favorite,
                    policy: key.policy,
                    folder: write.folder,
                },
            })
        }
        _ => Err(command_error(all_words, None)),
    }
}

/// What the user typed: the command, and the vault `--vault` names for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// What to do.
    pub command: Command,
    /// The vault the command acts on, by its name in the configuration. `None` for the
    /// default vault: the one called `default`, or the only one.
    pub vault: Option<String>,
    /// `--json`: print the answer as JSON. Only true for a command that has a JSON form.
    pub json: bool,
}

/// Whether `command` acts on one vault, so `--vault` may name it. A new database and a
/// generated password are about no vault the agent opened; `ssh new` and `ssh import`
/// write to one.
#[must_use]
pub const fn acts_on_a_vault(command: &Command) -> bool {
    matches!(
        command,
        Command::SshNew { .. }
            | Command::SshImport { .. }
            | Command::BrowserList
            | Command::BrowserRevoke { .. }
            | Command::VaultStatus
            | Command::VaultUnlock
            | Command::VaultLock
            | Command::VaultLogin { .. }
            | Command::VaultLoginApiKey { .. }
            | Command::VaultLoginSso { .. }
            | Command::VaultLogout
            | Command::VaultSync
            | Command::VaultApproveSource
            | Command::VaultQuickUnlock(_)
            | Command::VaultList { .. }
            | Command::VaultGet { .. }
            | Command::Run { .. }
            | Command::GitCredential { .. }
            | Command::VaultAttachmentGet { .. }
            | Command::VaultAdd { .. }
            | Command::VaultEdit { .. }
            | Command::VaultAddItem { .. }
            | Command::VaultEditItem { .. }
            | Command::VaultRm { .. }
            | Command::VaultMove { .. }
            | Command::VaultImport { .. }
            | Command::VaultExport { .. }
            | Command::VaultRestore { .. }
            | Command::VaultFolderList { .. }
            | Command::VaultFolderCreate { .. }
            | Command::VaultFolderRename { .. }
            | Command::VaultFolderMove { .. }
            | Command::VaultFolderRemove { .. }
            | Command::VaultFolderRestore { .. }
            | Command::VaultTrashEmpty
            | Command::VaultTrashDelete { .. }
            | Command::VaultHistory { .. }
            | Command::VaultHistoryRestore { .. }
            | Command::VaultHistoryRemove { .. }
            | Command::VaultKeepassChangeKey { .. }
            | Command::VaultKeepassSettings
            | Command::VaultKeepassSettingsSet { .. }
    )
}

/// The commands [`acts_on_a_vault`] lets `--vault` go with, for its error.
const VAULT_COMMANDS: &str = "run, vault, vault status, unlock, lock, login, logout, sync, \
     approve, quick-unlock, list, get, add, edit, rm, move, restore, folder, trash empty, trash delete, \
     history, keepass change-key, keepass settings, browser list, browser revoke, ssh new \
     or ssh import";

/// Parses the arguments after the program name into the command alone; see
/// [`parse_invocation`] for the vault it names.
///
/// # Errors
///
/// As [`parse_invocation`].
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    parse_invocation(arguments).map(|invocation| invocation.command)
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the argument that was not understood and what was expected.
pub fn parse_invocation(
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Invocation, String> {
    let mut vault: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(arguments);
    let mut words: Vec<String> = Vec::new();
    let (mut json, mut public, mut accept_kdf_change, mut api_key) = (false, false, false, false);
    let mut sso = false;
    let (mut force, mut ansi_code_page) = (false, false);
    let mut output: Option<String> = None;
    let mut lines: Option<u32> = None;
    let mut keep_for: Option<String> = None;
    let mut update_channel: Option<UpdateChannel> = None;
    let mut write = WriteOptions::default();
    let mut ssh_key = SshKeyOptions::default();
    let mut settings = SettingsOptions::default();

    // Set right after a bare secret option such as `--totp`: a word there is most likely
    // the secret, meant as its value, and is refused without being shown.
    let mut after_bare_secret: Option<AskedSecret> = None;
    // The last secret asked for by an option given bare, for the hint of a word left over.
    let mut last_bare_secret: Option<AskedSecret> = None;
    let mut trash = false;
    let mut in_notes = false;
    let mut yes = false;
    let (mut apply, mut undo) = (false, false);
    let mut signing_key: Option<String> = None;
    let (mut copy, mut show) = (false, false);
    let mut env: Vec<String> = Vec::new();
    let mut env_files: Vec<String> = Vec::new();
    let mut program: Vec<OsString> = Vec::new();
    let mut key_file: Option<String> = None;
    let mut save = false;
    let mut move_to: Option<String> = None;
    let mut move_into: Option<String> = None;
    let mut keeps: Vec<VaultMergePick> = Vec::new();
    let mut top_level = false;
    let mut transfer = TransferOptions::default();
    let (mut no_key_file, mut keep_password) = (false, false);
    // `--source` of `ssh new`, `--pin` for a TPM key and `--access` for a Secure Enclave key.
    let mut source: Option<String> = None;
    let mut pin = false;
    let mut allow_unencrypted = false;
    let mut access: Option<SshEnclaveAccess> = None;
    loop {
        // What follows `--` of `run` is the program's own, options and all.
        if words.first().is_some_and(|word| word == "run")
            && let Some(mut raw) = parser.try_raw_args()
            && raw.peek().is_some_and(|next| next == "--")
        {
            let _ = raw.next();
            program.extend(raw);
            break;
        }
        let Some(argument) = parser.next().map_err(|error| error.to_string())? else { break };
        if let Some(secret) = &after_bare_secret
            && matches!(argument, Value(_))
        {
            return Err(bare_secret_error(secret));
        }
        after_bare_secret = None;
        if let Long(long) = argument
            && let Some(name) = WriteOptions::named(long)
        {
            write.take(name, &mut parser)?;
            // Whatever option asked for a secret to type, the word after it is suspect.
            if let Some(secret) = write.just_asked.take() {
                after_bare_secret = Some(secret.clone());
                last_bare_secret = Some(secret);
            }
            continue;
        }
        if let Long(long) = argument
            && let Some(name) = SshKeyOptions::named(long)
        {
            ssh_key.take(name, &mut parser)?;
            continue;
        }
        if let Long(long) = argument
            && let Some(name) = SettingsOptions::named(long)
        {
            settings.take(name, &mut parser)?;
            continue;
        }
        match argument {
            Short('h') | Long("help") => {
                return Ok(Invocation { command: Command::Help, vault: None, json: false });
            }
            Short('V') | Long("version") => {
                return Ok(Invocation { command: Command::Version, vault: None, json: false });
            }
            Long("json") => json = true,
            Long("public") => public = true,
            Long("accept-kdf-change") => accept_kdf_change = true,
            Long("api-key") => api_key = true,
            Long("sso") => sso = true,
            Long("force") => force = true,
            Long("ansi-code-page") => ansi_code_page = true,
            Long("trash") => trash = true,
            Long("in-notes") => in_notes = true,
            Long("yes") => yes = true,
            Long("apply") => apply = true,
            Long("undo") => undo = true,
            Long("signing-key") => {
                signing_key =
                    Some(option_value(&mut parser, "--signing-key", "a served key's name")?);
            }
            Long("copy") => copy = true,
            Long("env") => {
                let spec = option_value(&mut parser, "--env", "NAME=<item>/<field>")?;
                crate::program_launch::parse_env_spec(&spec, "--env")?;
                env.push(spec);
            }
            Long("env-file") => {
                env_files.push(option_value(&mut parser, "--env-file", "a file")?);
            }
            Long("show") => show = true,
            Long("output") => output = Some(option_value(&mut parser, "--output", "a file")?),
            Long("key-file") => key_file = Some(option_value(&mut parser, "--key-file", "a file")?),
            Long("no-key-file") => no_key_file = true,
            Long("save") => save = true,
            Long("to") => {
                let name = option_value(&mut parser, "--to", "a vault's name")?;
                if name.is_empty() {
                    return Err("(--to): expected the name of the vault the item goes to, such \
                                as work | received: an empty name"
                        .to_owned());
                }
                move_to = Some(name);
            }
            Long("into") => {
                let folder = option_value(&mut parser, "--into", "a folder's path")?;
                if folder.trim_matches('/').is_empty() {
                    return Err("(--into): expected the path of the folder the folder goes \
                                into, such as Work | received: an empty path; --top-level moves \
                                it out of every folder"
                        .to_owned());
                }
                move_into = Some(folder);
            }
            Long("keep") => {
                let text = option_value(&mut parser, "--keep", "field=source|target|both")?;
                keeps.push(parse_keep(&text)?);
            }
            Long("top-level") => top_level = true,
            Long("format") => {
                transfer.format =
                    Some(option_value(&mut parser, "--format", "bitwarden-json, csv or keepass")?);
            }
            Long("column") => {
                let text = option_value(&mut parser, "--column", "field=header")?;
                transfer.columns.push(parse_column(&text)?);
            }
            Long("duplicates") => transfer.duplicates = true,
            Long("unencrypted") => transfer.unencrypted = true,
            Long("dry-run") => transfer.dry_run = true,
            Long("keep-password") => keep_password = true,
            Long("source") => {
                let value = option_value(&mut parser, "--source", "vault, tpm or secure-enclave")?;
                if !matches!(value.as_str(), "vault" | "tpm" | "secure-enclave") {
                    return Err(format!(
                        "(--source): expected vault | tpm | secure-enclave | received: {value:?}"
                    ));
                }
                source = Some(value);
            }
            Long("pin") => pin = true,
            Long("allow-unencrypted") => allow_unencrypted = true,
            Long("access") => {
                let value = option_value(&mut parser, "--access", "presence or biometry")?;
                access = Some(match value.as_str() {
                    "presence" => SshEnclaveAccess::Presence,
                    "biometry" => SshEnclaveAccess::Biometry,
                    _ => {
                        return Err(format!(
                            "(--access): expected presence | biometry | received: {value:?}"
                        ));
                    }
                });
            }
            Long("vault") => {
                let name = option_value(&mut parser, "--vault", "a vault's name")?;
                if name.is_empty() {
                    return Err("(--vault): expected the name of a vault, such as work | \
                                received: an empty name"
                        .to_owned());
                }
                vault = Some(name);
            }
            Short('n') | Long("lines") => {
                let value = parser.value().map_err(|_| {
                    "(--lines): expected a number after it | received: nothing".to_owned()
                })?;
                let text = value.to_string_lossy();
                lines = Some(text.parse().ok().filter(|lines| *lines > 0).ok_or_else(|| {
                    format!("(--lines): expected a number from 1 up | received: {text:?}")
                })?);
            }
            Long("channel") => {
                let value = parser.value().map_err(|_| {
                    "(--channel): expected stable or beta after it | received: nothing".to_owned()
                })?;
                update_channel = Some(
                    value
                        .to_string_lossy()
                        .parse()
                        .map_err(|error: String| format!("(--channel): {error}"))?,
                );
            }
            Long("for") => {
                let value = parser.value().map_err(|_| {
                    "(--for): expected a time after it | received: nothing".to_owned()
                })?;
                keep_for = Some(keep_for_time(&value.to_string_lossy())?);
            }
            Value(word) => words.push(word.to_string_lossy().into_owned()),
            Short(_) | Long(_) => {
                return Err(format!(
                    "(option): expected --json | --vault <name> | --public | --lines <n> | --channel <stable | beta> | --for <time> | --accept-kdf-change | --api-key | --sso | --force | --ansi-code-page | --trash | --in-notes | --yes | --copy | --show | --output <file> | --key-file <file> | --no-key-file | --keep-password | --save | --source <vault | tpm | secure-enclave> | --pin | --access <presence | biometry> | --allow-unencrypted | --apply | --undo | --signing-key <name> | --version | --help, or one of vault add, edit and generate, or ssh new and import (see --help) | received: {}",
                    argument.unexpected()
                ));
            }
        }
    }

    let words_borrowed: Vec<&str> = words.iter().map(String::as_str).collect();
    let command = match words_borrowed.as_slice() {
        [] | ["help"] => Command::Help,
        ["status"] => Command::Status,
        // `ssh status` is the name the key list had in early notes; both work.
        ["ssh"] | ["ssh", "keys" | "status"] => Command::SshKeys {
            format: match (json, public) {
                (true, true) => {
                    return Err("(--json, --public): expected one output format | received: both"
                        .to_owned());
                }
                (true, false) => KeysFormat::Json,
                (false, true) => KeysFormat::Public,
                (false, false) => KeysFormat::Table,
            },
        },
        ["ssh", "lock"] => Command::SshLock { key: None },
        ["ssh", "lock", key] => Command::SshLock { key: Some((*key).to_owned()) },
        ["ssh", "unlock", key] => {
            Command::SshUnlock { key: (*key).to_owned(), keep_for: keep_for.clone() }
        }
        // Made in the TPM or the Secure Enclave and written to the configuration file: none
        // of the options of a key saved in a vault apply. A TPM key's PIN is typed in the
        // agent's dialog, never here; of a Secure Enclave key only the access control is a
        // choice.
        ["ssh", "new", name] if matches!(source.as_deref(), Some("tpm" | "secure-enclave")) => {
            if let Some(option) = ssh_key.given.first() {
                return Err(option_misplaced(
                    option,
                    "ssh new for a key in a vault, ssh import or vault edit --type ssh-key",
                    &words,
                ));
            }
            write.refuse_others(&[], &words)?;
            let name = (*name).to_owned();
            if source.as_deref() == Some("tpm") {
                Command::SshTpmNew { name, pin }
            } else {
                let access = access.unwrap_or(SshEnclaveAccess::Presence);
                Command::SshEnclaveNew { name, access }
            }
        }
        ["browser", "setup"] => browser_setup_command(apply, undo, yes)?,
        ["browser", "list"] => Command::BrowserList,
        ["browser", "revoke", profile] => Command::BrowserRevoke { profile: (*profile).to_owned() },
        ["ssh", "rm", name] => Command::SshTpmRemove { name: (*name).to_owned() },
        ["ssh", "add", file] => {
            let file = (*file).to_owned();
            add_command(file, std::mem::take(&mut write), std::mem::take(&mut ssh_key), &words)?
        }
        ["ssh", "new" | "import", _] => ssh_key_command(
            std::mem::take(&mut write),
            std::mem::take(&mut ssh_key),
            &words_borrowed,
            &words,
        )?,
        ["ssh", "setup"] => ssh_setup_command(apply, undo, yes, signing_key.take())?,
        ["vault"] | ["vault", "status"] => Command::VaultStatus,
        ["vault", "unlock"] => Command::VaultUnlock,
        ["vault", "lock"] => Command::VaultLock,
        ["vault", "login", ..] if api_key && sso => {
            return Err(
                "(vault login): expected one of --api-key | --sso | received: both".to_owned()
            );
        }
        ["vault", "login"] if sso => {
            Command::VaultLoginSso { organization: None, accept_kdf_change }
        }
        ["vault", "login", organization] if sso => Command::VaultLoginSso {
            organization: Some((*organization).to_owned()),
            accept_kdf_change,
        },
        ["vault", "login"] if api_key => Command::VaultLoginApiKey { accept_kdf_change },
        ["vault", "login"] => Command::VaultLogin { email: None, accept_kdf_change },
        // The key names the account; an email beside it could only disagree.
        ["vault", "login", _] if api_key => {
            return Err("(vault login --api-key): expected no email, the key names the account | \
                 received: an email"
                .to_owned());
        }
        ["vault", "login", email] => {
            Command::VaultLogin { email: Some((*email).to_owned()), accept_kdf_change }
        }
        ["vault", "logout"] => Command::VaultLogout,
        ["vault", "sync"] => Command::VaultSync,
        ["vault", "approve"] => Command::VaultApproveSource,
        // The vault by name, as with `--vault`; the two cannot name different ones.
        ["vault", "approve", name] => {
            if vault.as_deref().is_some_and(|given| given != *name) {
                return Err(format!(
                    "(vault approve): expected one vault, named once | received: {name:?} and \
                     --vault {:?}",
                    vault.as_deref().unwrap_or_default()
                ));
            }
            vault = Some((*name).to_owned());
            Command::VaultApproveSource
        }
        ["vault", "quick-unlock"] | ["vault", "quick-unlock", "status"] => {
            Command::VaultQuickUnlock(QuickUnlockAction::Status)
        }
        ["vault", "quick-unlock", "enable"] => {
            Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes })
        }
        ["vault", "quick-unlock", "disable"] => {
            Command::VaultQuickUnlock(QuickUnlockAction::Disable)
        }
        ["vault", "list"] => {
            Command::VaultList { search: None, in_notes, trash, folder: write.take_folder_filter() }
        }
        ["vault", "list", search] => Command::VaultList {
            search: Some((*search).to_owned()),
            in_notes,
            trash,
            folder: write.take_folder_filter(),
        },
        ["vault", "get", item] => vault_get(item, DEFAULT_VAULT_FIELD, json, copy, show)?,
        ["vault", "get", item, field] => vault_get(item, field, json, copy, show)?,
        ["git-credential", operation] => {
            Command::GitCredential { operation: (*operation).to_owned() }
        }
        ["run", ..] => {
            if words.len() > 1 || program.is_empty() {
                return Err(
                    "(run): expected --env or --env-file, then -- and the program with its \
                            arguments | received: no program after --"
                        .to_owned(),
                );
            }
            if env.is_empty() && env_files.is_empty() {
                return Err("(run): expected --env NAME=<item>/<field> or --env-file <file> | \
                            received: neither"
                    .to_owned());
            }
            Command::Run {
                env: std::mem::take(&mut env),
                env_files: std::mem::take(&mut env_files),
                program: std::mem::take(&mut program),
            }
        }
        ["vault", "add" | "edit", item] => {
            // `--type` names the kind of item here, and the kind of key for `ssh new`.
            let item_type = ssh_key.take_item_type();
            if item_type.as_deref() == Some("ssh-key") {
                if words_borrowed.get(1) == Some(&"add") {
                    return Err("(vault add --type ssh-key): expected ssh new <name> or ssh \
                                import <file>, which make the key | received: vault add"
                        .to_owned());
                }
                ssh_key_edit_command(
                    std::mem::take(&mut write),
                    std::mem::take(&mut ssh_key),
                    item,
                    &words,
                )?
            } else {
                write_command(
                    std::mem::take(&mut write),
                    item_type.as_deref(),
                    &words_borrowed,
                    &words,
                )?
            }
        }
        ["vault", "generate"] => {
            write_command(std::mem::take(&mut write), None, &words_borrowed, &words)?
        }
        ["vault", "keepass", "create", path] => Command::VaultKeepassCreate {
            path: (*path).to_owned(),
            key_file: key_file.take(),
            save: std::mem::take(&mut save),
        },
        ["vault", "keepass", "settings"] => {
            write.refuse_others(&["--name"], &words)?;
            let mut changes = std::mem::take(&mut settings.changes);
            changes.name = write.name.take();
            // The options were taken: left alone they would be refused below.
            settings.given.clear();
            write.given.clear();
            if changes == KeepassSettingsChanges::default() {
                Command::VaultKeepassSettings
            } else {
                Command::VaultKeepassSettingsSet { changes }
            }
        }
        ["vault", "keepass", "change-key"] => {
            keepass_change_key(key_file.take(), no_key_file, keep_password)?
        }
        ["vault", "import", file] => std::mem::take(&mut transfer).into_import(file)?,
        ["vault", "export", file] => std::mem::take(&mut transfer).into_export(file)?,
        ["vault", "rm", item] => Command::VaultRm { item: (*item).to_owned() },
        ["vault", "move", item] => match move_to.take() {
            Some(to) => {
                let into = move_into.take();
                if into.is_none() && !keeps.is_empty() {
                    return Err(format!(
                        "(--keep): expected it with --into <item>, the item of {to:?} to merge \
                         into | received: --keep without --into"
                    ));
                }
                Command::VaultMove {
                    item: (*item).to_owned(),
                    to,
                    into,
                    keep: std::mem::take(&mut keeps),
                }
            }
            None => {
                return Err(format!(
                    "(vault move {item}): expected --to <vault>, the vault the item goes to | \
                     received: none"
                ));
            }
        },
        ["vault", "restore", item] => Command::VaultRestore { item: (*item).to_owned() },
        ["vault", "folder", "list"] => Command::VaultFolderList { trash },
        ["vault", "folder", "create", name] => {
            Command::VaultFolderCreate { name: (*name).to_owned(), into: move_into.take() }
        }
        ["vault", "folder", "rename", folder, name] => {
            Command::VaultFolderRename { folder: (*folder).to_owned(), name: (*name).to_owned() }
        }
        ["vault", "folder", "move", folder] => match (move_into.take(), top_level) {
            (Some(_), true) => {
                return Err("(vault folder move): expected --into <folder> or --top-level | \
                            received: both"
                    .to_owned());
            }
            (Some(into), false) => {
                Command::VaultFolderMove { folder: (*folder).to_owned(), into: Some(into) }
            }
            (None, true) => {
                top_level = false;
                Command::VaultFolderMove { folder: (*folder).to_owned(), into: None }
            }
            (None, false) => {
                return Err("(vault folder move): expected --into <folder>, or --top-level for \
                            the top level | received: neither"
                    .to_owned());
            }
        },
        ["vault", "folder", "remove", folder] => {
            Command::VaultFolderRemove { folder: (*folder).to_owned() }
        }
        ["vault", "folder", "restore", folder] => {
            Command::VaultFolderRestore { folder: (*folder).to_owned() }
        }
        ["vault", "trash", "empty"] => Command::VaultTrashEmpty,
        ["vault", "attachment", "get", item, attachment] => Command::VaultAttachmentGet {
            item: (*item).to_owned(),
            attachment: (*attachment).to_owned(),
            output: output.clone().ok_or_else(|| {
                "(vault attachment get): expected --output <file> | received: none".to_owned()
            })?,
            force,
        },
        ["vault", "trash", "delete", item] => {
            Command::VaultTrashDelete { item: (*item).to_owned() }
        }
        ["vault", "history", "restore", item, number] => Command::VaultHistoryRestore {
            item: (*item).to_owned(),
            number: version_number("vault history restore", number)?,
        },
        ["vault", "history", "remove", item] => {
            Command::VaultHistoryRemove { item: (*item).to_owned(), number: None }
        }
        ["vault", "history", "remove", item, number] => Command::VaultHistoryRemove {
            item: (*item).to_owned(),
            number: Some(version_number("vault history remove", number)?),
        },
        // An item named like one of the words above is given by its id.
        ["vault", "history", "show", item, number] => {
            vault_history_show(item, number, json, copy, show)?
        }
        ["vault", "history", item] if !matches!(*item, "restore" | "remove" | "show") => {
            Command::VaultHistory { item: (*item).to_owned() }
        }
        ["gui"] => Command::Gui,
        ["log"] => Command::Log { lines: lines.unwrap_or(DEFAULT_LOG_LINES) },
        ["reload"] => Command::Reload,
        ["stop"] if force => Command::ForceStop { ansi_code_page },
        ["stop"] => Command::Stop,
        ["autostart"] => Command::Autostart(AutostartAction::Status),
        ["autostart", "enable"] => Command::Autostart(AutostartAction::Enable),
        ["autostart", "disable"] => Command::Autostart(AutostartAction::Disable),
        ["wsl", action @ ("install" | "status" | "uninstall"), rest @ ..] if rest.len() <= 1 => {
            let distribution = rest.first().map(|name| (*name).to_owned());
            Command::Wsl(match *action {
                "install" => WslAction::Install { distribution },
                "status" => WslAction::Status { distribution },
                _ => WslAction::Uninstall { distribution },
            })
        }
        ["update", "check"] => {
            Command::Update { action: UpdateAction::Check { channel: update_channel.take() } }
        }
        ["update", "stage"] => Command::Update { action: UpdateAction::Stage },
        ["update", "apply"] => Command::Update { action: UpdateAction::Apply { yes } },
        _ => {
            return Err(command_error(&words, last_bare_secret.as_ref()));
        }
    };

    let command = match command {
        Command::SshAdd(add) => Command::SshAdd(KeyFileToAdd { allow_unencrypted, ..add }),
        other => other,
    };

    // An option that the command ignores is a mistake worth saying, not swallowing.
    let takes_json = matches!(
        command,
        Command::Status
            | Command::SshKeys { .. }
            | Command::SshNew { .. }
            | Command::SshImport { .. }
            | Command::SshTpmNew { .. }
            | Command::SshEnclaveNew { .. }
            | Command::SshTpmRemove { .. }
            | Command::SshAdd(_)
            | Command::BrowserList
            | Command::BrowserRevoke { .. }
            | Command::VaultStatus
            | Command::VaultQuickUnlock(QuickUnlockAction::Status)
            | Command::VaultList { .. }
            | Command::VaultGet { .. }
            | Command::VaultAdd { .. }
            | Command::VaultEdit { .. }
            | Command::VaultAddItem { .. }
            | Command::VaultEditItem { .. }
            | Command::VaultRm { .. }
            | Command::VaultMove { .. }
            | Command::VaultImport { .. }
            | Command::VaultExport { .. }
            | Command::VaultRestore { .. }
            | Command::VaultFolderList { .. }
            | Command::VaultFolderCreate { .. }
            | Command::VaultFolderRename { .. }
            | Command::VaultFolderMove { .. }
            | Command::VaultFolderRemove { .. }
            | Command::VaultFolderRestore { .. }
            | Command::VaultTrashEmpty
            | Command::VaultTrashDelete { .. }
            | Command::VaultHistory { .. }
            | Command::VaultHistoryRestore { .. }
            | Command::VaultHistoryRemove { .. }
            | Command::VaultKeepassCreate { .. }
            | Command::VaultKeepassChangeKey { .. }
            | Command::VaultKeepassSettings
            | Command::VaultKeepassSettingsSet { .. }
            | Command::Log { .. }
            | Command::Update { .. }
    );
    let makes_a_key = matches!(
        command,
        Command::SshNew { .. } | Command::SshTpmNew { .. } | Command::SshEnclaveNew { .. }
    );
    let changes_key = matches!(command, Command::VaultKeepassChangeKey { .. });
    let force_stops = matches!(command, Command::ForceStop { .. });
    let takes_yes = matches!(
        command,
        Command::VaultQuickUnlock(QuickUnlockAction::Enable { .. })
            | Command::Update { action: UpdateAction::Apply { .. } }
            | Command::SshSetupApply { .. }
            | Command::SshSetupUndo { .. }
            | Command::BrowserSetupApply { .. }
            | Command::BrowserSetupUndo { .. }
    );
    let sets_up = matches!(
        command,
        Command::SshSetupApply { .. }
            | Command::SshSetupUndo { .. }
            | Command::BrowserSetupApply { .. }
            | Command::BrowserSetupUndo { .. }
    );
    // Each option the command does not take, with where it belongs. The first one is
    // reported. The arms above took what they use of `--into`, `--top-level`, `--to`,
    // `--keep`, `--key-file`, `--channel`, the settings and the write options, so one
    // still held was given to another command.
    let misplaced: [Option<(&str, &str)>; 38] = [
        (json && !takes_json).then_some((
            "--json",
            "status, ssh keys, ssh new, ssh import, ssh add, ssh rm, vault, vault quick-unlock status, \
             vault list, vault get, vault add, vault edit, vault rm, vault move, vault import, vault export, vault restore, \
             vault folder, vault trash empty, vault history, vault keepass, browser list, browser revoke, log, update check, \
             update stage or update apply",
        )),
        move_into.is_some().then_some(("--into", "vault folder create or vault folder move")),
        top_level.then_some(("--top-level", "vault folder move")),
        transfer.given(),
        move_to.is_some().then_some(("--to", "vault move")),
        (!keeps.is_empty()).then_some(("--keep", "vault move")),
        key_file
            .is_some()
            .then_some(("--key-file", "vault keepass create or vault keepass change-key")),
        (no_key_file && !changes_key).then_some(("--no-key-file", "vault keepass change-key")),
        save.then_some(("--save", "vault keepass create")),
        (keep_password && !changes_key).then_some(("--keep-password", "vault keepass change-key")),
        settings.given.first().map(|option| (*option, "vault keepass settings")),
        write.given.first().map(|option| (*option, write_option_commands(option))),
        ssh_key.given.first().map(|option| {
            let commands = match *option {
                "--type" => "ssh new, vault add or vault edit",
                "--reset-policy" => "vault edit --type ssh-key",
                _ => "ssh new, ssh import or vault edit --type ssh-key",
            };
            (*option, commands)
        }),
        // `--source vault` is the default and goes with the commands that make a key in a
        // vault.
        (source.is_some() && !makes_a_key).then_some(("--source", "ssh new")),
        (access.is_some() && !matches!(command, Command::SshEnclaveNew { .. }))
            .then_some(("--access", "ssh new --source secure-enclave")),
        (allow_unencrypted && !matches!(command, Command::SshAdd(_)))
            .then_some(("--allow-unencrypted", "ssh add")),
        (pin && !matches!(command, Command::SshTpmNew { .. }))
            .then_some(("--pin", "ssh new --source tpm")),
        (trash && !matches!(command, Command::VaultList { .. } | Command::VaultFolderList { .. }))
            .then_some(("--trash", "vault list or vault folder list")),
        (in_notes
            && !matches!(command, Command::VaultList { search: Some(_), trash: false, .. }))
        .then_some(("--in-notes", "vault list <search>, without --trash")),
        (public && !matches!(command, Command::SshKeys { .. })).then_some(("--public", "ssh keys")),
        (lines.is_some() && !matches!(command, Command::Log { .. })).then_some(("--lines", "log")),
        (accept_kdf_change
            && !matches!(
                command,
                Command::VaultLogin { .. }
                    | Command::VaultLoginApiKey { .. }
                    | Command::VaultLoginSso { .. }
            ))
        .then_some(("--accept-kdf-change", "vault login")),
        (api_key && !matches!(command, Command::VaultLoginApiKey { .. }))
            .then_some(("--api-key", "vault login")),
        (sso && !matches!(command, Command::VaultLoginSso { .. }))
            .then_some(("--sso", "vault login")),
        update_channel.is_some().then_some(("--channel", "update check")),
        (keep_for.is_some() && !matches!(command, Command::SshUnlock { .. }))
            .then_some(("--for", "ssh unlock")),
        (force && !force_stops && !matches!(command, Command::VaultAttachmentGet { .. }))
            .then_some(("--force", "stop or vault attachment get")),
        (output.is_some() && !matches!(command, Command::VaultAttachmentGet { .. }))
            .then_some(("--output", "vault attachment get")),
        (ansi_code_page && !force_stops).then_some(("--ansi-code-page", "stop --force")),
        (yes && !takes_yes).then_some((
            "--yes",
            "vault quick-unlock enable, update apply, or ssh setup or browser setup with --apply \
             or --undo",
        )),
        (apply && !sets_up).then_some(("--apply", "ssh setup or browser setup")),
        (undo && !sets_up).then_some(("--undo", "ssh setup or browser setup")),
        signing_key.is_some().then_some(("--signing-key", "ssh setup --apply")),
        (copy && !matches!(command, Command::VaultGet { .. })).then_some(("--copy", "vault get")),
        (show && !matches!(command, Command::VaultGet { .. })).then_some(("--show", "vault get")),
        (!env.is_empty()).then_some(("--env", "run")),
        (!env_files.is_empty()).then_some(("--env-file", "run")),
        (vault.is_some() && !acts_on_a_vault(&command)).then_some(("--vault", VAULT_COMMANDS)),
    ];
    if let Some((option, belongs_to)) = misplaced.into_iter().flatten().next() {
        return Err(option_misplaced(option, belongs_to, &words));
    }
    Ok(Invocation { command, vault, json })
}

/// `vault get <item> <field>` with its options. `--copy` puts the value on the clipboard, so
/// it takes neither `--json` nor `--show`, which are about printing.
fn vault_get(
    item: &str,
    field: &str,
    json: bool,
    copy: bool,
    show: bool,
) -> Result<Command, String> {
    if copy && (json || show) {
        return Err(format!(
            "(--copy, {}): expected one way to release the field | received: both",
            if json { "--json" } else { "--show" }
        ));
    }
    let (item, field) = (item.to_owned(), field.to_owned());
    Ok(Command::VaultGet { item, field, copy, show, previous: None })
}

/// `vault history show`: one entry of the password history, released as `vault get`
/// releases a password.
fn vault_history_show(
    item: &str,
    number: &str,
    json: bool,
    copy: bool,
    show: bool,
) -> Result<Command, String> {
    let number = version_number("vault history show", number)?;
    let Command::VaultGet { item, field, copy, show, .. } =
        vault_get(item, DEFAULT_VAULT_FIELD, json, copy, show)?
    else {
        unreachable!("vault_get makes a VaultGet");
    };
    Ok(Command::VaultGet { item, field, copy, show, previous: Some(number) })
}

/// `vault keepass change-key` with its options: a key file or none, and whether the
/// password stays. Keeping the password and the key file both would change nothing.
fn keepass_change_key(
    key_file: Option<String>,
    remove_key_file: bool,
    keep_password: bool,
) -> Result<Command, String> {
    if key_file.is_some() && remove_key_file {
        return Err("(--key-file, --no-key-file): expected one of them | received: both".to_owned());
    }
    if keep_password && key_file.is_none() && !remove_key_file {
        return Err("(--keep-password): expected --key-file <file> or --no-key-file with it, a \
                    key that changes | received: neither"
            .to_owned());
    }
    Ok(Command::VaultKeepassChangeKey { key_file, remove_key_file, keep_password })
}

/// The `--for` of `ssh unlock`, checked here so a typo is a usage error: a retention of
/// the configuration, except `never`, which would unlock nothing.
fn keep_for_time(text: &str) -> Result<String, String> {
    match text.parse::<Retention>() {
        Ok(Retention::Never) | Err(_) => Err(format!(
            "(--for): expected a time such as 15m or 8h, or session | received: {text:?}"
        )),
        Ok(retention) => Ok(retention.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_i18n::{Language, with_language};

    use super::*;

    #[test]
    fn git_credential_takes_the_operation_git_appends() {
        let line = "git-credential --vault work get".split(' ').map(OsString::from);
        let invocation = parse_invocation(line).unwrap();
        assert_eq!(invocation.vault.as_deref(), Some("work"));
        assert_eq!(invocation.command, Command::GitCredential { operation: "get".into() });
        assert!(parse_line("git-credential").is_err(), "expected an operation");
        assert!(parse_line("git-credential get extra").is_err(), "expected one operation");
    }

    #[test]
    fn run_takes_its_variables_then_the_program_with_its_own_options() {
        let line = [
            "run",
            "--env",
            "A=item/password",
            "--env-file",
            "env",
            "--vault",
            "work",
            "--",
            "gh",
            "--json",
            "--vault",
            "x",
            "--",
        ];
        let invocation = parse_invocation(line.iter().map(OsString::from)).unwrap();
        assert_eq!(invocation.vault.as_deref(), Some("work"));
        assert_eq!(
            invocation.command,
            Command::Run {
                env: vec!["A=item/password".into()],
                env_files: vec!["env".into()],
                program: ["gh", "--json", "--vault", "x", "--"].map(OsString::from).to_vec(),
            }
        );
        for (line, expected) in [
            (&["run", "--env", "A=i/password", "gh"][..], "no program after --"),
            (&["run", "--env", "A=i/password", "--"], "no program after --"),
            (&["run", "--", "gh"], "received: neither"),
            (&["run", "--env", "PATH=i/password", "--", "gh"], "what code programs load"),
            (&["run", "--env", "A=item", "--", "gh"], "NAME=<item>/<field>"),
            (&["run", "--json", "--env", "A=i/password", "--", "gh"], "--json"),
            (&["status", "--env", "A=i/password"], "--env"),
        ] {
            let error = parse_invocation(line.iter().map(OsString::from)).unwrap_err();
            assert!(error.contains(expected), "({line:?}): received: {error}");
        }
    }

    /// The command of `arguments`. A parsed one asks for JSON exactly when `--json` is
    /// among them.
    fn parse_all(arguments: &[&str]) -> Result<Command, String> {
        let invocation = parse_invocation(arguments.iter().map(OsString::from))?;
        assert_eq!(invocation.json, arguments.contains(&"--json"), "({arguments:?}): --json");
        Ok(invocation.command)
    }

    /// [`parse_all`] of the arguments of `line`, split at blanks. An argument that holds a
    /// blank, or is empty, needs [`parse_all`].
    fn parse_line(line: &str) -> Result<Command, String> {
        parse_all(&line.split_whitespace().collect::<Vec<_>>())
    }

    #[test]
    fn vault_approve_takes_its_vault_by_name_once() {
        let invocation = |arguments: &str| {
            parse_invocation(arguments.split_whitespace().map(OsString::from))
                .map(|invocation| (invocation.command, invocation.vault))
        };
        assert_eq!(
            invocation("vault approve work --vault work"),
            Ok((Command::VaultApproveSource, Some("work".to_owned())))
        );
        assert_eq!(
            invocation("vault approve work --vault home"),
            Err("(vault approve): expected one vault, named once | received: \"work\" and \
                 --vault \"home\""
                .to_owned())
        );
        let two = invocation("vault approve work home");
        assert!(
            matches!(&two, Err(message) if message.contains("at most one vault")),
            "(two vaults): expected the usage error | received: {two:?}"
        );
    }

    /// #208: `--vault <name>` goes anywhere on the line of a command that acts on a vault,
    /// and is a usage error on one that does not.
    #[test]
    fn vault_names_the_vault_of_a_vault_command_and_nothing_else() {
        let invocation = |arguments: &str| {
            parse_invocation(arguments.split_whitespace().map(OsString::from))
                .map(|invocation| (invocation.command, invocation.vault))
        };
        let work = Some("work".to_owned());
        assert_eq!(invocation("vault unlock"), Ok((Command::VaultUnlock, None)));
        assert_eq!(invocation("--vault work vault lock"), Ok((Command::VaultLock, work.clone())));
        assert_eq!(invocation("vault lock --vault=work"), Ok((Command::VaultLock, work.clone())));
        for arguments in [
            "vault --vault work",
            "vault status --vault work",
            "vault login --vault work",
            "vault login --api-key --vault work",
            "vault logout --vault work",
            "vault sync --vault work",
            "vault approve --vault work",
            "vault approve work",
            "vault list --vault work",
            "vault get GitHub --vault work",
            "vault add GitHub --vault work",
            "vault edit GitHub --vault work --username ana",
            "vault edit deploy --type ssh-key --gate none --vault work",
            "vault rm GitHub --vault work",
            "vault restore GitHub --vault work",
            "vault quick-unlock --vault work",
            "vault quick-unlock enable --vault work",
            "vault quick-unlock disable --vault work",
            "vault keepass change-key --vault work",
            "ssh new laptop --vault work",
            "ssh import id_ed25519 --vault work",
        ] {
            let parsed = invocation(arguments);
            assert!(
                matches!(&parsed, Ok((_, vault)) if *vault == work),
                "({arguments:?}): expected the vault work | received: {parsed:?}"
            );
        }
        for (arguments, command) in [
            ("status --vault work", "status"),
            ("ssh keys --vault work", "ssh keys"),
            ("ssh lock --vault work", "ssh lock"),
            ("vault generate --vault work", "vault generate"),
            ("vault keepass create new.kdbx --vault work", "vault keepass create"),
            ("log --vault work", "log"),
        ] {
            assert_eq!(
                invocation(arguments),
                Err(format!(
                    "(--vault): expected it with {VAULT_COMMANDS} | received: it with {command}"
                )),
                "({arguments:?})"
            );
        }
        assert_eq!(
            invocation("vault unlock --vault"),
            Err("(--vault): expected a vault's name after it | received: nothing".to_owned())
        );
        assert_eq!(
            invocation("vault unlock --vault="),
            Err("(--vault): expected the name of a vault, such as work | received: an empty name"
                .to_owned())
        );
    }

    #[test]
    fn every_command_is_recognized() {
        let list = |search: Option<&str>, trash, folder: Option<&str>| Command::VaultList {
            search: search.map(str::to_owned),
            in_notes: false,
            trash,
            folder: folder.map(str::to_owned),
        };
        let get = |item: &str, field: &str| Command::VaultGet {
            item: item.into(),
            field: field.into(),
            copy: false,
            show: false,
            previous: None,
        };
        let unlock = |keep_for: Option<&str>| Command::SshUnlock {
            key: "work".into(),
            keep_for: keep_for.map(str::to_owned),
        };
        let cases: [(&str, Command); 66] = [
            ("stop --force", Command::ForceStop { ansi_code_page: false }),
            ("--force stop", Command::ForceStop { ansi_code_page: false }),
            ("stop --force --ansi-code-page", Command::ForceStop { ansi_code_page: true }),
            ("ssh unlock work", unlock(None)),
            ("ssh unlock work --for 1h", unlock(Some("1h"))),
            ("--for=90m ssh unlock work", unlock(Some("1h30m"))),
            ("ssh unlock work --for logout", unlock(Some("session"))),
            ("vault list", list(None, false, None)),
            ("vault list --trash git", list(Some("git"), true, None)),
            ("vault list --folder Work/Servers", list(None, false, Some("Work/Servers"))),
            ("vault list git --no-folder", list(Some("git"), false, Some(""))),
            ("vault restore GitHub --json", Command::VaultRestore { item: "GitHub".into() }),
            ("vault get GitHub", get("GitHub", DEFAULT_VAULT_FIELD)),
            ("vault get GitHub totp", get("GitHub", "totp")),
            ("--json vault get GitHub totp", get("GitHub", "totp")),
            ("vault login", Command::VaultLogin { email: None, accept_kdf_change: false }),
            (
                "vault login ana@example.com --accept-kdf-change",
                Command::VaultLogin {
                    email: Some("ana@example.com".into()),
                    accept_kdf_change: true,
                },
            ),
            ("vault logout", Command::VaultLogout),
            ("vault sync", Command::VaultSync),
            ("vault approve", Command::VaultApproveSource),
            ("vault quick-unlock", Command::VaultQuickUnlock(QuickUnlockAction::Status)),
            (
                "vault quick-unlock status --json",
                Command::VaultQuickUnlock(QuickUnlockAction::Status),
            ),
            (
                "vault quick-unlock enable",
                Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes: false }),
            ),
            (
                "vault quick-unlock enable --yes",
                Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes: true }),
            ),
            ("vault quick-unlock disable", Command::VaultQuickUnlock(QuickUnlockAction::Disable)),
            ("vault", Command::VaultStatus),
            ("vault status", Command::VaultStatus),
            ("vault unlock", Command::VaultUnlock),
            ("vault lock", Command::VaultLock),
            ("autostart", Command::Autostart(AutostartAction::Status)),
            ("autostart enable", Command::Autostart(AutostartAction::Enable)),
            ("autostart disable", Command::Autostart(AutostartAction::Disable)),
            ("wsl install", Command::Wsl(WslAction::Install { distribution: None })),
            (
                "wsl install Ubuntu-24.04",
                Command::Wsl(WslAction::Install { distribution: Some("Ubuntu-24.04".into()) }),
            ),
            ("wsl status", Command::Wsl(WslAction::Status { distribution: None })),
            ("wsl uninstall", Command::Wsl(WslAction::Uninstall { distribution: None })),
            ("update check", Command::Update { action: UpdateAction::Check { channel: None } }),
            ("update stage", Command::Update { action: UpdateAction::Stage }),
            ("update apply", Command::Update { action: UpdateAction::Apply { yes: false } }),
            (
                "update apply --yes --json",
                Command::Update { action: UpdateAction::Apply { yes: true } },
            ),
            (
                "update check --json",
                Command::Update { action: UpdateAction::Check { channel: None } },
            ),
            (
                "update check --channel beta",
                Command::Update {
                    action: UpdateAction::Check { channel: Some(UpdateChannel::Beta) },
                },
            ),
            (
                "update check --channel=stable --json",
                Command::Update {
                    action: UpdateAction::Check { channel: Some(UpdateChannel::Stable) },
                },
            ),
            ("", Command::Help),
            ("help", Command::Help),
            ("status", Command::Status),
            ("ssh", Command::SshKeys { format: KeysFormat::Table }),
            ("ssh keys", Command::SshKeys { format: KeysFormat::Table }),
            ("ssh status", Command::SshKeys { format: KeysFormat::Table }),
            ("ssh lock", Command::SshLock { key: None }),
            ("ssh lock work", Command::SshLock { key: Some("work".into()) }),
            ("ssh setup", Command::SshSetup),
            (
                "ssh add key",
                Command::SshAdd(KeyFileToAdd { file: "key".into(), ..KeyFileToAdd::default() }),
            ),
            (
                "ssh add key --name work --gate none --retain session --origins local,wsl --allow-unencrypted",
                Command::SshAdd(KeyFileToAdd {
                    file: "key".into(),
                    name: Some("work".into()),
                    gate: Some("none".into()),
                    retain: Some("session".into()),
                    origins: vec!["local".into(), "wsl".into()],
                    allow_unencrypted: true,
                }),
            ),
            ("ssh setup --apply", Command::SshSetupApply { yes: false, signing_key: None }),
            (
                "ssh setup --apply --yes --signing-key work",
                Command::SshSetupApply { yes: true, signing_key: Some("work".into()) },
            ),
            ("ssh setup --undo --yes", Command::SshSetupUndo { yes: true }),
            ("browser setup", Command::BrowserSetup),
            ("browser setup --apply", Command::BrowserSetupApply { yes: false }),
            ("browser setup --apply --yes", Command::BrowserSetupApply { yes: true }),
            ("browser setup --undo", Command::BrowserSetupUndo { yes: false }),
            ("log", Command::Log { lines: DEFAULT_LOG_LINES }),
            ("reload", Command::Reload),
            ("stop", Command::Stop),
            ("gui", Command::Gui),
            ("--version", Command::Version),
        ];
        for (arguments, expected) in cases {
            assert_eq!(parse_line(arguments), Ok(expected), "arguments {arguments:?}");
        }
        assert_eq!(
            parse_all(&["vault", "list", "git hub", "--json"]),
            Ok(list(Some("git hub"), false, None))
        );
        assert_eq!(parse_all(&["vault", "get", "Bank", "PIN code"]), Ok(get("Bank", "PIN code")));
    }

    #[test]
    fn a_single_sign_on_takes_an_organization_identifier_and_no_other_way_in() {
        assert_eq!(
            parse_line("vault login --sso"),
            Ok(Command::VaultLoginSso { organization: None, accept_kdf_change: false })
        );
        assert_eq!(
            parse_line("vault login --sso acme --accept-kdf-change"),
            Ok(Command::VaultLoginSso {
                organization: Some("acme".to_owned()),
                accept_kdf_change: true
            })
        );
        assert_eq!(
            parse_line("vault login --sso --api-key").unwrap_err(),
            "(vault login): expected one of --api-key | --sso | received: both"
        );
        assert_eq!(
            parse_line("vault unlock --sso").unwrap_err(),
            "(--sso): expected it with vault login | received: it with vault unlock"
        );
    }

    #[test]
    fn an_api_key_login_takes_no_email_and_the_flag_belongs_to_vault_login() {
        assert_eq!(
            parse_line("vault login --api-key"),
            Ok(Command::VaultLoginApiKey { accept_kdf_change: false })
        );
        assert_eq!(
            parse_line("--api-key --accept-kdf-change vault login"),
            Ok(Command::VaultLoginApiKey { accept_kdf_change: true })
        );
        assert_eq!(
            parse_line("vault login ana@example.com --api-key").unwrap_err(),
            "(vault login --api-key): expected no email, the key names the account | received: \
             an email"
        );
        assert_eq!(
            parse_line("vault unlock --api-key").unwrap_err(),
            "(--api-key): expected it with vault login | received: it with vault unlock"
        );
        // A key given as a value is not an option the parser knows how to take.
        assert!(parse_line("vault login --api-key=user.1").is_err());
    }

    #[test]
    fn options_are_accepted_before_and_after_the_command() {
        assert_eq!(parse_line("--json status"), Ok(Command::Status));
        assert_eq!(parse_line("status --json"), Ok(Command::Status));
        assert_eq!(
            parse_line("ssh keys --public"),
            Ok(Command::SshKeys { format: KeysFormat::Public })
        );
        assert_eq!(
            parse_line("ssh --json keys"),
            Ok(Command::SshKeys { format: KeysFormat::Json })
        );
        for spelling in ["log -n 5", "log -n5", "log --lines=5"] {
            assert_eq!(parse_line(spelling), Ok(Command::Log { lines: 5 }));
        }
        assert_eq!(parse_line("log --json"), Ok(Command::Log { lines: 20 }));
        assert_eq!(parse_line("vault --json"), Ok(Command::VaultStatus));
    }

    #[test]
    fn help_and_version_win_over_what_follows() {
        assert_eq!(parse_line("--help teleport"), Ok(Command::Help));
        assert_eq!(parse_line("-h"), Ok(Command::Help));
        assert_eq!(parse_line("-V"), Ok(Command::Version));
    }

    #[test]
    fn unknown_command_names_the_known_ones() {
        assert_eq!(
            parse_line("ssh unlock").unwrap_err(),
            "(ssh unlock): expected one key | received: none"
        );
        assert_eq!(
            parse_line("vault open").unwrap_err(),
            format!("(vault): expected {COMMANDS} | received: 1 more word that names no command")
        );
        assert_eq!(
            parse_line("stauts now").unwrap_err(),
            format!("(command): expected {COMMANDS} | received: an unknown command of 2 words")
        );
        // One word is "1 word", not "1 words".
        assert_eq!(
            parse_line("stauts").unwrap_err(),
            format!("(command): expected {COMMANDS} | received: an unknown command of 1 word")
        );
        // An item is required, and one field at a time.
        assert_eq!(
            parse_line("vault get").unwrap_err(),
            "(vault get): expected one item and at most one field | received: none"
        );
        assert_eq!(
            parse_line("vault get a b c").unwrap_err(),
            "(vault get): expected one item and at most one field | received: 3 more arguments; \
             options that carry a value take it as --option=value"
        );
        assert!(parse_line("autostart now").unwrap_err().starts_with("(autostart): expected"));
        assert!(parse_line("wsl").unwrap_err().starts_with("(wsl): expected"));
        assert!(
            parse_line("wsl install one two").unwrap_err().starts_with("(wsl install): expected")
        );
        // `update` needs a word of its own.
        for words in ["update", "update apply now", "update now"] {
            let error = parse_line(words).unwrap_err();
            assert!(
                error.starts_with("(update"),
                "(update {words:?}): expected an error naming the command | received: {error}"
            );
        }
        assert!(parse_line("update stage --yes").unwrap_err().starts_with("(--yes): expected"),);
        assert_eq!(
            parse_line("vault logout x").unwrap_err(),
            "(vault logout): expected nothing after it | received: 1 more argument; options that \
             carry a value take it as --option=value"
        );
    }

    /// A secret given where an option's value was meant to go never reaches an error, in
    /// any command.
    #[test]
    fn an_extra_argument_is_counted_never_shown() {
        const SECRET: &str = "JBSWY3DPEHPK3PXP-s3cr3t";
        let cases: [&[&str]; 9] = [
            &["vault", "add", "Mail", "--totp", SECRET],
            &["vault", "add", "Mail", SECRET],
            &["vault", "edit", "Mail", SECRET, "--username", "ana"],
            &["vault", "rm", "Mail", SECRET],
            &["vault", "get", "Mail", "password", SECRET],
            &["ssh", "unlock", "work", SECRET],
            &["status", SECRET],
            &[SECRET],
            &["vault", "unlock", SECRET, "--json"],
        ];
        for arguments in cases {
            let error = parse_all(arguments).unwrap_err();
            assert!(
                !error.contains(SECRET) && !error.contains("s3cr3t"),
                "({arguments:?}): expected an error without the extra argument | received: {error}"
            );
        }
        assert_eq!(
            parse_all(&["vault", "add", "Mail", "--totp", SECRET]).unwrap_err(),
            "(--totp): expected --totp alone to type it, or --secrets-stdin with a line \
             totp=<value> | received: a word right after it, not shown here"
        );
        assert_eq!(
            parse_all(&["vault", "add", "Mail", SECRET]).unwrap_err(),
            "(vault add): expected one name | received: 2 more arguments; options that carry a \
             value take it as --option=value"
        );
        // After a bare --totp and another option, the hint points at --secrets-stdin.
        assert!(
            parse_all(&["vault", "add", "--totp", "--favorite", "Mail", SECRET])
                .unwrap_err()
                .ends_with(
                    "a TOTP secret is typed after --totp alone, or read with --secrets-stdin \
                     with a line totp=<value>"
                )
        );
    }

    #[test]
    fn unknown_option_and_bad_values_are_named() {
        let unknown = parse_line("status --verbose").unwrap_err();
        assert!(unknown.starts_with("(option): expected --json"), "received: {unknown}");
        assert!(unknown.contains("--verbose"), "received: {unknown}");
        assert_eq!(
            parse_line("log -n many").unwrap_err(),
            "(--lines): expected a number from 1 up | received: \"many\""
        );
        assert_eq!(
            parse_line("log -n 0").unwrap_err(),
            "(--lines): expected a number from 1 up | received: \"0\""
        );
        assert_eq!(
            parse_line("log -n").unwrap_err(),
            "(--lines): expected a number after it | received: nothing"
        );
        assert_eq!(
            parse_line("update check --channel nightly").unwrap_err(),
            "(--channel): expected \"stable\" or \"beta\" | received: \"nightly\""
        );
        assert_eq!(
            parse_line("update check --channel").unwrap_err(),
            "(--channel): expected stable or beta after it | received: nothing"
        );
        assert_eq!(
            parse_line("update stage --channel beta").unwrap_err(),
            "(--channel): expected it with update check | received: it with update stage"
        );
        for time in ["never", "0s", "soon", "-1h"] {
            assert_eq!(
                parse_all(&["ssh", "unlock", "work", "--for", time]).unwrap_err(),
                format!(
                    "(--for): expected a time such as 15m or 8h, or session | received: {time:?}"
                )
            );
        }
        assert_eq!(
            parse_line("ssh unlock work --for").unwrap_err(),
            "(--for): expected a time after it | received: nothing"
        );
    }

    #[test]
    fn vault_get_takes_copy_or_show_but_not_both_and_not_with_json() {
        let get = |copy, show| Command::VaultGet {
            item: "GitHub".into(),
            field: "password".into(),
            copy,
            show,
            previous: None,
        };
        assert_eq!(parse_line("vault get GitHub --copy"), Ok(get(true, false)));
        assert_eq!(parse_line("vault get --show GitHub"), Ok(get(false, true)));
        assert_eq!(parse_line("vault get GitHub --show --json"), Ok(get(false, true)));
        assert_eq!(
            parse_line("vault get GitHub --copy --show").unwrap_err(),
            "(--copy, --show): expected one way to release the field | received: both"
        );
        assert_eq!(
            parse_line("vault get GitHub --copy --json").unwrap_err(),
            "(--copy, --json): expected one way to release the field | received: both"
        );
    }

    /// Of two options a command ignores, the order of the checks decides which one is
    /// reported, not the order of the arguments.
    #[test]
    fn of_two_misplaced_options_the_first_checked_is_reported() {
        for (line, reported) in [
            ("vault lock --into a --json", "--json"),
            ("vault lock --to b --top-level", "--top-level"),
            ("vault lock --keep password=both --to b", "--to"),
            ("vault lock --keep-password --key-file k", "--key-file"),
            ("vault lock --username a --cipher aes", "--cipher"),
            ("vault lock --gate none --username a", "--username"),
            ("vault lock --source tpm --gate none", "--gate"),
            ("vault lock --trash --pin --access presence --source tpm", "--source"),
            ("status --show --vault work --yes", "--yes"),
        ] {
            let error = parse_line(line).unwrap_err();
            assert!(
                error.starts_with(&format!("({reported}): expected it with ")),
                "({line}): expected {reported} reported | received: {error}"
            );
        }
    }

    #[test]
    fn copy_and_show_belong_to_vault_get() {
        for option in ["--copy", "--show"] {
            assert_eq!(
                parse_all(&["vault", "list", option]).unwrap_err(),
                format!("({option}): expected it with vault get | received: it with vault list")
            );
        }
    }

    #[test]
    fn a_tpm_key_is_made_and_deleted_by_name() {
        assert_eq!(
            parse_line("ssh new laptop --source tpm").unwrap(),
            Command::SshTpmNew { name: "laptop".into(), pin: false }
        );
        assert_eq!(
            parse_line("ssh new laptop --pin --source tpm --json").unwrap(),
            Command::SshTpmNew { name: "laptop".into(), pin: true }
        );
        assert_eq!(
            parse_line("ssh rm laptop").unwrap(),
            Command::SshTpmRemove { name: "laptop".into() }
        );
        assert_eq!(
            parse_line("ssh rm laptop --json").unwrap(),
            Command::SshTpmRemove { name: "laptop".into() }
        );
    }

    #[test]
    fn a_secure_enclave_key_is_made_with_the_access_asked_and_presence_by_default() {
        assert_eq!(
            parse_line("ssh new mac --source secure-enclave").unwrap(),
            Command::SshEnclaveNew { name: "mac".into(), access: SshEnclaveAccess::Presence }
        );
        assert_eq!(
            parse_line("ssh new mac --access biometry --source secure-enclave --json").unwrap(),
            Command::SshEnclaveNew { name: "mac".into(), access: SshEnclaveAccess::Biometry }
        );
    }

    #[test]
    fn a_secure_enclave_key_refuses_the_options_of_other_keys_and_a_bad_access() {
        for (arguments, expected) in [
            (
                "ssh new mac --source secure-enclave --access touch",
                "(--access): expected presence | biometry | received: \"touch\"",
            ),
            (
                "ssh new mac --access presence",
                "(--access): expected it with ssh new --source secure-enclave | received: it with ssh new",
            ),
            (
                "ssh new mac --source tpm --access presence",
                "(--access): expected it with ssh new --source secure-enclave | received: it with ssh new",
            ),
            (
                "ssh new mac --source secure-enclave --pin",
                "(--pin): expected it with ssh new --source tpm | received: it with ssh new",
            ),
            (
                "ssh new mac --source secure-enclave --gate none",
                "(--gate): expected it with ssh new for a key in a vault, ssh import or vault \
                 edit --type ssh-key | received: it with ssh new",
            ),
            (
                "ssh new mac --source secure-enclave --folder Work",
                "(--folder): expected it with vault add, vault edit, vault list, ssh new or ssh \
                 import | received: it with ssh new",
            ),
            (
                "ssh keys --access presence",
                "(--access): expected it with ssh new --source secure-enclave | received: it with ssh keys",
            ),
        ] {
            let error = parse_line(arguments).unwrap_err();
            assert!(
                error.starts_with(expected),
                "({arguments:?}): expected {expected:?} | received: {error}"
            );
        }
    }

    #[test]
    fn a_tpm_key_refuses_the_options_of_a_vault_key_and_a_pin_elsewhere() {
        for (arguments, expected) in [
            (
                "ssh new laptop --source tpm --gate none",
                "(--gate): expected it with ssh new for a key in a vault, ssh import or vault \
                 edit --type ssh-key | received: it with ssh new",
            ),
            (
                "ssh new laptop --source tpm --folder Work",
                "(--folder): expected it with vault add, vault edit, vault list, ssh new or ssh \
                 import | received: it with ssh new",
            ),
            (
                "ssh new laptop --pin",
                "(--pin): expected it with ssh new --source tpm | received: it with ssh new",
            ),
            ("ssh new laptop --source tpm --vault work", "(--vault): expected it with"),
            (
                "ssh keys --source tpm",
                "(--source): expected it with ssh new | received: it with ssh keys",
            ),
            (
                "ssh new laptop --source enclave",
                "(--source): expected vault | tpm | secure-enclave | received: \"enclave\"",
            ),
            ("ssh rm", "(ssh rm): expected one key | received: none"),
            ("browser", "(browser): expected list, revoke <name> or setup | received: none"),
            ("browser revoke", "(browser revoke): expected one paired browser | received: none"),
        ] {
            let error = parse_line(arguments).unwrap_err();
            assert!(
                error.starts_with(expected),
                "({arguments}): expected an error starting {expected:?} | received: {error:?}"
            );
        }
    }

    #[test]
    fn browser_setup_refuses_options_that_do_not_go_with_it() {
        for (line, expected) in [
            ("browser setup --yes", "(--yes): expected it with --apply or --undo"),
            ("browser setup --apply --undo", "(--apply, --undo): expected one of them"),
            ("browser setup --apply --signing-key work", "(--signing-key): expected it with ssh"),
            ("browser setup --vault work", "(--vault): expected it with"),
            ("browser setup --json", "(--json): expected it with"),
            ("browser list --apply", "(--apply): expected it with ssh setup or browser setup"),
        ] {
            let error = parse_line(line).unwrap_err();
            assert!(error.starts_with(expected), "({line}): received: {error}");
        }
    }

    #[test]
    fn browser_commands_take_a_vault_and_json() {
        for (line, command) in [
            ("browser list", Command::BrowserList),
            ("browser revoke Edge", Command::BrowserRevoke { profile: "Edge".into() }),
        ] {
            let words = format!("{line} --vault work --json");
            let parsed = parse_invocation(words.split(' ').map(OsString::from)).unwrap();
            let expected = Invocation { command, vault: Some("work".into()), json: true };
            assert_eq!(parsed, expected, "({words})");
        }
    }

    #[test]
    fn option_on_a_command_that_ignores_it_is_refused() {
        assert_eq!(
            parse_line("stop --json").unwrap_err(),
            "(--json): expected it with status, ssh keys, ssh new, ssh import, ssh add, ssh rm, vault, vault quick-unlock status, vault list, vault get, vault add, vault edit, vault rm, vault move, vault import, vault export, vault restore, vault folder, vault trash empty, vault history, vault keepass, browser list, browser revoke, log, update check, update stage or update apply | received: it with stop"
        );
        assert_eq!(
            parse_line("vault unlock --json").unwrap_err(),
            "(--json): expected it with status, ssh keys, ssh new, ssh import, ssh add, ssh rm, vault, vault quick-unlock status, vault list, vault get, vault add, vault edit, vault rm, vault move, vault import, vault export, vault restore, vault folder, vault trash empty, vault history, vault keepass, browser list, browser revoke, log, update check, update stage or update apply | received: it with vault unlock"
        );
        assert_eq!(
            parse_line("status --public").unwrap_err(),
            "(--public): expected it with ssh keys | received: it with status"
        );
        assert_eq!(
            parse_line("ssh lock -n 3").unwrap_err(),
            "(--lines): expected it with log | received: it with ssh lock"
        );
        assert_eq!(
            parse_line("vault unlock --accept-kdf-change").unwrap_err(),
            "(--accept-kdf-change): expected it with vault login | received: it with vault unlock"
        );
        assert_eq!(
            parse_line("ssh keys --json --public").unwrap_err(),
            "(--json, --public): expected one output format | received: both"
        );
        assert_eq!(
            parse_line("vault unlock --for 1h").unwrap_err(),
            "(--for): expected it with ssh unlock | received: it with vault unlock"
        );
        assert_eq!(
            parse_line("ssh lock --force").unwrap_err(),
            "(--force): expected it with stop or vault attachment get | received: it with ssh lock"
        );
        // The code page is a way of printing the forced stop, not of any other command.
        for arguments in ["stop --ansi-code-page", "ssh keys --ansi-code-page"] {
            let error = parse_line(arguments).unwrap_err();
            assert!(
                error.starts_with("(--ansi-code-page): expected it with stop --force"),
                "({arguments:?}): expected the option refused outside stop --force | received: {error}"
            );
        }
        // `stop` has no JSON output, forced or not.
        assert!(parse_line("stop --force --json").unwrap_err().starts_with("(--json)"));
        assert_eq!(
            parse_line("vault quick-unlock disable --yes").unwrap_err(),
            "(--yes): expected it with vault quick-unlock enable, update apply, or ssh setup or \
             browser setup with --apply or --undo | received: it with vault quick-unlock"
        );
        assert!(
            parse_line("vault quick-unlock enable --json").unwrap_err().starts_with("(--json)")
        );
    }

    #[test]
    fn usage_mentions_every_command_and_option() {
        for word in [
            "status",
            "ssh keys",
            "ssh status",
            "ssh lock",
            "ssh unlock <key>",
            "--for <time>",
            "ssh setup",
            "vault  ",
            "vault status",
            "vault unlock",
            "vault lock",
            "vault sync",
            "vault approve [<vault>]",
            "vault list [<search>]",
            "vault get <item> [<field>]",
            "vault login [<email>]",
            "vault login --api-key",
            "vault logout",
            "vault quick-unlock",
            "vault quick-unlock enable",
            "vault quick-unlock disable",
            "--yes",
            "vault add <name>",
            "vault edit <item>",
            "vault rm <item>",
            "vault move <item> --to <vault>",
            "vault restore <item>",
            "vault trash delete <item>",
            "vault folder list",
            "vault folder create <name>",
            "vault folder rename <folder> <name>",
            "vault folder move <folder>",
            "vault folder remove <folder>",
            "vault folder restore <folder>",
            "vault trash empty",
            "vault history <item>",
            "vault history restore <item> <number>",
            "vault history remove <item> [<number>]",
            "--into <folder|item>",
            "--keep <field=side>",
            "--top-level",
            "--trash",
            "--in-notes",
            "vault generate",
            "ssh new <name>",
            "ssh import <file>",
            "ssh new <name> --source tpm",
            "ssh new <name> --source secure-enclave",
            "ssh rm <name>",
            "browser list",
            "browser revoke <name>",
            "browser setup --apply",
            "browser setup --undo",
            "--source <source>",
            "--access <access>",
            "--accept-kdf-change",
            "--api-key",
            "gui",
            "log",
            "reload",
            "stop",
            "stop --force",
            "--force",
            "--ansi-code-page",
            "autostart",
            "autostart enable",
            "autostart disable",
            "wsl install [<distribution>]",
            "wsl status [<distribution>]",
            "wsl uninstall [<distribution>]",
            "update check",
            "update stage",
            "update apply",
            "vault keepass create <file>",
            "vault keepass change-key",
            "vault keepass settings",
            "--key-file <file>",
            "--no-key-file",
            "--keep-password",
            "--kdf-defaults",
            "--json",
            "--public",
            "--lines",
            "--channel <stable | beta>",
            "--version",
            "--help",
        ]
        .into_iter()
        .chain(COMMON_ITEM_OPTIONS)
        .chain(LOGIN_OPTIONS)
        .chain(CARD_OPTIONS)
        .chain(IDENTITY_OPTIONS)
        .chain(IDENTITY_FIELDS)
        .chain(EDIT_ONLY_OPTIONS)
        .chain(RULE_OPTIONS)
        .chain(SSH_KEY_OPTIONS)
        {
            // The names of commands and options are not translated.
            for language in Language::ALL {
                let text = with_language(language, usage);
                assert!(text.contains(word), "usage in {} lacks {word}", language.tag());
            }
        }
    }

    /// The column where every description in the Commands and Options blocks starts.
    const DESCRIPTION_COLUMN: usize = 22;

    /// The lines of `text` in the block that starts with `heading` and ends at a blank line.
    fn usage_block<'a>(text: &'a str, heading: &str) -> Vec<&'a str> {
        text.lines()
            .skip_while(|line| *line != heading)
            .skip(1)
            .take_while(|line| !line.is_empty())
            .collect()
    }

    /// What is wrong with the layout of `lines`, one message per bad line.
    ///
    /// A line is a name (indented 2, or 6 for an option without a short form) or a
    /// continuation of the description above (indented to [`DESCRIPTION_COLUMN`]). A
    /// name's description starts at that column, after two spaces at least; a name too
    /// long for that leaves its description to the next line.
    fn usage_layout_problems(lines: &[&str]) -> Vec<String> {
        let mut problems = Vec::new();
        // Whether the line above leaves a description to come on the next line.
        let mut description_due = false;
        for (index, line) in lines.iter().enumerate() {
            let indent = line.len() - line.trim_start().len();
            if indent == DESCRIPTION_COLUMN {
                if index == 0 {
                    problems.push(format!(
                        "({line:?}): expected a name first | received: a continuation"
                    ));
                }
                description_due = false;
                continue;
            }
            if indent != 2 && indent != 6 {
                problems.push(format!(
                    "({line:?}): expected indent 2 or 6 for a name, {DESCRIPTION_COLUMN} for a \
                     continuation | received: {indent}"
                ));
                // Most likely a continuation set off by a few spaces: it is reported, and the
                // name above does not get a second report.
                description_due = false;
                continue;
            }
            if description_due && index > 0 && !lines[index - 1].trim_end().ends_with(',') {
                problems.push(format!(
                    "({:?}): expected its description on the next line | received: none",
                    lines[index - 1]
                ));
            }
            // The description starts after the first gap of two spaces or more.
            match line[indent..].find("  ") {
                Some(gap) => {
                    let column = line.len() - line[indent + gap..].trim_start().len();
                    if column != DESCRIPTION_COLUMN {
                        problems.push(format!(
                            "({line:?}): expected the description at column \
                             {DESCRIPTION_COLUMN} | received: column {column}"
                        ));
                    }
                    description_due = false;
                }
                None => {
                    let name_end = line.len();
                    if name_end + 2 <= DESCRIPTION_COLUMN {
                        problems.push(format!(
                            "({line:?}): expected the description on the same line, at column \
                             {DESCRIPTION_COLUMN}, as the name fits | received: none"
                        ));
                    }
                    description_due = true;
                }
            }
        }
        if description_due {
            problems.push(format!(
                "({:?}): expected a description on the next line | received: the end of the block",
                lines.last().copied().unwrap_or_default()
            ));
        }
        problems
    }

    #[test]
    fn usage_descriptions_line_up_at_one_column() {
        for language in Language::ALL {
            let (text, headings) =
                with_language(language, || (usage(), [tr!("Commands:"), tr!("Options:")]));
            for heading in headings {
                let lines = usage_block(&text, heading);
                assert!(
                    lines.len() > 10,
                    "({} {heading}): expected a block of lines | received: {lines:?}",
                    language.tag()
                );
                let problems = usage_layout_problems(&lines);
                assert!(
                    problems.is_empty(),
                    "({} {heading}) layout:\n{}",
                    language.tag(),
                    problems.join("\n")
                );
            }
        }
    }

    #[test]
    fn the_english_usage_keeps_its_layout() {
        let text = with_language(Language::English, usage);

        assert!(text.starts_with(
            "chaveiro: talk to the chaveiro agent\n\nUsage: chaveiro <command> [options]\n\nCommands:\n  status              How the agent is doing: endpoints, keys, problems\n"
        ), "{text}");
        // A name that leaves no room for the description puts it on the next line.
        assert!(text.contains(
            "  vault list [<search>]\n                      The items of the vault, without their secrets; with --trash,\n                      the items in the trash. With --in-notes, the search reads notes\n                      and text fields too, and asks as vault get does\n"
        ), "{text}");
        assert!(
            text.ends_with(
                "  -V, --version       Print the version\n  -h, --help          Print this help\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn the_usage_in_portuguese_is_translated_and_keeps_the_names() {
        let english = with_language(Language::English, usage);
        let portuguese = with_language(Language::BrazilianPortuguese, usage);

        assert_ne!(english, portuguese);
        assert!(portuguese.contains("\nComandos:\n"), "{portuguese}");
        assert!(portuguese.contains("\nOpções:\n"), "{portuguese}");
        // The command and option names stay as the user types them.
        assert!(portuguese.contains("  ssh unlock <key>    "), "{portuguese}");
        assert!(portuguese.contains("      --json          "), "{portuguese}");
        // No English description is left behind: each description line has a translation.
        assert!(!portuguese.contains("Print this help"), "{portuguese}");
        assert!(!portuguese.contains("How the agent is doing"), "{portuguese}");
    }

    #[test]
    fn a_description_of_the_usage_lays_out_in_the_column_whatever_its_words() {
        let mut out = String::new();
        push_usage_entry(&mut out, "  go", "one\ntwo");
        push_usage_entry(&mut out, "  a name too long for the column", "three");

        assert_eq!(
            out,
            "  go                  one\n                      two\n  a name too long for the column\n                      three\n"
        );
    }

    #[test]
    fn the_prompt_for_an_identity_secret_names_the_item_in_each_language() {
        for language in Language::ALL {
            for secret in
                [IdentitySecret::Ssn, IdentitySecret::PassportNumber, IdentitySecret::LicenseNumber]
            {
                let prompt = with_language(language, || secret.prompt("Ana"));
                assert!(
                    prompt.contains("Ana") && prompt.ends_with(": "),
                    "({} {}): expected the item name and a colon | received: {prompt:?}",
                    language.tag(),
                    secret.name()
                );
            }
        }
        let english = with_language(Language::English, || IdentitySecret::Ssn.prompt("Ana"));
        let portuguese =
            with_language(Language::BrazilianPortuguese, || IdentitySecret::Ssn.prompt("Ana"));
        assert_eq!(english, "Social security number for Ana: ");
        assert_ne!(english, portuguese);
    }

    #[test]
    fn usage_layout_check_names_each_misplaced_description() {
        let problems = usage_layout_problems(&[
            "  log              The latest entries",
            "  -V, --version      Print the version",
            "  vault list [<search>]",
            "                      The items",
            "  short",
            "                    off by two",
        ]);
        assert_eq!(
            problems,
            [
                "(\"  log              The latest entries\"): expected the description at column \
                 22 | received: column 19",
                "(\"  -V, --version      Print the version\"): expected the description at column \
                 22 | received: column 21",
                "(\"  short\"): expected the description on the same line, at column 22, as the \
                 name fits | received: none",
                "(\"                    off by two\"): expected indent 2 or 6 for a name, 22 for \
                 a continuation | received: 20",
            ]
        );
    }

    fn secret(text: &str) -> SecretText {
        SecretText::new(text.to_owned())
    }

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
        let added = parse_line(
            "vault add Mail --field team=infra --hidden-field pin --totp --username ana",
        )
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
            VaultCustomField {
                name: "pin".into(),
                value: secret(""),
                hidden: Some(true),
                kind: None
            }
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
                assert_eq!(
                    parse_all(&words).unwrap_err(),
                    expected,
                    "(vault {command} {options:?})"
                );
            }
        }
        // A name with a blank inside, and two different names, are fine.
        let added = parse_all(&[
            "vault",
            "add",
            "Mail",
            "--hidden-field",
            "card pin",
            "--hidden-field",
            "pin",
        ])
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
    fn vault_move_takes_the_target_vault_and_the_source_from_vault() {
        let invocation = parse_invocation(
            ["vault", "move", "GitHub", "--to", "work", "--vault", "home"].map(OsString::from),
        )
        .unwrap();
        assert_eq!(
            invocation.command,
            Command::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: None,
                keep: Vec::new(),
            }
        );
        assert_eq!(invocation.vault.as_deref(), Some("home"));
        assert_eq!(
            parse_line("vault move GitHub").unwrap_err(),
            "(vault move GitHub): expected --to <vault>, the vault the item goes to | received: \
             none"
        );
        assert_eq!(
            parse_line("vault rm GitHub --to work").unwrap_err(),
            "(--to): expected it with vault move | received: it with vault rm"
        );
        assert!(parse_line("vault move GitHub --to=").unwrap_err().starts_with("(--to)"));
    }

    #[test]
    fn vault_move_into_takes_the_item_and_one_keep_per_field() {
        assert_eq!(
            parse_all(&[
                "vault",
                "move",
                "GitHub",
                "--to",
                "work",
                "--into",
                "GitHub (work)",
                "--keep",
                "password=source",
                "--keep",
                "field:pin=both",
                "--keep=notes=target",
            ]),
            Ok(Command::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: Some("GitHub (work)".into()),
                keep: vec![
                    VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Source },
                    VaultMergePick { field: "field:pin".into(), keep: VaultMergeKeep::Both },
                    VaultMergePick { field: "notes".into(), keep: VaultMergeKeep::Target },
                ],
            })
        );
        // The split is at the last =, so a field name may hold one.
        assert_eq!(
            parse_keep("field:a=b=target"),
            Ok(VaultMergePick { field: "field:a=b".into(), keep: VaultMergeKeep::Target })
        );
        for (given, error) in [
            (
                "password",
                "(--keep): expected field=source, field=target or field=both | received: \"password\"",
            ),
            (
                "password=mine",
                "(--keep password): expected source, target or both after the = | received: \"mine\"",
            ),
            (
                "=source",
                "(--keep): expected a field name before the =, such as password | received: \"=source\"",
            ),
        ] {
            assert_eq!(parse_keep(given).unwrap_err(), error);
        }
        assert_eq!(
            parse_line("vault move GitHub --to work --keep password=source").unwrap_err(),
            "(--keep): expected it with --into <item>, the item of \"work\" to merge into | \
             received: --keep without --into"
        );
        assert_eq!(
            parse_line("vault rm GitHub --keep password=source").unwrap_err(),
            "(--keep): expected it with vault move | received: it with vault rm"
        );
        assert_eq!(
            parse_line("vault move GitHub --to work --keep").unwrap_err(),
            "(--keep): expected field=source|target|both after it | received: nothing"
        );
    }

    #[test]
    fn emptying_the_trash_is_recognized_and_refuses_what_it_cannot_take() {
        assert_eq!(parse_line("vault trash empty"), Ok(Command::VaultTrashEmpty));
        assert_eq!(
            parse_line("vault trash delete GitHub"),
            Ok(Command::VaultTrashDelete { item: "GitHub".into() })
        );
        assert_eq!(parse_line("vault trash empty --json"), Ok(Command::VaultTrashEmpty));
        // It writes to a vault, so `--vault` names it.
        let invocation =
            parse_invocation(["vault", "trash", "empty", "--vault", "home"].map(OsString::from))
                .unwrap();
        assert_eq!(invocation.vault.as_deref(), Some("home"));
        for (words, error) in [
            ("vault trash", "(vault trash): expected empty or delete <item> | received: none"),
            (
                "vault trash empty Old",
                "(vault trash empty): expected nothing after it | received: 1 more argument; \
                 options that carry a value take it as --option=value",
            ),
            (
                "vault trash empty --trash",
                "(--trash): expected it with vault list or vault folder list | received: it with \
                 vault trash empty",
            ),
        ] {
            assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
        }
    }

    #[test]
    fn the_history_commands_are_recognized_with_their_numbers() {
        assert_eq!(
            parse_line("vault history GitHub"),
            Ok(Command::VaultHistory { item: "GitHub".into() })
        );
        assert_eq!(
            parse_line("vault history GitHub --json"),
            Ok(Command::VaultHistory { item: "GitHub".into() })
        );
        for (line, copy, show) in [
            ("vault history show GitHub 2", false, false),
            ("vault history show GitHub 2 --copy", true, false),
            ("vault history show GitHub 2 --show", false, true),
        ] {
            assert_eq!(
                parse_line(line),
                Ok(Command::VaultGet {
                    item: "GitHub".into(),
                    field: DEFAULT_VAULT_FIELD.into(),
                    copy,
                    show,
                    previous: Some(2),
                }),
                "({line})"
            );
        }
        assert_eq!(
            parse_line("vault history restore GitHub 2"),
            Ok(Command::VaultHistoryRestore { item: "GitHub".into(), number: 2 })
        );
        assert_eq!(
            parse_line("vault history remove GitHub"),
            Ok(Command::VaultHistoryRemove { item: "GitHub".into(), number: None })
        );
        assert_eq!(
            parse_line("vault history remove GitHub 1 --json"),
            Ok(Command::VaultHistoryRemove { item: "GitHub".into(), number: Some(1) })
        );
        // They write to or read a vault, so `--vault` names it.
        let invocation =
            parse_invocation(["vault", "history", "GitHub", "--vault", "work"].map(OsString::from))
                .unwrap();
        assert_eq!(invocation.vault.as_deref(), Some("work"));
        for (words, error) in [
            ("vault history", "(vault history): expected one item | received: none"),
            (
                "vault history restore",
                "(vault history restore): expected one item and a version number | received: none",
            ),
            (
                "vault history restore GitHub",
                "(vault history restore): expected one item and a version number | received: 1 \
                 more argument; options that carry a value take it as --option=value",
            ),
            (
                "vault history remove",
                "(vault history remove): expected one item and at most one version number | \
                 received: none",
            ),
            (
                "vault history GitHub 2",
                "(vault history): expected one item | received: 2 more arguments; options that \
                 carry a value take it as --option=value",
            ),
            (
                "vault history restore GitHub 0",
                "(vault history restore): expected a version number from 1, as `chaveiro vault \
                 history` lists them | received: a word that is not one",
            ),
            (
                "vault history remove GitHub last",
                "(vault history remove): expected a version number from 1, as `chaveiro vault \
                 history` lists them | received: a word that is not one",
            ),
            (
                "vault history GitHub --trash",
                "(--trash): expected it with vault list or vault folder list | received: it with \
                 vault history",
            ),
        ] {
            assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
        }
    }

    #[test]
    fn the_folder_commands_are_recognized_with_their_options() {
        assert_eq!(parse_line("vault folder list"), Ok(Command::VaultFolderList { trash: false }));
        assert_eq!(
            parse_line("vault folder list --trash --json"),
            Ok(Command::VaultFolderList { trash: true })
        );
        assert_eq!(
            parse_line("vault folder rename Work/Servers Racks"),
            Ok(Command::VaultFolderRename { folder: "Work/Servers".into(), name: "Racks".into() })
        );
        assert_eq!(
            parse_line("vault folder move Servers --into Home"),
            Ok(Command::VaultFolderMove { folder: "Servers".into(), into: Some("Home".into()) })
        );
        assert_eq!(
            parse_line("vault folder move Work/Servers --top-level --json"),
            Ok(Command::VaultFolderMove { folder: "Work/Servers".into(), into: None })
        );
        assert_eq!(
            parse_line("vault folder remove Home"),
            Ok(Command::VaultFolderRemove { folder: "Home".into() })
        );
        assert_eq!(
            parse_line("vault folder restore Old --json"),
            Ok(Command::VaultFolderRestore { folder: "Old".into() })
        );
        // They write to a vault, so `--vault` names it.
        let invocation = parse_invocation(
            ["vault", "folder", "remove", "Home", "--vault", "work"].map(OsString::from),
        )
        .unwrap();
        assert_eq!(invocation.vault.as_deref(), Some("work"));
    }

    #[test]
    fn the_folder_commands_refuse_what_they_cannot_do_and_say_what_was_expected() {
        for (words, error) in [
            (
                "vault folder move Servers",
                "(vault folder move): expected --into <folder>, or --top-level for the top \
                 level | received: neither",
            ),
            (
                "vault folder move Servers --into Home --top-level",
                "(vault folder move): expected --into <folder> or --top-level | received: both",
            ),
            (
                "vault folder move Servers --into /",
                "(--into): expected the path of the folder the folder goes into, such as Work | \
                 received: an empty path; --top-level moves it out of every folder",
            ),
            (
                "vault folder rename Work",
                "(vault folder rename): expected one folder and its new name | received: 1 more \
                 argument; options that carry a value take it as --option=value",
            ),
            ("vault folder remove", "(vault folder remove): expected one folder | received: none"),
            (
                "vault folder list Work",
                "(vault folder list): expected nothing after it | received: 1 more argument; \
                 options that carry a value take it as --option=value",
            ),
            (
                "vault folder",
                "(vault folder): expected list, create <name>, rename <folder> <name>, move <folder>, remove \
                 <folder> or restore <folder> | received: none",
            ),
            (
                "vault folder mkdir Work",
                "(vault folder): expected list, create <name>, rename <folder> <name>, move <folder>, remove \
                 <folder> or restore <folder> | received: 2 more arguments; options that carry \
                 a value take it as --option=value",
            ),
            (
                "vault rm GitHub --into Home",
                "(--into): expected it with vault folder create or vault folder move | received: \
                 it with vault rm",
            ),
            (
                "vault folder remove Home --top-level",
                "(--top-level): expected it with vault folder move | received: it with vault \
                 folder remove",
            ),
            (
                "vault folder remove Home --trash",
                "(--trash): expected it with vault list or vault folder list | received: it with \
                 vault folder remove",
            ),
        ] {
            assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
        }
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
    fn ssh_new_and_import_take_a_name_or_file_their_policy_and_item_options() {
        let new = parse_all(&[
            "ssh",
            "new",
            "laptop",
            "--gate",
            "none",
            "--origins",
            "local, wsl",
            "--retain=8h",
            "--no-burst",
            "--favorite",
            "--json",
        ])
        .unwrap();
        assert_eq!(
            new,
            Command::SshNew {
                key: VaultNewSshKey {
                    name: "laptop".into(),
                    material: SshKeyMaterial::Generate { algorithm: "ed25519".into() },
                    notes: None,
                    favorite: true,
                    policy: VaultSshKeyPolicy {
                        gate: Some("none".into()),
                        retain: Some("8h".into()),
                        origins: Some(vec!["local".into(), "wsl".into()]),
                        burst: Some(false),
                        ..VaultSshKeyPolicy::default()
                    },
                    folder: None,
                },
            }
        );
        let Ok(Command::SshNew { key, .. }) = parse_line("ssh new x --type rsa") else {
            panic!("(ssh new --type rsa): expected the command, refused by the agent");
        };
        assert_eq!(key.material, SshKeyMaterial::Generate { algorithm: "rsa".into() });
        // `--source vault` is the default, said out loud.
        assert_eq!(
            parse_line("ssh new x --source vault").unwrap(),
            parse_line("ssh new x").unwrap(),
            "(ssh new --source vault): expected the same command as ssh new"
        );

        assert_eq!(
            parse_all(&[
                "ssh",
                "import",
                "~/.ssh/id_ed25519",
                "--name",
                "work",
                "--notes",
                "from the old laptop",
                "--relock-on",
                "lock,sleep",
                "--max-retain",
                "1d",
                "--prompt",
                "terminal",
                "--burst",
            ])
            .unwrap(),
            Command::SshImport {
                file: "~/.ssh/id_ed25519".into(),
                name: Some("work".into()),
                notes: Some(SecretText::new("from the old laptop".into())),
                favorite: false,
                policy: VaultSshKeyPolicy {
                    max_retain: Some("1d".into()),
                    relock_on: Some(vec!["lock".into(), "sleep".into()]),
                    prompt: Some("terminal".into()),
                    burst: Some(true),
                    ..VaultSshKeyPolicy::default()
                },
                folder: None,
            }
        );
    }

    #[test]
    fn ssh_new_and_import_take_a_folder_path_and_no_folder_stays_none() {
        let Ok(Command::SshNew { key, .. }) = parse_line("ssh new laptop --folder Work/Servers")
        else {
            panic!("(ssh new --folder): expected the command");
        };
        assert_eq!(key.folder.as_deref(), Some("Work/Servers"));
        let Ok(Command::SshImport { folder, .. }) = parse_line("ssh import key --folder=Home")
        else {
            panic!("(ssh import --folder): expected the command");
        };
        assert_eq!(folder.as_deref(), Some("Home"));
        let Ok(Command::SshNew { key, .. }) = parse_line("ssh new laptop") else {
            panic!("(ssh new): expected the command");
        };
        assert_eq!(key.folder, None, "(ssh new without --folder)");

        // `--no-folder` has nothing to undo on a new key.
        for words in ["ssh new laptop --no-folder", "ssh import k --no-folder"] {
            let error = parse_line(words).unwrap_err();
            assert!(
                error.starts_with("(--no-folder): expected it with vault edit or vault list"),
                "({words:?}): received {error}"
            );
        }
        let error = parse_line("ssh new laptop --folder").unwrap_err();
        assert_eq!(error, "(--folder): expected a folder after it | received: nothing");
    }

    #[test]
    fn ssh_key_options_belong_to_ssh_new_and_import() {
        for (words, error) in [
            (
                "ssh keys --gate none",
                "(--gate): expected it with ssh new, ssh import or vault edit --type ssh-key | \
                 received: it with ssh keys",
            ),
            (
                "ssh import key --type ed25519",
                "(--type): expected it with ssh new | received: it with ssh import, where the \
                 file says the type",
            ),
            (
                "vault add Mail --type ed25519",
                "(--type): expected login | note | card | identity | ssh-key | received: \
                 \"ed25519\"",
            ),
            (
                "vault rm Mail --type card",
                "(--type): expected it with ssh new, vault add or vault edit | received: it with \
                 vault rm",
            ),
            (
                "ssh new laptop --name other",
                "(--name): expected it with vault edit or ssh import | received: it with ssh new",
            ),
            (
                "ssh new laptop --username ana",
                "(--username): expected it with vault add or vault edit | received: it with ssh \
                 new",
            ),
            (
                "ssh import key --no-favorite",
                "(--no-favorite): expected it with vault edit | received: it with ssh import",
            ),
            ("ssh new", "(ssh new): expected one name | received: none"),
            (
                "ssh import a b",
                "(ssh import): expected one key file | received: 2 more arguments; options that \
                 carry a value take it as --option=value",
            ),
            ("ssh new x --gate", "(--gate): expected a gate after it | received: nothing"),
        ] {
            assert_eq!(parse_line(words).unwrap_err(), error, "({words:?})");
        }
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
    fn an_ssh_key_edit_takes_its_name_notes_folder_and_policy_options() {
        assert_eq!(
            parse_all(&[
                "vault",
                "edit",
                "deploy",
                "--type",
                "ssh-key",
                "--name",
                "deploy prod",
                "--notes",
                "--folder",
                "Work/Servers",
                "--gate",
                "confirm",
                "--origins",
                "local, wsl",
                "--no-burst",
                "--reset-policy",
                "max-retain,relock-on",
                "--reset-policy",
                "prompt",
            ]),
            Ok(Command::VaultEditItem {
                item: "deploy".into(),
                changes: ItemChanges::SshKey(VaultSshKeyChanges {
                    name: Some("deploy prod".into()),
                    folder: Some("Work/Servers".into()),
                    policy: VaultSshKeyPolicy {
                        gate: Some("confirm".into()),
                        origins: Some(vec!["local".into(), "wsl".into()]),
                        burst: Some(false),
                        ..VaultSshKeyPolicy::default()
                    },
                    reset_policy: vec!["max_retain".into(), "relock_on".into(), "prompt".into()],
                    ..VaultSshKeyChanges::default()
                }),
                asked: vec![AskedSecret::Notes],
                secrets_stdin: false,
            })
        );
        // A script gives the notes on standard input, as for any other kind.
        let from_stdin = parse_line("vault edit k --type ssh-key --notes --secrets-stdin");
        assert!(
            matches!(
                &from_stdin,
                Ok(Command::VaultEditItem { asked, secrets_stdin: true, .. })
                    if asked == &[AskedSecret::Notes]
            ),
            "(--notes --secrets-stdin): expected the notes read from standard input | received: \
             {from_stdin:?}"
        );
        let no_folder = parse_line("vault edit k --type ssh-key --no-folder");
        assert!(
            matches!(
                &no_folder,
                Ok(Command::VaultEditItem { changes: ItemChanges::SshKey(changes), .. })
                    if changes.folder.as_deref() == Some("")
            ),
            "(--no-folder): expected the folder emptied | received: {no_folder:?}"
        );
        assert_eq!(
            parse_line("vault edit k --type ssh-key").unwrap_err(),
            "(vault edit k --type ssh-key): expected a field to change, such as --gate, \
             --reset-policy or --name | received: none"
        );
        assert!(
            parse_line("vault add k --type ssh-key")
                .unwrap_err()
                .contains("expected ssh new <name> or ssh import <file>"),
        );
        // What an SSH key item does not hold, and the policy on other kinds, are refused.
        let favorite = parse_line("vault edit k --type ssh-key --favorite");
        assert!(favorite.unwrap_err().contains("--favorite"));
        let on_note = parse_line("vault edit n --type note --name m --gate none");
        assert!(
            on_note.as_ref().unwrap_err().contains("vault edit --type ssh-key"),
            "(--gate on a note): received: {on_note:?}"
        );
        let on_new = parse_line("ssh new k --reset-policy gate");
        assert!(
            on_new.as_ref().unwrap_err().contains("vault edit --type ssh-key"),
            "(--reset-policy on ssh new): received: {on_new:?}"
        );
        assert!(parse_line("vault edit k --type key").unwrap_err().contains("ssh-key"));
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
                "(vault add): expected one name | received: 2 more arguments; a card number is \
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
                "(vault add): expected one name | received: 2 more arguments; a social security \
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
        assert_eq!(
            names("vault edit Mail --password --secrets-stdin"),
            Some(vec!["password".into()])
        );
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
    fn each_asked_secret_names_its_option_and_its_stdin_line() {
        let ssn = AskedSecret::IdentityField(IdentitySecret::Ssn);
        assert_eq!(
            (ssn.option(), ssn.bare_form(), ssn.stdin_name()),
            ("--identity", "--identity ssn".to_owned(), "identity ssn".to_owned())
        );
        let pin = AskedSecret::HiddenField { name: "pin".into(), index: 0 };
        assert_eq!(pin.stdin_name(), "hidden-field pin");
        assert_eq!(pin.stdin_form(), "--secrets-stdin with a line hidden-field pin=<value>");
        for (secret, line) in [
            (AskedSecret::Totp, "totp"),
            (AskedSecret::CardNumber, "number"),
            (AskedSecret::CardCode, "code"),
            (AskedSecret::Notes, "notes"),
        ] {
            assert_eq!(secret.stdin_name(), line);
            assert_eq!(secret.bare_form(), secret.option());
        }
        assert_eq!(IdentitySecret::PassportNumber.name(), "passport-number");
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
    fn a_new_item_is_named_by_its_name_whatever_its_kind() {
        let note = NewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() });
        let card = NewItem::Card(VaultCard { name: "Visa".into(), ..VaultCard::default() });
        let identity = NewItem::Identity(Box::new(VaultIdentity {
            name: "Ana".into(),
            ..VaultIdentity::default()
        }));
        assert_eq!([note.name(), card.name(), identity.name()], ["Wifi", "Visa", "Ana"]);
    }

    #[test]
    fn keepass_settings_without_an_option_shows_and_with_one_changes() {
        assert_eq!(parse_line("vault keepass settings"), Ok(Command::VaultKeepassSettings));
        assert_eq!(parse_line("--json vault keepass settings"), Ok(Command::VaultKeepassSettings));
        assert_eq!(
            parse_line(
                "vault keepass settings --name Home --description Family --cipher chacha20 --compression none --kdf argon2d --kdf-memory 128 --kdf-iterations 12 --kdf-parallelism 4 --recycle-bin off --recycle-bin-group Archive/Bin --history-max-items none --history-max-size 2"
            ),
            Ok(Command::VaultKeepassSettingsSet {
                changes: KeepassSettingsChanges {
                    name: Some("Home".into()),
                    description: Some("Family".into()),
                    cipher: Some("chacha20".into()),
                    compression: Some("none".into()),
                    kdf: Some("argon2d".into()),
                    kdf_memory_kib: Some(128 * 1024),
                    kdf_iterations: Some(12),
                    kdf_parallelism: Some(4),
                    recycle_bin: Some(false),
                    recycle_bin_group: Some("Archive/Bin".into()),
                    history_max_items: Some(-1),
                    history_max_size: Some(2 * 1024 * 1024),
                    ..KeepassSettingsChanges::default()
                },
            })
        );
        assert_eq!(
            parse_line("vault keepass settings --kdf-defaults --kdf-rounds 70000"),
            Ok(Command::VaultKeepassSettingsSet {
                changes: KeepassSettingsChanges {
                    kdf_defaults: true,
                    kdf_rounds: Some(70_000),
                    ..KeepassSettingsChanges::default()
                },
            })
        );
    }

    #[test]
    fn kdf_memory_takes_mib_or_exact_kib_so_a_shown_size_goes_back_unrounded() {
        for (given, kib) in [("64", 64 * 1024), ("64MiB", 64 * 1024), ("1536KiB", 1536)] {
            assert_eq!(
                parse_all(&["vault", "keepass", "settings", "--kdf-memory", given]),
                Ok(Command::VaultKeepassSettingsSet {
                    changes: KeepassSettingsChanges {
                        kdf_memory_kib: Some(kib),
                        ..KeepassSettingsChanges::default()
                    },
                }),
                "(--kdf-memory {given})"
            );
        }
        assert_eq!(
            parse_line("vault keepass settings --kdf-memory 1.5").unwrap_err(),
            "(--kdf-memory): expected a size in MiB, or in KiB with a KiB suffix | received: \"1.5\""
        );
    }

    #[test]
    fn keepass_settings_refuses_a_value_that_is_no_number_or_choice_and_names_it() {
        for (arguments, expected) in [
            (
                "vault keepass settings --kdf-memory lots",
                "(--kdf-memory): expected a size in MiB, or in KiB with a KiB suffix | received: \"lots\"",
            ),
            (
                "vault keepass settings --kdf-memory -1",
                "(--kdf-memory): expected a size in MiB, or in KiB with a KiB suffix | received: \"-1\"",
            ),
            (
                "vault keepass settings --recycle-bin maybe",
                "(--recycle-bin): expected on | off | received: \"maybe\"",
            ),
            (
                "vault keepass settings --recycle-bin-group",
                "(--recycle-bin-group): expected a folder path after it | received: nothing",
            ),
            (
                "vault keepass settings --history-max-items -3",
                "(--history-max-items): expected a number from 0 or none | received: \"-3\"",
            ),
            (
                "vault keepass settings --history-max-size 99999999999999999",
                "(--history-max-size): expected a number from 0 or none | received: \
                 \"99999999999999999\"",
            ),
            (
                "vault keepass settings --cipher",
                "(--cipher): expected a cipher after it | received: nothing",
            ),
        ] {
            assert_eq!(parse_line(arguments).unwrap_err(), expected, "({arguments:?})");
        }
    }

    #[test]
    fn a_settings_option_on_another_command_is_refused_naming_where_it_belongs() {
        assert_eq!(
            parse_line("vault list --cipher aes256").unwrap_err(),
            "(--cipher): expected it with vault keepass settings | received: it with vault list"
        );
        assert_eq!(
            parse_line("vault keepass change-key --kdf-defaults").unwrap_err(),
            "(--kdf-defaults): expected it with vault keepass settings | received: it with \
             vault keepass change-key"
        );
        // `--name` is the write option; settings takes it and nothing else of them.
        assert!(parse_line("vault keepass settings --notes x").is_err());
        // A word after settings is no setting: only options change them.
        assert!(parse_line("vault keepass settings extra").is_err());
    }

    #[test]
    fn the_keepass_commands_take_their_options() {
        let change = |key_file: Option<&str>, remove_key_file, keep_password| {
            Command::VaultKeepassChangeKey {
                key_file: key_file.map(str::to_owned),
                remove_key_file,
                keep_password,
            }
        };
        let cases: [(&str, Command); 7] = [
            (
                "vault keepass create vault.kdbx",
                Command::VaultKeepassCreate {
                    path: "vault.kdbx".into(),
                    key_file: None,
                    save: false,
                },
            ),
            (
                "--json vault keepass create vault.kdbx --key-file v.keyx",
                Command::VaultKeepassCreate {
                    path: "vault.kdbx".into(),
                    key_file: Some("v.keyx".into()),
                    save: false,
                },
            ),
            (
                "vault keepass create vault.kdbx --save",
                Command::VaultKeepassCreate {
                    path: "vault.kdbx".into(),
                    key_file: None,
                    save: true,
                },
            ),
            ("vault keepass change-key", change(None, false, false)),
            ("vault keepass change-key --key-file=v.keyx", change(Some("v.keyx"), false, false)),
            ("vault keepass change-key --no-key-file --keep-password", change(None, true, true)),
            (
                "vault keepass change-key --keep-password --key-file v.keyx",
                change(Some("v.keyx"), false, true),
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(parse_line(words), Ok(expected), "(arguments {words:?})");
        }
    }

    #[test]
    fn the_keepass_commands_refuse_options_that_change_nothing_or_belong_elsewhere() {
        let cases: [(&str, &str); 6] = [
            (
                "vault keepass change-key --key-file v.keyx --no-key-file",
                "(--key-file, --no-key-file): expected one of them | received: both",
            ),
            (
                "vault keepass change-key --keep-password",
                "(--keep-password): expected --key-file <file> or --no-key-file with it, a key \
                 that changes | received: neither",
            ),
            (
                "vault unlock --key-file v.keyx",
                "(--key-file): expected it with vault keepass create or vault keepass change-key \
                 | received: it with vault unlock",
            ),
            (
                "vault keepass create vault.kdbx --no-key-file",
                "(--no-key-file): expected it with vault keepass change-key | received: it with \
                 vault keepass create",
            ),
            (
                "vault keepass create",
                "(vault keepass create): expected one database file | received: none",
            ),
            (
                "vault keepass",
                "(vault keepass): expected create <file>, change-key or settings | received: none",
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(parse_line(words).unwrap_err(), expected, "(arguments {words:?})");
        }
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

    #[test]
    fn vault_list_in_notes_needs_a_search_and_not_the_trash() {
        assert_eq!(
            parse_line("vault list pin --in-notes"),
            Ok(Command::VaultList {
                search: Some("pin".into()),
                in_notes: true,
                trash: false,
                folder: None,
            })
        );
        for line in
            ["vault list --in-notes", "vault list pin --in-notes --trash", "status --in-notes"]
        {
            let error = parse_line(line).unwrap_err();
            assert!(
                error.starts_with("(--in-notes): expected it with vault list <search>"),
                "({line}) received: {error}"
            );
        }
    }

    #[test]
    fn vault_import_reads_the_format_off_the_file_and_takes_a_column_mapping() {
        assert_eq!(
            parse_line("vault import export.json --dry-run"),
            Ok(Command::VaultImport {
                file: "export.json".into(),
                format: VaultImportFormat::BitwardenJson,
                columns: Vec::new(),
                duplicates: false,
                dry_run: true,
            })
        );
        assert_eq!(
            parse_line("vault import dump.txt --format csv --column name=Title --duplicates"),
            Ok(Command::VaultImport {
                file: "dump.txt".into(),
                format: VaultImportFormat::Csv,
                columns: vec![VaultImportColumn { field: "name".into(), header: "Title".into() }],
                duplicates: true,
                dry_run: false,
            })
        );
    }

    #[test]
    fn vault_import_refuses_what_it_cannot_read_and_options_of_other_commands() {
        for (line, expected) in [
            (
                "vault import dump.txt",
                "(vault import dump.txt): expected a .json or .csv file, or --format | received: \
                 neither",
            ),
            (
                "vault import a.csv --format xml",
                "(--format): expected bitwarden-json | csv | received: \"xml\"",
            ),
            (
                "vault import a.json --column name=Title",
                "(--column): expected it with a CSV file | received: a Bitwarden JSON export",
            ),
            (
                "vault import a.csv --column name",
                "(--column): expected field=header, such as name=Title | received: \"name\"",
            ),
        ] {
            assert_eq!(parse_line(line), Err(expected.to_owned()), "({line})");
        }
        let misplaced = parse_line("vault list --duplicates").unwrap_err();
        assert!(misplaced.contains("vault import"), "{misplaced}");
    }

    #[test]
    fn vault_export_reads_the_format_off_the_file_and_is_encrypted_unless_asked() {
        let export = |file: &str, format, unencrypted| {
            Ok(Command::VaultExport { file: file.into(), format, unencrypted })
        };
        assert_eq!(
            parse_line("vault export out.json"),
            export("out.json", VaultExportFormat::BitwardenJson, false)
        );
        assert_eq!(
            parse_line("vault export out.kdbx"),
            export("out.kdbx", VaultExportFormat::Keepass, false)
        );
        assert_eq!(
            parse_line("vault export out --format bitwarden-json --unencrypted"),
            export("out", VaultExportFormat::BitwardenJson, true)
        );
    }

    #[test]
    fn vault_export_refuses_what_is_not_an_export() {
        for (line, expected) in [
            (
                "vault export out",
                "(vault export out): expected a .json or .kdbx file, or --format | received: \
                 neither",
            ),
            (
                "vault export out.csv --format csv",
                "(--format): expected bitwarden-json | keepass | received: \"csv\"",
            ),
            (
                "vault export out.kdbx --unencrypted",
                "(--unencrypted): expected it with a Bitwarden JSON export | received: a KeePass \
                 database, which is always encrypted",
            ),
            (
                "vault export out.json --dry-run",
                "(--dry-run): expected it with vault import | received: it with vault export",
            ),
            (
                "vault import in.json --unencrypted",
                "(--unencrypted): expected it with vault export | received: it with vault import",
            ),
        ] {
            assert_eq!(parse_line(line), Err(expected.to_owned()), "({line})");
        }
        let misplaced = parse_line("vault list --unencrypted").unwrap_err();
        assert!(misplaced.contains("vault export"), "{misplaced}");
    }

    #[test]
    fn vault_folder_create_takes_a_name_and_the_folder_it_goes_into() {
        assert_eq!(
            parse_line("vault folder create Work/Mail"),
            Ok(Command::VaultFolderCreate { name: "Work/Mail".into(), into: None })
        );
        assert_eq!(
            parse_line("vault folder create Racks --into Work"),
            Ok(Command::VaultFolderCreate { name: "Racks".into(), into: Some("Work".into()) })
        );
        assert_eq!(
            parse_line("vault folder create"),
            Err("(vault folder create): expected one folder name | received: none".into())
        );
    }

    #[test]
    fn vault_attachment_get_takes_an_item_a_name_and_an_output() {
        let get = |force| {
            Ok(Command::VaultAttachmentGet {
                item: "GitHub".into(),
                attachment: "codes.txt".into(),
                output: "saved.txt".into(),
                force,
            })
        };
        let line = "vault attachment get GitHub codes.txt --output saved.txt";
        assert_eq!(parse_line(line), get(false));
        assert_eq!(parse_line(&format!("{line} --force")), get(true));
        let error = parse_line("vault attachment get GitHub codes.txt").unwrap_err();
        assert!(error.contains("expected --output <file>"), "received: {error}");
        let error = parse_line("vault list --output saved.txt").unwrap_err();
        assert!(error.starts_with("(--output)"), "received: {error}");
    }
}
