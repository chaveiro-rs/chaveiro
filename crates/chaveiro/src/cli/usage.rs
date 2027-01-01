// SPDX-License-Identifier: GPL-3.0-or-later

//! The usage text that `chaveiro help` prints, laid out in columns.

use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::tr;

use crate::command_table::commands_that;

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

/// `names` separated by commas, in lines no wider than a description of the usage text.
fn wrapped_list(names: &[&str]) -> String {
    const WIDTH: usize = 66;
    let mut out = String::new();
    let mut column = 0;
    for (index, name) in names.iter().enumerate() {
        if index > 0 {
            out.push(',');
            let fits = column + name.len() + 3 <= WIDTH;
            out.push(if fits { ' ' } else { '\n' });
            column = if fits { column + 2 } else { 0 };
        }
        out.push_str(name);
        column += name.len();
    }
    out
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
        (
            "  git-credential get|store|erase",
            tr!("Git's credential helper: get hands Git the login that matches the\n\
                 address; store and erase do nothing"),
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
        ("  help", tr!("Print this help")),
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
    let json = tr!(
        "Print machine-readable JSON, with one of these commands:\n{commands}",
        commands = wrapped_list(&commands_that(|row| row.takes_json))
    );
    let options = [
        (
            "      --vault <name>",
            tr!("The vault the command acts on, by its name in the configuration;\n\
                 without it, the vault called default, or the only one. vault lock\n\
                 without it locks every vault"),
        ),
        ("      --json", json.as_str()),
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

#[cfg(test)]
mod tests;
