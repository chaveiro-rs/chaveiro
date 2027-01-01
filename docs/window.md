# The password manager window

`chaveiro-gui` shows the items of your vault, the SSH keys the agent serves, and what used
them. It is a client of the running `chaveiro-agent`, like the `chaveiro` command: it asks
the agent for what it shows, and the agent decides what to release. The master password is
never typed in this window; logging in and unlocking open the agent's own
[dialog](approval-dialog.md).

```sh
chaveiro gui
```

`chaveiro gui` asks the agent to open its window, or to bring it forward if it is open. The
agent starts `chaveiro-gui` from the directory it runs from, and treats that one process as
its own: a field behind `cli_gate = "confirm"` shows in it without the dialog, because the
click in the window is the confirmation. [Security](security.md#the-agents-window) says why
that holds and where it stops. Starting `chaveiro-gui` by hand gives an ordinary client,
which gets the dialog like the `chaveiro` command. When the agent stops, or its process
ends without stopping (`chaveiro stop --force`, a crash), the window it started takes any
secret it copied off the clipboard and closes, tray icon included; a window started by hand
stays and waits for the agent.

## The tray

The window the agent starts puts an icon in the tray: the notification area on Windows, a
StatusNotifierItem on Linux. The icon is a padlock, closed on grey while everything is
locked and open on brass while the vault or a key is unlocked. A click opens the window;
the menu holds:

- **Open chaveiro**;
- **Settings**, which opens the window on its [Settings page](#settings);
- one line on how things are, such as "Vault unlocked · 2 keys unlocked" (with several
  vaults, "1 of 2 vaults unlocked · 2 keys unlocked"), which ends with
  "update installed, restart needed" when an update replaced the agent's program while it
  ran;
- **Lock all**, which locks every vault and every key, when something is unlocked;
- **Quit window (the agent keeps running)**, which ends the window's process. The agent
  and its keys stay; `chaveiro gui` opens the window again.

Closing the window hides it in the tray. Every value it showed is hidden first, as when the
vault locks, and a value on its way does not show. A copied secret still leaves the
clipboard on time. Hidden, the window neither redraws nor reads the agent on a timer: it
hears the agent's events and reads only what they say changed, to keep the icon current.
The tray's Open and `chaveiro gui` bring it back at once, where it was. A window that
showed, copied or took a secret is the exception: once hidden, and once a copied secret
has left the clipboard, the agent starts a new window in the tray in its place, and the
old process ends, so nothing of the secret stays in its memory. That window comes back
with the same size and panes, on the section and item it starts on. See
[The agent's window](security.md#the-agents-window).

Without a tray (GNOME without the *AppIndicator and KStatusNotifierItem Support*
extension, WSLg, a desktop with only an X11 tray), there is no icon and closing the window
closes it. While a secret it copied is still on the clipboard, its process stays, with no
window, until the copy is cleared: what was shown or typed is wiped as in the tray, the
shortcut is free, and `chaveiro gui` opens the same window again. The window asks D-Bus
whether a StatusNotifierItem host is there when it starts; a host that comes up later is
not noticed until the window starts again.

`tray = false` under [`[window]`](configuration.md#window) leaves the icon out, and
`start_in_tray = true` has the agent start its window hidden in the tray when it starts,
so the first `chaveiro gui` shows it at once; without a tray that window ends by itself. A
`chaveiro-gui` started by hand has no icon: it is not the agent's window, and a second icon
beside the agent's would say nothing new. `chaveiro-gui --tray` gives it one, to try the
tray on a fixture.

### A shortcut from any program

`shortcut = "Ctrl+Alt+K"` under [`[window]`](configuration.md#window), or **Global shortcut**
on the [Settings page](#settings), is off until you set it. Pressed in any program, it brings
the window forward with the keyboard in the vault's search. A form left open stays as it is.

The window takes the shortcut, not the agent: it is what the shortcut shows, it can say on
its Settings page why it could not have it, and the process that holds your keys then has no
connection to the display server. So it works while the window the agent started runs, hidden
in the tray included. With `start_in_tray = true` that is from login on. A hidden window that
held a secret is [replaced by a new process](security.md#the-agents-window): the old one keeps
the shortcut until the new one has taken over (on Wayland it lets go first), so a press
meanwhile brings the window up, without the offer to type into the program in front. Only a
press in the instant between the two is lost.

- **Windows** and **X11**: a system hot key. One another program holds is reported under the
  field, and asked for again for a few seconds, then as the window checks on the agent.
- **Wayland**: the desktop's global shortcuts portal. The desktop may ask you about it and
  may let you pick other keys. A desktop without the portal is reported under the field.
  Bringing a window forward is up to the compositor, which may only mark it instead.
- **macOS**: a system hot key; no Accessibility permission.

### Typing into the program in front

With `auto_type = true` under [`[window]`](configuration.md#window), or **Type into programs**
on the [Settings page](#settings), the window can type a login into the program you pressed the
shortcut in. It is off until you turn it on, and turning it on is
[asked about first](security.md#reloading-the-configuration).

Press the shortcut in a sign-in form, search, and the selected login shows **Type into
"<window title>"**:

- `Ctrl+Enter` types the user name, Tab, then the password.
- `Ctrl+Shift+Enter` types the password alone.

It never presses Enter: you send the form. Plain `Enter` goes to the item's fields as always.

The offer is there only after the shortcut, and only when another program was in front, not one
of chaveiro's own windows or dialogs. It lasts 60 seconds, and ends once used, once the window
is hidden, or once you leave it for another program for more than half a second. A login with
no password, or whose password its organization hides, is not offered; one with no user name
offers the password.

The agent releases the password as it does for a copy, with the same dialog, master password
re-prompt and audit record; a password already shown in the window is typed without asking
again. Then the window hides in the tray (without a tray it minimizes), brings the program
forward and waits up to 2 seconds for that window to have the keyboard, and up to 3 seconds for
you to let go of `Ctrl`, `Shift`, `Alt` and the system key. It checks both before each key. If
another window takes the keyboard it stops at once and comes back saying whether anything was
typed; it does not resume.

It types into whatever has the keyboard *inside* that window. It cannot tell a password box
from a chat box or an address bar, so click into the user name field first, or the password
field for the password alone.

A user name or password holding a control character (a newline, a tab) is refused before
anything is typed, since that character would act as a key. KeePass auto-type sequences are not
used; they stay in the database as they are.

- **Windows**: a program running elevated is refused, because Windows silently drops what a
  lower program types into it. Characters are sent as Unicode, which a few programs (some games
  and remote desktop clients) ignore.
- **X11**: XTEST, to the window the window manager names as active. A character the keyboard
  layout lacks is bound to an unused key code while typing, and the keymap is put back after;
  Caps Lock is turned off and back on. A window that does not say which process it belongs to
  is not offered.
- **Wayland**: not offered. A program cannot ask which window has the keyboard, so there is
  nothing to check.
- **macOS**: not supported yet; the Settings page says so.

## What it shows

A sidebar holds the three sections and, at its foot, how things are: whether the agent runs,
whether the vault is unlocked and when it last synced, and a **problems** line when the
agent reports something not working (a sync that failed, a key file it cannot read, no way
to show its dialog). Clicking that line lists them, and so does `Enter` or `Space` once
`Tab` has brought the keyboard to it: the arrows then go from problem to problem, and `Esc`
closes the list with the keyboard back on the line. The list also carries the vault's key
derivation warnings, under `kdf`, as `chaveiro vault` shows them.

The dividers between the columns are dragged to resize them, and a double click puts a
column's own width back. From the keyboard, `Tab` reaches each divider, `←` and `→` move it
and `Enter` or `Space` reset it. `Tab` reaches each entry of the sidebar too, and `Enter` or
`Space` chooses it.

When the server ended the session of a vault that is locked or unlocked, the problem says it
wants a new login before it syncs again, and a **Log in** button stands under the problems
line. It asks for the master password in the agent's dialog, as the logged-out screen does,
and keeps the offline copy. Cancelling the dialog leaves the vault as it was.

When an update replaced the agent's program while it ran, the agent's line in that footer
says "Update installed, restart needed". It is not in the problems list: the agent works,
and a restart (`chaveiro stop`, then start `chaveiro-agent`) loads the new version.

When the agent's daily check found a newer release (`update_available` in its status, the
one `chaveiro status` reports), the same line says "Update 0.2.0 available" under the
agent's version, and the [Settings page](#settings) shows in its **Updates** group the
version and the command to run in a terminal, `chaveiro update check`, which says how this
install is updated ([Updates](command-line.md#updates)). It is not in the problems
list either. The window installs nothing itself.

**Setting up a vault.** An agent with no vault shows a form instead: **A server** (its
address, and the account's email if you want the configuration to name it), **An existing
KeePass file** (its path, and its key file if it has one) or **A new KeePass database**. A
path is absolute or starts with `~/`. For a new database the agent first asks for its
master password in its own dialog. It then asks you to approve the new vault, writes
`[vault]` at the end of the configuration file and opens the vault without a restart, and
the same screen goes on to the login or the unlock. Only the first vault is set up this
way ([Setting up the first vault](security.md#setting-up-the-first-vault)). An agent
older than the form gets the words to edit the file instead.

**Vault.** Depending on the vault, one of:

- a **Log in** button. With an `email` under `[vault]` in the configuration the agent uses
  it; without one, the window asks for it first. The password goes in the agent's dialog.
- an **Unlock** button, for a vault that is logged in and locked.
- the items, beside the selected item's fields.
- for a [KeePass database](configuration.md#vault) that the agent cannot read (the file is
  missing or damaged), **The database is unavailable** and the agent's reason. There is no
  button: no one can log in to a file.

Favorites come first, marked with a star, then the rest by name. The list searches as you
type, in the window: names, user names and websites, in any case, every word anywhere.
Names that start with what you typed come first; the rest keep the list's order. Nothing is
sent to the agent per keystroke. The search stays when you visit another section and come
back, and the box shows it. A lock, a log out or an agent that stops clears it, so the
vault comes back with the whole list.

Notes and custom fields are secrets, so typing does not read them. **Search notes and
fields too**, under the box while something is typed, has the agent search them once and
adds what it finds to the list, until the search changes. It searches the vault shown, not
hidden fields, and not items with the master password re-prompt. With `cli_gate = "master"`
the agent asks for the master password first.

A vault with folders gets a
folder choice beside the search, which narrows the list and the search to one folder, or to
the items in none.

**Several vaults.** When the agent serves [several vaults](configuration.md#several-vaults),
the sidebar lists each by its name in place of the one **Vault** entry, with its state:
**Locked**, **Logged out**, or the count of its items once it is unlocked. Clicking one shows
it, and its **Log in**, **Unlock**, **Lock**, **Sync**, quick unlock, items, folders and
trash are that vault's; **New login**, **Edit**, the trash button and **Restore** change it.
`Ctrl+Alt+1` to `Ctrl+Alt+9` choose the first nine (`Tab` reaches all of them), and `Ctrl+1`
goes back to the vault shown. While a form or the new key form is open, or a dialog of the
vault shown is up, another vault is not chosen. Typed words search every unlocked vault,
vault by vault in the order of the file, each row naming its vault; typing while the vault shown is locked opens
the search in the first unlocked one. Selecting an item of another vault, with a click or
the arrows, shows that vault, with the search and the order of the list kept. A locked
vault is never searched and never unlocked by a search: choose it in the sidebar and unlock
it there. A folder or the trash narrows the list to the vault shown. **Lock all** locks
every vault, even while a dialog of the vault shown is up, and the new key form names the
vault the key goes to. Beside one vault, the window looks as it always has.

The fields of an item are those the command line names (see
[`chaveiro vault get`](command-line.md)): user name, password, one-time code, website and
notes for a login, number and code for a card, and so on. User names and websites come with
the list and show at once. Every other field shows as dots until you ask for it. A field the
item holds nothing in says "Not set" and has no buttons: the agent lists which fields hold a
value, never the values. An agent too old to list them leaves every field its buttons, and
says "Not set" when asked. A button that is only an icon, such as a field's eye and copy,
names itself in a hint after the pointer rests on it for half a second.

**Open**, beside Copy on the website field (`Ctrl+O`), opens the address in your browser.
A login with several addresses shows them whole in a menu; choose one with a click, or the
arrows and `Enter`. Only some addresses can be opened, and the button is absent when none
of a login's can ([Opening an address](security.md#opening-an-address)).

**New login** (`Ctrl+N`) in the toolbar, with the arrow beside it for the other kinds, and
**Edit** (`Ctrl+E`) and the trash button beside a selected item, change the vault; see
[Changing items](#changing-items). The folder filter ends with **Trash**, which lists what
was moved there; see [The trash](#the-trash).

**Quick unlock: on/off**, in the toolbar before **Sync** and under **Unlock** on the locked
screen, turns [quick unlock](security.md#quick-unlock) with Windows Hello (Touch ID on a
Mac) on or off. Turning
it on needs an unlocked vault and opens the agent's dialog, which says what it gives up and
takes the master password; turning it off works locked too. Where Windows Hello cannot run
(another system, a remote desktop session, Windows Hello not set up), the button is greyed
and its hint says why; `Tab` still reaches it then, and shows the hint. While it is on, the
hint says when it turns off; after that, the button shows it off until you turn it on again.
An agent older than quick unlock shows no button.

**A KeePass database** has no account or server, and the window shows only what it can do.
The locked screen and the sidebar name the file (`KeePass database ~/work.kdbx`), and the
agent asks for its master password. There is no **Log in** or **Sync** (`Ctrl+R` does
nothing in the vault): they are absent, not greyed. **New login**, **Edit**, the trash
button, **Restore**, **Trash** in the folder filter and **New key** (`N`) work as for an
account, and write to the file as [`chaveiro vault add`, `edit`, `rm` and
`restore`](command-line.md#a-keepass-database) do, with the same dialog and the same
limits: logins, notes, cards, identities and SSH keys, no favorite. A card or an identity is
an entry with one string per field, which KeePassXC shows as its attributes; an agent older
than that refuses them, and the New menu then offers no card or identity. The folder of a form is
the entry's group path, such as `Work/Servers`, and the groups it lacks are made; **New key**
puts the key in the root group. An entry that holds an SSH key opens
[a form of its own](#changing-items) under **Edit**; an entry in the recycle bin shows no
**Edit**. When a save
meets another program's save of the same fields, the window shows the agent's reason and
the file is as the other program left it. In a database whose recycle bin is turned off,
the trash button deletes the entry for good, and the window says so before it asks: the
button reads **Delete for good**, the line that waits for the dialog reads "Approve in the
chaveiro dialog to delete … for good…", withdrawing it says nothing was deleted, and the
agent's dialog and the notice after it say the entry cannot be restored. The agent reports
this in `vault-status` (`trash_deletes_for_good`), so an older agent reads as a move to the
trash.
[Quick unlock](security.md#quick-unlock) works as for an account. The agent reads the
file again when it changes, and the list follows. Reading, searching and copying fields,
and the SSH keys of the file, work as for an account. With an agent that does not write
to databases yet, the window offers none of the writes. The folders of the file, empty ones
and those in the recycle bin included, can be renamed, moved, removed and restored; see
[Folders](#folders). An entry's earlier
versions can be listed and brought back, and the recycle bin emptied for good; see [The
earlier versions of an item](#earlier-versions-of-an-item) and [The trash](#the-trash).

**SSH keys.** Every key the agent serves: its name, type and fingerprint, whether it lives in
a key file or the vault, whether it is unlocked and for how long, what each use requires,
and where requests may come from. A key that offers [signing
sessions](configuration.md#signing-sessions) says so with the longest one, and a session in
force says which program signs without asking and for how long. Each key has buttons to copy its public key or
fingerprint, and to lock it; **Lock all** locks every key. A locked key file that its policy
keeps unlocked for a while has an **Unlock** button: the agent asks for its passphrase in its
dialog, the window waits without a timeout of its own, and the card then shows how long the
key stays unlocked. A key whose gate asks for its secret at every use, one whose `max_retain`
is `never`, a file without a passphrase (`allow_unencrypted`, nothing to unlock), and a
vault key (which unlocks with the vault) have none.

A key with an SSH [certificate](configuration.md#certificates) has one more line: its
principals and when it ends (`Certificate · alice, deploy · expires in 3d 4h`, `no expiry`,
or `any user` for a certificate with no principals). A certificate that has ended, has not
begun, or cannot be used reads `expired 2h ago, not offered`, `valid in 10m, not offered
yet` or `Certificate not offered: <why>`, and the line turns to the warning colour, as it
does when the certificate ends within a day. A key with no certificate has no such line.

## Changing items

**New login** opens a form in the item's place: name, user name, password, one-time code
(TOTP, as a Base32 secret or an `otpauth://` URI), websites, notes, custom fields and
favorite. Only the name is required. The password field hides what you type; the eye shows
it. **Generate** (`Ctrl+G`) opens the generator under it: a length from 4 to 128 and the
classes of characters, with "Avoid look-alikes" off by default. The agent makes the password
(as `chaveiro vault generate` does), and each change of the rules asks it for a new one;
**Again** asks for another with the same rules.

**Edit** opens the same form on the selected login, filled with what the list already
shows: name, user name, websites, favorite, and its custom fields with their kinds (text,
hidden, checkbox, linked). Secrets are
never fetched for it. The password, the code, the notes and each custom field's value say
"Unchanged" when the item holds one, and keep the item's value unless you
type a new one; the **×** beside one (Remove, to a screen reader) empties it on save. The box at the bottom names what
Save would change ("Save changes to: user name and password."), and Save stays off until
something changed. Save sends only those fields: the agent edits the item and leaves
everything else as it was, attachments, history and fields the window does not show
included. A custom field the item already has keeps its name and its kind: a checkbox
offers Unchanged, On and Off instead of a value, and a linked field is listed only, to be
changed or removed in the web vault. The agent finds a field by its name, so two fields
of one name the item already has are changed or removed in the web vault too: a change
to one shows as a problem and keeps Save off, and a move keeps the two in their order. A new
field needs a name no other field has. A new field is Text, Hidden or Checkbox; an agent older than
field kinds offers only Text and Hidden.

The **Folder** field under the name puts the item in a folder, typed by its name: an
account's folder by its name (the [folders list](#folders) makes new ones), or for a
KeePass database a group path such as `Work/Servers`. An edit starts from the folder the
list shows; emptying the field takes the item out of its folder. The summary and the
dialog name the folder. An agent older than `vault-folder` would save the item where it
was, so with it the form shows no Folder field.

The arrows beside a custom field (Move up and Move down, to a screen reader, with the
field's name) move it one place; after a move the keyboard stays on the arrow, beside the
field that moved. A new item is saved with its fields in the order shown, and an edit
sends the new order with the rest, named "custom field order" in the summary and in the
dialog. A linked field moves too. An agent older than `vault-field-order` would save the
edit and keep the old order, so with it an edit shows no arrows.

Save hands the form to the agent, which asks in its dialog, as `chaveiro vault add` and
`chaveiro vault edit` do: a click, or the master password, as `cli_gate` has it. While the
dialog is up the form keeps what you typed, takes no change, and says "Approve in the
chaveiro dialog to save…". `Escape` or **Withdraw** then hangs up the request, which closes
the dialog; an approval given a moment before still stands, and the list shows it. Once
saved, the form closes, the list reads the items again, and the new or edited login is
selected.

The trash button (`Delete` in an item's fields) moves the selected login to the trash; the
web vault can restore it. The agent's dialog is the only confirmation. While it is up the
item's place says what it waits for, with **Withdraw**. After the move the next item in the
list is selected, or the one before it at the end of the list.

When a change does not go through, the form stays open with what you typed and says why:

- denied or dismissed in the dialog: "Not saved: denied in the dialog.";
- changed on another device since the last sync: sync (`Ctrl+R`), then make the change again;
- gone from the vault meanwhile: the list reads the items again;
- the vault locked or logged out meanwhile: unlock, then save again.

When your account may add to a collection of an organization, the form of a new login, note,
card or identity lists those collections under **Save in**. Check one or more of the same
organization to save the item there instead of your own vault; everybody with access to them
sees it, and the dialog says so. Checking a collection of another organization unchecks the
rest.

A login an organization owns is edited, trashed or restored when your access to its collections
allows it; the dialog names the organization. Some logins the agent will not change, such as
a shared one you may only view. The list says
which, so Edit and the trash button are off on that login from the start, with the agent's
reason under its name; when only one of them is refused, the other stays on and the line
says which is off. An agent older than that list says nothing up front: the window learns
from the first refusal instead. Logins, secure notes, cards and identities can be changed
here, and the SSH key entries of a KeePass database; other kinds say so.

An SSH key entry of a KeePass database opens a form of its own: its name, its folder, its
notes, and its policy (Approval, Kept for, At most, Answers, Locks on, Dialog, Burst), one
setting per line. The list does not carry the settings, so each reads "Unchanged" until
you type or choose one; the **×** beside a setting the entry carries takes its
`chaveiro.*` field off, so the key gets the default for it. The form has no favorite and
no custom fields, and never changes the key or its `KeeAgent.settings` attachment. The
dialog lists each setting that changes as an [edit of a key's
policy](#editing-a-keys-policy) does, and marks one that loosens the key; a loosening
change needs the master password. Once saved, the
agent serves the key under the new policy. An account's SSH key item is not edited here:
the agent's reason says the account edits logins, secure notes, cards and identities. An
agent older than `vault-edit-ssh-key` offers no form for an SSH key.

The agent's status lists the requests it understands. An agent that does not list the
writes leaves New login, Edit and the trash button off with "This agent is older than the
window and cannot change the vault. Restart it with the new version to create and edit
logins here." An agent older than that list is asked once per connection, with a
throwaway generated password, and one that does not know it turns them off the same way.
A write that still comes back unknown turns them off too.

The trash button also moves SSH key items to the trash when the agent lists them as
trashable; Edit stays for the kinds above. With an agent older than that list, only logins.

### Moving an item to another vault

With two or more vaults unlocked, **Move to** beside a selected item lists the other unlocked
vaults that take writes. Picking one sends the move to the agent, which does it as
[`chaveiro vault move`](command-line.md#moving-an-item-to-another-vault) does. Its dialog names both
vaults, what changes on the way and what stays behind. When the agent writes the copy, the
item leaves the list and the window names both vaults. The original goes to its vault's
trash, or is deleted for good when that vault has no trash. While the dialog is up,
**Withdraw** hangs up the request and the notice says nothing was moved to the other vault
and the item stays in its own.

The window shows the agent's words when a move fails. A refusal ("not carried", "named by
an entry", and the like) changes nothing. When the copy did not read back as written, the
original stays where it was. In two cases the item ends up in both vaults, and the notice
is red: the original could not be removed, or it changed while the copy was written and the
agent kept it. Compare the two copies and remove one yourself. When something else
removed the original during the move, the notice says the item is in the other vault only.
When the other vault did not answer the write of the copy, or the agent's answer was lost,
the other vault may hold a copy even so: the notice names it and asks you to sync it and
look there before you try again. When the window could not reach the agent at all, nothing
was written, and the notice says only that. A locked vault is named too. Move to is absent with one
vault, beside a locked vault, in the trash, and with an agent that does not list
`vault-move`.

The form keeps typed secrets in memory that is wiped when it closes, and clears them from
the window's fields then. Closing the form, locking the vault and hiding the window in the
tray all close it, unless its dialog is up.

#### Merging into an item of the other vault

Where the selected item is a login, a secure note, a card, an identity or an SSH key item and the agent lists
`vault-merge-preview`, choosing a vault in **Move to** opens a second step with two lines:
**As a new item**, which moves as described above, and **Into an item…**, which merges the
item into one the vault already holds, as
[`chaveiro vault move --into`](command-line.md#merging-into-an-item-of-the-other-vault)
does. The window checks the capability before it sends `into` or any pick: an agent without
it would move the item as a new one and ignore the target, so with such an agent the menu
has no second step and Move to works as before. `Escape` goes back from the second step to
the vaults, and closes the menu from the first.

**Into an item…** replaces the detail with the merge panel. Its first step lists the other
vault's items of the same type (logins for a login, cards for a card, and so on), the
one with the same name first and selected. `Up` and `Down` move the selection, `Enter` or
**Compare** reads the comparison with it, and `Escape` or **Close** closes the panel. The
list comes from the items the window already holds for that vault, so it asks the agent
nothing.

The second step has a row for each field either item holds: the user name, the password,
the one-time password (TOTP), the notes, the fields of a card or an identity (card number,
expiry date, first name, address and the rest), each URL and each custom field. A row says where
the field is: in both, only in the item you move (it comes over into the target), or only
in the target (it stays). Where both hold it, the row says "same" or "differs". The window
never shows, and the agent's comparison never carries, the value of any field: a password
is not read to compare it. A row that differs takes a pick of **Moved item**, **Target** or
**Both**, with the meaning the table of the command line gives. **Target** keeps the
password the moved item loses in the target's history, and its TOTP secret, hidden fields,
card number, card security code and social security, passport or licence number as hidden
fields of the target (with them, a card's expiry and cardholder as shown fields, so the
number stays usable); its user name, notes, text fields, checkboxes and the other fields of
a card or an identity are left out, and the agent's dialog lists each by name under "Not
moved". A pick of **Moved item** on a secret of the target (a card number, an identity's
number, a TOTP secret or a hidden field) overwrites it. A KeePass entry keeps the old value
in its history; where nothing does, the dialog lists it under "Replaced", with the note that
the old value is not kept anywhere. **Tab** moves
through the picks and `Space` chooses one. **Back** or `Escape` returns to the list, for another item.

**Merge** stays off while a field that differs has no pick, and the note under the rows
says how many remain. When it is on, it sends the move with the target and exactly the
picks made. The agent asks in its own dialog, naming the item it merges into and what
changes in it; the footer says so, and **Withdraw** (or `Escape`) hangs up and closes that
dialog. Afterward the original is in its vault's trash (or deleted for good where there is
none), the notice names both items, and the panel closes. A merge that is refused leaves the
panel open and says why, naming the cause:

- `conflict`: an item changed since the comparison. Nothing changed; the window reads the
  comparison again and drops the picks, so pick again.
- `invalid-pick`: the picks no longer match the fields that differ. Same handling.
- `not-mergeable`: an item merges only into one of its own kind, and two SSH key items
  only when they hold the same key and the same `chaveiro.*` policy (the target must be in a
  KeePass database, since an account does not edit SSH key items). Neither item may hold
  two fields of one name, or one already named like a value the picks set aside
  (`password (from home)` for a pick of **Both** on the password).

Any other refusal is worded as for a move to a new item.

### Notes, cards and identities

The arrow beside **New login** (`Ctrl+Shift+N`) opens a menu: Login, Secure note, Card and
Identity. The arrow keys move through it, `Enter` chooses, and `Escape` closes it and puts
the keyboard back on the arrow. Each opens its form in the item's place, with the name,
folder, favorite, Save and Withdraw of the login form, and the same dialog:

- **Secure note**: its text, on several lines.
- **Card**: cardholder, brand (the list the official clients offer), number, expiry month
  and year, security code and notes. The window checks what you type without stopping
  Save: a number of digits only, and whether it passes the Luhn check most card numbers
  pass; a month from 1 to 12; a year of four digits.
- **Identity**: title, first, middle and last name, user name and company; email and phone;
  three address lines, city, state, postal code and country; social security, passport and
  licence numbers; notes.

The card number and code, the three identity numbers and the notes are secrets: they hide
what you type, and on Edit say "Unchanged" with the **×** to empty them, as a login's
password does. **Edit** opens the form of the item's own kind, with its other fields filled
in from the list: emptying one, or choosing None, clears it on save. A title or brand typed
in another client, which the form does not offer, is the last choice and is kept unless you
choose another. An agent older than these lists carries none of them: with it, only the
brand shows (from "Visa, \*1234"), and the rest read "Unchanged" and are kept unless you
type a new value.

Under the fields of its kind, each form has the login form's **Custom fields**, which work
the same way: **Add a field**, a name, a kind and a value for a new one, a value or On and
Off over "Unchanged" for one the item has, the arrows to move one, and the **×** to remove
one. A linked field,
which another client can put on a card or an identity, is listed only.

An agent that does not list a kind's requests leaves it out of the menu; one older than all
of them leaves Login alone, and edits and trashes only logins and SSH keys.

## The trash

**Trash**, last in the folder filter (`Ctrl+Shift+T` shows it and goes back), lists the
items in the vault's trash, read from the agent when it opens. Search works in it as in the
vault. An item there shows its name and kind, with **Restore** (`Ctrl+Shift+R`, or `Enter`
in its details) in place of Edit and the trash button. Restore goes through the agent's
dialog, as any write does, and waits with **Withdraw**. Once restored, the window goes back
to the vault's items and selects the item. SSH key items come back the same way; the window
asks nothing of its own. New items and edits are off while the trash is shown. An agent
that does not list `vault-trashed` and `vault-restore` leaves Trash out of the filter.

While the trash is shown the toolbar also has **Empty the recycle bin**, as `chaveiro vault
trash empty` does: it deletes what the trash holds for good. In a
[KeePass database](#what-it-shows) the folders in the bin go too, and the deletions are
recorded in the file as KeePassXC does, so a program that syncs the file deletes them as
well. In a Bitwarden account an organization's items stay. The agent's dialog says how many
items and folders go, starts on the answer that keeps them, and waits with **Withdraw** in
the button's place. Once it went through, the window reads the trash again and says how many
were deleted.

A trashed item of a Bitwarden account also has **Delete for good** beside **Restore**
(or the Delete key), as `chaveiro vault trash delete` does. The agent's dialog is the
confirmation and starts on Deny. Both are absent for a source that is only read and for an
agent that does not list `vault-trash-empty` and, for a Bitwarden account, `vault-delete`,
and are off while another write waits.

## Folders

The **Folders** button in the toolbar of an unlocked vault opens a list of its folders in the
detail's place, and closes it again (`Esc` does too). The folder filter beside the search is built from the
items, so it cannot show a folder with nothing in it or one in the recycle bin; this list is
what the agent reads from the vault, `chaveiro vault folder list` too. Subfolders sit under
their folder, each with the count of items it holds, subfolders included, and the folders in
the recycle bin come last, marked as such. Opening the panel while the list is filtered to a
folder selects that folder.

**New folder** makes one, at the top level in a database. A Bitwarden account's folders are
only names: a `/` shows one under another that exists, **Rename** takes the whole name,
there is no **Move to** or **Restore**, and **Delete folder** deletes the folder, keeps its
items in no folder and cannot be undone.

Select a folder to change it:

- **Rename** takes one name, with no `/` and not empty. The window says so under the box and
  keeps the button off until the name fits and differs from the folder's own.
- **Move to** lists the top level and every other folder, leaving out the folder, its
  subfolders, the folder it is in, and any folder that already holds one of the same name.
- **Move to the recycle bin** removes the folder and what it holds. In a database whose
  recycle bin is turned off the button reads **Delete for good**, and the line under it
  says the items cannot be restored.
- **Restore** is all a folder in the recycle bin offers: it goes back to the folder it was
  removed from, with its items.

Each change goes through the agent's dialog, as any write does, and waits with **Withdraw**
(`Esc`). Once it went through, the window reads the folders and the items again and shows
what was done, or the agent's reason when it refused, for instance when another program
changed the file meanwhile and nothing was written. A change that was withdrawn but already
approved still shows its result. The buttons are off while a change waits, and in a vault
that cannot be written to: a database an older agent only reads still lists its folders.
Where the agent lacks one of the requests, that button is off; with an agent older than
**New folder**, a Bitwarden vault has no Folders button.

An item's form keeps the folder path it was opened with, which a rename or a move would
leave behind. So the panel does not open, and no change goes through, while a form is open:
the window says to save or cancel the form first. Opening a form closes the panel. After a
change, **New login** and **Edit** wait until the items have been read again, a moment, so
a form never starts from the old path.

## Earlier versions of an item

The **History** button in the toolbar of an unlocked [KeePass database](#what-it-shows),
beside the selected entry, opens its earlier versions in the detail's place (`Esc` closes
it), as `chaveiro vault history` lists them. Each row is a version, oldest first, with when
it was saved in local time and the fields it differs from the entry now: title, user name,
password, URL, notes, a custom field or attachment by name, tags, or other settings. The
list never shows what a field held, so an old password stays in the database. An entry that
was never changed says so. Nor does an agent that
does not list `vault-history`, and selecting another entry or opening the folders or a form
closes the panel.

Select a version to see what **Restore** brings back. The entry as it is now goes into its
history first, so restoring the version it replaced undoes the change. A version equal to the
entry has nothing to restore, and the button stays off with the reason under it. Restore goes
through the agent's dialog, which names the fields that change, and waits with **Withdraw**
(`Esc`); afterwards the window reads the entry and its versions again and says which version
came back, or the agent's reason, for instance when another program changed the file meanwhile
and nothing was written. A database an older agent only reads still lists the versions, with
no Restore. Deleting versions is a command-line job (`chaveiro vault history remove`): the
window does not offer it.

On a Bitwarden account the **History** button is beside the item's name instead, and lists
the passwords the selected item had before, oldest
first, with when each was replaced. Select one and **Copy password** puts it on the
clipboard, cleared as a password is, once the agent asked what it asks for a password. The
window does not show the value, and there is no Restore. An agent that does not list
`vault-history-password` gets no button.

## New SSH keys

**New key** (`N`) in SSH keys opens a form in the list's place, as `chaveiro ssh new` and
`chaveiro ssh import` do on the command line:

- **Generate a new key**: the agent makes an Ed25519 key in the vault. Type its name.
- **Import a key file**: the full path of an OpenSSH private key file, and its passphrase
  if it has one. The name is optional; without one, the key's comment names it, else the
  file's name. The window has no file picker.
- **Folder**: optional, such as `Work/Servers`: the folder of the account, or the group
  path in a KeePass database. It shows only with an agent that lists `vault-new-key-folder`,
  since an older one would save the key in no folder.
- **Policy**: the policy editor's controls, starting from the vault default (a click per
  use, kept unlocked for the session, from this machine). A setting looser than the default
  is marked in amber. Create sends only what differs.

Create sends the request to the agent, which asks in its dialog, as the command line does.
While it is up the form says "Approve the new key in the chaveiro dialog…", and `Escape` or
**Withdraw** hangs the request up. A denied dialog, a name already taken, a locked vault or
a file that cannot be read leave the form open and say why. Once made, the form shows the
key's fingerprint and its `authorized_keys` line with **Copy** (`Enter`), and whether the
agent serves it now or why not, such as a name the configuration already uses. **Close**
(`Escape`) goes back to the list, which shows the key.

The window reads the key file, with the checks the agent makes of its own key files, and
sends it with the passphrase to the agent over its control channel; the agent decrypts
it before its dialog, which then shows the key's fingerprint (see
[security](security.md)). A wrong passphrase opens no dialog: the form says so and asks
for it again. The passphrase is wiped from memory and from the form's field once sent,
and when the form closes. New key is off with the reason under the toolbar while the
vault is locked or logged out, and with an agent older than this request; Import is off
with an agent older than key files sent whole.

## Editing a key's policy

**Edit policy** on a key card (or `E` on the selected key) opens the key's policy under it:

- **Approval**: no approval, a click in the dialog, or the key's passphrase (the master password
  for a vault key) at every use, each with a line on what it means.
- **Kept unlocked for** and **At most, when asked for longer**: never, 15 minutes, an hour,
  8 hours, the session, or a duration you type, such as `30m` or `1h30m`.
- **Locks again on**: screen lock, suspend, log out. A key whose entry or item names no
  events locks on all three (on macOS, on screen lock and suspend), and they show as on;
  turning one off is marked as making the key easier to use.
- **Answers requests from**: the origins, one per row, and a field to add one (`local`,
  `wsl`, `container`, `unknown`, `forwarded:<host>`); a malformed one is named under the field.
- Whether the dialog alone may approve (never a terminal), and whether it offers a burst of
  uses for one process.

A security key's device signs after each touch, so nothing is kept unlocked or locked again:
its editor offers only **Approval** (no approval or a click), the origins, the dialog and the
burst, under a line that says why. The configuration refuses the rest on such an entry, and
the window reads the same rule. A [TPM key](security.md#keys-the-tpm-keeps) and a
[Secure Enclave key](security.md#keys-the-secure-enclave-keeps) are edited the same way.

A box at the bottom says what Save would change. A change that makes the key easier to use
is marked in amber; the agent applies the same rules, so a key that goes from no approval to a
click, with a burst, is listed but not marked. Save stays off until something changed and every setting reads the way
the configuration file would accept it; a problem is named in place, such as
`(keys.infra.retain): expected never | session | a duration such as 15m or 8h | received: "8 hours"`.
The box, with **Cancel** and **Save**, stays under the list while the editor is open, so Save
is in sight however tall the settings are; the list scrolls to the settings when the editor
opens, and back to where it was when it closes. With the keyboard:

- `Tab` goes down through the controls and ends on Cancel and Save, scrolling the list to
  each one; `Space` picks a choice, toggles a box or presses a button.
- `Enter` saves, wherever the keyboard is in the editor. Two controls keep their own
  `Enter`: the field that adds an origin adds it, and a button the keyboard is on presses.
- `Escape` cancels, except while the agent's dialog is open.
- `Page Up`, `Page Down`, `Home` and `End` scroll the list. In a text field they stay
  with the text.

The window does not write the configuration. Save sends the policy to the agent, which:

1. checks it as it checks the file;
2. asks in its own dialog. That dialog never counts as approved by the window, a `prompt =
   false` key, an earlier burst or a terminal. Making a key stricter takes a click. Loosening
   it takes the key's passphrase, or the master password for a vault key; a key file without
   a passphrase takes a click;
3. writes the key's table in the file, keeping the comments and layout of the rest, then
   loads what it wrote. The edit's dialog was the approval: the load does not ask again.

While the dialog is open the editor says "Answer the chaveiro dialog…" and waits without a
timeout of its own. A denied or timed-out dialog leaves the file as it was and the editor
open, with what you chose, so you can try again. The agent refuses an edit when the file
changed on disk since it was loaded, rather than overwrite that change: reload the agent
first. That includes a file whose reload you refused because it loosened a key: the edit is
refused until the reload is approved or the file is put back. Every attempt is in
[Activity](#what-it-shows) as a `policy` record; a loosening reload shows there as "Load a
configuration that loosens …", with the keys it named.

A vault key can only be made stricter than its vault item: the agent reads its policy from
the item, and the configuration may narrow it. Choices beyond the item are off, and the
editor says what the item allows. Keys the agent serves with the vault locked cannot be
edited until it is unlocked; the card says why. An agent older than policy editing does not
offer it, and the window shows no **Edit policy**.

**Activity.** The agent's [audit log](command-line.md), newest first: every signature, every
secret field released, every unlock, lock, login and logout, and every refused attempt. Each
row says when (as "5m ago"), what was done and to what ("Sign with infra", "One-time code of
GitHub"), how it went, and who asked: the program with its process id, and where the request
came from (this machine, `WSL Ubuntu-24.04`, or a host the request was forwarded from). A
use that went through says how it was approved, such as "Passphrase typed in the dialog" or
"Covered by an earlier approval". One that did not carries a **Refused**, **Denied** (you
said no, or did not answer) or **Failed** mark in amber or red, and says why in plain words,
such as "The key does not allow requests from there". Opening a row (`Enter`, or a click)
shows the exact time in local time with its offset from UTC, then the same moment in UTC
under it, the key's fingerprint or the item's id, the program's path and
the programs it was started from, and under each plain word the name the log writes, which
is what `chaveiro log` prints. The log holds names and ids, never a secret value.

The window does not check that the log was left alone: each line carries the hash of the
one before it, and `chaveiro log` is what reads the chain and reports a line edited or
removed ([what it covers](security.md#the-audit-log)).

The **Refused** choice beside the search lists everything that did not go through, with a
count. The search reads keys, items, programs, hosts, origins and the words on screen, in
any case, every word anywhere, in the window.

The window loads the newest 500 records and says when the log holds older ones;
`chaveiro log -n 5000` reads further back. It reads the log when the section opens and when
the window gets the keyboard back. With an agent that sends events it also reads it when
the agent says a record was written, so a record appears as it happens without
refreshing; an agent older than events is read only at those two moments, and **Refresh**
(`Ctrl+R`) reads again. An agent that cannot be reached shows the usual screen for it, and
a log that cannot be read says why and offers **Try again**.

## Settings

**Settings** (`Ctrl+4`) shows the agent's settings outside the keys, in one column:

- **General**: the language, the dialog timeout, how long "allow this process" lasts,
  screen capture, the tray icon and starting in the tray. Two rows only say where to change
  them: starting at login (`chaveiro autostart enable`) and the approval program, which the
  page never sets.
- One section per vault, named after it when the agent serves several: when it locks (after
  a time, with the screen, on suspend, on logout), what `chaveiro vault get` needs for a
  secret field, how long a copied secret stays on the clipboard, how often it syncs, and
  how long quick unlock lasts, whether it works right after the agent starts and, on a Mac,
  whether Touch ID quick unlock also opens with the Mac's login password (the row says
  what that gives up, and changing it with quick unlock on opens the dialog that makes a new
  key). Its server or database path is shown, not changed: the agent
  opens the vault when it starts, so that one is changed in the file, followed by a restart.
- **Updates**: while a newer release waits, its version and the command that says how to
  install it, which the window does not run. Always: whether the agent looks for updates
  once a day, the release channel and whether `chaveiro update apply` asks before installing
  ([`[update]`](configuration.md#update)). The channel has three choices. **This
  version's** writes nothing and follows the installed version: a pre-release is offered
  `beta`, any other `stable`. **Stable** and **Beta** are written to the file even when
  they match the first choice today, so they stay after an update changes what the
  installed version would follow.
- **Security**, read only: whether the process protections are in effect, whether unlocked
  secrets are sealed, whether the configuration in force is checked against the one you
  approved, each problem the agent reports, and the path of the configuration file.

A changed row is marked, and the bar under the list says what **Save** would change. A
change that loosens (a longer lock time, a lock event turned off, a weaker gate for the
command line, screen capture or the login password for Touch ID turned on, the update
check turned on, the `beta` channel, installing without the question) is marked
**asks first**. **Revert** puts every row back.

The window does not write the configuration file. **Save** sends the changes to the agent,
which writes the file and loads it, keeping its comments; see
[Changing settings from the window](configuration.md#changing-settings-from-the-window).
When the change loosens something, the agent first opens the same dialog as a reload that
loosens, with the same proof. Denied, nothing is written, and the page keeps your changes so
you can save again or revert them. A change that loosens nothing is saved at once. When the
agent loads another configuration, after `chaveiro reload` say, the page reads the settings
again and keeps what you changed and did not save. An agent older than the page says so, and
its settings are changed in the file.

Some settings take effect later: the language at the next dialog or window, the tray icon at
the next window, starting in the tray at the next start of the agent.

## Showing and copying a field

**Show** and **Copy** ask the agent for that one field. Whether that opens a dialog is the
agent's policy (`cli_gate` under `[vault]`): with the default, each field takes one click in
the dialog. The window stays usable meanwhile; after a moment the field says what it waits
for, a click or the master password in the dialog, as `cli_gate` has it. In the window the
agent started, a field behind `"confirm"` waits for no dialog and says so. A refusal or a
dialog that timed out is said on the field's row.

An item with the master password re-prompt has a lock beside its name, and its detail says
it asks for the master password. Show, Copy, its one-time code and every save of it open
that dialog, in this window too; its codes are not fetched again by themselves.

A login whose organization hides its password says so on the password's row, which has no
Show and no Copy, and the item has no **History** button.

An item with attachments lists their names and sizes under its fields. The window does not
save them: use [`vault attachment get`](command-line.md#attachments).

A shown value hides again:

- after 20 seconds;
- when the window loses the keyboard;
- when you select another item, and when the vault locks.

A one-time code shows the seconds it has left. When the agent releases codes to the window
without a dialog (`cli_gate = "none"`, or `"confirm"` in the window the agent started), the
next code is fetched by itself when this one expires, for five minutes and only while the
window has the keyboard. Such a fetch tells the agent not to open its dialog: if one would be
needed after all, for a vault locked meanwhile, the code just goes. A code that needs a click
is asked for again only when you ask. Listing the items is a background fetch of the same
kind.

On Windows and macOS the window stays out of screenshots, screen recording and screen
sharing, so a shown password does not end up in a shared screen: a capture shows what is
behind the window, or black before Windows 10 version 2004. Set
`allow_screen_capture = true` under [`[agent]`](configuration.md#agent) to capture it; a
window that is already open keeps what it started with. Linux has no way to ask for this.

## The clipboard

A copied password, code or other secret is taken off the clipboard after `clipboard_clear`
under `[vault]` (30 seconds unless the configuration says otherwise), unless something else
was copied since. The window shows a quiet countdown, "Copied password ·
clears in 27 s". Closing the window does not cut that short: the window goes to the tray,
or, without one, goes while the process stays until the clipboard is clean. A clipboard another program holds open at that
moment is read again, up to three times within about 40 ms. If it still cannot be read, the
window clears it anyway, since the secret may be on it, and says so only when it could not
read the clipboard afterwards either: "Cleared the clipboard but could not confirm it".
User names, websites, public keys and
fingerprints are not secrets and stay. [`chaveiro vault get --copy`](command-line.md#copying-to-the-clipboard)
copies the same way and clears after the same time, and the notes below hold for it too.

- **Windows.** A secret is copied with the formats that keep it out of clipboard history
  (`Win+V`), out of cloud clipboard sync, and out of clipboard monitors that honour
  `ExcludeClipboardContentFromMonitorProcessing`. Whether the clipboard still holds the
  copy is told by the system's clipboard sequence number.
- **Linux.** The window copies through X11; under Wayland it goes through XWayland, which
  GNOME and KDE run by default. A secret carries the hint KDE's clipboard history
  (Klipper) honours, `x-kde-passwordManagerHint`; other clipboard managers may keep it. On
  X11 a selection lives in the program that owns it: when the window's process ends, a
  clipboard manager, if there is one, takes a copy, and without one the content goes with
  the process. Whether the clipboard still holds the copy is told by comparing a keyed
  hash of its text.
- **WSL.** Under WSLg the window runs and copies, and WSLg mirrors the copy to the Windows
  clipboard at once. It drops the hints above and marks the copy as fit for clipboard
  history and cloud sync, so a secret can land in `Win+V` history. Clearing reaches
  Windows: the window puts an empty text on the clipboard, which WSLg mirrors too. Giving
  the clipboard up instead, the usual X11 way, would not do: WSLg would offer the Windows
  copy of the secret again. After clearing, the window checks that the secret is gone and
  says so if it is not. The Windows copy outlives the window's process, so a process that
  is killed before the 30 seconds are up leaves the secret on the Windows clipboard. With
  the agent on Windows and the [WSL relay](wsl.md), use the Windows build of the window.
- **macOS.** A secret carries `org.nspasteboard.ConcealedType`, which clipboard history
  managers that follow [nspasteboard.org](http://nspasteboard.org) skip; others may keep
  it. It is copied for this Mac only, so Universal Clipboard does not hand it to your
  other devices. Whether the clipboard still holds the copy is told by comparing a keyed
  hash of its text.

## Keyboard

| Keys | What they do |
| --- | --- |
| Typing, `Ctrl+F` | Search the vault; in Activity, `Ctrl+F` searches the log |
| `↑` `↓`, `Page Up` `Page Down` | Move in the list |
| `Enter` | Go to the selected item's fields |
| `↑` `↓` in the fields | Move between fields |
| `Enter` / `Space` on a field | Copy it / show or hide it |
| `Ctrl+Enter`, `Ctrl+Shift+Enter` | After the global shortcut, [type the login or the password](#typing-into-the-program-in-front) into the program that was in front |
| `Esc` | Back to the search; clear it |
| `Ctrl+U`, `Ctrl+P`, `Ctrl+T` | Copy the user name, password, one-time code |
| `Ctrl+O` | Open the address of a login in the browser, or choose among several |
| `Ctrl+N` / `Ctrl+E` | New login / edit the selected item in the form of its kind |
| `Ctrl+Shift+N` | Open the New menu: Login, Secure note, Card, Identity |
| `Delete` in the fields | Move the item to the trash (delete it for good, in a database with no recycle bin), after the agent's dialog |
| `Ctrl+Shift+T` | Show the trash, or go back to the vault's items |
| `Ctrl+Shift+R`, `Enter` in a trashed item's details | Restore the selected item, after the agent's dialog |
| `Enter` / `Esc` in the login form | Save / cancel; while the dialog is up, `Esc` withdraws |
| `Enter` / `Esc` in the folders panel | Rename the selected folder (in the name box) / close the panel; while the dialog is up, `Esc` withdraws |
| `Ctrl+G` in the login form | Open or close the password generator |
| `Ctrl+R` | Sync; in Activity, read the log again |
| `Ctrl+L` | Lock the vault |
| `Ctrl+1`, `Ctrl+2`, `Ctrl+3`, `Ctrl+4` | Vault, SSH keys, Activity, Settings |
| `↑` `↓` in SSH keys | Move between keys |
| `Page Up` `Page Down` `Home` `End` in SSH keys | Scroll the list, with an editor open too |
| `Enter` / `Shift+Enter` on a key | Copy its public key / fingerprint |
| `Space` on a key | Unlock it |
| `Delete` on a key | Lock it |
| `E` on a key | Edit its policy; in the editor, `Enter` saves and `Esc` cancels |
| `N` in SSH keys | New key; in its form, `Enter` creates (copies the line once made) and `Esc` cancels or withdraws |
| `Ctrl+Shift+L` | Lock every key |
| `↑` `↓`, `Page Up` `Page Down` in Activity | Move between records |
| `Enter` in Activity | Open the selected record |
| `Esc` in Activity | Close the record; clear the search |
| `Tab`, `Shift+Tab` | Move between the sidebar, the search, the toolbar's buttons, the Activity filter, the list and the column dividers |
| `←` `→` on a column divider | Resize the column; `Enter` or `Space` puts its own width back |
| `Enter` / `Space` on a button | Press it |

A list is one stop for `Tab`: the arrows choose a line in it and the keys above act on
that line, so the buttons on each line are for the pointer. From a toolbar button, `↑` or
`↓` in SSH keys goes back to the list.

To a screen reader the items, the keys and the records are lists, each line named by what
it is and its state ("infra, Unlocked · 7h 59m left"), and a button on a line says what it
acts on ("Lock infra"). A field on the screen is read with its value; a hidden one is only
named.

## Language

The window comes in English and Brazilian Portuguese, in the language the agent chose
when it started the window: `language` in the `[agent]` table, else the system's (see
[Language](configuration.md#language)). Every label, hint, notice and state word is
translated, and so are the sentences the window writes about a refusal, such as "the dialog
timed out". What the agent itself wrote stays as it wrote it, in English: the reasons it
gives in the problems list, a refusal's own message after the window's lead-in, the
server's text on a failed sync, and the warnings about the server's key derivation. The
audit log's contents and the `--json` output of the command line are never translated.

## When the agent is not running

The window says so, how to start it, and where it looked. It keeps asking every few seconds
(every 15 seconds while it does not have the keyboard) and picks up as soon as the agent
answers. Nothing the window does waits on the agent: every request runs off the window's
thread.

While the agent runs, the window does not ask on a timer. It holds a subscription to the
agent's events, and the agent says when the vault, a key or its configuration changed, or
that the audit log grew; the window reads again only what changed, and the log only while
Activity is on screen. When the agent stops it sends a last event and waits up to a quarter
of a second, for all subscribers together, for it to be written. With the keyboard the
window also reads the status once a minute, to keep "synced 5 minutes ago" and the keys' remaining time current. An agent older
than events gets asked every 3 seconds, or every 15 without the keyboard.

## When the agent does not answer

An agent that takes the window's request and gives no answer within 10 seconds, because it
hangs or is suspended, gets the screen "The agent does not answer", which names
`chaveiro stop --force` to end it; the sidebar says "Agent not answering". The window then
waits for that answer on the same connection and asks nothing more, whatever you click: on
Windows each connection to an agent that hangs keeps one of its pipe instances taken, and
the `chaveiro` commands need them. When the answer comes, the window picks up where it
was. An agent that takes no connection at all, its instances taken, is tried again once a
minute.

## Trying it without an agent

`chaveiro-gui --fixture <dir>` runs the window on canned data instead of the agent. The
fixture mode is behind the `fixtures` cargo feature, which is off by default, so release
builds leave it out and refuse `--fixture`. Run it from a checkout:

```sh
cargo run -p chaveiro-gui --features fixtures -- --fixture crates/chaveiro-gui/fixtures/vault
```

The fixtures in [`crates/chaveiro-gui/fixtures`](../crates/chaveiro-gui/fixtures) cover each
state:

| Fixture | What it shows |
| --- | --- |
| `vault` | An unlocked vault of 43 items of every kind, in folders, six SSH keys, and an audit log of 43 records over four days. Writes of every kind the window writes work; "Acme shared admin" is refused and "Hetzner Cloud" conflicts. The trash holds four items, an SSH key among them |
| `old-item-types` | The `vault` fixture on an agent older than notes, cards, identities and the trash: logins only |
| `locked`, `logged-out` | The vault locked; no account on the device and no email configured |
| `sync-problem` | A sync that fails, and a key file the agent cannot read |
| `certificates` | Four SSH keys: one with a valid certificate with many principals, one without a certificate, one with an expired certificate, one with a certificate that cannot be used |
| `absent` | No agent |
| `old-agent` | An agent older than events, which the window polls |
| `no-vault` | An agent without a vault or keys, and without a way to show its dialog; its audit log is empty |
| `large` | 5,000 items and 5,000 audit records |
| `policy-denied` | The `vault` fixture whose policy dialog is denied |
| `write-denied` | The `vault` fixture whose first write dialog is denied |
| `update-available` | The `vault` fixture on an agent that found release 0.2.0: the sidebar and the Settings page say so |
| `quick-unlock` | A locked vault with quick unlock on |
| `quick-unlock-unavailable` | Quick unlock where Windows Hello cannot run |
| `keepass`, `keepass-locked` | A KeePass database, unlocked and locked: two logins (one with a one-time code), a note and two SSH keys. The window offers writes and no login or sync, edits an SSH key's name, notes, folder and policy, and the fixture refuses a login as the agent does. `keepass` also lists empty folders and one in the recycle bin (`folders.json`), and renames, moves, removes and restores them as the agent does, refusals included |
| `keepass-read-only` | The same database as an agent that does not write to databases reports it: no login, sync or write, and the fixture refuses them |
| `keepass-missing` | A database file that does not exist: the unavailable screen with the agent's reason |

The fixture plays the agent's part, dialogs included: an unlock or a field behind a
confirmation takes a moment, as a click in the dialog would. Its audit log is moved in time
when it opens, so that the newest record is a minute and a half old; what you do in the
session (unlocking a key or the vault, releasing a field, editing a policy, a denied dialog) is added to it,
as the agent would write it. `--scheme light|dark` overrides the system's color scheme, and
`--tray` adds the tray icon (`--tray --hidden` starts in it).
