# chaveiro-prompt-proto

The contract between a secrets daemon and the approval prompter it spawns: who is asking,
for what, and what the user decided.

The daemon starts the prompter as a child process and exchanges
[JSON Lines](https://jsonlines.org) over the child's stdin and stdout:

```text
daemon  -> prompter   PromptRequest        what to show and what to ask for
prompter -> daemon    PromptResponse       the decision, and the secret if one was asked
daemon  -> prompter   Verdict              accepted, rejected (ask again) or cancelled
```

```json
{"version":1,"id":"42","ask":"confirm",
 "subject":{"type":"ssh-key","name":"infra","fingerprint":"SHA256:...","algorithm":"ED25519","source":"file"},
 "action":{"type":"ssh-login","user":"root","host":"web1.example.com"},
 "origin":{"type":"local"},
 "process":{"pid":4711,"name":"ssh","ancestors":["git","bash"]},
 "burst-seconds":30,"timeout-ms":90000}
```

```json
{"id":"42","decision":"approve"}
```

A non-zero exit, malformed output or a missed deadline counts as a denial, so a prompter
can fail but cannot approve by accident.

The `change-policy` action asks to approve an edit of a key's policy. It lists each
setting that changes, its value before and after, and whether the change loosens the key:

```json
{"type":"change-policy","changes":[
  {"setting":"gate","from":"confirm","to":"none","loosens":true},
  {"setting":"relock_on","from":"[]","to":"[screen-lock]"}]}
```

A prompter should mark a loosening change and start on its refusing button. The action
came after the first release of version 1: a prompter that does not know it fails to read
the request, and the edit is denied.

The `reload-configuration` action, with the `configuration` subject, asks to approve a
configuration file that was edited and loosens one or more keys or settings. Each key
carries all its changes; `added` marks a key the daemon did not serve before, compared
with the defaults. `passphrase-of` names the key whose passphrase an `ask` of
`passphrase` wants:

```json
{"type":"reload-configuration",
 "keys":[{"name":"work","fingerprint":"SHA256:...","source":"file","changes":[
   {"setting":"gate","from":"confirm","to":"none","loosens":true}]}],
 "settings":[{"setting":"vault.cli_gate","from":"confirm","to":"none","loosens":true}],
 "passphrase-of":"work"}
```

It came later than `change-policy`, with the same rule: a prompter that does not know the
action or the subject fails to read the request, and the reload is denied.

A change that names an item's part without its value (`{"change":"named","what":"notes"}`)
and the lists of what a merge leaves out or replaces may carry a `part`, such as
`{"part":"notes"}` or `{"part":"field","name":"team"}`: the part itself, for a prompter that
words it in its own language. `what` stays beside it in English, and a prompter shows it
for a part it does not know (`other`). A custom field that changes kind
(`{"change":"field-kind","what":"hidden field pin, now shown"}`) may likewise carry `field`:
`{"was":{"part":"hidden-field","name":"pin"},"now":"shown"}`. A prompter built before `part`
or `field` rejects it and denies the request, so they are only for the prompter the daemon
ships with, as for `working-directory`. The verdict has no such field: the reason of a refusal to try again
(`Wrong passphrase. Try again.`) is found by its English words, because a prompter that
failed a verdict would end a retry as a denial.

For a request to sign, `process` may carry `working-directory`: the folder the requesting
process says it works in, such as the repository of a Git signature. The process chooses
it, so a prompter shows it as a hint and never as a verified fact, and a daemon never
decides on it. `process` rejects fields it does not know, which makes the field a
breaking one for a prompter built before it. The stock daemon therefore sends it only to
the stock prompter it ships with, and leaves it out for a program named in its
configuration: the contract has no negotiation, and a prompter it cannot vouch for would
refuse the request.

An `ssh-login` may carry `certificate`, the SSH user certificate the login presents:
`{"key-id":"ana@example.com","principals":["ana"],"valid-before":1797000000}`, with
`valid-before` left out for one that does not end. The daemon has not checked the
authority's signature, and the texts are whatever the authority wrote, so a prompter
shows them as a hint and filters them like the other texts. Only the stock prompter gets
the field, for the same reason as `working-directory`.

A master password request may carry `quick-unlock`, the same way: only the stock prompter
gets it. It names a system credential (Windows Hello on Windows) and a challenge to sign.
In `unlock` mode the prompter signs at once and may answer without a password; in `enrol`
mode it takes the password first, then signs. The response carries the outcome beside the
decision, the signature in base64, as a secret:

```json
{"version":1,"id":"7","ask":"master-password","action":{"type":"unlock"},
 "quick-unlock":{"mode":"unlock","credential":"chaveiro-quick-unlock-1f2e3d4c5b6a7980",
  "challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}, ...}
{"id":"7","decision":"approve","quick-unlock":{"outcome":"signed","signature":"..."}}
```

The other outcomes are `cancelled`, `unavailable`, `credential-gone` and `failed`, each but
the first with a `reason`. A daemon that cannot use the answer rejects it with a message,
and the prompter shows the password field.

In `unlock-in-daemon` mode (Touch ID on a Mac) the daemon asks the system itself, so the
prompter signs nothing. It shows a button, held until pressed, and answers
`{"outcome":"pressed"}` with the decision. The daemon then runs the check and answers with
the verdict: accepted, or a rejection whose message says why Touch ID did not unlock, after
which the prompter shows the password field. A user who refuses while the check runs gets a
second response, `deny`, written at once, behind the `pressed` one: the daemon reads it
after the check ends and, even if the check unlocked, signs nothing. The prompter then
ends with the daemon's verdict. The stock daemon sends this mode only to the stock prompter.

A request that takes a vault's master password or new password may carry
`unapproved-source`: the vault reads a server, account or database that no configuration
the user approved names, and whoever pointed it there may be waiting for the password.
`source` is what it reads now; `approved`, left out for a vault no approved configuration
names, is what it read there:

```json
{"unapproved-source":{"source":"vault.example.net (ana@example.com)",
 "approved":"vault.example.com (ana@example.com)"}}
```

`unverified: true`, with no `approved`, says the configuration file names this source,
but the agent has not yet checked that the user approved it: a program could have
written it. The field is left out when false.

A prompter shows both before the password field, as a warning, and makes going on a
deliberate step: the stock prompter starts on its refusing button and keeps its approving
one off until the list was read. Unlike `quick-unlock`, every prompter gets the field. One
built before it fails to read the request, so the password is never typed into a dialog
that cannot warn.

Any program
that honors the contract can replace
the stock prompter: a GNOME Shell system prompt, a Win32 dialog, a terminal UI.

The crate holds the serde types and the line framing, nothing else.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
