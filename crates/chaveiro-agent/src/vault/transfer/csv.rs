// SPDX-License-Identifier: GPL-3.0-or-later

//! A CSV file with a header row, read into items by a column mapping.
//!
//! The first row names the columns. Each field of an item comes from the column mapped to
//! it, or from the column with one of the usual headers. An error names a row and a field,
//! never what a cell holds: a file with no header row would otherwise show a password.

use chaveiro_proto::{TransferLoss, VaultImportColumn};
use zeroize::Zeroizing;

use super::{ImportedItem, ItemContent, ParsedFile, ParsedItem};
use crate::vault::{EditableItem, LoginItem, NoteItem};
use chaveiro_vault::model::LoginUri;

/// The fields a column can be mapped to, with the headers that are taken for each when the
/// mapping names none. Headers are compared without case.
const FIELDS: [(&str, &[&str]); 10] = [
    ("name", &["name", "title"]),
    ("username", &["username", "login_username", "user", "user name", "login"]),
    ("password", &["password", "login_password"]),
    ("uri", &["url", "uri", "login_uri", "website"]),
    ("totp", &["totp", "login_totp", "otpauth", "otp"]),
    ("notes", &["notes", "note", "extra", "comments"]),
    ("folder", &["folder", "group", "grouping"]),
    ("favorite", &["favorite", "fav"]),
    ("type", &["type"]),
    ("reprompt", &["reprompt"]),
];

/// The address a LastPass export gives a secure note, which has none.
const LASTPASS_NOTE: &str = "http://sn";

type Row = Vec<Zeroizing<String>>;

/// The rows of `text` with their numbers from 1, quoted as RFC 4180 writes them. A blank
/// line counts as a row and is left out.
fn rows(text: &str) -> Result<Vec<(usize, Row)>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row = Row::new();
    // Sized for the whole file, so a value is never copied by growing and left behind. It is
    // wiped once, when it drops: a wipe covers the whole capacity, so one for each cell
    // would cost the file's size times its cells.
    let mut cell = Zeroizing::new(String::with_capacity(text.len()));
    let mut quoted = false;
    let mut characters = text.chars().peekable();
    let take = |cell: &mut Zeroizing<String>| {
        let value = Zeroizing::new(cell.as_str().to_owned());
        cell.clear();
        value
    };
    while let Some(character) = characters.next() {
        match character {
            '"' if quoted => {
                if characters.next_if_eq(&'"').is_some() {
                    cell.push('"');
                } else {
                    quoted = false;
                }
            }
            '"' if cell.is_empty() => quoted = true,
            ',' if !quoted => row.push(take(&mut cell)),
            '\r' if !quoted && characters.peek() == Some(&'\n') => {}
            '\n' if !quoted => {
                row.push(take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            other => cell.push(other),
        }
    }
    if quoted {
        return Err(format!(
            "(CSV row {}): expected a closing quote | received: the end of the file",
            rows.len() + 1
        ));
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(take(&mut cell));
        rows.push(row);
    }
    Ok((1..).zip(rows).filter(|(_, row)| row.iter().any(|cell| !cell.is_empty())).collect())
}

/// The addresses of a `login_uri` cell, where a Bitwarden export joins those of a login
/// with commas and escapes none. An address can hold commas too, and a login filled on a
/// site its address never named gives the password away: a comma that may belong to the
/// address is kept in it ([`starts_another`]).
fn joined_addresses(cell: &str) -> Vec<String> {
    let mut addresses = Vec::new();
    let mut address = String::new();
    let mut rest = Some(cell);
    while let Some(text) = rest {
        let (part, after) =
            text.split_once(',').map_or((text, None), |(part, after)| (part, Some(after)));
        address.push_str(part);
        match after {
            Some(after) if !starts_another(&address, after) => address.push(','),
            _ => addresses.push(std::mem::take(&mut address).trim().to_owned()),
        }
        rest = after;
    }
    addresses.retain(|address| !address.is_empty());
    addresses
}

/// Whether the comma between `address` and `after` ends the address. Before a scheme it
/// does, unless a query or a fragment, which may hold a whole address, has begun. Without
/// one it does between two plain hosts: a user name, which may hold commas, ends in an `@`
/// that can come after more of them. An address without a host (`data:`, `mailto:`) never
/// ends, as any text may follow its scheme.
fn starts_another(address: &str, after: &str) -> bool {
    if has_scheme_without_host(address) {
        return false;
    }
    if starts_with_scheme(after) {
        return !address.contains(['?', '#']);
    }
    let host = match address.split_once("://") {
        Some((_, rest)) if starts_with_scheme(address) => rest,
        _ => address,
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or_default();
    let next = authority.split(',').next().unwrap_or_default();
    is_plain_host(host) && is_plain_host(next) && !authority.contains('@')
}

/// Whether `text` can be read only as a host and a port, blanks around it aside.
fn is_plain_host(text: &str) -> bool {
    text.trim().chars().all(|c| c.is_alphanumeric() || ".-:[]".contains(c))
}

/// Whether `text` starts with `<scheme>://`, blanks before it aside.
fn starts_with_scheme(text: &str) -> bool {
    text.trim_start().split_once("://").is_some_and(|(scheme, _)| is_scheme(scheme))
}

/// Whether `text` starts with `<scheme>:` and no `//`, blanks before it aside. A host and
/// its port (`localhost:8443/x`) read the same but for the digits, and are none.
fn has_scheme_without_host(text: &str) -> bool {
    text.trim_start().split_once(':').is_some_and(|(scheme, rest)| {
        let port = rest.split(['/', '?', '#']).next().unwrap_or_default().trim_end();
        let is_port = !port.is_empty() && port.chars().all(|c| c.is_ascii_digit());
        is_scheme(scheme) && !rest.starts_with("//") && !is_port
    })
}

fn is_scheme(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_alphabetic())
        && text.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
}

/// The column of each field of [`FIELDS`], by the mapping and then by the usual headers.
fn mapping(
    header: &[Zeroizing<String>],
    columns: &[VaultImportColumn],
) -> Result<[Option<usize>; FIELDS.len()], String> {
    let position = |wanted: &str| {
        header.iter().position(|cell| cell.trim().eq_ignore_ascii_case(wanted.trim()))
    };
    let mut mapped = [None; FIELDS.len()];
    for column in columns {
        let field = FIELDS.iter().position(|(name, _)| *name == column.field).ok_or_else(|| {
            let fields: Vec<&str> = FIELDS.iter().map(|(name, _)| *name).collect();
            format!(
                "(--column {}): expected one of the fields {} | received: {:?}",
                column.field,
                fields.join(", "),
                column.field
            )
        })?;
        let found = position(&column.header).ok_or_else(|| {
            format!(
                "(--column {}={}): expected a column with that header in the first row of the \
                 file | received: none among its {}",
                column.field,
                column.header,
                header.len()
            )
        })?;
        if let Some(slot) = mapped.get_mut(field) {
            *slot = Some(found);
        }
    }
    // A column mapped to another field fills its usual one too, or its values would be left out
    // of that field and of the report. A secret is not copied, and a type says what a row is,
    // which a column that stands for something else does not.
    let fields_of: Vec<(Option<usize>, &str)> =
        mapped.iter().copied().zip(FIELDS.iter().map(|(name, _)| *name)).collect();
    let fills_once = |column: usize, usual_field: &str| {
        fields_of.iter().any(|(mapped, field)| {
            *mapped == Some(column)
                && (usual_field == "type" || ["password", "totp"].contains(field))
        })
    };
    for (field, (name, usual)) in FIELDS.iter().enumerate() {
        let found = usual
            .iter()
            .find_map(|header| position(header))
            .filter(|column| !fills_once(*column, name));
        if let Some(slot) = mapped.get_mut(field) {
            *slot = slot.or(found);
        }
    }
    if mapped.first().copied().flatten().is_none() {
        return Err(format!(
            "(CSV header): expected a column for the item's name, headed name or title, or \
             mapped with --column name=<header> | received: none among {} column(s); the \
             first row is read as headers",
            header.len()
        ));
    }
    Ok(mapped)
}

/// The items of the CSV `text`, one for each row after the header.
pub(crate) fn parse(text: &str, columns: &[VaultImportColumn]) -> Result<ParsedFile, String> {
    let rows = rows(text)?;
    let Some(((_, header), rows)) = rows.split_first() else {
        return Err("(CSV): expected a header row | received: an empty file".to_owned());
    };
    let mapped = mapping(header, columns)?;
    let mut parsed = ParsedFile {
        columns: header
            .iter()
            .enumerate()
            .filter(|(column, _)| !mapped.contains(&Some(*column)))
            .map(|(_, header)| header.to_string())
            .collect(),
        ..ParsedFile::default()
    };
    let column = |field: &str| {
        let field = FIELDS.iter().position(|(name, _)| *name == field)?;
        mapped.get(field).copied().flatten()
    };
    let joins_addresses = column("uri")
        .and_then(|column| header.get(column))
        .is_some_and(|header| header.trim().eq_ignore_ascii_case("login_uri"));
    for (number, row) in rows {
        if row.len() > header.len() {
            return Err(format!(
                "(CSV row {number}): expected at most {} cells, as the header has | received: {}",
                header.len(),
                row.len()
            ));
        }
        let cell = |field: &str| row.get(column(field)?).filter(|cell| !cell.is_empty());
        let text = |field: &str| cell(field).map(|value| value.to_string());
        let secret = |field: &str| cell(field).cloned();
        let signs_in = ["username", "password", "totp"].iter().any(|f| cell(f).is_some());
        let address = text("uri").filter(|address| signs_in || address != LASTPASS_NOTE);
        let login = signs_in || address.is_some();
        let addresses = match address {
            Some(joined) if joins_addresses => joined_addresses(&joined),
            address => address.into_iter().collect(),
        };
        let name = text("name").or_else(|| addresses.first().cloned()).unwrap_or_default();
        let folder = text("folder");
        let favorite = text("favorite").is_some_and(|value| is_yes(&value));
        let reprompt = text("reprompt").is_some_and(|value| is_yes(&value));
        let kind = text("type").map(|kind| kind.trim().to_ascii_lowercase());
        let note = match kind.as_deref() {
            // A note has no place for a user name, a password or an address.
            None | Some("note" | "securenote" | "secure note") => !login,
            Some("login") => false,
            Some(_) => {
                parsed.skipped.push((name, TransferLoss::UnsupportedType));
                continue;
            }
        };
        let content = if note {
            EditableItem::Note(NoteItem {
                name,
                notes: secret("notes"),
                fields: Vec::new(),
                favorite,
                folder_id: None,
            })
        } else {
            EditableItem::Login(LoginItem {
                name,
                notes: secret("notes"),
                username: text("username"),
                password: secret("password"),
                totp: secret("totp"),
                uris: addresses.into_iter().map(LoginUri::new).collect(),
                fields: Vec::new(),
                favorite,
                folder_id: None,
            })
        };
        parsed.items.push(ParsedItem {
            item: ImportedItem {
                content: ItemContent::Item(content),
                folder,
                reprompt,
                history: Vec::new(),
            },
            losses: Vec::new(),
        });
    }
    Ok(parsed)
}

/// `1`, `true` and `yes`, as the exports of other programs write a mark.
fn is_yes(value: &str) -> bool {
    ["1", "true", "yes"].iter().any(|yes| value.trim().eq_ignore_ascii_case(yes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(parsed: &ParsedFile, index: usize) -> &LoginItem {
        match &parsed.items[index].item.content {
            ItemContent::Item(EditableItem::Login(login)) => login,
            other => panic!("(CSV item {index}): expected a login | received: {other:?}"),
        }
    }

    #[test]
    fn quoted_cells_keep_commas_quotes_and_newlines() {
        let rows = rows("\u{feff}a,b\r\n\"x,y\",\"say \"\"hi\"\"\nagain\"\r\n\r\n1,2").unwrap();
        let read: Vec<Vec<&str>> =
            rows.iter().map(|(_, row)| row.iter().map(|cell| cell.as_str()).collect()).collect();

        assert_eq!(read, [vec!["a", "b"], vec!["x,y", "say \"hi\"\nagain"], vec!["1", "2"]]);
    }

    /// Regression: every cell wiped a buffer of the file's size, so this took 48 s.
    #[test]
    fn a_file_of_many_cells_is_read_in_time_that_follows_its_size() {
        let text =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde,".repeat(125_000);
        let started = std::time::Instant::now();

        let rows = rows(&text).unwrap();

        let (taken, limit) = (started.elapsed(), std::time::Duration::from_secs(10));
        assert_eq!(rows[0].1.len(), 125_001, "(cells)");
        assert!(
            taken < limit,
            "(8 MB, 125001 cells): expected under {limit:?} | received: {taken:?}"
        );
    }

    /// Regression: blank lines were dropped before the rows were numbered.
    #[test]
    fn an_error_counts_the_blank_lines_above_its_row() {
        let error = parse("name,url\n\nMail,https://mail.example,extra\n", &[]).unwrap_err();

        assert_eq!(error, "(CSV row 3): expected at most 2 cells, as the header has | received: 3");
    }

    /// Regression: the addresses Bitwarden joins in one cell became one address.
    #[test]
    fn a_login_uri_cell_is_split_into_its_addresses() {
        let cases = [
            ("https://a.example", vec!["https://a.example"]),
            (
                "https://a.example,https://b.example/x",
                vec!["https://a.example", "https://b.example/x"],
            ),
            (
                "https://a.example/x, androidapp://com.example",
                vec!["https://a.example/x", "androidapp://com.example"],
            ),
            ("a.example,b.example:8443", vec!["a.example", "b.example:8443"]),
            ("https://a.example,,b.example,", vec!["https://a.example", "b.example"]),
            // A comma inside an address stays in it.
            (
                "https://a.example/@1,2,https://b.example",
                vec!["https://a.example/@1,2", "https://b.example"],
            ),
            (
                "https://a.example/@1,2?q=3,4,https://b.example",
                vec!["https://a.example/@1,2?q=3,4,https://b.example"],
            ),
            (
                "https://a.example?next=1,to=https://b.example",
                vec!["https://a.example?next=1,to=https://b.example"],
            ),
            // One address of bank.example: what is before the `@` is a user name.
            (
                "https://evil.example,x@bank.example/login",
                vec!["https://evil.example,x@bank.example/login"],
            ),
            (
                "https://evil.example,x,y@bank.example",
                vec!["https://evil.example,x,y@bank.example"],
            ),
            ("https://x@bank.example,evil.example", vec!["https://x@bank.example,evil.example"]),
            (
                "https://bank.example/login?next=a,https://evil.example",
                vec!["https://bank.example/login?next=a,https://evil.example"],
            ),
            (
                "https://bank.example/#a,https://evil.example",
                vec!["https://bank.example/#a,https://evil.example"],
            ),
            // No host before the comma, so nothing says where such an address ends.
            ("data:,evil.example", vec!["data:,evil.example"]),
            ("javascript:a,evil.example", vec!["javascript:a,evil.example"]),
            ("mailto:a,https://evil.example", vec!["mailto:a,https://evil.example"]),
            ("data:text/html,https://evil.example", vec!["data:text/html,https://evil.example"]),
            (
                "https://a.example,data:,evil.example",
                vec!["https://a.example", "data:,evil.example"],
            ),
            // A port is no such address.
            ("localhost:8443,b.example", vec!["localhost:8443", "b.example"]),
            ("a.example:8443/x,https://b.example", vec!["a.example:8443/x", "https://b.example"]),
        ];
        let wrong: Vec<_> = cases
            .into_iter()
            .map(|(cell, expected)| (cell, expected, joined_addresses(cell)))
            .filter(|(_, expected, received)| expected != received)
            .collect();
        assert!(wrong.is_empty(), "(login_uri, expected, received): {wrong:#?}");
    }

    #[test]
    fn only_a_login_uri_column_joins_addresses_and_the_first_names_the_login() {
        let row = ",\"https://a.example,https://b.example\"\n";
        let joined = parse(&format!("name,Login_URI\n{row}"), &[]).unwrap();
        let single = parse(&format!("name,url\n{row}"), &[]).unwrap();

        let (joined, single) = (login(&joined, 0), login(&single, 0));
        assert_eq!(
            joined.uris,
            [LoginUri::new("https://a.example"), LoginUri::new("https://b.example")]
        );
        assert_eq!(joined.name, "https://a.example");
        assert_eq!(single.uris, [LoginUri::new("https://a.example,https://b.example")]);
    }

    #[test]
    fn an_open_quote_is_refused_by_its_row() {
        let error = rows("name\n\"abc").unwrap_err();

        assert_eq!(error, "(CSV row 2): expected a closing quote | received: the end of the file");
    }

    #[test]
    fn the_usual_headers_map_themselves_and_the_rest_is_reported() {
        let parsed = parse(
            "Title,URL,Username,Password,Group,Color\n\
             Mail,https://mail.example,ana,hunter2,Work,red\n",
            &[],
        )
        .unwrap();

        let item = login(&parsed, 0);
        assert_eq!(item.name, "Mail");
        assert_eq!(item.username.as_deref(), Some("ana"));
        assert_eq!(item.password.as_deref().map(String::as_str), Some("hunter2"));
        assert_eq!(item.uris, [LoginUri::new("https://mail.example")]);
        assert_eq!(parsed.items[0].item.folder.as_deref(), Some("Work"));
        assert_eq!(parsed.columns, ["Color"]);
    }

    #[test]
    fn a_mapped_column_wins_over_the_usual_header() {
        let columns = [
            VaultImportColumn { field: "name".into(), header: "Account".into() },
            VaultImportColumn { field: "password".into(), header: "Secret".into() },
        ];
        let parsed = parse("Account,Password,Secret,Notes\nBank,old,new,n\n", &columns).unwrap();

        assert_eq!(login(&parsed, 0).password.as_deref().map(String::as_str), Some("new"));
        assert_eq!(parsed.columns, ["Password"]);
    }

    /// Regression: the address of every login was lost without a word when its column was
    /// mapped to the name.
    #[test]
    fn a_mapped_column_still_fills_its_usual_field() {
        let columns = [VaultImportColumn { field: "name".into(), header: "url".into() }];
        let parsed =
            parse("url,username,password\nhttps://a.example,ana,hunter2\n", &columns).unwrap();

        let item = login(&parsed, 0);
        assert_eq!(item.name, "https://a.example");
        assert_eq!(
            item.uris,
            [LoginUri::new("https://a.example")],
            "(uris of a login named by url)"
        );
        assert!(parsed.columns.is_empty(), "(columns left out): received {:?}", parsed.columns);
    }

    /// A type column mapped elsewhere would skip every row whose cell names no type, and a
    /// secret's column would show the secret in the field its header stands for.
    #[test]
    fn a_mapped_column_fills_no_type_and_no_second_field_with_a_secret() {
        let column = |field: &str, header: &str| VaultImportColumn {
            field: field.into(),
            header: header.into(),
        };
        let parsed =
            parse("name,login,type\nMail,ana,Work\n", &[column("folder", "type")]).unwrap();
        assert_eq!(parsed.skipped, [], "(folder=type): expected no row skipped");
        assert_eq!(parsed.items[0].item.folder.as_deref(), Some("Work"), "(folder=type)");

        for field in ["password", "totp"] {
            let text = "name,login,notes\nMail,ana,JBSWY3DP\n";
            let parsed = parse(text, &[column(field, "notes")]).unwrap();
            let item = login(&parsed, 0);
            let secret = if field == "password" { &item.password } else { &item.totp };
            assert_eq!(secret.as_deref().map(String::as_str), Some("JBSWY3DP"), "({field}=notes)");
            assert!(item.notes.is_none(), "({field}=notes): expected no copy in the notes");
        }
    }

    /// Regression: the user name, password and address of a row typed as a note were
    /// dropped, and the report did not say so.
    #[test]
    fn a_row_typed_as_a_note_that_holds_a_login_is_a_login() {
        let parsed = parse(
            "name,type,url,username,password,notes\n\
             Door,note,,,,code\n\
             Mail,note,https://a.example,ana,hunter2,x\n\
             Site,secure note,https://b.example,,,\n",
            &[],
        )
        .unwrap();

        assert!(matches!(parsed.items[0].item.content, ItemContent::Item(EditableItem::Note(_))));
        let mail = login(&parsed, 1);
        assert_eq!(mail.username.as_deref(), Some("ana"));
        assert_eq!(mail.password.as_deref().map(String::as_str), Some("hunter2"));
        assert_eq!(mail.uris, [LoginUri::new("https://a.example")]);
        assert_eq!(login(&parsed, 2).uris, [LoginUri::new("https://b.example")]);
    }

    #[test]
    fn no_header_is_usual_for_two_fields() {
        let mut headers: Vec<&str> =
            FIELDS.iter().flat_map(|(_, usual)| usual.iter().copied()).collect();
        headers.sort_unstable();
        let repeated: Vec<&[&str]> = headers.windows(2).filter(|pair| pair[0] == pair[1]).collect();
        assert!(
            repeated.is_empty(),
            "(usual headers): expected each once | received: {repeated:?}"
        );
    }

    /// Regression: a LastPass note became a login for the host `sn`.
    #[test]
    fn a_lastpass_note_is_a_note_and_an_address_with_a_login_is_not() {
        let parsed = parse(
            "url,username,password,totp,extra,name,grouping,fav\n\
             http://sn,,,,door code,WiFi,Home,0\n\
             http://sn,ana,hunter2,,,Intranet,,0\n",
            &[],
        )
        .unwrap();

        let ItemContent::Item(EditableItem::Note(note)) = &parsed.items[0].item.content else {
            panic!("(LastPass note): expected a note | received: {:?}", parsed.items[0]);
        };
        assert_eq!(note.name, "WiFi");
        assert_eq!(note.notes.as_deref().map(String::as_str), Some("door code"));
        assert_eq!(parsed.items[0].item.folder.as_deref(), Some("Home"));
        assert_eq!(login(&parsed, 1).uris, [LoginUri::new("http://sn")], "(login on host sn)");
    }

    #[test]
    fn a_row_with_only_notes_is_a_note() {
        let parsed = parse("name,notes,type\nWiFi,door code,\nOther,x,card\n", &[]).unwrap();

        assert!(matches!(parsed.items[0].item.content, ItemContent::Item(EditableItem::Note(_))));
        assert_eq!(parsed.skipped, [("Other".to_owned(), TransferLoss::UnsupportedType)]);
    }

    /// A file without a header row must not have its first row, a credential, printed.
    #[test]
    fn a_missing_name_column_is_refused_without_the_cells() {
        let error = parse("ana@example.com,hunter2\nbo,pw\n", &[]).unwrap_err();

        assert!(
            error.contains("received: none among 2 column(s)") && !error.contains("hunter2"),
            "(headerless CSV): expected the column count and no cell | received: {error}"
        );
    }

    #[test]
    fn an_unknown_mapped_field_or_header_is_refused() {
        let field = [VaultImportColumn { field: "pin".into(), header: "a".into() }];
        let header = [VaultImportColumn { field: "name".into(), header: "Nope".into() }];

        let unknown_field = parse("a\n1\n", &field).unwrap_err();
        let unknown_header = parse("a\n1\n", &header).unwrap_err();

        assert!(unknown_field.contains("received: \"pin\""), "{unknown_field}");
        assert!(unknown_header.contains("received: none among its 1"), "{unknown_header}");
    }
}
