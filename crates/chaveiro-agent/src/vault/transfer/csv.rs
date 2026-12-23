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

type Row = Vec<Zeroizing<String>>;

/// The rows of `text`, quoted as RFC 4180 writes them.
fn rows(text: &str) -> Result<Vec<Row>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row = Row::new();
    // Sized for the whole file, so a value is never copied by growing and left behind.
    let mut cell = Zeroizing::new(String::with_capacity(text.len()));
    let mut quoted = false;
    let mut characters = text.chars().peekable();
    let take = |cell: &mut Zeroizing<String>| {
        let value = Zeroizing::new(cell.as_str().to_owned());
        zeroize::Zeroize::zeroize(&mut **cell);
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
    // A blank line holds nothing.
    rows.retain(|row| row.iter().any(|cell| !cell.is_empty()));
    Ok(rows)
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
    for (field, (_, usual)) in FIELDS.iter().enumerate() {
        let found = usual
            .iter()
            .find_map(|header| position(header))
            .filter(|column| !mapped.contains(&Some(*column)));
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
    let Some((header, rows)) = rows.split_first() else {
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
    for (index, row) in rows.iter().enumerate() {
        if row.len() > header.len() {
            return Err(format!(
                "(CSV row {}): expected at most {} cells, as the header has | received: {}",
                index + 2,
                header.len(),
                row.len()
            ));
        }
        let cell = |field: &str| {
            let field = FIELDS.iter().position(|(name, _)| *name == field)?;
            row.get(mapped.get(field).copied().flatten()?).filter(|cell| !cell.is_empty())
        };
        let text = |field: &str| cell(field).map(|value| value.to_string());
        let secret = |field: &str| cell(field).cloned();
        let name = text("name").or_else(|| text("uri")).unwrap_or_default();
        let folder = text("folder");
        let favorite = text("favorite").is_some_and(|value| is_yes(&value));
        let reprompt = text("reprompt").is_some_and(|value| is_yes(&value));
        let login = ["username", "password", "uri", "totp"].iter().any(|f| cell(f).is_some());
        let kind = text("type").map(|kind| kind.trim().to_ascii_lowercase());
        let note = match kind.as_deref() {
            Some("note" | "securenote" | "secure note") => true,
            Some("login") => false,
            None => !login,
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
                uris: text("uri").map(LoginUri::new).into_iter().collect(),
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
            rows.iter().map(|row| row.iter().map(|cell| cell.as_str()).collect()).collect();

        assert_eq!(read, [vec!["a", "b"], vec!["x,y", "say \"hi\"\nagain"], vec!["1", "2"]]);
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
