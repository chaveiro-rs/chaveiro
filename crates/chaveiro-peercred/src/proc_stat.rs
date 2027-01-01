// SPDX-License-Identifier: MIT OR Apache-2.0

//! Parser for Linux `/proc/<pid>/stat`.
//!
//! The second field, `comm`, is the process name in parentheses and can itself contain
//! spaces and parentheses, so the fields after it start at the last `)` in the line.

use std::io;

/// The fields of `/proc/<pid>/stat` this crate uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcStat {
    pub(crate) process_id: u32,
    pub(crate) comm: String,
    pub(crate) state: char,
    pub(crate) parent_process_id: u32,
    pub(crate) process_group_id: u32,
    pub(crate) session_id: u32,
    /// Whether `tty_nr` (field 7) names a terminal.
    pub(crate) has_controlling_terminal: bool,
    /// Clock ticks after boot (field 22).
    pub(crate) start_time: u64,
}

impl ProcStat {
    /// A zombie (`Z`) or dead (`X`) process has exited even though its PID is still taken.
    pub(crate) fn has_exited(&self) -> bool {
        matches!(self.state, 'Z' | 'X')
    }
}

pub(crate) fn parse(line: &str) -> io::Result<ProcStat> {
    let line = line.trim_end_matches('\n');
    let shape_error = || invalid(format!("expected \"<pid> (<comm>) ...\" | received: {line:?}"));
    let (process_id, after_open) = line.split_once(" (").ok_or_else(shape_error)?;
    let (comm, rest) = after_open.rsplit_once(')').ok_or_else(shape_error)?;

    let rest_error =
        || invalid(format!("expected \") <state> <ppid> ...\" after comm | received: {rest:?}"));
    let fields = rest.strip_prefix(' ').ok_or_else(rest_error)?;
    let mut fields = fields.split(' ');
    let state_field = fields.next().ok_or_else(rest_error)?;
    let mut state_chars = state_field.chars();
    let state = match (state_chars.next(), state_chars.next()) {
        (Some(state), None) => state,
        _ => return Err(rest_error()),
    };
    let parent_process_id = number(fields.next(), "ppid")?;
    let process_group_id = number(fields.next(), "pgrp")?;
    let session_id = number(fields.next(), "session")?;
    // The kernel prints the device number signed; 0 is no terminal.
    let terminal: i32 = number(fields.next(), "tty_nr")?;
    // Fields 8 to 21 (tpgid through itrealvalue) sit between tty_nr and starttime.
    let start_time = number(fields.nth(14), "starttime")?;

    Ok(ProcStat {
        process_id: number(Some(process_id), "pid")?,
        comm: comm.to_owned(),
        state,
        parent_process_id,
        process_group_id,
        session_id,
        has_controlling_terminal: terminal != 0,
        start_time,
    })
}

fn number<T: std::str::FromStr>(field: Option<&str>, name: &str) -> io::Result<T> {
    let field = field.ok_or_else(|| invalid(format!("expected {name} | received: end of line")))?;
    field.parse().map_err(|_| {
        invalid(format!("expected {name} as an integer in range | received: {field:?}"))
    })
}

fn invalid(detail: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("(proc stat): {detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real line from a shell, with `comm` replaced.
    fn stat_line(comm: &str) -> String {
        format!(
            "4242 ({comm}) S 4100 4242 4100 34816 4242 4194304 1203 0 0 0 1 2 0 0 20 0 1 0 \
             987654 9101312 1152 18446744073709551615 1 1 0 0 0 0 65536 3686404 1266761467 0 0 0 \
             17 3 0 0 0 0 0\n"
        )
    }

    #[test]
    fn parses_fields_around_a_plain_comm() {
        let stat = parse(&stat_line("bash")).unwrap();
        assert_eq!(
            stat,
            ProcStat {
                process_id: 4242,
                comm: "bash".to_owned(),
                state: 'S',
                parent_process_id: 4100,
                process_group_id: 4242,
                session_id: 4100,
                has_controlling_terminal: true,
                start_time: 987654,
            }
        );
        assert!(!stat.has_exited());
    }

    #[test]
    fn a_device_number_of_zero_is_no_terminal() {
        for (device, expected) in [("0", false), ("1025", true), ("-2147483648", true)] {
            let line = stat_line("bash").replacen(" 34816 ", &format!(" {device} "), 1);
            let received = parse(&line).unwrap().has_controlling_terminal;
            assert_eq!(received, expected, "(tty_nr {device}): expected a terminal: {expected}");
        }
    }

    #[test]
    fn comm_that_mimics_the_following_fields_is_kept_whole() {
        for comm in ["a) R 1 (b", ") Z 1 1 1", "(", ")", "", "two words", "x)) (y"] {
            let stat = parse(&stat_line(comm)).unwrap();
            assert_eq!(stat.comm, comm);
            assert_eq!(stat.state, 'S', "comm {comm:?}");
            assert_eq!(stat.parent_process_id, 4100, "comm {comm:?}");
            assert_eq!(stat.start_time, 987654, "comm {comm:?}");
        }
    }

    #[test]
    fn zombie_and_dead_states_have_exited() {
        let zombie = stat_line("sh").replacen(") S ", ") Z ", 1);
        assert!(parse(&zombie).unwrap().has_exited());
        let dead = stat_line("sh").replacen(") S ", ") X ", 1);
        assert!(parse(&dead).unwrap().has_exited());
    }

    #[test]
    fn line_without_comm_is_rejected_with_the_expected_shape() {
        let error = parse("4242 bash S 1").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "(proc stat): expected \"<pid> (<comm>) ...\" | received: \"4242 bash S 1\""
        );
    }

    #[test]
    fn missing_state_after_comm_is_rejected() {
        let error = parse("4242 (bash)").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(proc stat): expected \") <state> <ppid> ...\" after comm | received: \"\""
        );
        let error = parse("4242 (bash) SS 1").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(proc stat): expected \") <state> <ppid> ...\" after comm | received: \" SS 1\""
        );
    }

    #[test]
    fn truncated_line_names_the_missing_field() {
        let error = parse("4242 (bash) S 4100 4242 4100 34816").unwrap_err();
        assert_eq!(error.to_string(), "(proc stat): expected starttime | received: end of line");
    }

    #[test]
    fn non_numeric_field_names_the_field_and_value() {
        let error = parse(&stat_line("bash").replacen(" 4100 ", " -1 ", 1)).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(proc stat): expected ppid as an integer in range | received: \"-1\""
        );
    }
}
