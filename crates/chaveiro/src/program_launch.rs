// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro run`: what each variable is to hold, which file the program is, and starting
//! it with the values in its environment.
//!
//! The values go into the child's environment and nowhere else: not into an argument, not
//! into this process's own environment, and nothing prints them.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};

use chaveiro_proto::{MAX_RUN_FIELDS, VaultFieldValue, VaultRunField};

/// Set while this process waits for the program it started, on the systems where it stays.
static PROGRAM_RUNNING: AtomicBool = AtomicBool::new(false);

/// Whether a request to end, such as Ctrl+C, is the started program's to answer.
#[must_use]
pub fn program_is_running() -> bool {
    PROGRAM_RUNNING.load(Ordering::SeqCst)
}

/// Variables that change which code a program loads or which command it runs, beside `LD_*`,
/// `DYLD_*` and `GIT_CONFIG_*`. A vault item is data another device or an organization may
/// write; it does not get to say what a program executes.
const CODE_LOADING_VARIABLES: &[&str] = &[
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PERL5LIB",
    "PERL5OPT",
    "RUBYLIB",
    "RUBYOPT",
    "CLASSPATH",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "DOTNET_STARTUP_HOOKS",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER_PATH",
    "PSMODULEPATH",
    "PROMPT_COMMAND",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "LESSOPEN",
    "LESSCLOSE",
];

/// Whether `variable` is refused. Case is ignored: Windows ignores it too.
fn loads_code(variable: &str) -> bool {
    let upper = variable.to_ascii_uppercase();
    upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("GIT_CONFIG_")
        || CODE_LOADING_VARIABLES.contains(&upper.as_str())
}

/// `NAME=<item>/<field>`, split at the last `/`, so that an item's name may hold slashes.
/// `from` says where it was written, for the errors.
///
/// # Errors
/// A message naming the text and the shape expected, or why the variable is refused.
pub fn parse_env_spec(spec: &str, from: &str) -> Result<VaultRunField, String> {
    let shape = || format!("({from}): expected NAME=<item>/<field> | received: {spec:?}");
    let (variable, wanted) = spec.split_once('=').ok_or_else(shape)?;
    let variable = variable.trim();
    let (item, field) = wanted.trim().rsplit_once('/').ok_or_else(shape)?;
    if item.is_empty() || field.is_empty() {
        return Err(shape());
    }
    let is_a_name = variable
        .chars()
        .enumerate()
        .all(|(index, c)| c == '_' || c.is_ascii_alphabetic() || (index > 0 && c.is_ascii_digit()));
    if variable.is_empty() || !is_a_name {
        return Err(format!(
            "({from}): expected a variable name of letters, digits and _, not starting with a \
             digit | received: {variable:?}"
        ));
    }
    if loads_code(variable) {
        return Err(format!(
            "({from}): expected a variable that holds a value for the program | received: \
             {variable}, which changes what code programs load or run; chaveiro does not set it \
             from the vault"
        ));
    }
    Ok(VaultRunField {
        item: item.to_owned(),
        field: field.to_owned(),
        variable: variable.to_owned(),
    })
}

/// The lines of an `--env-file`: `NAME=<item>/<field>`, blank lines, and comments starting
/// with `#`.
fn parse_env_file(text: &str, file: &str) -> Result<Vec<VaultRunField>, String> {
    text.strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(number, line)| parse_env_spec(line, &format!("{file}, line {number}")))
        .collect()
}

/// What `--env` and `--env-file` ask for together: the files' lines first, in order.
///
/// # Errors
/// A file that cannot be read, a line or option that is no request, a variable named
/// twice, or a count outside 1 to [`MAX_RUN_FIELDS`].
pub fn requested_fields(specs: &[String], files: &[String]) -> Result<Vec<VaultRunField>, String> {
    let mut fields = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(file).map_err(|error| {
            format!("(--env-file {file}): expected a text file | received: {error}")
        })?;
        fields.extend(parse_env_file(&text, file)?);
    }
    for spec in specs {
        fields.push(parse_env_spec(spec, "--env")?);
    }
    let mut named = HashSet::new();
    for field in &fields {
        let key = if cfg!(windows) {
            field.variable.to_ascii_uppercase()
        } else {
            field.variable.clone()
        };
        if !named.insert(key) {
            return Err(format!(
                "(run): expected each variable once | received: {} twice",
                field.variable
            ));
        }
    }
    if fields.is_empty() || fields.len() > MAX_RUN_FIELDS {
        return Err(format!(
            "(run): expected 1 to {MAX_RUN_FIELDS} variables, from --env or --env-file | \
             received: {}",
            fields.len()
        ));
    }
    Ok(fields)
}

/// The file of program `name`: the path itself when it has a directory in it, else the
/// first match in the absolute directories of `search_path`. A relative or empty entry is
/// skipped, so a program in the current directory is only run when named with `./`.
///
/// # Errors
/// No such program.
pub fn find_program(
    name: &OsStr,
    search_path: Option<&OsStr>,
    current_directory: &Path,
) -> Result<PathBuf, String> {
    let path = Path::new(name);
    let found = if path.components().count() > 1 {
        candidates(&current_directory.join(path)).into_iter().find(|file| is_program(file))
    } else {
        search_path
            .into_iter()
            .flat_map(std::env::split_paths)
            .filter(|directory| directory.is_absolute())
            .flat_map(|directory| candidates(&directory.join(path)))
            .find(|file| is_program(file))
    };
    found.ok_or_else(|| {
        format!("(run): expected a program in PATH or a path to one | received: {}", path.display())
    })
}

/// The files `path` may stand for. Windows runs a file by its extension, so a name that
/// ends in none of those is tried with each of them appended: the `.12` of `python3.12` is
/// part of its name.
fn candidates(path: &Path) -> Vec<PathBuf> {
    const RUN_BY_EXTENSION: [&str; 4] = ["exe", "com", "bat", "cmd"];
    let complete = path.extension().is_some_and(|extension| {
        RUN_BY_EXTENSION.iter().any(|run| extension.eq_ignore_ascii_case(run))
    });
    if !cfg!(windows) || complete {
        return vec![path.to_owned()];
    }
    let appended = RUN_BY_EXTENSION.iter().map(|run| {
        let mut name = path.as_os_str().to_owned();
        name.push(".");
        name.push(run);
        PathBuf::from(name)
    });
    // A name with a dot may also be the file as it is.
    appended.chain(path.extension().map(|_| path.to_owned())).collect()
}

#[cfg(unix)]
fn is_program(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    file.metadata().is_ok_and(|data| data.is_file() && data.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_program(file: &Path) -> bool {
    file.is_file()
}

/// The command that starts `program` as `typed` named it, with `values` in the variables
/// `fields` name, in the same order.
///
/// # Errors
/// A value an environment variable cannot hold.
fn command_for(
    program: &Path,
    typed: &OsStr,
    arguments: &[OsString],
    fields: &[VaultRunField],
    values: &[VaultFieldValue],
) -> Result<process::Command, String> {
    if fields.len() != values.len() {
        return Err(format!(
            "(run): expected {} values from the agent | received: {}",
            fields.len(),
            values.len()
        ));
    }
    let mut command = process::Command::new(program);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut command, typed);
    #[cfg(not(unix))]
    let _ = typed;
    command.args(arguments);
    for (field, value) in fields.iter().zip(values) {
        if value.value.expose().contains('\0') {
            return Err(format!(
                "({}): expected a value without a NUL character | received: one with it",
                field.variable
            ));
        }
        command.env(&field.variable, value.value.expose());
    }
    Ok(command)
}

/// Why the program did not run, and the exit status a shell gives for it.
#[derive(Debug)]
pub struct LaunchError {
    /// The message.
    pub message: String,
    /// 126 for a program that cannot be run, 1 for anything else.
    pub status: i32,
}

/// Starts the program and gives its exit status. On Unix this process becomes the program,
/// so the status, signals and Ctrl+C are the program's own, and a return is a failure. On
/// Windows it waits, and leaves Ctrl+C to the program.
///
/// `values` are dropped, and so wiped, once the child has its environment. The copies the
/// standard library makes to build it are not wiped; see docs/security.md.
///
/// # Errors
/// The program could not be started, or a value cannot be a variable.
pub fn launch(
    program: &Path,
    typed: &OsStr,
    arguments: &[OsString],
    fields: &[VaultRunField],
    values: Vec<VaultFieldValue>,
) -> Result<i32, LaunchError> {
    let command = command_for(program, typed, arguments, fields, &values)
        .map_err(|message| LaunchError { message, status: 1 })?;
    let cannot_start = |error: io::Error| LaunchError {
        message: format!("(run {}): expected to start it | received: {error}", program.display()),
        status: 126,
    };
    start(command, values, &cannot_start)
}

#[cfg(unix)]
fn start(
    mut command: process::Command,
    values: Vec<VaultFieldValue>,
    cannot_start: &dyn Fn(io::Error) -> LaunchError,
) -> Result<i32, LaunchError> {
    use std::os::unix::process::CommandExt;
    // `exec` replaces this process's memory, which takes the values with it.
    let error = command.exec();
    drop(values);
    Err(cannot_start(error))
}

#[cfg(not(unix))]
fn start(
    mut command: process::Command,
    values: Vec<VaultFieldValue>,
    cannot_start: &dyn Fn(io::Error) -> LaunchError,
) -> Result<i32, LaunchError> {
    #[cfg(windows)]
    {
        // The error mode this process set for itself is not the program's.
        const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;
        std::os::windows::process::CommandExt::creation_flags(
            &mut command,
            CREATE_DEFAULT_ERROR_MODE,
        );
    }
    PROGRAM_RUNNING.store(true, Ordering::SeqCst);
    // The program is born with the user's normal access, not this process's restricted one.
    let spawned = chaveiro_platform::process::with_default_access(|| command.spawn());
    drop(command);
    drop(values);
    let mut child = spawned.map_err(cannot_start)?.map_err(cannot_start)?;
    let status = child.wait().map_err(cannot_start)?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests;
