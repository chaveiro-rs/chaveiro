// SPDX-License-Identifier: GPL-3.0-or-later

//! Short-lived grants behind "allow this process for 30 s".
//!
//! One approval often stands for a run of requests: `git rebase` signs every commit with a
//! fresh `ssh-keygen`, and a deploy script logs in to ten hosts. A grant lets the rest of
//! the run through without a dialog each, scoped to the key, the origin and the process
//! family that was approved.

use std::time::{Duration, Instant};

use crate::policy::Origin;

/// A process, identified so that a recycled process id is not mistaken for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// Process id.
    pub pid: u32,
    /// Start time in whatever unit the platform reports. `None` when it cannot be read.
    pub start_time: Option<u64>,
}

impl ProcessIdentity {
    /// True when both describe the same process: the same id and the same start time.
    ///
    /// A start time that could not be read on either side settles it as "no". The process
    /// id alone can have changed hands, on Windows within moments, and the cost of saying
    /// no is one more question, while a wrong yes lets a stranger sign.
    #[must_use]
    pub fn is_same_process(&self, other: &Self) -> bool {
        self.pid == other.pid
            && matches!((self.start_time, other.start_time), (Some(mine), Some(theirs)) if mine == theirs)
    }
}

/// The terminal session of a process, as `setsid` makes them. A terminal emulator and `tmux`
/// put each tab and pane in a session of its own, so the session tells one from another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalSession {
    /// The system has none: Windows.
    NotOnThisSystem,
    /// The system has them, and this one could not be read.
    Unread,
    /// The session whose leader has the process id `id`.
    Read {
        /// The process id of the leader.
        id: u32,
        /// Whether the process has a controlling terminal: somebody can type at it.
        has_terminal: bool,
    },
}

impl TerminalSession {
    /// The session of a process on a system that has them, from what could be read of it.
    #[must_use]
    pub const fn read(id: Option<u32>, has_terminal: Option<bool>) -> Self {
        match (id, has_terminal) {
            (Some(id), Some(has_terminal)) => Self::Read { id, has_terminal },
            _ => Self::Unread,
        }
    }

    /// Whether two processes of one tree are in the same session. Always on a system without
    /// them, and never when one could not be read.
    pub(crate) fn is_same(self, other: Self) -> bool {
        match (self, other) {
            (Self::NotOnThisSystem, Self::NotOnThisSystem) => true,
            (Self::Read { id: mine, .. }, Self::Read { id: theirs, .. }) => mine == theirs,
            _ => false,
        }
    }
}

/// Programs that start unrelated programs of the user's, where the sessions and terminals of
/// the processes do not tell: two processes under one of these have nothing else in common.
///
/// Names of executables in lowercase, without `.exe`, several to a line.
///
/// A Linux desktop that `systemd` or a display manager starts would need no name: it has no
/// controlling terminal, and neither does what it starts.
const SHARED_ANCESTORS: &[&str] = &[
    // Windows has no terminal sessions, so names are all there is. First the session, the
    // desktop, services and scheduled tasks.
    "wininit winlogon userinit sihost explorer services svchost taskhostw runtimebroker",
    "startmenuexperiencehost shellexperiencehost searchhost",
    // Windows: launchers and window managers.
    "powertoys powertoys.powerlauncher microsoft.cmdpal.ui flow.launcher glazewm whkd",
    // Windows: terminals and multiplexers, the parent of each tab or pane that runs a program
    // without a shell.
    "windowsterminal openconsole conhost wezterm-gui alacritty mintty tmux",
    // macOS: the session, the desktop, launchers and window managers. A signing session may
    // be anchored on a program without a terminal, as an editor is, and so are these.
    "launchd loginwindow finder dock spotlight",
    "raycast alfred hammerspoon skhd yabai aerospace",
    // Linux desktops started from a console, with `startx` or by typing `sway`. They have the
    // controlling terminal of that console, as the shell typed at has. First X11.
    "gnome-session-binary gnome-shell ksmserver kwin_x11 plasmashell krunner",
    "xfce4-session xfwm4 xfce4-panel wrapper-2.0 xfdesktop xfsettingsd xfce4-appfinder",
    "cinnamon-session-binary cinnamon nemo-desktop mate-session marco mate-panel caja",
    "lxqt-session lxqt-panel lxqt-runner pcmanfm-qt lxsession lxpanel pcmanfm",
    "i3 bspwm sxhkd herbstluftwm awesome openbox fluxbox icewm jwm dwm spectrwm",
    "xmonad xmonad-x86_64-linux fvwm2 fvwm3 wmaker",
    // Then Wayland, and the bars and launchers of either.
    "kwin_wayland sway hyprland start-hyprland niri river labwc wayfire weston dwl cage",
    "cosmic-session cosmic-comp cosmic-panel cosmic-launcher cosmic-app-library pop-launcher",
    "waybar swaybar i3bar polybar tint2 quickshell rofi wofi fuzzel tofi albert synapse gmrun",
];

/// How many bytes of a program's name Linux keeps. That is the name there is for a process
/// whose executable cannot be read, such as a compositor with a capability.
const KERNEL_NAME_LENGTH: usize = 15;

/// A process above the requesting one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ancestor {
    /// The process.
    pub identity: ProcessIdentity,
    /// Its process group, on systems that have them.
    pub process_group: Option<u32>,
    /// Its terminal session.
    pub session: TerminalSession,
    /// Its name, as the system reports it.
    pub name: String,
}

impl Ancestor {
    /// Its name in lowercase, without the `.exe` of Windows.
    pub(crate) fn plain_name(&self) -> String {
        let name = self.name.to_ascii_lowercase();
        name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
    }

    /// Whether it is a process that unrelated programs of the user's run under.
    pub(crate) fn is_shared(&self) -> bool {
        let name = self.plain_name();
        self.identity.pid <= 1
            || SHARED_ANCESTORS.iter().flat_map(|line| line.split_ascii_whitespace()).any(
                |shared| shared == name || shared.get(..KERNEL_NAME_LENGTH) == Some(name.as_str()),
            )
    }

    /// Whether it leads a session nobody can type at, as a desktop, a service and the `tmux`
    /// server do.
    pub(crate) fn leads_a_session_without_a_terminal(&self) -> bool {
        self.session == TerminalSession::Read { id: self.identity.pid, has_terminal: false }
    }

    pub(crate) fn is_git(&self) -> bool {
        self.plain_name() == "git"
    }
}

/// The system that gave the process ids of a [`Lineage`]. Each WSL distribution numbers its
/// own, so the same id in two of them is not the same process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProcessSystem {
    /// The one the agent runs on.
    #[default]
    Host,
    /// A WSL distribution, by the name its listener gives. `None` when it gave none.
    Wsl(Option<String>),
}

/// A requesting process and where it sits in the process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    /// Where the process runs.
    pub system: ProcessSystem,
    /// The process that connected to the agent.
    pub process: ProcessIdentity,
    /// Its process group, on systems that have them.
    pub process_group: Option<u32>,
    /// Its terminal session.
    pub session: TerminalSession,
    /// Parent, grandparent and so on, nearest first.
    pub ancestors: Vec<Ancestor>,
}

impl Lineage {
    /// How far up the tree a later request may sit below the approved parent.
    const FAMILY_DEPTH: usize = 3;

    /// True when `later` runs on the same system and belongs to the family this lineage was
    /// approved for:
    ///
    /// - it is the same process;
    /// - it belongs to the same job, a command line typed in a shell;
    /// - it runs under the same `git` command or the same parent, which covers the helpers one
    ///   tool spawns in a row (`git` starting an `ssh-keygen` per commit).
    ///
    /// What could not be read of a process counts against it.
    #[must_use]
    pub fn covers(&self, later: &Self) -> bool {
        let same_job = || {
            self.job_leader()
                .zip(later.job_leader())
                .is_some_and(|(mine, theirs)| mine.is_same_process(&theirs))
        };
        self.system == later.system
            && (self.process.is_same_process(&later.process)
                || same_job()
                || self.family_parent().is_some_and(|parent| later.runs_under(parent)))
    }

    /// The leader of the process's group, when that group is one job of a shell.
    ///
    /// A program started by a desktop, a service or a file manager keeps the group of what
    /// started it, so an equal group id alone joins programs that share nothing. Such a group
    /// is led by the leader of a session, or by a process that is not above this one: a
    /// helper that started the program and exited leaves `systemd` in its place. The leader
    /// also has the start time that a group id lacks, which tells a recycled one apart.
    ///
    /// Without a controlling terminal no shell made the group. A panel such as Waybar gives
    /// each program it starts a group, so an editor leads one with all it ever starts in it.
    fn job_leader(&self) -> Option<ProcessIdentity> {
        let group = self.process_group?;
        let TerminalSession::Read { id: session, has_terminal: true } = self.session else {
            return None;
        };
        let holds_a_shared_process = self
            .ancestors
            .iter()
            .any(|ancestor| ancestor.process_group == Some(group) && ancestor.is_shared());
        if group == session || holds_a_shared_process {
            return None;
        }
        std::iter::once(self.process)
            .chain(self.ancestors.iter().map(|ancestor| ancestor.identity))
            .find(|process| process.pid == group)
    }

    /// The process whose other children are the same run as this one.
    ///
    /// - Under `git` it is the first of the `git` processes in a row above this one, as `git
    ///   rebase`, `git fetch --all` and `git submodule update` start a `git` for each step.
    ///   It never goes on to what started that command, a shell or an editor.
    /// - Otherwise it is the parent, when somebody can type at it: without a controlling
    ///   terminal nothing tells a script from a desktop, a service or the `tmux` server.
    ///
    /// Both have to be in this process's session. A terminal emulator or `tmux` that starts a
    /// program in a pane of its own is not.
    fn family_parent(&self) -> Option<&Ancestor> {
        let top_git = self
            .ancestors
            .iter()
            .take_while(|ancestor| ancestor.is_git() && ancestor.session.is_same(self.session))
            .last();
        top_git.or_else(|| {
            self.ancestors.first().filter(|parent| {
                let can_be_typed_at = matches!(
                    parent.session,
                    TerminalSession::NotOnThisSystem
                        | TerminalSession::Read { has_terminal: true, .. }
                );
                can_be_typed_at && parent.session.is_same(self.session) && !parent.is_shared()
            })
        })
    }

    /// Whether `parent` is close above this process and in its session. Every `git` in a row
    /// counts as close: submodules of submodules nest them.
    fn runs_under(&self, parent: &Ancestor) -> bool {
        let gits = self.ancestors.iter().take_while(|ancestor| ancestor.is_git()).count();
        self.session.is_same(parent.session)
            && self
                .ancestors
                .iter()
                .take(gits.max(Self::FAMILY_DEPTH))
                .any(|ancestor| ancestor.identity.is_same_process(&parent.identity))
    }
}

#[derive(Debug)]
struct Grant<K> {
    key: K,
    origin: Origin,
    lineage: Lineage,
    /// `None` when `now + duration` does not fit in an `Instant`: the grant lasts until it
    /// is revoked.
    expires_at: Option<Instant>,
}

/// The live burst grants, keyed by a caller-chosen key identifier.
#[derive(Debug)]
pub struct BurstGrants<K> {
    grants: Vec<Grant<K>>,
}

impl<K> Default for BurstGrants<K> {
    fn default() -> Self {
        Self { grants: Vec::new() }
    }
}

impl<K: PartialEq> BurstGrants<K> {
    /// Records a grant that lasts `duration` from `now`. A duration too large to add to
    /// `now` lasts until the grant is revoked, instead of panicking.
    pub fn grant(
        &mut self,
        key: K,
        origin: Origin,
        lineage: Lineage,
        now: Instant,
        duration: Duration,
    ) {
        self.prune(now);
        self.grants.push(Grant { key, origin, lineage, expires_at: now.checked_add(duration) });
    }

    /// True when a live grant covers a request for `key` from `origin` by `lineage`.
    pub fn covers(&mut self, key: &K, origin: &Origin, lineage: &Lineage, now: Instant) -> bool {
        self.prune(now);
        self.grants.iter().any(|grant| {
            grant.key == *key && grant.origin == *origin && grant.lineage.covers(lineage)
        })
    }

    /// Ends every grant at most `duration` from `now`, for when the configuration shortens how
    /// long one lasts. A grant that ends sooner keeps its time.
    pub fn end_within(&mut self, duration: Duration, now: Instant) {
        let Some(latest) = now.checked_add(duration) else { return };
        for grant in &mut self.grants {
            grant.expires_at = Some(grant.expires_at.map_or(latest, |end| end.min(latest)));
        }
    }

    /// Drops every grant whose key `matches`, for when a key is locked or its policy changes.
    pub fn revoke_where(&mut self, matches: impl Fn(&K) -> bool) {
        self.grants.retain(|grant| !matches(&grant.key));
    }

    /// Drops every grant.
    pub fn clear(&mut self) {
        self.grants.clear();
    }

    fn prune(&mut self, now: Instant) {
        self.grants.retain(|grant| grant.expires_at.is_none_or(|expires_at| expires_at > now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn process(pid: u32) -> ProcessIdentity {
        ProcessIdentity { pid, start_time: Some(pid as u64 * 10) }
    }

    /// The session of a terminal whose shell is `id`.
    const fn terminal(id: u32) -> TerminalSession {
        TerminalSession::Read { id, has_terminal: true }
    }

    /// A session nobody can type at: a desktop, a service, the `tmux` server.
    const fn headless(id: u32) -> TerminalSession {
        TerminalSession::Read { id, has_terminal: false }
    }

    fn program(pid: u32, group: u32, session: TerminalSession, name: &str) -> Ancestor {
        Ancestor {
            identity: process(pid),
            process_group: Some(group),
            session,
            name: name.to_owned(),
        }
    }

    /// The lineage of `requester` under `ancestors`, nearest first.
    fn tree(requester: Ancestor, ancestors: &[Ancestor]) -> Lineage {
        Lineage {
            system: ProcessSystem::Host,
            process: requester.identity,
            process_group: requester.process_group,
            session: requester.session,
            ancestors: ancestors.to_vec(),
        }
    }

    /// A program `pid` under `ancestors`, in a terminal, each a job of its own.
    fn lineage(pid: u32, ancestors: &[u32]) -> Lineage {
        let program = |pid| program(pid, pid, terminal(1000), "bash");
        tree(program(pid), &ancestors.iter().map(|&pid| program(pid)).collect::<Vec<_>>())
    }

    #[track_caller]
    fn expect_covered(case: &str, approved: &Lineage, later: &Lineage, expected: bool) {
        let received = approved.covers(later);
        assert_eq!(
            received, expected,
            "({case}): expected covered: {expected} | received: {received}"
        );
        assert!(approved.covers(approved), "({case}): expected the process itself covered");
    }

    #[test]
    fn identity_needs_the_same_id_and_a_start_time_known_on_both_sides() {
        let original = ProcessIdentity { pid: 100, start_time: Some(5) };
        assert!(original.is_same_process(&ProcessIdentity { pid: 100, start_time: Some(5) }));
        // Same pid, later start: the pid was recycled.
        assert!(!original.is_same_process(&ProcessIdentity { pid: 100, start_time: Some(9) }));
        assert!(!original.is_same_process(&ProcessIdentity { pid: 101, start_time: Some(5) }));
        // A start time nobody could read proves nothing: the pid may have changed hands.
        let unread = ProcessIdentity { pid: 100, start_time: None };
        assert!(!original.is_same_process(&unread), "(one start time unread)");
        assert!(!unread.is_same_process(&original), "(one start time unread, other side)");
        assert!(!unread.is_same_process(&unread), "(both start times unread)");
    }

    #[test]
    fn a_session_is_read_only_with_its_id_and_its_terminal() {
        assert_eq!(TerminalSession::read(Some(7), Some(true)), terminal(7));
        assert_eq!(TerminalSession::read(Some(7), None), TerminalSession::Unread);
        assert_eq!(TerminalSession::read(None, Some(true)), TerminalSession::Unread);
    }

    #[test]
    fn a_grant_does_not_pass_to_a_process_whose_start_time_is_unread() {
        let approved = lineage(10, &[2]);
        let mut same_pid = lineage(10, &[7]);
        same_pid.process.start_time = None;
        expect_covered("same pid, start time unread", &approved, &same_pid, false);
        let mut same_parent_pid = lineage(11, &[2]);
        same_parent_pid.ancestors[0].identity.start_time = None;
        expect_covered("parent's start time unread", &approved, &same_parent_pid, false);
    }

    #[test]
    fn programs_typed_in_one_shell_are_covered_down_to_a_depth() {
        let approved = lineage(10, &[2]);
        expect_covered("sibling", &approved, &lineage(11, &[2]), true);
        expect_covered("two levels deeper", &approved, &lineage(12, &[51, 50, 2]), true);
        expect_covered("too deep", &approved, &lineage(13, &[52, 51, 50, 2]), false);
        expect_covered("another shell", &approved, &lineage(20, &[3]), false);
        let mut recycled = lineage(11, &[2]);
        recycled.ancestors[0].identity.start_time = Some(999);
        expect_covered("the parent's pid recycled", &approved, &recycled, false);
    }

    #[test]
    fn a_process_with_no_known_parent_covers_only_itself() {
        expect_covered("no parent", &lineage(10, &[]), &lineage(11, &[]), false);
    }

    /// What one command typed in a terminal starts, under one approval.
    #[test]
    fn one_git_command_in_a_terminal_is_one_job() {
        let shell = || program(100, 100, terminal(100), "zsh");
        let git = |pid| program(pid, 200, terminal(100), "git");
        let step = |pid, name: &str| program(pid, 200, terminal(100), name);
        // `git rebase` with a `git commit` for each step.
        let rebase = |pid| tree(step(pid + 1, "ssh-keygen"), &[git(pid), git(200), shell()]);
        expect_covered("rebase", &rebase(210), &rebase(220), true);
        // `git fetch --all`.
        let fetch = |pid| tree(step(pid + 1, "ssh"), &[git(pid), git(200), shell()]);
        expect_covered("fetch --all", &fetch(210), &fetch(220), true);
        // `git submodule update`, a script: `git fetch` under the helper under the script.
        let submodule = |pid| {
            let script = step(201, "sh");
            tree(step(pid + 1, "ssh"), &[git(pid), git(202), script, git(200), shell()])
        };
        expect_covered("submodules", &submodule(210), &submodule(220), true);
        // A submodule of a submodule sits far below the approved one.
        let nested = tree(
            step(240, "ssh"),
            &[git(236), git(235), git(234), step(233, "sh"), git(232), git(200), shell()],
        );
        expect_covered("nested submodule", &submodule(210), &nested, true);

        // The next command typed is another job.
        let next = tree(
            program(301, 300, terminal(100), "ssh-keygen"),
            &[program(300, 300, terminal(100), "git"), shell()],
        );
        expect_covered("the next command", &rebase(210), &next, false);
    }

    /// An editor has no terminal, so only its `git` joins what it starts.
    #[test]
    fn one_git_command_of_an_editor_is_one_run_and_the_next_is_not() {
        let desktop = headless(50);
        let editor = || program(60, 50, desktop, "code");
        let git = |pid| program(pid, 50, desktop, "git");
        let under = |pid, gits: &[u32]| {
            let chain: Vec<_> = gits.iter().map(|&pid| git(pid)).chain([editor()]).collect();
            tree(program(pid, 50, desktop, "ssh"), &chain)
        };
        expect_covered("fetch --all", &under(81, &[80, 70]), &under(83, &[82, 70]), true);
        expect_covered("rebase", &under(81, &[70]), &under(82, &[70]), true);
        expect_covered("nested", &under(81, &[80, 70]), &under(86, &[85, 84, 83, 82, 70]), true);
        expect_covered("the next command", &under(81, &[70]), &under(91, &[90]), false);
        expect_covered("the editor's own ssh", &under(81, &[70]), &under(92, &[]), false);
        expect_covered("two of the editor's own", &under(92, &[]), &under(93, &[]), false);
    }

    /// Regression: Waybar gives what it starts a process group and no session, so a burst
    /// approved for the `git` of an editor covered everything else the editor started.
    #[test]
    fn an_editor_that_leads_a_group_without_a_terminal_makes_no_job() {
        let inside = |pid, name| program(pid, 60, headless(50), name);
        let above = || [inside(60, "code"), program(50, 50, headless(50), "waybar")];
        let commit = |keygen, git| {
            let [editor, panel] = above();
            tree(inside(keygen, "ssh-keygen"), &[inside(git, "git"), editor, panel])
        };
        expect_covered("the same git", &commit(71, 70), &commit(72, 70), true);
        expect_covered("a second git", &commit(71, 70), &commit(81, 80), false);
        let direct = tree(inside(90, "ssh"), &above());
        expect_covered("an ssh of the editor", &commit(71, 70), &direct, false);
        let [editor, panel] = above();
        let extension = tree(inside(92, "ssh"), &[inside(91, "node"), editor, panel]);
        expect_covered("an ssh of an extension", &commit(71, 70), &extension, false);
    }

    /// Regression: GLib starts a program through a helper that exits, so two programs opened
    /// from a file manager keep its process group and have only `systemd` above them.
    #[test]
    fn programs_orphaned_by_their_launcher_do_not_share_its_group() {
        let systemd = || program(40, 40, headless(40), "systemd");
        let orphan = |pid| tree(program(pid, 50, headless(50), "ssh"), &[systemd()]);
        expect_covered("two orphans", &orphan(70), &orphan(80), false);
        let helper = |pid| {
            let editor = program(pid, 50, headless(50), "emacs");
            tree(program(pid + 1, 50, headless(50), "ssh"), &[editor, systemd()])
        };
        expect_covered("under two orphans", &helper(70), &helper(80), false);
        expect_covered("an orphan and the other's helper", &orphan(70), &helper(80), false);
    }

    /// Regression: programs started from the desktop share its shell as their parent, and its
    /// process group, so a burst approved for one let every other sign.
    #[test]
    fn programs_started_by_a_desktop_share_nothing() {
        for (case, desktop) in [
            ("a session leader", program(50, 50, headless(50), "anydesktop")),
            ("a panel under one", program(51, 50, headless(50), "anypanel")),
            ("startx", program(51, 51, terminal(50), "openbox")),
            ("sway typed at a console", program(51, 51, terminal(50), "sway")),
            ("a name cut at 15 bytes", program(51, 51, terminal(50), "cosmic-app-libr")),
            ("systemd", program(40, 40, headless(40), "systemd")),
        ] {
            let group = desktop.process_group.unwrap();
            let child = |pid| {
                tree(program(pid, group, desktop.session, "ssh"), std::slice::from_ref(&desktop))
            };
            expect_covered(case, &child(70), &child(80), false);
        }
    }

    /// Regression: `tmux new-window 'ssh host'` has the server as its parent, so a burst
    /// approved there covered every pane.
    #[test]
    fn a_pane_of_tmux_is_not_covered_by_another() {
        let server = || program(50, 50, headless(50), "tmux: server");
        let ssh = tree(program(60, 60, terminal(60), "ssh"), &[server()]);
        let shell = || program(70, 70, terminal(70), "bash");
        let typed = tree(program(71, 71, terminal(70), "ssh"), &[shell(), server()]);
        expect_covered("another pane's shell", &ssh, &typed, false);
        let second = tree(program(80, 80, terminal(80), "ssh"), &[server()]);
        expect_covered("another window", &ssh, &second, false);
        let again = tree(program(72, 72, terminal(70), "ssh"), &[shell(), server()]);
        expect_covered("the same pane", &typed, &again, true);
    }

    /// An emulator typed in a shell has the terminal of that shell, unlike its tabs.
    #[test]
    fn a_tab_of_an_emulator_started_from_a_terminal_is_not_covered_by_another() {
        let emulator = || program(50, 50, terminal(40), "anyterm");
        let tab = |pid| tree(program(pid, pid, terminal(pid), "ssh"), &[emulator()]);
        expect_covered("another tab", &tab(60), &tab(70), false);
        let outside = tree(program(80, 80, terminal(40), "ssh"), &[emulator()]);
        expect_covered("a tab, then the emulator's own ssh", &tab(60), &outside, false);
        expect_covered("the emulator's own ssh, then a tab", &outside, &tab(60), false);
    }

    /// Regression: every WSL distribution numbers its own processes and groups, and a burst
    /// approved in one covered the same ids in another.
    #[test]
    fn a_grant_does_not_reach_another_wsl_distribution() {
        let in_wsl = |distribution: Option<&str>, pid| Lineage {
            system: ProcessSystem::Wsl(distribution.map(str::to_owned)),
            ..lineage(pid, &[2])
        };
        let approved = in_wsl(Some("Ubuntu"), 10);
        expect_covered("same distribution", &approved, &in_wsl(Some("Ubuntu"), 11), true);
        expect_covered("another", &approved, &in_wsl(Some("Debian"), 11), false);
        expect_covered("another, the same ids", &approved, &in_wsl(Some("Debian"), 10), false);
        expect_covered("one with no name", &approved, &in_wsl(None, 11), false);
        expect_covered("the host", &approved, &lineage(11, &[2]), false);
    }

    #[test]
    fn a_recycled_group_id_is_not_the_approved_job() {
        let job = |pid, leader_started| {
            let mut leader = program(200, 200, terminal(100), "make");
            leader.identity.start_time = Some(leader_started);
            let shell = program(pid + 1, 200, terminal(100), "sh");
            tree(program(pid, 200, terminal(100), "ssh"), &[shell, leader])
        };
        expect_covered("the same job", &job(210, 5), &job(220, 5), true);
        expect_covered("the id of a job that ended", &job(210, 5), &job(220, 9), false);
    }

    #[test]
    fn a_process_whose_session_is_unread_covers_only_itself() {
        let unread = |mut lineage: Lineage| {
            lineage.session = TerminalSession::Unread;
            lineage
        };
        let parent_unread = |mut lineage: Lineage| {
            lineage.ancestors[0].session = TerminalSession::Unread;
            lineage
        };
        let first = || lineage(10, &[2]);
        let second = || lineage(11, &[2]);
        expect_covered("both read", &first(), &second(), true);
        expect_covered("approved unread", &unread(first()), &second(), false);
        expect_covered("later unread", &first(), &unread(second()), false);
        expect_covered("parent unread", &parent_unread(first()), &second(), false);
        let job = |pid| {
            let leader = program(200, 200, TerminalSession::Unread, "git");
            tree(program(pid, 200, TerminalSession::Unread, "ssh"), &[leader])
        };
        expect_covered("a job and its git unread", &job(210), &job(220), false);
    }

    /// Windows has neither sessions of terminals nor process groups, only the names.
    #[test]
    fn on_windows_the_name_of_the_parent_decides() {
        let under = |pid, parent: &str| {
            let program = |pid, name: &str| Ancestor {
                process_group: None,
                ..program(pid, 0, TerminalSession::NotOnThisSystem, name)
            };
            tree(program(pid, "ssh.exe"), &[program(50, parent)])
        };
        for (parent, expected) in [
            ("pwsh.exe", true),
            ("git.exe", true),
            ("explorer.exe", false),
            ("Explorer.EXE", false),
            ("WindowsTerminal.exe", false),
            ("mintty.exe", false),
        ] {
            expect_covered(parent, &under(70, parent), &under(80, parent), expected);
        }
    }

    fn ancestor_named(name: &str) -> Ancestor {
        program(2, 2, terminal(2), name)
    }

    #[test]
    fn an_ancestor_is_named_without_case_or_extension() {
        let ancestor = ancestor_named("Git.EXE");
        assert_eq!(ancestor.plain_name(), "git");
        assert!(ancestor.is_git());
        assert!(!ancestor.is_shared(), "({ancestor:?}): expected a program of the user");
        assert!(program(1, 1, terminal(1), "sh").is_shared(), "(pid 1): expected it shared");
    }

    #[test]
    fn only_the_leader_of_a_session_without_a_terminal_leads_one() {
        for (pid, session, expected) in [
            (50, headless(50), true),
            (51, headless(50), false),
            (50, terminal(50), false),
            (50, TerminalSession::Unread, false),
        ] {
            let received = program(pid, pid, session, "x").leads_a_session_without_a_terminal();
            assert_eq!(received, expected, "(pid {pid}, {session:?})");
        }
    }

    #[test]
    fn the_shared_ancestors_are_listed_once_as_they_are_compared() {
        let mut names: Vec<&str> =
            SHARED_ANCESTORS.iter().flat_map(|line| line.split_ascii_whitespace()).collect();
        for name in &names {
            assert_eq!(ancestor_named(name).plain_name(), *name, "(listed name)");
        }
        let listed = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), listed, "(names): expected no name listed twice");
    }

    #[test]
    fn grant_is_scoped_to_key_origin_and_family_until_it_expires() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, &[2]);
        grants.grant("infra", Origin::Local, approved.clone(), now, Duration::from_secs(30));

        let sibling = lineage(11, &[2]);
        assert!(grants.covers(&"infra", &Origin::Local, &sibling, now + Duration::from_secs(29)));
        assert!(!grants.covers(&"git", &Origin::Local, &sibling, now));
        assert!(!grants.covers(&"infra", &Origin::Wsl, &sibling, now));
        assert!(!grants.covers(&"infra", &Origin::Local, &lineage(40, &[4]), now));
        assert!(!grants.covers(&"infra", &Origin::Local, &sibling, now + Duration::from_secs(30)));
    }

    /// Regression: `now + duration` panicked for a duration too large for an `Instant`.
    #[test]
    fn an_unrepresentable_expiry_lasts_until_revoked() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, &[2]);
        grants.grant("a", Origin::Local, approved.clone(), now, Duration::MAX);
        let much_later = now + Duration::from_secs(10 * 365 * 24 * 3600);
        assert!(grants.covers(&"a", &Origin::Local, &approved, much_later));
        grants.revoke_where(|key| *key == "a");
        assert!(!grants.covers(&"a", &Origin::Local, &approved, much_later));
    }

    #[test]
    fn a_shorter_duration_ends_grants_sooner_and_a_longer_one_changes_nothing() {
        let now = Instant::now();
        let seconds = Duration::from_secs;
        let approved = lineage(10, &[2]);
        for (case, granted, limit, expected) in [
            ("shorter", seconds(300), seconds(30), Some(seconds(30))),
            ("longer", seconds(30), seconds(300), Some(seconds(30))),
            ("until revoked", Duration::MAX, seconds(30), Some(seconds(30))),
            ("no end to set", seconds(30), Duration::MAX, Some(seconds(30))),
            ("zero", seconds(30), Duration::ZERO, None),
        ] {
            let mut grants = BurstGrants::default();
            grants.grant("a", Origin::Local, approved.clone(), now, granted);
            grants.end_within(limit, now);
            let mut covers_at = |at| grants.covers(&"a", &Origin::Local, &approved, now + at);
            if let Some(end) = expected {
                assert!(covers_at(end - seconds(1)), "({case}): expected it live before {end:?}");
            }
            assert!(!covers_at(expected.unwrap_or_default()), "({case}): expected {expected:?}");
        }
    }

    #[test]
    fn revoke_and_clear_drop_grants() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, &[2]);
        for key in ["a", "b", "c"] {
            grants.grant(key, Origin::Local, approved.clone(), now, Duration::from_secs(30));
        }
        grants.revoke_where(|key| *key == "a");
        assert!(!grants.covers(&"a", &Origin::Local, &approved, now));
        assert!(grants.covers(&"b", &Origin::Local, &approved, now));
        grants.clear();
        assert!(!grants.covers(&"b", &Origin::Local, &approved, now));
        assert!(!grants.covers(&"c", &Origin::Local, &approved, now));
    }
}
