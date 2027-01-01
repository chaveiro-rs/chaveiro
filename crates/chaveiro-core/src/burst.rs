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

/// Programs every other program of the user descends from. Two processes that share one
/// have nothing else in common, so neither a burst nor a signing session reaches from one to
/// the other through it.
///
/// Names of executables in lowercase, without `.exe`, several to a line. Only what starts
/// programs itself belongs here: `dmenu` prints the choice for a shell to run, and `qtile` runs
/// as the Python interpreter.
const SHARED_ANCESTORS: &[&str] = &[
    // Windows: the session, the desktop, services and scheduled tasks.
    "wininit winlogon userinit sihost explorer services svchost taskhostw runtimebroker",
    "startmenuexperiencehost shellexperiencehost searchhost",
    // Windows: launchers and window managers.
    "powertoys powertoys.powerlauncher microsoft.cmdpal.ui flow.launcher glazewm whkd",
    // macOS: the session and the desktop, then launchers and window managers.
    "launchd loginwindow finder dock spotlight",
    "raycast alfred hammerspoon skhd yabai aerospace",
    // Linux: the service manager, D-Bus activation, scheduled jobs and logins.
    "init systemd dbus-daemon dbus-broker-launch cron crond atd anacron",
    "gdm-wayland-session gdm-x-session sddm-helper lightdm greetd",
    // GNOME and Budgie.
    "gnome-shell gnome-panel gnome-session-binary gnome-session-service",
    "gnome-session-init-worker gsd-media-keys",
    "budgie-session-binary budgie-wm budgie-panel budgie-daemon",
    // KDE Plasma.
    "startplasma-wayland startplasma-x11 plasma_session ksmserver kwin_wayland kwin_x11",
    "plasmashell krunner kded5 kded6 kdeinit5 kglobalaccel5 kglobalacceld",
    // Xfce, whose panel plugins run in `wrapper-2.0`.
    "xfce4-session xfwm4 xfce4-panel wrapper-2.0 xfdesktop xfsettingsd xfce4-appfinder",
    // Cinnamon and MATE.
    "cinnamon cinnamon-session cinnamon-session-binary nemo-desktop",
    "mate-session marco mate-panel mate-settings-daemon caja",
    // LXQt and LXDE.
    "lxqt-session lxqt-panel lxqt-runner lxqt-globalkeysd pcmanfm-qt",
    "lxsession lxpanel pcmanfm",
    // COSMIC, Pantheon and Enlightenment.
    "cosmic-session cosmic-comp cosmic-panel cosmic-launcher cosmic-app-library pop-launcher",
    "gala io.elementary.wingpanel io.elementary.dock plank",
    "enlightenment_start enlightenment",
    // Wayland compositors.
    "sway hyprland start-hyprland niri river labwc wayfire weston dwl cage",
    // X11 window managers and their key daemon.
    "i3 bspwm sxhkd herbstluftwm awesome openbox fluxbox icewm icewm-session jwm dwm",
    "dwm.default spectrwm xmonad xmonad-x86_64-linux fvwm2 fvwm3 wmaker",
    // Bars, docks and launchers of any of them.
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
    /// Its name, as the system reports it.
    pub name: String,
}

impl Ancestor {
    /// Its name in lowercase, without the `.exe` of Windows.
    pub(crate) fn plain_name(&self) -> String {
        let name = self.name.to_ascii_lowercase();
        name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
    }

    /// Whether it is a process that everything of the user's runs under.
    pub(crate) fn is_shared(&self) -> bool {
        let name = self.plain_name();
        self.identity.pid <= 1
            || SHARED_ANCESTORS.iter().flat_map(|line| line.split_ascii_whitespace()).any(
                |shared| shared == name || shared.get(..KERNEL_NAME_LENGTH) == Some(name.as_str()),
            )
    }
}

/// The system that gave the process and group ids of a [`Lineage`]. Each WSL distribution
/// numbers its own, so the same id in two of them is not the same process or group.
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
    /// - it is in the same process group, which covers a shell pipeline or job. A group that
    ///   the desktop's shell is in does not count: programs it starts may keep its group. Nor
    ///   does one of an unnamed WSL distribution: a group has no start time to tell it from
    ///   the group of the same id in another;
    /// - the approved process's parent is among its nearest ancestors, which covers the
    ///   helpers one tool spawns in a row (`git` starting an `ssh-keygen` per commit). A
    ///   parent that everything of the user's runs under, such as the desktop's shell, makes
    ///   no family.
    #[must_use]
    pub fn covers(&self, later: &Self) -> bool {
        if self.system != later.system {
            return false;
        }
        if self.process.is_same_process(&later.process) {
            return true;
        }
        if let (Some(mine), Some(theirs)) = (self.process_group, later.process_group)
            && mine == theirs
            && self.system != ProcessSystem::Wsl(None)
            && !self.is_in_a_shared_group()
            && !later.is_in_a_shared_group()
        {
            return true;
        }
        let family_parent = self.ancestors.first().filter(|parent| !parent.is_shared());
        family_parent.is_some_and(|approved_parent| {
            later
                .ancestors
                .iter()
                .take(Self::FAMILY_DEPTH)
                .any(|ancestor| ancestor.identity.is_same_process(&approved_parent.identity))
        })
    }

    /// Whether a process that everything of the user's runs under is in the same process group.
    fn is_in_a_shared_group(&self) -> bool {
        self.process_group.is_some()
            && self.ancestors.iter().any(|ancestor| {
                ancestor.process_group == self.process_group && ancestor.is_shared()
            })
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

    fn lineage(pid: u32, group: Option<u32>, ancestors: &[u32]) -> Lineage {
        Lineage {
            system: ProcessSystem::Host,
            process: process(pid),
            process_group: group,
            ancestors: ancestors
                .iter()
                .map(|&pid| Ancestor {
                    identity: process(pid),
                    process_group: Some(pid),
                    name: "git".to_owned(),
                })
                .collect(),
        }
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
    fn a_grant_does_not_pass_to_a_process_whose_start_time_is_unread() {
        let approved = lineage(10, None, &[2, 1]);
        let mut same_pid = lineage(10, None, &[7, 1]);
        same_pid.process.start_time = None;
        assert!(!approved.covers(&same_pid), "(same pid, start time unread)");
        let mut same_parent_pid = lineage(11, None, &[2, 1]);
        same_parent_pid.ancestors[0].identity.start_time = None;
        assert!(!approved.covers(&same_parent_pid), "(parent's start time unread)");
    }

    #[test]
    fn lineage_covers_the_same_process() {
        let approved = lineage(10, None, &[2, 1]);
        assert!(approved.covers(&lineage(10, None, &[2, 1])));
    }

    #[test]
    fn lineage_covers_siblings_spawned_by_the_same_parent() {
        // git (pid 2) starts ssh-keygen 10, then 11, then 12.
        let approved = lineage(10, None, &[2, 1]);
        assert!(approved.covers(&lineage(11, None, &[2, 1])));
        // A helper one level deeper, such as git -> sh -> ssh-keygen.
        assert!(approved.covers(&lineage(12, None, &[50, 2, 1])));
        // Too deep to count as the same run.
        assert!(!approved.covers(&lineage(13, None, &[52, 51, 50, 2, 1])));
    }

    /// Regression: programs started from the desktop share its shell as their parent, so a
    /// burst approved for one let every other sign.
    #[test]
    fn a_parent_everything_runs_under_makes_no_family() {
        for (pid, name) in [(2, "explorer.exe"), (2, "Explorer.EXE"), (2, "systemd"), (1, "sh")] {
            let under = |process_id, group| {
                let mut lineage = lineage(process_id, group, &[pid]);
                lineage.ancestors[0].name = name.to_owned();
                lineage
            };
            let approved = under(10, Some(10));
            let parent = &approved.ancestors[0];
            assert!(parent.is_shared(), "({parent:?}): expected a shared ancestor");
            assert!(
                !approved.covers(&under(11, Some(11))),
                "(sibling under {name}, pid {pid}): expected not covered | received: covered"
            );
            assert!(approved.covers(&approved), "({name}): expected the process itself covered");
            assert!(
                approved.covers(&under(12, Some(10))),
                "({name}): expected the group the program made covered"
            );
        }
    }

    /// Regression: GNOME Shell starts programs without a process group of their own, so a burst
    /// approved for one let every other sign.
    #[test]
    fn a_group_the_desktops_shell_is_in_makes_no_family() {
        let started_by = |desktop: &str, pid| {
            let mut lineage = lineage(pid, Some(2), &[pid + 1, 2, 1]);
            lineage.ancestors[0].process_group = Some(2);
            lineage.ancestors[1].name = desktop.to_owned();
            lineage
        };
        let approved = started_by("gnome-shell", 10);
        let other = started_by("gnome-shell", 20);
        assert!(!approved.covers(&other), "(another program): expected not covered");
        assert!(approved.covers(&approved), "(same process): expected covered");

        // The same tree under a shell of the user's: one job.
        assert!(started_by("bash", 10).covers(&started_by("bash", 20)), "(job): expected covered");
    }

    fn ancestor_named(name: &str) -> Ancestor {
        Ancestor { identity: process(2), process_group: None, name: name.to_owned() }
    }

    #[test]
    fn an_ancestor_is_named_without_case_or_extension() {
        let ancestor = ancestor_named("Git.EXE");
        assert_eq!(ancestor.plain_name(), "git");
        assert!(!ancestor.is_shared(), "({ancestor:?}): expected a program of the user");
    }

    /// Regression: only GNOME and Plasma were known among the Linux desktops.
    #[test]
    fn programs_that_start_everything_else_are_shared_ancestors() {
        for name in [
            "explorer.exe",
            "PowerToys.PowerLauncher.exe",
            "Finder",
            "Raycast",
            "sway",
            "Hyprland",
            "i3",
            "xfce4-panel",
            "wrapper-2.0",
            "lxqt-panel",
            "cinnamon",
            "mate-panel",
            "rofi",
            // As Linux reports it when the executable cannot be read: cut at 15 bytes.
            "gnome-session-b",
            "cosmic-app-libr",
        ] {
            assert!(ancestor_named(name).is_shared(), "({name}): expected a shared ancestor");
        }
        for name in ["bash", "code", "tmux: server", "swaylock", "gnome-session", "gnome"] {
            assert!(!ancestor_named(name).is_shared(), "({name}): expected a program of the user");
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
    fn lineage_does_not_cover_an_unrelated_process() {
        let approved = lineage(10, Some(10), &[2, 1]);
        assert!(!approved.covers(&lineage(20, Some(20), &[3, 1])));
        // Sharing only a distant ancestor (the session leader) is not enough.
        assert!(!approved.covers(&lineage(21, None, &[3, 1])));
    }

    #[test]
    fn lineage_covers_the_same_process_group() {
        let approved = lineage(10, Some(77), &[2, 1]);
        assert!(approved.covers(&lineage(30, Some(77), &[9, 8])));
        assert!(!approved.covers(&lineage(30, None, &[9, 8])));
    }

    /// Regression: every WSL distribution numbers its own process groups, and a burst approved
    /// in one covered the group of the same id in another.
    #[test]
    fn a_group_is_not_matched_across_wsl_distributions() {
        let in_wsl = |distribution: Option<&str>, pid| Lineage {
            system: ProcessSystem::Wsl(distribution.map(str::to_owned)),
            ..lineage(pid, Some(77), &[pid + 1])
        };
        let approved = in_wsl(Some("Ubuntu"), 10);
        assert!(approved.covers(&in_wsl(Some("Ubuntu"), 30)), "(same distribution)");
        assert!(!approved.covers(&in_wsl(Some("Debian"), 30)), "(another distribution)");
        assert!(!approved.covers(&in_wsl(None, 30)), "(a distribution with no name)");

        let unnamed = in_wsl(None, 10);
        assert!(!unnamed.covers(&in_wsl(None, 30)), "(two with no name): expected no group rule");
        assert!(unnamed.covers(&unnamed), "(no name): expected the process itself covered");
    }

    #[test]
    fn a_recycled_parent_pid_is_not_the_approved_parent() {
        let approved = lineage(10, None, &[2, 1]);
        let mut impostor = lineage(11, None, &[2, 1]);
        impostor.ancestors[0].identity.start_time = Some(999);
        assert!(!approved.covers(&impostor));
    }

    #[test]
    fn a_process_with_no_known_parent_covers_only_itself() {
        let approved = lineage(10, None, &[]);
        assert!(approved.covers(&lineage(10, None, &[])));
        assert!(!approved.covers(&lineage(11, None, &[])));
    }

    #[test]
    fn grant_is_scoped_to_key_origin_and_family_until_it_expires() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, None, &[2, 1]);
        grants.grant("infra", Origin::Local, approved.clone(), now, Duration::from_secs(30));

        let sibling = lineage(11, None, &[2, 1]);
        assert!(grants.covers(&"infra", &Origin::Local, &sibling, now + Duration::from_secs(29)));
        assert!(!grants.covers(&"git", &Origin::Local, &sibling, now));
        assert!(!grants.covers(&"infra", &Origin::Wsl, &sibling, now));
        assert!(!grants.covers(&"infra", &Origin::Local, &lineage(40, None, &[4]), now));
        assert!(!grants.covers(&"infra", &Origin::Local, &sibling, now + Duration::from_secs(30)));
    }

    /// Regression: `now + duration` panicked for a duration too large for an `Instant`.
    #[test]
    fn an_unrepresentable_expiry_lasts_until_revoked() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, None, &[2]);
        grants.grant("a", Origin::Local, approved.clone(), now, Duration::MAX);
        let much_later = now + Duration::from_secs(10 * 365 * 24 * 3600);
        assert!(grants.covers(&"a", &Origin::Local, &approved, much_later));
        grants.revoke_where(|key| *key == "a");
        assert!(!grants.covers(&"a", &Origin::Local, &approved, much_later));
    }

    #[test]
    fn revoke_and_clear_drop_grants() {
        let now = Instant::now();
        let mut grants = BurstGrants::default();
        let approved = lineage(10, None, &[2]);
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
