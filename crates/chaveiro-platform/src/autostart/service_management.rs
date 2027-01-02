// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS 13 and later: registering the agent through `SMAppService` when it runs from a
//! Developer ID signed `Chaveiro.app`, and through the plain LaunchAgent
//! ([`launch_agent`](super::launch_agent)) otherwise.
//!
//! `SMAppService` registers the agent from a property list inside the bundle
//! (`Contents/Library/LaunchAgents`, see `packaging/macos`). It names the app in System
//! Settings > General > Login Items, where the user allows or stops it, and macOS refuses to
//! start the agent until they have: [`ServiceStatus::RequiresApproval`]. It needs a bundle
//! macOS can attribute to a developer, so a bundle signed ad hoc, a bare `cargo run` build
//! and a system older than macOS 13 keep the LaunchAgent.
//!
//! Which of the two is used is decided here from the layout of the install, the system's
//! answers about it and the bundle's signature. The system's side is [`ServiceManagement`]
//! and [`CodeSigning`], so every system tests the decisions against fakes; the real ones are
//! in `smappservice`, which only a signed bundle on a Mac can exercise.

// Hence no dead-code warnings for the parts only macOS uses.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io;
use std::path::{Path, PathBuf};

use super::launch_agent::{AGENT_LABEL, LaunchAgents, Launchctl, agent_launch_agent};
use super::{AutostartState, Enabled};

/// The launchd label of the agent registered through `SMAppService`. It differs from
/// [`AGENT_LABEL`] so that a LaunchAgent an earlier version loaded, which may be running,
/// never collides with this job in launchd; `enable` removes that LaunchAgent's file, and
/// the label of the bundled job is the bundle identifier and a role. `SMAppService` is asked
/// for the file name below and launchd gets the label from the file; `launchctl` is asked
/// for the job by this label, to start a registered agent that has stopped.
pub(crate) const BUNDLED_AGENT_LABEL: &str = "io.github.chaveiro-rs.chaveiro.bundled-agent";

/// The file name of the bundled property list, in `Contents/Library/LaunchAgents`, which
/// is what `SMAppService` is asked for: the label and `.plist`.
pub(crate) const BUNDLED_AGENT_PLIST: &str = "io.github.chaveiro-rs.chaveiro.bundled-agent.plist";

/// The agent's file name inside the bundle.
const AGENT_PROGRAM: &str = "chaveiro-agent";

/// What `SMAppService` says of a registration: `SMAppServiceStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceStatus {
    /// Known to the system and never registered, or unregistered.
    NotRegistered,
    /// Registered and allowed: launchd starts it at login.
    Enabled,
    /// Registered, and not allowed to start until the user allows it in System Settings,
    /// which is also what the status reads after they switch it off there.
    RequiresApproval,
    /// The system has no such service: no property list of that name in the bundle, or a
    /// bundle it cannot attribute.
    NotFound,
}

/// `SMAppService` for the agent plists of the running bundle.
pub(crate) trait ServiceManagement {
    /// Whether this system has `SMAppService`, which macOS 13 introduced.
    fn is_available(&self) -> bool;

    /// The status of the agent whose property list is named `plist_name`.
    ///
    /// # Errors
    ///
    /// The system's error when it cannot be asked.
    fn status(&self, plist_name: &str) -> io::Result<ServiceStatus>;

    /// Registers the agent, so launchd loads it now and at each login once the user has
    /// allowed it. Fails when it is registered already.
    ///
    /// # Errors
    ///
    /// The system's error, such as a bundle whose signature it rejects.
    fn register(&self, plist_name: &str) -> io::Result<()>;

    /// Removes the registration.
    ///
    /// # Errors
    ///
    /// The system's error, such as a service that is not registered.
    fn unregister(&self, plist_name: &str) -> io::Result<()>;
}

/// Who signed a bundle.
pub(crate) trait CodeSigning {
    /// Whether `app` carries a Developer ID Application signature of a team. False for
    /// a bundle that is unsigned, signed ad hoc or with another kind of certificate, and
    /// when the signature cannot be read.
    fn is_developer_id_signed(&self, app: &Path) -> bool;
}

/// Whether the report of `codesign --display -vv` (printed on standard error) describes a
/// Developer ID signature: the leaf of the certificate chain is a "Developer ID
/// Application" certificate, and the signature names a team. An ad hoc signature has
/// `TeamIdentifier=not set` and no authority.
pub(crate) fn is_developer_id(report: &str) -> bool {
    let first_authority = report.lines().find_map(|line| line.strip_prefix("Authority="));
    let team = report.lines().find_map(|line| line.strip_prefix("TeamIdentifier="));
    first_authority.is_some_and(|authority| authority.starts_with("Developer ID Application:"))
        && team.is_some_and(|team| !team.is_empty() && team != "not set")
}

/// The agent of an app bundle: where the bundle is and which program of it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BundledAgent {
    /// The `.app` directory.
    pub(crate) app: PathBuf,
    /// `Contents/MacOS/chaveiro-agent` in it.
    pub(crate) program: PathBuf,
}

impl BundledAgent {
    /// The property list `SMAppService` reads.
    pub(crate) fn plist_file(&self) -> PathBuf {
        self.app.join("Contents").join("Library").join("LaunchAgents").join(BUNDLED_AGENT_PLIST)
    }
}

/// The bundle that holds `executable`, when it is a program in `X.app/Contents/MacOS`:
/// where the programs of `Chaveiro.app` sit, and the agent with them.
pub(crate) fn bundled_agent_of(executable: &Path) -> Option<BundledAgent> {
    let programs = executable.parent()?;
    let contents = programs.parent()?;
    let app = contents.parent()?;
    let in_bundle = programs.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && app.extension()? == "app";
    in_bundle
        .then(|| BundledAgent { app: app.to_path_buf(), program: programs.join(AGENT_PROGRAM) })
}

/// The app's name where it is installed.
const APP_NAME: &str = "Chaveiro.app";

/// An installed `Chaveiro.app` whose registration the running program cannot see or change.
///
/// `SMAppService` answers only for the bundle of the program that asks. A program outside
/// any bundle, such as a build from source or a copy on the `PATH`, therefore reads
/// nothing of a login item the app registered, and `enable` would add a LaunchAgent next
/// to it. Looks in each of `roots` (`/Applications`, `~/Applications`) for an app that
/// carries the bundled property list, which is what registers one. `None` for a program
/// that is inside a bundle, as that one asks about its own.
pub(crate) fn bundle_beyond_reach(executable: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    if bundled_agent_of(executable).is_some() {
        return None;
    }
    roots.iter().map(|root| root.join(APP_NAME)).find(|app| {
        BundledAgent { app: app.clone(), program: app.join(AGENT_PROGRAM) }.plist_file().is_file()
    })
}

/// Registers, reads and removes the agent's start at login, by `SMAppService` where a signed
/// bundle allows it and by the LaunchAgent where it does not.
pub(crate) struct Registrar<Services, Signing, Launch> {
    services: Services,
    code_signing: Signing,
    launch_agents: LaunchAgents<Launch>,
}

impl<Services: ServiceManagement, Signing: CodeSigning, Launch: Launchctl>
    Registrar<Services, Signing, Launch>
{
    pub(crate) fn new(
        services: Services,
        code_signing: Signing,
        launch_agents: LaunchAgents<Launch>,
    ) -> Self {
        Self { services, code_signing, launch_agents }
    }

    /// The bundled agent of the install `executable` is in, when `SMAppService` is the way
    /// to register it: the bundle has the property list, this system has the service, and
    /// the bundle is Developer ID signed. The cheap checks come first, as the signature is
    /// read by a program.
    fn service_for(&self, executable: &Path) -> Option<BundledAgent> {
        let agent = bundled_agent_of(executable)?;
        (agent.plist_file().is_file()
            && self.services.is_available()
            && self.code_signing.is_developer_id_signed(&agent.app))
        .then_some(agent)
    }

    /// Whether the agent starts at login, and which program does. `executable` is the
    /// running program, which says what bundle to ask `SMAppService` about.
    pub(crate) fn status(&self, executable: &Path) -> io::Result<AutostartState> {
        if let Some(agent) = self.service_for(executable) {
            match self.services.status(BUNDLED_AGENT_PLIST)? {
                ServiceStatus::Enabled => {
                    return Ok(AutostartState::Registered { program: agent.program });
                }
                ServiceStatus::RequiresApproval => {
                    return Ok(AutostartState::NeedsApproval { program: agent.program });
                }
                // Nothing registered through the bundle: an earlier version's LaunchAgent
                // may still be.
                ServiceStatus::NotRegistered | ServiceStatus::NotFound => {}
            }
        }
        self.launch_agents.status(AGENT_LABEL)
    }

    /// Registers `program`, the agent, to start at login.
    ///
    /// An agent in a Developer ID signed bundle is registered through `SMAppService` unless
    /// it is already, and the LaunchAgent of an earlier version is removed after it, so
    /// the one registration is the one that starts it. The LaunchAgent has its own label,
    /// so a copy of it that runs keeps running. Any other agent gets the LaunchAgent.
    pub(crate) fn enable(&self, program: &Path) -> io::Result<Enabled> {
        let Some(agent) = self.service_for(program).filter(|agent| agent.program == program) else {
            return self.launch_agents.install(&agent_launch_agent(program));
        };
        let mut status = self.services.status(BUNDLED_AGENT_PLIST)?;
        let registered_before =
            !matches!(status, ServiceStatus::NotRegistered | ServiceStatus::NotFound);
        if !registered_before {
            self.services.register(BUNDLED_AGENT_PLIST)?;
            status = self.services.status(BUNDLED_AGENT_PLIST)?;
        }
        let enabled = match status {
            // `register` bootstraps the job, so a new registration starts the agent. One
            // that was there already says nothing of whether the agent runs: it may have
            // exited since, and is started unless it runs.
            ServiceStatus::Enabled if registered_before => {
                self.launch_agents.start_if_stopped(BUNDLED_AGENT_LABEL)?
            }
            ServiceStatus::Enabled => Enabled::Now,
            ServiceStatus::RequiresApproval => Enabled::NeedsApproval,
            ServiceStatus::NotRegistered | ServiceStatus::NotFound => {
                return Err(io::Error::other(format!(
                    "(SMAppService status of {BUNDLED_AGENT_PLIST} in {}): expected enabled or \
                     requiring approval after the registration | received: {status:?}",
                    agent.app.display()
                )));
            }
        };
        self.launch_agents.remove(AGENT_LABEL)?;
        Ok(enabled)
    }

    /// Starts `program` through the registration [`enable`](Self::enable) makes, when it is
    /// there. Returns false when nothing was started: no registration, a property list that
    /// is the user's own, or no login session to start it in. `executable` is as in
    /// [`status`](Self::status).
    pub(crate) fn start_registered(&self, program: &Path, executable: &Path) -> io::Result<bool> {
        // `enable` writes the property list again.
        let runs_it = self.launch_agents.is_absent_or_as_written(&agent_launch_agent(program))?
            && matches!(self.status(executable), Ok(AutostartState::Registered { .. }));
        // At the next login is too late for who waits for the agent now.
        Ok(runs_it && self.enable(program)? == Enabled::Now)
    }

    /// Stops starting the agent at login, whichever way it was registered. Returns false
    /// when nothing was registered.
    pub(crate) fn disable(&self, executable: &Path) -> io::Result<bool> {
        let mut removed = false;
        if self.service_for(executable).is_some() {
            let status = self.services.status(BUNDLED_AGENT_PLIST)?;
            if matches!(status, ServiceStatus::Enabled | ServiceStatus::RequiresApproval) {
                self.services.unregister(BUNDLED_AGENT_PLIST)?;
                removed = true;
            }
        }
        let removed_launch_agent = self.launch_agents.remove(AGENT_LABEL)?;
        Ok(removed || removed_launch_agent)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::fs;

    use super::super::ServiceCommandOutput;
    use super::super::launch_agent::tests::RecordingLaunchctl;
    use super::*;
    use crate::scratch_directory::ScratchDirectory;

    const DOMAIN: &str = "gui/501";

    /// The agent the LaunchAgent of an earlier version runs.
    const LEGACY_AGENT: &str = "/opt/chaveiro/old/chaveiro-agent";

    /// What `codesign --display -vv` prints for a Developer ID signed bundle.
    const DEVELOPER_ID_REPORT: &str = "\
Executable=/Applications/Chaveiro.app/Contents/MacOS/chaveiro-gui
Identifier=io.github.chaveiro-rs.chaveiro
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=30+7 location=embedded
Signature size=9012
Authority=Developer ID Application: Example Name (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=Dec 12, 2026 at 10:00:00
TeamIdentifier=ABCDE12345
";

    /// What it prints for the ad-hoc signature the bundle has without secrets.
    const AD_HOC_REPORT: &str = "\
Executable=/Applications/Chaveiro.app/Contents/MacOS/chaveiro-gui
Identifier=io.github.chaveiro-rs.chaveiro
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20400 size=1234 flags=0x2(adhoc) hashes=30+7 location=embedded
Signature=adhoc
TeamIdentifier=not set
";

    /// A bundle's signature as the test says: Developer ID or not.
    struct NamedSigning {
        developer_id: bool,
    }

    impl CodeSigning for NamedSigning {
        fn is_developer_id_signed(&self, _app: &Path) -> bool {
            self.developer_id
        }
    }

    /// `SMAppService` that records its calls and answers from a script: `status` is what
    /// it reads now, `after_register` what it reads once registered.
    struct RecordingServiceManagement {
        calls: RefCell<Vec<String>>,
        available: bool,
        status: Cell<ServiceStatus>,
        after_register: ServiceStatus,
        register_fails: bool,
    }

    impl RecordingServiceManagement {
        fn new(status: ServiceStatus) -> Self {
            Self {
                calls: RefCell::default(),
                available: true,
                status: Cell::new(status),
                after_register: ServiceStatus::Enabled,
                register_fails: false,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl ServiceManagement for &RecordingServiceManagement {
        fn is_available(&self) -> bool {
            self.available
        }

        fn status(&self, plist_name: &str) -> io::Result<ServiceStatus> {
            self.calls.borrow_mut().push(format!("status {plist_name}"));
            Ok(self.status.get())
        }

        fn register(&self, plist_name: &str) -> io::Result<()> {
            self.calls.borrow_mut().push(format!("register {plist_name}"));
            if self.register_fails {
                return Err(io::Error::other("(fake SMAppService): injected register failure"));
            }
            self.status.set(self.after_register);
            Ok(())
        }

        fn unregister(&self, plist_name: &str) -> io::Result<()> {
            self.calls.borrow_mut().push(format!("unregister {plist_name}"));
            self.status.set(ServiceStatus::NotRegistered);
            Ok(())
        }
    }

    /// A `launchctl` for which every command succeeds and prints nothing: no job is
    /// disabled, and one that is asked about reads as loaded.
    struct QuietLaunchctl;

    impl Launchctl for QuietLaunchctl {
        fn run(&self, _arguments: &[&str]) -> io::Result<ServiceCommandOutput> {
            Ok(ServiceCommandOutput { success: true, stdout: String::new(), stderr: String::new() })
        }
    }

    /// A scratch directory holding an install: an `Applications/Chaveiro.app` with the
    /// bundled property list, and the `Library/LaunchAgents` of a user. Removed on drop.
    struct ScratchInstall(ScratchDirectory);

    impl ScratchInstall {
        fn new(label: &str) -> Self {
            let install = Self(ScratchDirectory::new(&format!("smappservice-{label}")));
            fs::create_dir_all(install.app().join("Contents").join("MacOS")).unwrap();
            fs::create_dir_all(install.app().join("Contents").join("Library").join("LaunchAgents"))
                .unwrap();
            install
        }

        fn root(&self) -> PathBuf {
            self.0.path().to_owned()
        }

        fn app(&self) -> PathBuf {
            self.0.path().join("Chaveiro.app")
        }

        fn agent(&self) -> PathBuf {
            self.app().join("Contents").join("MacOS").join("chaveiro-agent")
        }

        fn command(&self) -> PathBuf {
            self.app().join("Contents").join("MacOS").join("chaveiro")
        }

        fn with_bundled_plist(self) -> Self {
            let plist = BundledAgent { app: self.app(), program: self.agent() }.plist_file();
            fs::write(plist, "bundled").unwrap();
            self
        }

        fn launch_agents_directory(&self) -> PathBuf {
            self.0.path().join("Library").join("LaunchAgents")
        }

        fn legacy_plist(&self) -> PathBuf {
            self.launch_agents_directory().join(format!("{AGENT_LABEL}.plist"))
        }

        /// The property list an earlier version wrote, for an agent that was somewhere else.
        /// A fixed path, as a property list takes only absolute paths with a `/`.
        fn with_legacy_launch_agent(self) -> Self {
            let text = agent_launch_agent(Path::new(LEGACY_AGENT)).plist_text().unwrap();
            fs::create_dir_all(self.launch_agents_directory()).unwrap();
            fs::write(self.legacy_plist(), text).unwrap();
            self
        }

        fn registrar<'a>(
            &self,
            services: &'a RecordingServiceManagement,
            developer_id: bool,
        ) -> Registrar<&'a RecordingServiceManagement, NamedSigning, QuietLaunchctl> {
            Registrar::new(
                services,
                NamedSigning { developer_id },
                LaunchAgents::new(
                    self.launch_agents_directory(),
                    DOMAIN.to_owned(),
                    QuietLaunchctl,
                ),
            )
        }
    }

    #[test]
    fn the_bundled_label_and_property_list_name_agree() {
        assert_eq!(BUNDLED_AGENT_PLIST, format!("{BUNDLED_AGENT_LABEL}.plist"));
        assert_ne!(
            BUNDLED_AGENT_LABEL, AGENT_LABEL,
            "(bundled label): expected one that cannot collide with the LaunchAgent's"
        );
    }

    /// The file `packaging/macos` puts in the bundle is the one this module registers: its
    /// label is the one `SMAppService` is asked for, and its program is the agent of the
    /// bundle, relative to it as `BundleProgram` wants.
    #[test]
    fn the_shipped_property_list_names_the_bundled_agent() {
        let shipped = include_str!(
            "../../../../packaging/macos/io.github.chaveiro-rs.chaveiro.bundled-agent.plist"
        );
        let string_after = |key: &str| {
            let (_, rest) = shipped.split_once(&format!("<key>{key}</key>"))?;
            let (_, rest) = rest.split_once("<string>")?;
            rest.split_once("</string>").map(|(value, _)| value.to_owned())
        };
        assert_eq!(
            string_after("Label").as_deref(),
            Some(BUNDLED_AGENT_LABEL),
            "(Label of the shipped property list)"
        );
        assert_eq!(
            string_after("BundleProgram").as_deref(),
            Some("Contents/MacOS/chaveiro-agent"),
            "(BundleProgram of the shipped property list)"
        );
        assert!(
            !shipped.contains("ProgramArguments"),
            "(shipped property list): expected BundleProgram alone, which SMAppService requires"
        );
    }

    #[test]
    fn a_program_of_an_app_bundle_names_the_bundles_agent() {
        let agent =
            bundled_agent_of(Path::new("/Applications/Chaveiro.app/Contents/MacOS/chaveiro"))
                .unwrap();
        assert_eq!(agent.app, PathBuf::from("/Applications/Chaveiro.app"));
        assert_eq!(
            agent.program,
            PathBuf::from("/Applications/Chaveiro.app/Contents/MacOS").join("chaveiro-agent")
        );
        assert_eq!(
            agent.plist_file(),
            PathBuf::from("/Applications/Chaveiro.app")
                .join("Contents")
                .join("Library")
                .join("LaunchAgents")
                .join(BUNDLED_AGENT_PLIST)
        );
    }

    #[test]
    fn a_program_outside_a_bundle_names_none() {
        for path in [
            "/usr/local/bin/chaveiro",
            "/opt/chaveiro/chaveiro-agent",
            "/Applications/Chaveiro.app/Contents/Resources/chaveiro",
            "/Applications/Chaveiro/Contents/MacOS/chaveiro",
            "/Applications/Chaveiro.app/MacOS/chaveiro",
            "chaveiro",
            "",
        ] {
            assert_eq!(
                bundled_agent_of(Path::new(path)),
                None,
                "(bundle of {path:?}): expected none"
            );
        }
    }

    #[test]
    fn an_installed_app_is_beyond_reach_of_a_program_outside_any_bundle() {
        let install = ScratchInstall::new("beyond-reach").with_bundled_plist();
        let roots = [PathBuf::from("/nonexistent/Applications"), install.root()];
        let outside = Path::new("/usr/local/bin/chaveiro");
        assert_eq!(
            bundle_beyond_reach(outside, &roots),
            Some(install.app()),
            "(app beyond reach of a program outside a bundle)"
        );
        // The app's own programs ask about their own registration.
        assert_eq!(
            bundle_beyond_reach(&install.command(), &roots),
            None,
            "(app beyond reach of its own program): expected none"
        );
    }

    #[test]
    fn an_app_without_the_bundled_property_list_is_not_beyond_reach() {
        let install = ScratchInstall::new("no-plist");
        assert_eq!(
            bundle_beyond_reach(Path::new("/usr/local/bin/chaveiro"), &[install.root()]),
            None,
            "(app without the property list): expected none, it registers nothing"
        );
        assert_eq!(bundle_beyond_reach(Path::new("/usr/local/bin/chaveiro"), &[]), None);
    }

    #[test]
    fn only_a_developer_id_signature_reads_as_one() {
        assert!(is_developer_id(DEVELOPER_ID_REPORT), "(Developer ID report): expected true");
        for (what, report) in [
            ("ad hoc", AD_HOC_REPORT),
            ("empty", ""),
            (
                "Apple Development",
                "Authority=Apple Development: Example Name (ABCDE12345)\nTeamIdentifier=ABCDE12345\n",
            ),
            ("no team", "Authority=Developer ID Application: Example Name (X)\n"),
            (
                "team not set",
                "Authority=Developer ID Application: Example Name (X)\nTeamIdentifier=not set\n",
            ),
        ] {
            assert!(!is_developer_id(report), "({what} report): expected false");
        }
    }

    #[test]
    fn enable_registers_a_signed_bundle_and_replaces_the_launch_agent() {
        let install = ScratchInstall::new("enable").with_bundled_plist().with_legacy_launch_agent();
        let services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
        let registrar = install.registrar(&services, true);

        let enabled = registrar.enable(&install.agent()).unwrap();
        assert_eq!(enabled, Enabled::Now, "(enable of a signed bundle)");
        assert_eq!(
            services.calls(),
            [
                format!("status {BUNDLED_AGENT_PLIST}"),
                format!("register {BUNDLED_AGENT_PLIST}"),
                format!("status {BUNDLED_AGENT_PLIST}"),
            ],
            "(SMAppService calls of enable): expected a status, the registration, a status"
        );
        assert!(
            !install.legacy_plist().exists(),
            "(LaunchAgent of an earlier version after enable): expected it removed"
        );
    }

    #[test]
    fn enable_reports_a_registration_that_waits_for_approval() {
        let install = ScratchInstall::new("approval").with_bundled_plist();
        let mut services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
        services.after_register = ServiceStatus::RequiresApproval;
        let enabled = install.registrar(&services, true).enable(&install.agent()).unwrap();
        assert_eq!(enabled, Enabled::NeedsApproval, "(enable that needs approval)");
    }

    #[test]
    fn enable_does_not_register_twice() {
        let install = ScratchInstall::new("twice").with_bundled_plist();
        let services = RecordingServiceManagement::new(ServiceStatus::Enabled);
        let enabled = install.registrar(&services, true).enable(&install.agent()).unwrap();
        assert_eq!(enabled, Enabled::Now);
        assert_eq!(
            services.calls(),
            [format!("status {BUNDLED_AGENT_PLIST}")],
            "(SMAppService calls of enable when registered): expected the status alone"
        );
    }

    /// A registrar over `launchctl` as the test scripts it.
    fn registrar_with<'a>(
        install: &ScratchInstall,
        services: &'a RecordingServiceManagement,
        launchctl: &'a RecordingLaunchctl,
    ) -> Registrar<&'a RecordingServiceManagement, NamedSigning, &'a RecordingLaunchctl> {
        Registrar::new(
            services,
            NamedSigning { developer_id: true },
            LaunchAgents::new(install.launch_agents_directory(), DOMAIN.to_owned(), launchctl),
        )
    }

    #[test]
    fn enable_starts_a_registered_agent_that_has_stopped() {
        let install = ScratchInstall::new("restart").with_bundled_plist();
        let services = RecordingServiceManagement::new(ServiceStatus::Enabled);
        // Loaded and shown without a process, as after the agent exited.
        let launchctl = RecordingLaunchctl::stopped();
        let enabled = registrar_with(&install, &services, &launchctl).enable(&install.agent());
        assert_eq!(enabled.unwrap(), Enabled::Now, "(enable of a stopped registered agent)");
        assert!(
            launchctl.calls().contains(&format!("kickstart {DOMAIN}/{BUNDLED_AGENT_LABEL}")),
            "(launchctl calls): expected a kickstart of the bundled label | received: {:?}",
            launchctl.calls()
        );
        assert!(
            !launchctl.calls().iter().any(|call| call.starts_with("bootout")),
            "(launchctl calls): expected nothing booted out | received: {:?}",
            launchctl.calls()
        );
    }

    #[test]
    fn a_registration_counts_as_started_only_when_it_starts_now() {
        let program = Path::new("/opt/a");
        let start = |label: &str, launchctl: RecordingLaunchctl, written_for: Option<&str>| {
            let install = ScratchInstall::new(label);
            if let Some(written_for) = written_for {
                let text = agent_launch_agent(Path::new(written_for)).plist_text().unwrap();
                fs::create_dir_all(install.launch_agents_directory()).unwrap();
                fs::write(install.legacy_plist(), text).unwrap();
            }
            let services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
            registrar_with(&install, &services, &launchctl)
                .start_registered(program, program)
                .unwrap()
        };
        let session = RecordingLaunchctl::default;
        assert!(start("start-now", session(), Some("/opt/a")), "(in a login session)");
        let no_session = RecordingLaunchctl::without_session(&["bootstrap"]);
        assert!(
            !start("start-no-session", no_session, Some("/opt/a")),
            "(no login session): expected not started, the agent waits for the next login"
        );
        assert!(!start("start-none", session(), None), "(no registration)");
        assert!(!start("start-other", session(), Some("/opt/b")), "(another program)");
    }

    #[test]
    fn enable_leaves_a_running_registered_agent_alone() {
        let install = ScratchInstall::new("running").with_bundled_plist();
        let services = RecordingServiceManagement::new(ServiceStatus::Enabled);
        let launchctl = RecordingLaunchctl::running();
        registrar_with(&install, &services, &launchctl).enable(&install.agent()).unwrap();
        assert_eq!(
            launchctl.calls(),
            [format!("print {DOMAIN}/{BUNDLED_AGENT_LABEL}")],
            "(launchctl calls for a running agent): expected a look and no kickstart"
        );
    }

    #[test]
    fn a_new_registration_is_not_kickstarted() {
        let install = ScratchInstall::new("fresh").with_bundled_plist();
        let services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
        let launchctl = RecordingLaunchctl::default();
        registrar_with(&install, &services, &launchctl).enable(&install.agent()).unwrap();
        assert!(
            launchctl.calls().iter().all(|call| !call.starts_with("kickstart")),
            "(launchctl calls after register): expected no kickstart | received: {:?}",
            launchctl.calls()
        );
    }

    #[test]
    fn a_failed_registration_keeps_the_launch_agent() {
        let install = ScratchInstall::new("failed").with_bundled_plist().with_legacy_launch_agent();
        let mut services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
        services.register_fails = true;
        let error = install.registrar(&services, true).enable(&install.agent()).unwrap_err();
        assert!(
            error.to_string().contains("injected register failure"),
            "(enable with a failing registration): expected the system's error | received: {error}"
        );
        assert!(
            install.legacy_plist().exists(),
            "(LaunchAgent after a failed registration): expected it kept"
        );
    }

    #[test]
    fn a_registration_the_system_does_not_know_afterwards_is_an_error() {
        let install =
            ScratchInstall::new("unknown").with_bundled_plist().with_legacy_launch_agent();
        let mut services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
        services.after_register = ServiceStatus::NotFound;
        let error = install.registrar(&services, true).enable(&install.agent()).unwrap_err();
        assert!(
            error.to_string().ends_with("received: NotFound"),
            "(enable that leaves the service unknown): expected the status named | received: \
             {error}"
        );
        assert!(install.legacy_plist().exists(), "(LaunchAgent): expected it kept");
    }

    /// Unix only: the LaunchAgent's property list takes a program path that starts with `/`,
    /// which the scratch bundle's path does not on Windows.
    #[cfg(unix)]
    #[test]
    fn enable_falls_back_to_the_launch_agent_unless_every_condition_holds() {
        // A bundle without the property list, an ad-hoc bundle, a system without
        // SMAppService, and a program that is not the bundle's own agent.
        type Setup = fn(ScratchInstall) -> ScratchInstall;
        let cases: [(&str, Setup, bool, bool, bool); 4] = [
            ("no bundled property list", |install| install, true, true, false),
            ("ad-hoc signature", ScratchInstall::with_bundled_plist, false, true, false),
            ("macOS before 13", ScratchInstall::with_bundled_plist, true, false, false),
            ("another program", ScratchInstall::with_bundled_plist, true, true, true),
        ];
        for (what, setup, developer_id, available, other_program) in cases {
            let install = setup(ScratchInstall::new("fallback"));
            let mut services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
            services.available = available;
            let program = if other_program { install.command() } else { install.agent() };
            let enabled = install.registrar(&services, developer_id).enable(&program).unwrap();
            assert_eq!(enabled, Enabled::Now, "({what}): expected the LaunchAgent to load");
            assert!(
                services.calls().is_empty(),
                "(SMAppService calls with {what}): expected none | received: {:?}",
                services.calls()
            );
            assert!(
                install.legacy_plist().exists(),
                "(LaunchAgent with {what}): expected its property list written"
            );
        }
    }

    #[test]
    fn status_reads_the_service_then_the_launch_agent() {
        let install = ScratchInstall::new("status").with_bundled_plist();
        let program = install.agent();
        for (status, expected) in [
            (ServiceStatus::Enabled, AutostartState::Registered { program: program.clone() }),
            (ServiceStatus::RequiresApproval, AutostartState::NeedsApproval { program }),
            (ServiceStatus::NotRegistered, AutostartState::NotRegistered),
            (ServiceStatus::NotFound, AutostartState::NotRegistered),
        ] {
            let services = RecordingServiceManagement::new(status);
            let received = install.registrar(&services, true).status(&install.command()).unwrap();
            assert_eq!(received, expected, "(autostart status with SMAppService {status:?})");
        }
    }

    #[test]
    fn status_shows_the_launch_agent_an_earlier_version_left() {
        let install = ScratchInstall::new("status-launch-agent")
            .with_bundled_plist()
            .with_legacy_launch_agent();
        let services = RecordingServiceManagement::new(ServiceStatus::NotRegistered);
        let received = install.registrar(&services, true).status(&install.command()).unwrap();
        assert_eq!(
            received,
            AutostartState::Registered { program: PathBuf::from(LEGACY_AGENT) },
            "(autostart status with only the LaunchAgent registered)"
        );
    }

    #[test]
    fn status_of_an_ad_hoc_bundle_never_asks_the_service() {
        let install = ScratchInstall::new("status-ad-hoc").with_bundled_plist();
        let services = RecordingServiceManagement::new(ServiceStatus::Enabled);
        let received = install.registrar(&services, false).status(&install.command()).unwrap();
        assert_eq!(received, AutostartState::NotRegistered);
        assert!(services.calls().is_empty(), "(SMAppService calls): expected none");
    }

    #[test]
    fn disable_unregisters_the_service_and_removes_the_launch_agent() {
        let install =
            ScratchInstall::new("disable").with_bundled_plist().with_legacy_launch_agent();
        let services = RecordingServiceManagement::new(ServiceStatus::RequiresApproval);
        let registrar = install.registrar(&services, true);
        assert!(registrar.disable(&install.command()).unwrap(), "(disable of a registration)");
        assert_eq!(
            services.calls(),
            [format!("status {BUNDLED_AGENT_PLIST}"), format!("unregister {BUNDLED_AGENT_PLIST}")],
            "(SMAppService calls of disable)"
        );
        assert!(!install.legacy_plist().exists(), "(LaunchAgent after disable): expected removed");
        assert!(
            !registrar.disable(&install.command()).unwrap(),
            "(disable with nothing registered): expected false"
        );
        assert_eq!(
            services.calls().last().map(String::as_str),
            Some(format!("status {BUNDLED_AGENT_PLIST}").as_str()),
            "(SMAppService call of the second disable): expected a status, no unregister"
        );
    }
}
