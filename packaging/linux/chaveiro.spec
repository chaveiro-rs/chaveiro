# The .rpm of chaveiro, from programs that are already built: packaging/linux/build-packages.sh
# runs rpmbuild on this file and defines what it needs: package_version, program_directory
# and notice_directory. The .deb is built from crates/chaveiro/Cargo.toml by cargo-deb. The
# two install the same files, and .github/scripts/linux-package-check-layout.sh checks both.
#
# This is a spec file, not cargo-generate-rpm metadata, because the package links
# /usr/bin/chaveiro, chaveiro-agent and chaveiro-wsl to the programs in /usr/lib/chaveiro,
# and cargo-generate-rpm (0.21.1) adds regular files and directories to a package, not
# links. A link made by a scriptlet would not belong to the package: rpm would neither list
# it nor remove it.

Name:           chaveiro
Version:        %{package_version}
Release:        1
Summary:        SSH agent that asks before it signs, with a password manager window
License:        GPL-3.0-or-later
URL:            https://github.com/chaveiro-rs/chaveiro

# The programs are built and stripped elsewhere. Nothing here compiles, strips or finds a
# dependency from them: the dialog and the window link libraries that a machine with no
# graphical session does without, and rpm must not require them.
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}
AutoReqProv:    no

# Everything but the dialog and the window needs glibc and nothing else.
Requires:       glibc >= 2.35
# What the dialog and the window load when they open: the "Fedora, RHEL" row of "Linux:
# system libraries" in docs/install.md. dnf installs weak dependencies unless told not to.
Recommends:     fontconfig
Recommends:     libX11
Recommends:     libX11-xcb
Recommends:     libXcursor
Recommends:     libXi
Recommends:     libxkbcommon
Recommends:     libxkbcommon-x11
Recommends:     libwayland-client

%description
chaveiro puts a policy in front of every SSH signature: each key has its own rule for how
long it stays unlocked, what every use requires and where requests may come from, and an
approval dialog names the program that asked. It also reads key files, the SSH keys of a
Bitwarden-compatible server vault and those of a KeePass database, and has a password
manager window.

The package installs chaveiro, chaveiro-agent and chaveiro-wsl in /usr/bin. The dialog and
the window are in /usr/lib/chaveiro and are not readable by users. Start at login is
"chaveiro autostart enable"; the package runs no script and installs no systemd unit.

%prep

%build

%install
install -d -m 0755 %{buildroot}/usr/lib/chaveiro %{buildroot}/usr/bin %{buildroot}/usr/share/doc/chaveiro
for program in chaveiro chaveiro-agent chaveiro-wsl; do
    install -m 0755 "%{program_directory}/$program" %{buildroot}/usr/lib/chaveiro/
    ln -s "../lib/chaveiro/$program" %{buildroot}/usr/bin/"$program"
done
# A browser starts it by the path in its manifest, so it has no link.
install -m 0755 "%{program_directory}/chaveiro-browser-host" %{buildroot}/usr/lib/chaveiro/
for program in chaveiro-prompt chaveiro-gui; do
    install -m 0711 "%{program_directory}/$program" %{buildroot}/usr/lib/chaveiro/
done
install -m 0644 %{notice_directory}/LICENSE %{notice_directory}/CHANGELOG.md \
    %{notice_directory}/THIRD-PARTY-LICENSES.txt \
    %{buildroot}/usr/share/doc/chaveiro/

# The modes are set here, not left to the umask of the host that builds the package.
%files
%defattr(-,root,root,-)
%dir %attr(0755,root,root) /usr/lib/chaveiro
%attr(0755,root,root) /usr/lib/chaveiro/chaveiro
%attr(0755,root,root) /usr/lib/chaveiro/chaveiro-agent
%attr(0755,root,root) /usr/lib/chaveiro/chaveiro-browser-host
%attr(0755,root,root) /usr/lib/chaveiro/chaveiro-wsl
%attr(0711,root,root) /usr/lib/chaveiro/chaveiro-prompt
%attr(0711,root,root) /usr/lib/chaveiro/chaveiro-gui
/usr/bin/chaveiro
/usr/bin/chaveiro-agent
/usr/bin/chaveiro-wsl
%dir %attr(0755,root,root) /usr/share/doc/chaveiro
# The two licence texts are installed by dnf even where documentation is excluded
# (tsflags=nodocs, as Fedora's container images set); the changelog is documentation.
%doc %attr(0644,root,root) /usr/share/doc/chaveiro/CHANGELOG.md
%license %attr(0644,root,root) /usr/share/doc/chaveiro/LICENSE
%license %attr(0644,root,root) /usr/share/doc/chaveiro/THIRD-PARTY-LICENSES.txt
