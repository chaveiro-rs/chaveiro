#!/usr/bin/env bash
# Installs a chaveiro package in a clean container and checks what it did:
# `linux-package-smoke.sh <package.deb|package.rpm> <version>`. Run as root, in a container
# of the distribution the package is for; release.yml runs it in Ubuntu, Debian and Fedora.
#
# 1. The package has no maintainer scripts: nothing in it starts or restarts an agent.
# 2. Installed with no recommended packages, the three programs that need no graphical
#    library run.
# 3. Installed as a user normally installs it, the recommended libraries come with it, the
#    layout is the one linux-package-check-layout.sh describes, and all six programs
#    print their version when an unprivileged user runs them, the dialog and the window
#    included though that user cannot read them. The agent started through its link in
#    /usr/bin finds the dialog and the window in /usr/lib/chaveiro.
# 4. Removing the package leaves none of its files.
set -euo pipefail

package=$(realpath "$1")
version=$2
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# Programs that load no graphical library, which run when the recommended packages are not
# installed.
headless=(chaveiro chaveiro-agent chaveiro-wsl)
# One more of them, which only a browser starts and which has no link in /usr/bin.
browser_host=/usr/lib/chaveiro/chaveiro-browser-host

case "$package" in
  *.deb) format=deb ;;
  *.rpm) format=rpm ;;
  *)
    echo "::error::(package $package): expected a .deb or .rpm file | received: another name"
    exit 1
    ;;
esac

# apt reads the file as its own unprivileged user, which cannot enter a directory that is
# not world readable.
staged=$(mktemp -d)
chmod 0755 "$staged"
cp "$package" "$staged/"
package="$staged/$(basename "$package")"

# The scripts a package carries: none of the lines may be there.
scripts() {
  if [[ "$format" == deb ]]; then
    dpkg-deb --ctrl-tarfile "$package" | tar -t | sed 's#^\./##' |
      grep -E '^(preinst|postinst|prerm|postrm|config)$' || true
  else
    rpm -qp --scripts "$package"
  fi
}

install_package() {
  local recommended=$1
  if [[ "$format" == deb ]]; then
    local flag=--install-recommends
    [[ "$recommended" == yes ]] || flag=--no-install-recommends
    DEBIAN_FRONTEND=noninteractive apt-get install --yes "$flag" "$package"
  else
    local flag=--setopt=install_weak_deps=True
    [[ "$recommended" == yes ]] || flag=--setopt=install_weak_deps=False
    # Fedora's container image sets tsflags=nodocs, which leaves out the changelog; a
    # desktop or a server installs it, as for the .deb below.
    dnf install --assumeyes "$flag" --setopt=tsflags= "$package"
  fi
}

remove_package() {
  if [[ "$format" == deb ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get remove --yes chaveiro
  else
    dnf remove --assumeyes chaveiro
  fi
}

# Runs a command as `nobody`, which has no access to the root-owned files beyond the mode
# bits: Debian and Ubuntu images have `runuser`, Fedora's has `sudo` instead.
as_nobody() {
  if command -v runuser > /dev/null; then
    runuser -u nobody -- "$@"
  elif command -v sudo > /dev/null; then
    sudo -u nobody -- "$@"
  else
    echo "::error::(running as nobody): expected runuser or sudo in the image | received: neither"
    exit 1
  fi
}

# `chaveiro-wsl` names its role after the version: "(listener)" or "(relay)".
check_version() {
  local program=$1
  shift
  local output
  output=$("$@" --version 2>&1) || {
    echo "::error::($program --version): expected exit status 0 | received: $output"
    exit 1
  }
  echo "$output"
  if [[ "$output" != "$program $version" && "$output" != "$program $version ("* ]]; then
    echo "::error::($program --version): expected $program $version | received: $output"
    exit 1
  fi
}

# Whether the package left any of its files behind.
check_removed() {
  local left=""
  for path in /usr/lib/chaveiro /usr/share/doc/chaveiro /usr/bin/chaveiro /usr/bin/chaveiro-agent /usr/bin/chaveiro-wsl; do
    if [[ -e "$path" || -L "$path" ]]; then left="$left $path"; fi
  done
  if [[ -n "$left" ]]; then
    echo "::error::(files after removal): expected none | received:$left"
    exit 1
  fi
}

found=$(scripts)
if [[ -n "$found" ]]; then
  echo "::error::(maintainer scripts in $(basename "$package")): expected none | received: $found"
  exit 1
fi

if [[ "$format" == deb ]]; then
  # Ubuntu's container images tell dpkg to leave out /usr/share/doc, where the licence
  # texts go. A desktop or a server installs them.
  rm -f /etc/dpkg/dpkg.cfg.d/excludes
  apt-get update
fi

echo "== Without the recommended packages"
install_package no
for program in "${headless[@]}"; do
  check_version "$program" "/usr/bin/$program"
done
check_version chaveiro-browser-host "$browser_host"
remove_package
check_removed

echo "== With the recommended packages"
install_package yes
"$here/linux-package-check-layout.sh" /
# The libraries the dialog and the window load, from the package's own list of
# recommendations, so a name that does not exist in this distribution shows here.
if [[ "$format" == deb ]]; then
  recommended=$(dpkg-query --show --showformat '${Recommends}' chaveiro | tr -d ',' | sed 's/([^)]*)//g')
  for library in $recommended; do
    state=$(dpkg-query --show --showformat '${db:Status-Status}' "$library" 2> /dev/null || true)
    if [[ "$state" != installed ]]; then
      echo "::error::(recommended package $library): expected it installed with chaveiro | received: not installed"
      exit 1
    fi
  done
else
  recommended=$(rpm -q --recommends chaveiro | sed 's/ .*//')
  for library in $recommended; do
    if ! rpm -q "$library" > /dev/null; then
      echo "::error::(recommended package $library): expected it installed with chaveiro | received: not installed"
      exit 1
    fi
  done
fi
if [[ -z "$recommended" ]]; then
  echo "::error::(recommended packages): expected the libraries of the dialog and the window | received: none"
  exit 1
fi

# An unprivileged user runs every program, the helpers it cannot read too, and not by a
# copy: through the links for the three that have one, and from the directory for the rest.
for program in "${headless[@]}"; do
  check_version "$program" as_nobody "/usr/bin/$program"
done
check_version chaveiro-browser-host as_nobody "$browser_host"
for program in chaveiro-prompt chaveiro-gui; do
  check_version "$program" as_nobody "/usr/lib/chaveiro/$program"
  if as_nobody test -r "/usr/lib/chaveiro/$program"; then
    echo "::error::(/usr/lib/chaveiro/$program read by nobody): expected not readable | received: readable"
    exit 1
  fi
done

# The agent started through its link in /usr/bin looks for the dialog and the window beside
# the real file, in /usr/lib/chaveiro, and not beside the link. `chaveiro status` names the
# dialog the agent found and says whether the user can read it.
user_home=$(mktemp -d)
runtime=$(mktemp -d)
chown nobody "$user_home" "$runtime"
chmod 0700 "$runtime"
agent_environment=(env HOME="$user_home" XDG_RUNTIME_DIR="$runtime" XDG_CONFIG_HOME="$user_home/.config"
  XDG_STATE_HOME="$user_home/.state" XDG_CACHE_HOME="$user_home/.cache")
as_nobody "${agent_environment[@]}" /usr/bin/chaveiro-agent > "$user_home/agent.log" 2>&1 &
status=""
for _ in $(seq 1 50); do
  if status=$(as_nobody "${agent_environment[@]}" timeout 10 /usr/bin/chaveiro status 2> /dev/null); then
    break
  fi
  status=""
  sleep 0.2
done
echo "$status"
as_nobody "${agent_environment[@]}" timeout 10 /usr/bin/chaveiro stop || true
wait || true
if ! grep -q '^  prompter  /usr/lib/chaveiro/chaveiro-prompt' <<< "$status"; then
  echo "::error::(prompter in chaveiro status): expected /usr/lib/chaveiro/chaveiro-prompt | received: $status"
  cat "$user_home/agent.log"
  exit 1
fi
if ! grep -q '^  helpers   not readable by your programs' <<< "$status"; then
  echo "::error::(helpers in chaveiro status): expected not readable by your programs | received: $status"
  exit 1
fi

remove_package
check_removed
echo "== $(basename "$package"): installed, run and removed"
