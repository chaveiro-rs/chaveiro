"""Tests of render_package_manifests.py: the Homebrew cask, the AUR package and the winget manifests.

Run with `python3 -m unittest discover -s .github/scripts -p 'test_*.py'`. The linters that
need another system (brew, makepkg and namcap, winget) run in
.github/workflows/package-managers.yml; these tests check what they cannot say: that the
hashes, versions and URLs are the release's, and that the files stay consistent with each
other and with the rest of the repository.
"""

import contextlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import render_package_manifests as rpm
import update_manifest as um
from package_testing.fake_release import PRODUCT_CODES, make_fake_release

VERSION = "0.1.0"
REPOSITORY = "chaveiro-rs/chaveiro"
SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
PRODUCT_X64 = PRODUCT_CODES["x64"]
PRODUCT_ARM64 = PRODUCT_CODES["arm64"]
PRODUCT_CODE_VALUES = {"MSI_X64_PRODUCT_CODE": PRODUCT_X64, "MSI_ARM64_PRODUCT_CODE": PRODUCT_ARM64}


class FakeMsiinfo:
    """Stands in for `msiinfo export <msi> Property`, which prints the table in `idt` format."""

    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "", missing: bool = False):
        self.stdout, self.returncode, self.stderr, self.missing = stdout, returncode, stderr, missing
        self.calls: list[list[str]] = []

    def __call__(self, command, **_options):
        self.calls.append(list(command))
        if self.missing:
            raise FileNotFoundError(command[0])
        return subprocess.CompletedProcess(command, self.returncode, self.stdout.encode(), self.stderr.encode())


def property_table(product_code: str) -> str:
    # msiinfo writes CRLF line ends and tabs between the columns.
    rows = ["Property\tValue", "s72\tl0", "Property\tProperty", f"UpgradeCode\t{rpm.MSI_UPGRADE_CODE}",
            f"ProductCode\t{product_code}", "ProductVersion\t0.1.0"]
    return "".join(f"{row}\r\n" for row in rows)


class RenderTestCase(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="chv193-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.release = self.scratch / "release"
        self.sums = make_fake_release(self.release, VERSION)

    def render(self, **options) -> dict[str, str]:
        arguments = dict(version=VERSION, repository=REPOSITORY, sums=self.sums, product_codes=PRODUCT_CODE_VALUES)
        arguments.update(options)
        return rpm.render_all(**arguments)

    def assertRefused(self, action, *fragments: str):
        """`action` must raise a ManifestError whose one-line message holds every fragment."""
        with self.assertRaises(um.ManifestError) as raised:
            action()
        message = str(raised.exception)
        self.assertRegex(message, r"^\(.+\): expected .+ \| received: .+", "failure is not `(subject): expected X | received: Y`")
        for fragment in fragments:
            self.assertIn(fragment, message)


class SumsTests(RenderTestCase):
    def test_a_sha256sum_listing_is_read_with_either_marker(self):
        digest = "a" * 64
        parsed = rpm.parse_sums(f"{digest}  one.msi\n{'b' * 64} *two.dmg\n\n")
        self.assertEqual(parsed, {"one.msi": digest, "two.dmg": "b" * 64})

    def test_a_line_that_is_not_a_digest_and_a_name_is_refused(self):
        self.assertRefused(lambda: rpm.parse_sums("not a sum\n"), "SHA256SUMS line 1", "'not a sum'")
        self.assertRefused(lambda: rpm.parse_sums(f"{'A' * 64}  upper.msi\n"), "lowercase hex")

    def test_a_file_listed_twice_is_refused(self):
        digest = "c" * 64
        self.assertRefused(lambda: rpm.parse_sums(f"{digest}  a.msi\n{digest}  a.msi\n"), "one line for a.msi")

    def test_a_missing_release_file_is_named(self):
        del self.sums[f"chaveiro-{VERSION}-aarch64-pc-windows-msvc.msi"]
        self.assertRefused(
            self.render,
            "no line for chaveiro-0.1.0-aarch64-pc-windows-msvc.msi",
            "chaveiro-0.1.0-x86_64-apple-darwin.dmg",
        )

    def test_a_pre_release_is_refused(self):
        self.assertRefused(lambda: self.render(version="0.2.0-beta.1"), "a stable release", "'0.2.0-beta.1'")

    def test_a_version_that_is_not_semver_is_refused(self):
        self.assertRefused(lambda: self.render(version="v0.1"), "semantic version")


class ProductCodeTests(RenderTestCase):
    def test_the_code_is_read_from_the_property_table_and_uppercased(self):
        fake = FakeMsiinfo(property_table("{a9e579c3-bdbf-43a9-b650-d26b0211cdcc}"))
        code = rpm.read_product_code(Path("x.msi"), fake)
        self.assertEqual(code, "{A9E579C3-BDBF-43A9-B650-D26B0211CDCC}")
        self.assertEqual(fake.calls, [["msiinfo", "export", "x.msi", "Property"]])

    def test_a_table_without_a_product_code_is_refused(self):
        self.assertRefused(lambda: rpm.read_product_code(Path("x.msi"), FakeMsiinfo("Property\tValue\r\n")), "a ProductCode row")

    def test_a_product_code_that_is_not_a_guid_is_refused(self):
        self.assertRefused(lambda: rpm.read_product_code(Path("x.msi"), FakeMsiinfo(property_table("nope"))), "a GUID in braces", "'nope'")

    def test_a_failing_msiinfo_is_reported_with_its_message(self):
        failing = FakeMsiinfo(returncode=1, stderr="cannot open file")
        self.assertRefused(lambda: rpm.read_product_code(Path("x.msi"), failing), "exit status 0", "1: cannot open file")

    def test_a_missing_msiinfo_names_the_package_to_install(self):
        self.assertRefused(lambda: rpm.read_product_code(Path("x.msi"), FakeMsiinfo(missing=True)), "msitools")

    def test_each_msi_is_read_after_its_hash_is_checked(self):
        fake = FakeMsiinfo(property_table(PRODUCT_X64))
        codes = rpm.product_codes_from_msis(self.release, VERSION, self.sums, fake)
        self.assertEqual(set(codes), {"MSI_X64_PRODUCT_CODE", "MSI_ARM64_PRODUCT_CODE"})
        self.assertEqual(len(fake.calls), 2)

    def test_an_msi_that_is_not_the_one_the_sums_describe_is_refused(self):
        (self.release / f"chaveiro-{VERSION}-x86_64-pc-windows-msvc.msi").write_bytes(b"another build")
        fake = FakeMsiinfo(property_table(PRODUCT_X64))
        self.assertRefused(lambda: rpm.product_codes_from_msis(self.release, VERSION, self.sums, fake), "x86_64-pc-windows-msvc.msi hash")
        self.assertEqual(fake.calls, [], "the code of a file the sums do not describe must not be read")

    def test_a_missing_msi_is_refused(self):
        (self.release / f"chaveiro-{VERSION}-aarch64-pc-windows-msvc.msi").unlink()
        self.assertRefused(
            lambda: rpm.product_codes_from_msis(self.release, VERSION, self.sums, FakeMsiinfo(property_table(PRODUCT_X64))),
            "the release's MSI",
        )

    @unittest.skipUnless(shutil.which("wixl") and shutil.which("msiinfo"), "wixl and msiinfo (msitools) are not installed")
    def test_msiinfo_reads_the_product_code_of_a_real_msi(self):
        # Needs msitools; the release-scripts job of ci.yml installs it and sets the variable
        # below, so a runner that lost the package fails there instead of skipping.
        source = self.scratch / "fixture.wxs"
        source.write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">\n'
            '  <Product Id="{B2D6F1C0-5E7A-4C0B-9A31-7F4E8D2C6A15}" Name="fixture" Language="1033" Version="0.1.0"\n'
            f'           Manufacturer="fixture" UpgradeCode="{rpm.MSI_UPGRADE_CODE.strip("{}")}">\n'
            '    <Package InstallerVersion="500" Compressed="yes"/>\n'
            '    <Media Id="1" Cabinet="fixture.cab" EmbedCab="yes"/>\n'
            '    <Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="ProgramFilesFolder">\n'
            '      <Directory Id="INSTALLFOLDER" Name="fixture"><Component Id="C1" Guid="*">\n'
            '        <File Id="F1" Source="fixture.txt" KeyPath="yes"/></Component></Directory>\n'
            '    </Directory></Directory>\n'
            '    <Feature Id="Main" Level="1"><ComponentRef Id="C1"/></Feature>\n'
            '  </Product>\n'
            '</Wix>\n',
            encoding="utf-8",
        )
        (self.scratch / "fixture.txt").write_text("fixture\n", encoding="utf-8")
        built = subprocess.run(
            ["wixl", "-o", str(self.scratch / "fixture.msi"), str(source)],
            cwd=self.scratch, capture_output=True, check=False,
        )
        self.assertEqual(built.returncode, 0, f"(wixl): expected exit status 0 | received: {built.stderr.decode()}")
        self.assertEqual(rpm.read_product_code(self.scratch / "fixture.msi"), "{B2D6F1C0-5E7A-4C0B-9A31-7F4E8D2C6A15}")


class WixlRequiredTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CHAVEIRO_REQUIRE_MSITOOLS") == "1", "set by the release-scripts job of ci.yml")
    def test_the_runner_has_msitools(self):
        for program in ("wixl", "msiinfo"):
            self.assertIsNotNone(shutil.which(program), f"({program}): expected it on the PATH with CHAVEIRO_REQUIRE_MSITOOLS=1 | received: not found")


class TemplateTests(RenderTestCase):
    def test_a_placeholder_without_a_value_is_refused(self):
        self.assertRefused(lambda: rpm.fill("a @@NOPE@@ b", {"VERSION": "1"}, "template"), "@@NOPE@@")

    def test_a_line_that_is_only_a_placeholder_is_dropped_when_empty(self):
        self.assertEqual(rpm.fill("a\n@@X@@\nb\n", {"X": ""}, "t"), "a\nb\n")
        self.assertEqual(rpm.fill("a\n@@X@@\nb\n", {"X": "\nmore\n"}, "t"), "a\n\nmore\nb\n")

    def test_every_template_renders_with_no_placeholder_left(self):
        for path, text in self.render().items():
            self.assertNotRegex(text, r"@@[A-Z0-9_]+@@", f"({path}): expected no placeholder left | received: one")
            self.assertNotIn("\r", text, f"({path}): expected LF line ends | received: a carriage return")

    def test_the_rendered_set_is_the_three_systems_files(self):
        self.assertEqual(
            sorted(self.render()),
            [
                "aur/.SRCINFO",
                "aur/PKGBUILD",
                "homebrew/Casks/chaveiro.rb",
                "winget/manifests/c/chaveiro-rs/chaveiro/0.1.0/chaveiro-rs.chaveiro.installer.yaml",
                "winget/manifests/c/chaveiro-rs/chaveiro/0.1.0/chaveiro-rs.chaveiro.locale.en-US.yaml",
                "winget/manifests/c/chaveiro-rs/chaveiro/0.1.0/chaveiro-rs.chaveiro.yaml",
            ],
        )

    def test_a_download_base_replaces_the_github_url_everywhere(self):
        files = self.render(download_base="file:///srv/release/")
        # The cask, like the PKGBUILD's pkgver, leaves the version to its own variable.
        for path, expected in (
            ("homebrew/Casks/chaveiro.rb", "file:///srv/release/v#{version}"),
            ("aur/PKGBUILD", 'file:///srv/release/v$pkgver"'),
            ("aur/.SRCINFO", "file:///srv/release/v0.1.0"),
        ):
            self.assertIn(expected, files[path], f"({path}): expected the download base | received: {files[path]}")
            self.assertNotIn("releases/download", files[path])
        installer = next(text for path, text in files.items() if path.endswith(".installer.yaml"))
        self.assertIn("InstallerUrl: file:///srv/release/v0.1.0/chaveiro-0.1.0-x86_64-pc-windows-msvc.msi", installer)


class CaskTests(RenderTestCase):
    def cask(self, **options) -> str:
        return self.render(**options)["homebrew/Casks/chaveiro.rb"]

    def test_the_cask_names_the_version_and_both_disk_image_hashes(self):
        text = self.cask()
        self.assertIn('version "0.1.0"', text)
        self.assertIn(f'arm:   "{self.sums["chaveiro-0.1.0-aarch64-apple-darwin.dmg"]}"', text)
        self.assertIn(f'intel: "{self.sums["chaveiro-0.1.0-x86_64-apple-darwin.dmg"]}"', text)
        self.assertIn('url "https://github.com/chaveiro-rs/chaveiro/releases/download/v#{version}/chaveiro-#{version}-#{arch}-apple-darwin.dmg"', text)

    def test_the_cask_does_not_claim_the_app_updates_itself(self):
        # chaveiro refuses to replace a cask's app (it finds brew's Caskroom entry), so brew
        # updates it; `auto_updates true` would make `brew upgrade` skip the cask and leave it
        # behind.
        self.assertNotRegex(self.cask(), r"(?m)^\s*auto_updates\b")

    def test_the_command_is_linked_and_the_other_programs_stay_in_the_bundle(self):
        text = self.cask()
        self.assertIn('app "Chaveiro.app"', text)
        binaries = re.findall(r'(?m)^\s*binary (".*")', text)
        self.assertEqual(binaries, ['"#{appdir}/Chaveiro.app/Contents/MacOS/chaveiro"'])

    def test_an_unsigned_app_gets_the_gatekeeper_caveat_and_no_hook_to_bypass_it(self):
        text = self.cask()
        self.assertIn("caveats <<~EOS", text)
        self.assertIn("Open Anyway", text)
        self.assertIn("docs/install.md#macos-gatekeeper", text)
        # Homebrew 7 deprecates cask hooks, and a hook that clears the quarantine mark is
        # what its Gatekeeper policy is against.
        self.assertNotRegex(text, r"(?m)^\s*(preflight|postflight|uninstall_preflight|uninstall_postflight)\b")
        self.assertNotIn("xattr", text.split("caveats", 1)[1])

    def test_a_notarized_app_has_no_caveat_and_no_blank_line_before_end(self):
        text = self.cask(macos_notarized=True)
        self.assertNotIn("caveats", text)
        self.assertTrue(text.endswith("  ]\nend\n"), f"(cask end): expected the zap list then end | received: {text[-40:]!r}")


class AurTests(RenderTestCase):
    def pkgbuild(self, **options) -> str:
        return self.render(**options)["aur/PKGBUILD"]

    def test_the_pkgbuild_names_the_version_release_and_both_hashes(self):
        text = self.pkgbuild(pkgrel="3")
        self.assertIn("pkgver=0.1.0\n", text)
        self.assertIn("pkgrel=3\n", text)
        self.assertIn(f"sha256sums_x86_64=('{self.sums['chaveiro-0.1.0-x86_64-unknown-linux-gnu.tar.gz']}')", text)
        self.assertIn(f"sha256sums_aarch64=('{self.sums['chaveiro-0.1.0-aarch64-unknown-linux-gnu.tar.gz']}')", text)

    def test_a_package_release_that_is_not_a_positive_integer_is_refused(self):
        for bad in ("0", "1.1", "x", ""):
            self.assertRefused(lambda bad=bad: self.render(pkgrel=bad), "a positive integer", repr(bad))

    def test_the_package_leaves_the_updaters_receipt_out(self):
        # Only the programs and documents are installed by name; a glob or a copy of the
        # whole directory would carry install-receipt.json into /usr and let the updater
        # replace files its package manager owns.
        body = self.pkgbuild().split("package() {", 1)[1]
        self.assertNotIn("install-receipt", body)
        self.assertNotRegex(body, r"cp\s+-[a-zA-Z]*r|\*\s")

    def test_the_helpers_are_installed_unreadable_like_the_deb_and_the_rpm(self):
        body = self.pkgbuild().split("package() {", 1)[1]
        self.assertIn("install -Dm711 chaveiro-prompt chaveiro-gui", body)
        self.assertIn("install -Dm755 chaveiro chaveiro-agent chaveiro-browser-host chaveiro-wsl", body)
        self.assertIn('ln -s "../lib/chaveiro/$program"', body)

    def test_the_srcinfo_agrees_with_the_pkgbuild_on_what_matters(self):
        files = self.render(pkgrel="2")
        info = {}
        for line in files["aur/.SRCINFO"].splitlines():
            key, separator, value = line.strip().partition(" = ")
            if separator:
                info.setdefault(key, []).append(value)
        pkgbuild = files["aur/PKGBUILD"]
        for key in ("pkgver", "pkgrel"):
            self.assertEqual(info[key], [re.search(rf"(?m)^{key}=(.*)$", pkgbuild).group(1)])
        for arch in ("x86_64", "aarch64"):
            self.assertEqual(info[f"sha256sums_{arch}"], re.findall(rf"sha256sums_{arch}=\('([0-9a-f]{{64}})'\)", pkgbuild))
            self.assertTrue(info[f"source_{arch}"][0].endswith(f"chaveiro-0.1.0-{arch}-unknown-linux-gnu.tar.gz"))
        self.assertEqual(info["arch"], ["x86_64", "aarch64"])
        optional = re.findall(r"(?m)^  '([a-z0-9-]+): ", pkgbuild)
        self.assertEqual([entry.split(":")[0] for entry in info["optdepends"]], optional)
        self.assertTrue(files["aur/.SRCINFO"].endswith("\npkgname = chaveiro-bin\n"))
        self.assertIn("\n\n", files["aur/.SRCINFO"], "(.SRCINFO): expected a blank line between pkgbase and pkgname | received: none")

    def test_the_license_matches_the_workspace(self):
        workspace = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        license_id = re.search(r'(?m)^license = "([^"]+)"', workspace).group(1)
        self.assertIn(f"license=('{license_id}')", self.pkgbuild())
        self.assertIn(f"\tlicense = {license_id}\n", self.render()["aur/.SRCINFO"])

    def test_the_optional_libraries_are_the_arch_row_of_the_install_guide(self):
        guide = (ROOT / "docs" / "install.md").read_text(encoding="utf-8")
        row = re.search(r"\| Arch \| `([^`]+)` \|", guide).group(1).split()
        listed = re.findall(r"(?m)^  '([a-z0-9-]+): ", self.pkgbuild())
        self.assertEqual(sorted(listed), sorted(row))


class WingetTests(RenderTestCase):
    def manifests(self, **options) -> dict[str, str]:
        return {path.rsplit("/", 1)[1]: text for path, text in self.render(**options).items() if path.startswith("winget/")}

    def test_the_installers_carry_the_uppercase_hash_url_and_product_code_of_their_msi(self):
        installer = self.manifests()["chaveiro-rs.chaveiro.installer.yaml"]
        for arch, target, code in (("x64", "x86_64", PRODUCT_X64), ("arm64", "aarch64", PRODUCT_ARM64)):
            name = f"chaveiro-0.1.0-{target}-pc-windows-msvc.msi"
            self.assertIn(f"- Architecture: {arch}\n  InstallerUrl: https://github.com/chaveiro-rs/chaveiro/releases/download/v0.1.0/{name}\n", installer)
            self.assertIn(f"InstallerSha256: {self.sums[name].upper()}\n", installer)
            self.assertIn(f"ProductCode: '{code}'", installer)

    def test_every_manifest_names_the_same_package_and_version(self):
        for name, text in self.manifests().items():
            self.assertIn("PackageIdentifier: chaveiro-rs.chaveiro\n", text, name)
            self.assertIn("PackageVersion: 0.1.0\n", text, name)
            self.assertIn(f"ManifestVersion: {rpm.WINGET_MANIFEST_VERSION}\n", text, name)
            self.assertIn(f".{rpm.WINGET_MANIFEST_VERSION}.schema.json", text, name)

    def test_the_manifest_types_are_the_three_the_repository_asks_for(self):
        types = {name: re.search(r"(?m)^ManifestType: (\w+)$", text).group(1) for name, text in self.manifests().items()}
        self.assertEqual(
            types,
            {
                "chaveiro-rs.chaveiro.yaml": "version",
                "chaveiro-rs.chaveiro.installer.yaml": "installer",
                "chaveiro-rs.chaveiro.locale.en-US.yaml": "defaultLocale",
            },
        )

    def test_the_upgrade_code_is_the_one_the_msi_is_built_with(self):
        source = (ROOT / "packaging" / "windows" / "chaveiro.wxs").read_text(encoding="utf-8")
        built = re.search(r'UpgradeCode="([0-9A-F-]+)"', source).group(1)
        self.assertEqual(rpm.MSI_UPGRADE_CODE, "{" + built + "}")
        self.assertIn(f"UpgradeCode: '{rpm.MSI_UPGRADE_CODE}'", self.manifests()["chaveiro-rs.chaveiro.installer.yaml"])

    def test_the_install_location_switch_is_the_directory_property_of_the_msi(self):
        source = (ROOT / "packaging" / "windows" / "chaveiro.wxs").read_text(encoding="utf-8")
        self.assertIn('Id="INSTALLFOLDER"', source)
        self.assertIn('InstallLocation: INSTALLFOLDER="<INSTALLPATH>"', self.manifests()["chaveiro-rs.chaveiro.installer.yaml"])

    def test_the_identifier_decides_the_directory_winget_pkgs_expects(self):
        self.assertEqual(rpm.winget_directory("0.1.0"), "winget/manifests/c/chaveiro-rs/chaveiro/0.1.0")

    def test_the_license_matches_the_workspace(self):
        workspace = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        license_id = re.search(r'(?m)^license = "([^"]+)"', workspace).group(1)
        self.assertIn(f"License: {license_id}\n", self.manifests()["chaveiro-rs.chaveiro.locale.en-US.yaml"])

    def test_the_manufacturer_is_the_msi_publisher(self):
        source = (ROOT / "packaging" / "windows" / "chaveiro.wxs").read_text(encoding="utf-8")
        manufacturer = re.search(r'Manufacturer="([^"]+)"', source).group(1)
        self.assertIn(f"Publisher: {manufacturer}\n", self.manifests()["chaveiro-rs.chaveiro.locale.en-US.yaml"])


class CommandLineTests(RenderTestCase):
    def run_main(self, *arguments: str, github_actions: str = "false") -> tuple[int, str]:
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {"GITHUB_ACTIONS": github_actions}):
            with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
                status = rpm.main(list(arguments))
        return status, errors.getvalue()

    def base_arguments(self, output: Path) -> list[str]:
        return ["--version", VERSION, "--repository", REPOSITORY, "--sums", str(self.release / "SHA256SUMS"), "--output-dir", str(output)]

    def test_the_files_are_written_where_each_repository_wants_them(self):
        output = self.scratch / "out"
        status, errors = self.run_main(*self.base_arguments(output), "--product-code", f"x64={PRODUCT_X64}", "--product-code", f"arm64={PRODUCT_ARM64}")
        self.assertEqual((status, errors), (0, ""))
        for relative in ("homebrew/Casks/chaveiro.rb", "aur/PKGBUILD", "aur/.SRCINFO"):
            self.assertTrue((output / relative).is_file(), f"({relative}): expected a file in {output} | received: none")
        self.assertEqual(len(list((output / "winget").rglob("*.yaml"))), 3)
        self.assertNotIn(b"\r", (output / "aur" / "PKGBUILD").read_bytes())

    def test_a_pre_release_fails_with_one_line_naming_the_version(self):
        status, errors = self.run_main(*self.base_arguments(self.scratch / "out"), "--version", "0.2.0-beta.1", "--product-code", f"x64={PRODUCT_X64}", "--product-code", f"arm64={PRODUCT_ARM64}")
        self.assertEqual(status, 1)
        self.assertRegex(errors, r"^error: \(version\): expected a stable release .* \| received: '0.2.0-beta.1'\n$")
        self.assertFalse((self.scratch / "out").exists(), "a refused version must write nothing")

    def test_a_workflow_log_gets_the_failure_as_an_annotation(self):
        status, errors = self.run_main(
            *self.base_arguments(self.scratch / "out"), "--version", "v1", "--product-code", f"x64={PRODUCT_X64}",
            "--product-code", f"arm64={PRODUCT_ARM64}", github_actions="true",
        )
        self.assertEqual(status, 1)
        self.assertTrue(errors.startswith("::error::(version): "), f"(stderr): expected a ::error:: annotation | received: {errors!r}")

    def test_the_product_code_comes_from_exactly_one_source(self):
        status, errors = self.run_main(*self.base_arguments(self.scratch / "out"))
        self.assertEqual(status, 1)
        self.assertIn("expected --msi-dir, or --product-code for both architectures | received: neither", errors)
        status, errors = self.run_main(*self.base_arguments(self.scratch / "out"), "--msi-dir", str(self.release), "--product-code", f"x64={PRODUCT_X64}")
        self.assertEqual(status, 1)
        self.assertIn("received: both", errors)

    def test_one_product_code_alone_is_refused(self):
        status, errors = self.run_main(*self.base_arguments(self.scratch / "out"), "--product-code", f"x64={PRODUCT_X64}")
        self.assertEqual(status, 1)
        self.assertIn("one for each of ['MSI_ARM64_PRODUCT_CODE', 'MSI_X64_PRODUCT_CODE']", errors)

    def test_an_unreadable_sums_file_is_named(self):
        arguments = self.base_arguments(self.scratch / "out")
        arguments[arguments.index("--sums") + 1] = str(self.scratch / "missing")
        status, errors = self.run_main(*arguments, "--product-code", f"x64={PRODUCT_X64}", "--product-code", f"arm64={PRODUCT_ARM64}")
        self.assertEqual(status, 1)
        self.assertIn("(--sums): expected a readable SHA256SUMS", errors)


if __name__ == "__main__":
    unittest.main()
