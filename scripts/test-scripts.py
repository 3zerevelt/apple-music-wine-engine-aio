#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Offline regression tests for scripts/ (pin gates, drift monitor, packaging, build & Flatpak scripts)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


check_versions = _load_module("check_versions", ROOT / "scripts" / "check-versions.py")
check_upstream = _load_module("check_upstream", ROOT / "scripts" / "check-upstream.py")


def _make_executable(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _setup_fake_repo_for_check_versions(tmp: pathlib.Path) -> pathlib.Path:
    """Create a minimal scratch repo tree mirroring versions.json + packaging files."""
    repo = tmp / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "packaging" / "aur").mkdir(parents=True)
    (repo / "upstream" / "wine-engine" / "tools").mkdir(parents=True)
    (repo / "upstream" / "sidra").mkdir(parents=True)

    for rel in (
        "versions.json",
        "scripts/msix-abi-contract.json",
        "packaging/aur/PKGBUILD",
        "packaging/aur/.SRCINFO",
        "flake.nix",
        "upstream/wine-engine/setup-prefix.sh",
        "upstream/wine-engine/tools/fetch-metadata.sh",
        "upstream/wine-engine/requirements.txt",
        "upstream/sidra/package.json",
        "upstream/sidra/.nvmrc",
    ):
        shutil.copy2(ROOT / rel, repo / rel)

    return repo


class CheckVersionsTests(unittest.TestCase):
    def _run_check(self, repo: pathlib.Path) -> int:
        versions = json.loads((repo / "versions.json").read_text(encoding="utf-8"))
        orig_git = check_versions.git_rev_parse

        def fake_git(path: pathlib.Path) -> str:
            if path.name == "wine-engine":
                return versions["submodules"]["wine_engine"]["commit"]
            if path.name == "sidra":
                return versions["submodules"]["sidra"]["commit"]
            raise AssertionError(f"unexpected path: {path}")

        check_versions.git_rev_parse = fake_git
        try:
            return check_versions.main(root=repo)
        finally:
            check_versions.git_rev_parse = orig_git

    def test_baseline_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _setup_fake_repo_for_check_versions(pathlib.Path(td))
            self.assertEqual(self._run_check(repo), 0)

    def test_rejects_wine_version_asset_url_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _setup_fake_repo_for_check_versions(pathlib.Path(td))
            vpath = repo / "versions.json"
            v = json.loads(vpath.read_text(encoding="utf-8"))
            v["runtime_wine"]["version"] = "12.0"
            vpath.write_text(json.dumps(v, indent=2), encoding="utf-8")
            self.assertEqual(self._run_check(repo), 1)

    def test_rejects_missing_contract_flake_or_pkgbuild(self) -> None:
        for rel in ("scripts/msix-abi-contract.json", "flake.nix", "packaging/aur/PKGBUILD", "packaging/aur/.SRCINFO"):
            with tempfile.TemporaryDirectory() as td:
                repo = _setup_fake_repo_for_check_versions(pathlib.Path(td))
                (repo / rel).unlink()
                self.assertEqual(self._run_check(repo), 1, f"expected failure when {rel} is missing")

    def test_rejects_empty_identity_on_both_sides(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _setup_fake_repo_for_check_versions(pathlib.Path(td))
            vpath = repo / "versions.json"
            v = json.loads(vpath.read_text(encoding="utf-8"))
            v["runtime_deps"]["apple_music"]["identity_name"] = ""
            vpath.write_text(json.dumps(v, indent=2), encoding="utf-8")
            cpath = repo / "scripts/msix-abi-contract.json"
            c = json.loads(cpath.read_text(encoding="utf-8"))
            c["package_identity"]["name"] = ""
            cpath.write_text(json.dumps(c, indent=2), encoding="utf-8")
            self.assertEqual(self._run_check(repo), 1)

    def test_rejects_stale_srcinfo_source_and_pkgrel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _setup_fake_repo_for_check_versions(pathlib.Path(td))
            si_path = repo / "packaging/aur/.SRCINFO"
            orig = si_path.read_text(encoding="utf-8")

            si_path.write_text(orig.replace("\tpkgrel = 1", "\tpkgrel = 9"), encoding="utf-8")
            self.assertEqual(self._run_check(repo), 1)

            si_path.write_text(orig.replace("v0.1.0-dev", "v0.0.1-dev"), encoding="utf-8")
            self.assertEqual(self._run_check(repo), 1)

    def test_rejects_dot_prerelease_pkgver(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _setup_fake_repo_for_check_versions(pathlib.Path(td))
            pb = repo / "packaging/aur/PKGBUILD"
            si = repo / "packaging/aur/.SRCINFO"
            pb.write_text(pb.read_text(encoding="utf-8").replace("pkgver=0.1.0dev", "pkgver=0.1.0.dev"), encoding="utf-8")
            si.write_text(si.read_text(encoding="utf-8").replace("\tpkgver = 0.1.0dev", "\tpkgver = 0.1.0.dev"), encoding="utf-8")
            self.assertEqual(self._run_check(repo), 1)


class CheckUpstreamTests(unittest.TestCase):
    def test_rejects_unknown_and_empty_only_arg(self) -> None:
        for bad in ("apple-music", "", "sidra,unknown_dep", "sidra,"):
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts/check-upstream.py"), "--only", bad],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, f"--only {bad!r} should fail argparse: {proc.stderr}")

    def test_markdown_summary_and_escaping(self) -> None:
        full_ok = {
            "checked_at": "2026-12-07T00:00:00Z",
            "total_components": 2,
            "drift_count": 0,
            "info_count": 0,
            "error_count": 0,
            "results": [
                {"component": "sidra", "status": "ok", "pinned": "aaa", "latest": "aaa", "notes": "ok"},
                {"component": "electron", "status": "ok", "pinned": "v1", "latest": "v1", "notes": "ok"},
            ],
        }
        self.assertIn("All tracked external dependencies match `versions.json`.", check_upstream.render_markdown(full_ok))

        with_info = {
            "checked_at": "2026-12-07T00:00:00Z",
            "total_components": 2,
            "drift_count": 0,
            "info_count": 1,
            "error_count": 0,
            "results": [
                {"component": "sidra", "status": "ok", "pinned": "aaa", "latest": "aaa", "notes": "a | b\nline2"},
                {"component": "electron", "status": "info", "pinned": "v1", "latest": "v2", "notes": "sidra controls"},
            ],
        }
        md_info = check_upstream.render_markdown(with_info)
        self.assertNotIn("All tracked external dependencies match `versions.json`.", md_info)
        self.assertIn("informational notice(s)", md_info)
        self.assertIn(r"a \| b line2", md_info)

        subset = {
            "checked_at": "2026-12-07T00:00:00Z",
            "total_components": 7,
            "drift_count": 0,
            "info_count": 0,
            "error_count": 0,
            "results": [
                {"component": "sidra", "status": "ok", "pinned": "aaa", "latest": "aaa", "notes": "ok"},
            ],
        }
        md_sub = check_upstream.render_markdown(subset)
        self.assertNotIn("All tracked external dependencies match `versions.json`.", md_sub)
        self.assertIn("Checked 1 of 7 tracked component(s)", md_sub)

    def test_parse_fe3_sync_updates_preserves_inner_xml_entities_and_fails_on_bad_xml(self) -> None:
        soap = f"""<s:Envelope xmlns:s="{check_upstream.SOAP_NS}">
          <s:Body>
            <SyncUpdatesResponse xmlns="{check_upstream.WU_NS}">
              <SyncUpdatesResult>
                <NewUpdates>
                  <UpdateInfo>
                    <ID>101</ID>
                    <Xml>&lt;UpdateIdentity UpdateID="uid-1" RevisionNumber="2"/&gt;&lt;AppxPackageMetadata&gt;&lt;AppxMetadata PackageMoniker="AppleInc.AppleMusicWin_1.2.3.4_neutral_~_nzyj5cx40ttqa" Title="Apple &amp;amp; Music"/&gt;&lt;/AppxPackageMetadata&gt;</Xml>
                  </UpdateInfo>
                </NewUpdates>
                <ExtendedUpdateInfo>
                  <Updates>
                    <Update>
                      <ID>101</ID>
                      <Xml>&lt;Files&gt;&lt;File FileName="AppleMusic_1.2.3.4.msixbundle" Size="12345" Digest="abc="&gt;&lt;/File&gt;&lt;/Files&gt;</Xml>
                    </Update>
                  </Updates>
                </ExtendedUpdateInfo>
              </SyncUpdatesResult>
            </SyncUpdatesResponse>
          </s:Body>
        </s:Envelope>"""
        builds = check_upstream.parse_fe3_sync_updates(ET.fromstring(soap))
        self.assertEqual(len(builds), 1)
        self.assertEqual(builds[0]["version"], "1.2.3.4")
        self.assertEqual(builds[0]["bundle_sha1_b64"], "abc=")

        bad_soap = soap.replace("&amp;amp;", "&amp;")
        with self.assertRaises(RuntimeError):
            check_upstream.parse_fe3_sync_updates(ET.fromstring(bad_soap))


class UpdatePackagingTests(unittest.TestCase):
    def _make_scratch_repo(self, td: pathlib.Path) -> pathlib.Path:
        repo = td / "repo"
        (repo / "scripts").mkdir(parents=True)
        (repo / "packaging" / "aur").mkdir(parents=True)
        shutil.copy2(ROOT / "scripts/update-packaging.sh", repo / "scripts/update-packaging.sh")
        (repo / "scripts/update-packaging.sh").chmod(0o755)
        shutil.copy2(ROOT / "packaging/aur/PKGBUILD", repo / "packaging/aur/PKGBUILD")
        shutil.copy2(ROOT / "packaging/aur/.SRCINFO", repo / "packaging/aur/.SRCINFO")
        shutil.copy2(ROOT / "flake.nix", repo / "flake.nix")
        return repo

    def test_stamps_prerelease_pkgver_and_matches_exact_version_in_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = self._make_scratch_repo(base)
            stub_bin = base / "bin"
            stub_bin.mkdir()
            # No makepkg in PATH (tests Python fallback + exact checksum lookup)
            sums = base / "SHA256SUMS"
            wrong_sha = "1" * 64
            right_sha = "2" * 64
            sums.write_text(
                f"{wrong_sha}  AppleMusicWineEngineAIO-0.9.0-linux-x86_64.AppImage\n"
                f"{right_sha}  ./AppleMusicWineEngineAIO-1.0.0-rc.1-linux-x86_64.AppImage\n",
                encoding="utf-8",
            )

            # Reject SHA256SUMS without matching version
            proc_bad = subprocess.run(
                ["bash", str(repo / "scripts/update-packaging.sh"), "--version", "2.0.0", "--sha256sums", str(sums)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)

            # Reject numeric pre-release suffix
            proc_num = subprocess.run(
                ["bash", str(repo / "scripts/update-packaging.sh"), "--version", "1.0.0-1", "--sha256", right_sha],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_num.returncode, 0)

            # Valid rc stamp with failing makepkg: .SRCINFO must NOT be truncated to 0 bytes!
            _make_executable(stub_bin / "makepkg", "#!/bin/sh\necho 'makepkg fail' >&2\nexit 1\n")
            env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}"}
            proc_mkfail = subprocess.run(
                ["bash", str(repo / "scripts/update-packaging.sh"), "--version", "1.0.0-rc.1", "--sha256sums", str(sums)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_mkfail.returncode, 0)
            si_after = (repo / "packaging/aur/.SRCINFO").read_text(encoding="utf-8")
            self.assertGreater(len(si_after), 200)
            self.assertIn("\tpkgver = 1.0.0rc.1\n", si_after)
            self.assertIn(f"\tsha256sums = {right_sha}\n", si_after)

    def test_atomic_validation_does_not_half_update_on_broken_flake(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = self._make_scratch_repo(base)
            pb_before = (repo / "packaging/aur/PKGBUILD").read_text(encoding="utf-8")
            (repo / "flake.nix").write_text("{ /* missing fields */ }\n", encoding="utf-8")
            proc = subprocess.run(
                ["bash", str(repo / "scripts/update-packaging.sh"), "--version", "1.2.3", "--sha256", "a" * 64],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual((repo / "packaging/aur/PKGBUILD").read_text(encoding="utf-8"), pb_before)


class BuildScriptsTests(unittest.TestCase):
    def test_empty_and_protected_dir_guards_never_delete_cwd(self) -> None:
        cases = [
            ("build-engine.sh", ["--stage-dir", ""]),
            ("build-engine.sh", ["--out-dir", ""]),
            ("build-engine.sh", ["--out-dir", "."]),
            ("build-wine.sh", ["--out-dir", ""]),
            ("build-wine.sh", ["--stage-dir", "."]),
            ("build-setup.sh", ["--out-dir", ""]),
            ("build-setup.sh", ["--out-dir", "."]),
            ("build-appimage.sh", ["--out-dir", ""]),
            ("build-appimage.sh", ["--out-dir", str(ROOT / "dist")]),
        ]
        for script_name, extra_args in cases:
            with tempfile.TemporaryDirectory() as td:
                cwd = pathlib.Path(td)
                sentinel = cwd / "keep-me.txt"
                sentinel.write_text("safe\n", encoding="utf-8")
                proc = subprocess.run(
                    ["bash", str(ROOT / "scripts" / script_name), *extra_args],
                    cwd=str(cwd),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script_name} {extra_args} should have failed")
                self.assertTrue(sentinel.exists(), f"{script_name} {extra_args} deleted cwd!")

    def test_rejects_non_numeric_max_glibc(self) -> None:
        for script_name in ("build-engine.sh", "build-setup.sh", "build-wine.sh"):
            proc = subprocess.run(
                ["bash", str(ROOT / "scripts" / script_name), "--max-glibc", "v2.36"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0, f"{script_name} accepted non-numeric --max-glibc v2.36")
            self.assertIn("invalid --max-glibc", proc.stderr)

    def test_build_setup_uses_cargo_json_artifact_and_fails_on_readelf_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = base / "repo"
            (repo / "scripts").mkdir(parents=True)
            (repo / "tools" / "aio-setup" / "target" / "release").mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/build-setup.sh", repo / "scripts/build-setup.sh")
            (repo / "tools/aio-setup/Cargo.toml").write_text("[package]\nname='aio-setup'\n", encoding="utf-8")

            # Stale binary at guessed path
            stale = repo / "tools/aio-setup/target/release/aio-setup"
            _make_executable(stale, "#!/bin/sh\necho 'aio-setup STALE'\n")

            # Fresh binary in custom CARGO_TARGET_DIR
            fresh_dir = base / "custom-target" / "release"
            fresh_dir.mkdir(parents=True)
            fresh = fresh_dir / "aio-setup"
            _make_executable(fresh, "#!/bin/sh\necho 'aio-setup FRESH'\n")

            stub_bin = base / "bin"
            stub_bin.mkdir()
            _make_executable(
                stub_bin / "cargo",
                f'#!/bin/sh\nprintf \'{{"reason":"compiler-artifact","target":{{"name":"aio-setup"}},"executable":"{fresh}"}}\\n\'\n',
            )
            _make_executable(stub_bin / "rustc", "#!/bin/sh\necho 'rustc 1.99.0'\n")
            _make_executable(stub_bin / "readelf", "#!/bin/sh\nexit 0\n")

            out_dir = base / "out"
            env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}", "CARGO_TARGET_DIR": str(base / "custom-target")}
            proc = subprocess.run(
                ["bash", str(repo / "scripts/build-setup.sh"), "--require-static", "--no-tarball", "--out-dir", str(out_dir)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["version"], "aio-setup FRESH")

            # Now make readelf fail -> build-setup.sh MUST fail, not report static!
            _make_executable(stub_bin / "readelf", "#!/bin/sh\necho 'corrupt ELF' >&2\nexit 1\n")
            proc_fail = subprocess.run(
                ["bash", str(repo / "scripts/build-setup.sh"), "--require-static", "--no-tarball", "--out-dir", str(base / "out2")],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_fail.returncode, 0)
            self.assertIn("readelf", proc_fail.stderr)

    def test_build_wine_rejects_elf32_in_french_locale_and_hashes_all_files_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = base / "repo"
            (repo / "scripts").mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/build-wine.sh", repo / "scripts/build-wine.sh")

            def make_archive(name: str, include_elf32: bool) -> tuple[pathlib.Path, str]:
                src = base / f"src-{name}" / "wine-root"
                (src / "bin").mkdir(parents=True)
                (src / "lib" / "wine" / "x86_64-unix").mkdir(parents=True)
                (src / "lib" / "wine" / "x86_64-windows").mkdir(parents=True)
                # Minimal ELF64 magic + EI_CLASS=2 (use /bin/true so readelf succeeds)
                shutil.copy2("/bin/true", src / "bin/wine")
                shutil.copy2("/bin/true", src / "bin/wineserver")
                shutil.copy2("/bin/true", src / "lib/wine/x86_64-unix/winepulse.so")
                (src / "lib/wine/x86_64-unix/secur32.so").write_bytes(b"fake-libgnutls.so.30-payload")
                (src / "lib/wine/x86_64-windows/ntdll.dll").write_bytes(b"MZ-fake-pe")
                if include_elf32:
                    (src / "lib/wine/x86_64-unix/bad32.so").write_bytes(b"\x7fELF\x01" + b"\x00" * 59)
                arc = base / f"{name}.tar.xz"
                with tarfile.open(arc, "w:xz") as tf:
                    tf.add(src, arcname="wine-root")
                sha = hashlib.sha256(arc.read_bytes()).hexdigest()
                return arc, sha

            def write_versions(sha: str) -> None:
                v = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
                v["runtime_wine"]["sha256"] = sha
                v["runtime_wine"]["glibc_max"] = "99.99"
                (repo / "versions.json").write_text(json.dumps(v, indent=2), encoding="utf-8")

            # 1. ELF32 must fail even under LANG=en_US.UTF-8 LANGUAGE=fr
            arc32, sha32 = make_archive("bad32", include_elf32=True)
            write_versions(sha32)
            env_fr = {**os.environ, "LANG": "en_US.UTF-8", "LANGUAGE": "fr"}
            proc32 = subprocess.run(
                [
                    "bash",
                    str(repo / "scripts/build-wine.sh"),
                    "--source-tarball",
                    str(arc32),
                    "--out-dir",
                    str(base / "out32"),
                    "--stage-dir",
                    str(base / "stage32"),
                    "--no-tarball",
                ],
                env=env_fr,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc32.returncode, 0)
            self.assertIn("non-64-bit Linux ELF", proc32.stderr)

            # 2. Valid ELF64: SHA256SUMS covers EVERY regular file + identical tarballs across umasks
            arc64, sha64 = make_archive("good64", include_elf32=False)
            write_versions(sha64)
            tb_shas = []
            for idx, mask in enumerate((0o077, 0o022)):
                out_dir = base / f"out64-{idx}"
                tb = base / f"wine-{idx}.tar.gz"
                proc = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f'umask {mask:04o} && exec bash "$1" --source-tarball "$2" --out-dir "$3" --stage-dir "$4" --tarball "$5"',
                        "_",
                        str(repo / "scripts/build-wine.sh"),
                        str(arc64),
                        str(out_dir),
                        str(base / f"stage64-{idx}"),
                        str(tb),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                sums_txt = (out_dir / "SHA256SUMS").read_text(encoding="utf-8")
                self.assertIn("lib/wine/x86_64-windows/ntdll.dll", sums_txt)
                self.assertIn("lib/wine/x86_64-unix/secur32.so", sums_txt)
                tb_shas.append(hashlib.sha256(tb.read_bytes()).hexdigest())
            self.assertEqual(tb_shas[0], tb_shas[1])

    def test_build_appimage_rejects_unlisted_files_and_stale_manifest_and_scrubs_lastfm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            repo = base / "repo"
            (repo / "scripts").mkdir(parents=True)
            (repo / "packaging").mkdir(parents=True)
            (repo / "upstream" / "sidra" / "assets").mkdir(parents=True)
            (repo / "upstream" / "wine-engine").mkdir(parents=True)
            shutil.copy2(ROOT / "scripts/build-appimage.sh", repo / "scripts/build-appimage.sh")
            shutil.copy2(ROOT / "versions.json", repo / "versions.json")
            (repo / "packaging/electron-builder.cjs").write_text("module.exports = {};\n", encoding="utf-8")

            versions = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
            want_commit = versions["submodules"]["wine_engine"]["commit"]

            # Initialize a fake wine-engine git repo whose HEAD matches versions.json
            subprocess.run(["git", "init", "-q", str(repo / "upstream/wine-engine")], check=True)
            stub_bin = base / "bin"
            stub_bin.mkdir()
            _make_executable(stub_bin / "git", f'#!/bin/sh\necho "{want_commit}"\n')
            _make_executable(stub_bin / "node", "#!/bin/sh\nexit 0\n")

            def write_bundle(d: pathlib.Path, manifest: dict, files: dict[str, bytes]) -> None:
                if d.exists():
                    shutil.rmtree(d)
                d.mkdir(parents=True)
                lines = []
                for rel, data in sorted(files.items()):
                    p = d / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)
                    if rel.startswith("bin/"):
                        p.chmod(0o755)
                    lines.append(f"{hashlib.sha256(data).hexdigest()}  {rel}\n")
                mpath = d / "manifest.json"
                mbytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
                mpath.write_bytes(mbytes)
                lines.append(f"{hashlib.sha256(mbytes).hexdigest()}  manifest.json\n")
                (d / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")

            eng_dir = base / "custom-engine"
            wine_dir = base / "custom-wine"
            setup_dir = repo / "dist/setup"
            good_eng_manifest = {"complete": True, "wine_engine_commit": want_commit}
            good_wine_manifest = {
                "version": versions["runtime_wine"]["version"],
                "upstream_archive": {"sha256": versions["runtime_wine"]["sha256"]},
            }
            write_bundle(eng_dir, good_eng_manifest, {"bin/amd.exe": b"pe"})
            write_bundle(wine_dir, good_wine_manifest, {"bin/wine": b"elf"})
            write_bundle(setup_dir, {"version": "aio-setup"}, {"bin/aio-setup": b"#!/bin/sh\nexit 0\n"})

            # 1. Stale engine commit fails
            write_bundle(eng_dir, {"complete": True, "wine_engine_commit": "0" * 40}, {"bin/amd.exe": b"pe"})
            env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}"}
            proc_stale = subprocess.run(
                [
                    "bash",
                    str(repo / "scripts/build-appimage.sh"),
                    "--engine-dir",
                    str(eng_dir),
                    "--wine-dir",
                    str(wine_dir),
                    "--out-dir",
                    str(base / "out"),
                    "--skip-npm-ci",
                    "--no-smoke-test",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_stale.returncode, 0)
            self.assertIn("stale engine bundle", proc_stale.stderr)

            # 2. Unlisted file in wine_dir fails even when SHA256SUMS passes
            write_bundle(eng_dir, good_eng_manifest, {"bin/amd.exe": b"pe"})
            (wine_dir / "injected.so").write_bytes(b"sneaky")
            proc_unlisted = subprocess.run(
                [
                    "bash",
                    str(repo / "scripts/build-appimage.sh"),
                    "--engine-dir",
                    str(eng_dir),
                    "--wine-dir",
                    str(wine_dir),
                    "--out-dir",
                    str(base / "out"),
                    "--skip-npm-ci",
                    "--no-smoke-test",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_unlisted.returncode, 0)
            self.assertIn("unlisted file(s)", proc_unlisted.stderr)

            # 3. Valid custom --engine-dir / --wine-dir removes leftover lastfm-credentials.json & unsets env
            (wine_dir / "injected.so").unlink()
            lfm_path = repo / "upstream/sidra/assets/lastfm-credentials.json"
            lfm_path.write_text('{"apiKey":"LEAK","apiSecret":"LEAK"}\n', encoding="utf-8")
            npm_log = base / "npm.log"
            _make_executable(
                stub_bin / "npm",
                f"""#!/bin/sh
printf 'lfm_exists=%s key=%s secret=%s ref=%s\\n' \
  "$(test -e '{lfm_path}' && echo yes || echo no)" \
  "${{SIDRA_LASTFM_API_KEY:-unset}}" \
  "${{SIDRA_LASTFM_API_SECRET:-unset}}" \
  "${{GITHUB_REF_TYPE:-unset}}" > "{npm_log}"
""",
            )
            npx_log = base / "npx.log"
            out_dir = base / "out-ok"
            _make_executable(
                stub_bin / "npx",
                f"""#!/bin/sh
printf 'eng=%s wine=%s setup=%s\\n' "$AM_BUILD_ENGINE_DIR" "$AM_BUILD_WINE_DIR" "$AM_BUILD_SETUP_DIR" > "{npx_log}"
touch "{out_dir}/AppleMusicWineEngineAIO-0.1.0-dev-linux-x86_64.AppImage"
""",
            )
            env_dirty = {
                **env,
                "GITHUB_REF_TYPE": "tag",
                "SIDRA_LASTFM_API_KEY": "SECRET_KEY",
                "SIDRA_LASTFM_API_SECRET": "SECRET_VAL",
            }
            proc_ok = subprocess.run(
                [
                    "bash",
                    str(repo / "scripts/build-appimage.sh"),
                    "--engine-dir",
                    f"{eng_dir}/",
                    "--wine-dir",
                    f"{wine_dir}/",
                    "--out-dir",
                    str(out_dir),
                    "--skip-npm-ci",
                    "--no-smoke-test",
                ],
                env=env_dirty,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(
                npm_log.read_text(encoding="utf-8").strip(),
                "lfm_exists=no key=unset secret=unset ref=unset",
            )
            self.assertEqual(
                npx_log.read_text(encoding="utf-8").strip(),
                f"eng={eng_dir.resolve()} wine={wine_dir.resolve()} setup={setup_dir.resolve() / 'bin'}",
            )

    def test_distros_passes_selinux_label_disable_for_podman(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            stub_bin = base / "bin"
            stub_bin.mkdir()
            log_file = base / "podman.log"
            _make_executable(stub_bin / "podman", f'#!/bin/sh\nprintf "%s\\n" "$*" > "{log_file}"\n')
            appimage = base / "test.AppImage"
            appimage.write_bytes(b"dummy")
            env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}"}
            proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts/test-distros.sh"),
                    "--runtime",
                    str(stub_bin / "podman"),
                    "--appimage",
                    str(appimage),
                    "arch",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("--security-opt label=disable", log_file.read_text(encoding="utf-8"))


class FlatpakScriptTests(unittest.TestCase):
    def _make_stub_env(self, base: pathlib.Path, *, already_installed: bool, fail_install: bool) -> tuple[pathlib.Path, pathlib.Path, dict[str, str]]:
        stub_bin = base / "bin"
        stub_bin.mkdir()
        log_file = base / "flatpak-calls.log"
        appimage = base / "dummy.AppImage"
        _make_executable(
            appimage,
            "#!/bin/sh\nmkdir -p squashfs-root/resources\necho '{}' > squashfs-root/resources/versions.json\n",
        )
        _make_executable(stub_bin / "flatpak-builder", "#!/bin/sh\nexit 0\n")
        _make_executable(stub_bin / "appstreamcli", "#!/bin/sh\nexit 0\n")
        info_rc = 0 if already_installed else 1
        inst_rc = 1 if fail_install else 0
        _make_executable(
            stub_bin / "flatpak",
            f"""#!/bin/sh
printf '%s\\n' "$*" >> "{log_file}"
case "$1" in
  info) exit {info_rc} ;;
  install) exit {inst_rc} ;;
  *) exit 0 ;;
esac
""",
        )
        env = {**os.environ, "PATH": f"{stub_bin}:{os.environ['PATH']}"}
        return appimage, log_file, env

    def test_refuses_when_already_installed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            appimage, log_file, env = self._make_stub_env(base, already_installed=True, fail_install=False)
            proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts/build-flatpak.sh"),
                    "--appimage",
                    str(appimage),
                    "--out-dir",
                    str(base / "out"),
                    "--no-bundle",
                    "--smoke-test",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("already installed", proc.stderr)
            calls = log_file.read_text(encoding="utf-8")
            self.assertNotIn("uninstall", calls)

    def test_cleans_up_remote_in_trap_when_install_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            appimage, log_file, env = self._make_stub_env(base, already_installed=False, fail_install=True)
            proc = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts/build-flatpak.sh"),
                    "--appimage",
                    str(appimage),
                    "--out-dir",
                    str(base / "out"),
                    "--no-bundle",
                    "--smoke-test",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            lines = log_file.read_text(encoding="utf-8").splitlines()
            add_idx = next(i for i, l in enumerate(lines) if l.startswith("remote-add "))
            # Must have a remote-delete AFTER remote-add (from EXIT trap)
            self.assertTrue(
                any(l.startswith("remote-delete ") for l in lines[add_idx + 1 :]),
                f"expected EXIT trap remote-delete after failed install, got: {lines}",
            )


class BuildEnginePythonVenvTests(unittest.TestCase):
    def test_am_python_preserves_venv_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            stub_bin = base / "bin"
            stub_bin.mkdir()
            for tool in ("winegcc", "widl"):
                _make_executable(stub_bin / tool, "#!/bin/sh\nexit 0\n")
            # Symlink only the pre-AM_PYTHON required tools (omit curl so build-engine.sh
            # exits deterministically right after AM_PYTHON succeeds, with zero network/build).
            for tool in ("git", "tar", "make", "sha256sum", "python3", "realpath", "dirname", "readlink"):
                src = shutil.which(tool)
                self.assertIsNotNone(src, f"required host tool {tool} missing")
                (stub_bin / tool).symlink_to(src)
            fake_so = base / "libampulse.so"
            fake_so.write_bytes(b"")
            # Symlink target behaves like /usr/bin/python3.12: only succeeds if invoked via symlink path.
            real_py = base / "system-python"
            _make_executable(
                real_py,
                "#!/bin/sh\n"
                'case "$0" in\n'
                '  */venv/bin/python) exit 0 ;;\n'
                '  *) exit 1 ;;\n'
                "esac\n",
            )
            venv_bin = base / "venv" / "bin"
            venv_bin.mkdir(parents=True)
            venv_py = venv_bin / "python"
            venv_py.symlink_to(real_py)
            bash_bin = shutil.which("bash")
            self.assertIsNotNone(bash_bin)
            for am_py in ("./venv/bin/python", str(venv_py)):
                env = {
                    **os.environ,
                    "PATH": str(stub_bin),
                    "AM_PYTHON": am_py,
                }
                proc = subprocess.run(
                    [
                        bash_bin,
                        str(ROOT / "scripts/build-engine.sh"),
                        "--libampulse",
                        str(fake_so),
                        "--out-dir",
                        str(base / "out"),
                        "--stage-dir",
                        str(base / "stage"),
                        "--cache-dir",
                        str(base / "cache"),
                        "--no-tarball",
                    ],
                    cwd=base,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotIn("cannot import dnfile/pefile", proc.stderr)
                self.assertIn("missing required tool for amshim metadata: curl", proc.stderr)


if __name__ == "__main__":
    unittest.main()
