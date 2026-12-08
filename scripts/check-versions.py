#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Verify versions.json stays in sync with submodules, upstream pin scripts, AUR, and Nix."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def fail(msg: str, errors: list[str]) -> None:
    errors.append(msg)


def git_rev_parse(path: pathlib.Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()


def main() -> int:
    errors: list[str] = []
    versions = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))

    # 1. Submodule commits
    for key, rel in (
        ("wine_engine", "upstream/wine-engine"),
        ("sidra", "upstream/sidra"),
    ):
        want = versions["submodules"][key]["commit"]
        got = git_rev_parse(ROOT / rel)
        if got != want:
            fail(f"versions.json submodules.{key}.commit={want}, but {rel} HEAD={got}", errors)

    # 2. setup-prefix.sh MSIX & Apple Root CA pins
    setup_sh = (ROOT / "upstream/wine-engine/setup-prefix.sh").read_text(encoding="utf-8")
    for var, actual in (
        ("MSIX_VERSION", versions["runtime_deps"]["apple_music"]["version"]),
        ("MSIX_SHA256", versions["runtime_deps"]["apple_music"]["sha256"]),
        ("CA_URL", versions["runtime_deps"]["apple_root_ca"]["url"]),
        ("CA_SHA256", versions["runtime_deps"]["apple_root_ca"]["sha256"]),
    ):
        m = re.search(rf"^{var}=(\S+)", setup_sh, re.MULTILINE)
        if not m:
            fail(f"could not find {var} in upstream/wine-engine/setup-prefix.sh", errors)
        elif m.group(1) != actual:
            fail(f"{var} mismatch: versions.json={actual} vs setup-prefix.sh={m.group(1)}", errors)

    # 3. tools/fetch-metadata.sh NuGet pins
    fetch_sh = (ROOT / "upstream/wine-engine/tools/fetch-metadata.sh").read_text(encoding="utf-8")
    m = re.search(r'^PACKAGES="(.*?)"', fetch_sh, re.MULTILINE | re.DOTALL)
    if not m:
        fail("could not find PACKAGES in upstream/wine-engine/tools/fetch-metadata.sh", errors)
    else:
        script_pkgs: dict[str, dict[str, str]] = {}
        for line in m.group(1).splitlines():
            parts = line.split()
            if len(parts) == 3:
                script_pkgs[parts[0]] = {"version": parts[1], "sha256": parts[2]}
        if script_pkgs != versions["build"]["nuget_metadata"]:
            fail(
                "versions.json build.nuget_metadata does not match upstream/wine-engine/tools/fetch-metadata.sh",
                errors,
            )

    # 4. requirements.txt Python pins
    req_txt = (ROOT / "upstream/wine-engine/requirements.txt").read_text(encoding="utf-8")
    req_pkgs: dict[str, str] = {}
    for line in req_txt.splitlines():
        line = line.split("#", 1)[0].strip()
        if "==" in line:
            name, ver = line.split("==", 1)
            req_pkgs[name.strip()] = ver.strip()
    if req_pkgs != versions["build"]["python"]:
        fail(
            f"versions.json build.python={versions['build']['python']} != requirements.txt={req_pkgs}",
            errors,
        )

    # 5. Sidra Electron & Node pins
    sidra_pkg = json.loads((ROOT / "upstream/sidra/package.json").read_text(encoding="utf-8"))
    elec_spec = sidra_pkg["devDependencies"]["electron"]
    want_spec = f"github:{versions['frontend']['electron_repo']}#{versions['frontend']['electron_version']}"
    if elec_spec != want_spec:
        fail(f"versions.json frontend electron={want_spec} != sidra package.json={elec_spec}", errors)

    nvmrc = (ROOT / "upstream/sidra/.nvmrc").read_text(encoding="utf-8").strip()
    if nvmrc != versions["frontend"]["node_version"]:
        fail(f"versions.json frontend.node_version={versions['frontend']['node_version']} != .nvmrc={nvmrc}", errors)

    # 6. runtime_wine & runtime_deps sanity checks
    rw = versions.get("runtime_wine", {})
    if rw.get("source") not in ("kron4ek-wow64", "winehq-source"):
        fail(f"unsupported runtime_wine.source={rw.get('source')!r}", errors)
    for field in ("version", "asset", "url", "sha256"):
        if not rw.get(field):
            fail(f"versions.json runtime_wine.{field} must be non-empty", errors)
    if rw.get("sha256") and not re.fullmatch(r"[0-9a-f]{64}", rw["sha256"]):
        fail(f"versions.json runtime_wine.sha256 is not a 64-char lowercase hex digest", errors)

    am = versions["runtime_deps"]["apple_music"]
    if not am.get("sha256") or not re.fullmatch(r"[0-9a-f]{64}", am["sha256"]):
        fail("versions.json runtime_deps.apple_music.sha256 must be a pinned 64-char lowercase hex digest", errors)
    contract_path = ROOT / "scripts/msix-abi-contract.json"
    if contract_path.is_file():
        pid = json.loads(contract_path.read_text(encoding="utf-8")).get("package_identity", {})
        if am.get("identity_name") != pid.get("name"):
            fail(
                f"versions.json runtime_deps.apple_music.identity_name={am.get('identity_name')!r} "
                f"!= msix-abi-contract.json package_identity.name={pid.get('name')!r}",
                errors,
            )
        if am.get("publisher") != pid.get("publisher"):
            fail(
                f"versions.json runtime_deps.apple_music.publisher={am.get('publisher')!r} "
                f"!= msix-abi-contract.json package_identity.publisher={pid.get('publisher')!r}",
                errors,
            )

    vc = versions["runtime_deps"]["vcrun2022"]
    if not vc.get("sha256") or not re.fullmatch(r"[0-9a-f]{64}", vc["sha256"]):
        fail("versions.json runtime_deps.vcrun2022.sha256 must be a pinned 64-char lowercase hex digest", errors)
    fe3 = am.get("fe3", {})
    if not fe3.get("root_ca_sha256") or not re.fullmatch(r"[0-9a-f]{64}", fe3["root_ca_sha256"]):
        fail("versions.json runtime_deps.apple_music.fe3.root_ca_sha256 must be a pinned 64-char lowercase hex digest", errors)
    if not fe3.get("bundle_sha256") or not re.fullmatch(r"[0-9a-f]{64}", fe3["bundle_sha256"]):
        fail("versions.json runtime_deps.apple_music.fe3.bundle_sha256 must be a pinned 64-char lowercase hex digest", errors)

    # 7. AUR PKGBUILD, .SRCINFO, and flake.nix consistency
    pkgbuild_path = ROOT / "packaging/aur/PKGBUILD"
    srcinfo_path = ROOT / "packaging/aur/.SRCINFO"
    flake_path = ROOT / "flake.nix"
    if pkgbuild_path.exists() and flake_path.exists():
        import base64

        pb = pkgbuild_path.read_text(encoding="utf-8")
        fl = flake_path.read_text(encoding="utf-8")
        m_pkgver = re.search(r"^pkgver=(\S+)", pb, re.MULTILINE)
        m_appver = re.search(r"^_appver=(\S+)", pb, re.MULTILINE)
        m_pbsha = re.search(r"^sha256sums=\('([^']+)'\)", pb, re.MULTILINE)
        m_flver = re.search(r'appVersion = "([^"]+)";', fl)
        m_flhash = re.search(r'appImageHash = "([^"]+)";', fl)
        if not (m_pkgver and m_appver and m_pbsha and m_flver and m_flhash):
            fail("could not parse version/hash fields from packaging/aur/PKGBUILD or flake.nix", errors)
        else:
            pkgver, appver, pbsha = m_pkgver.group(1), m_appver.group(1), m_pbsha.group(1)
            flver, flhash = m_flver.group(1), m_flhash.group(1)
            if appver != flver:
                fail(f"PKGBUILD _appver={appver} != flake.nix appVersion={flver}", errors)
            if pkgver != appver.replace("-", "."):
                fail(f"PKGBUILD pkgver={pkgver} does not match _appver={appver}", errors)
            is_dev = appver.endswith("-dev")
            fake_sri = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            if not is_dev:
                if not re.fullmatch(r"[0-9a-f]{64}", pbsha):
                    fail(f"release PKGBUILD sha256sums must be a 64-char hex digest, got {pbsha!r}", errors)
                elif flhash == fake_sri:
                    fail("release flake.nix appImageHash cannot use placeholder hash", errors)
                else:
                    want_sri = "sha256-" + base64.b64encode(bytes.fromhex(pbsha)).decode("ascii")
                    if flhash != want_sri:
                        fail(f"flake.nix appImageHash={flhash} != PKGBUILD sha256 ({want_sri})", errors)
            elif re.fullmatch(r"[0-9a-f]{64}", pbsha):
                want_sri = "sha256-" + base64.b64encode(bytes.fromhex(pbsha)).decode("ascii")
                if flhash != want_sri:
                    fail(f"flake.nix appImageHash={flhash} != PKGBUILD sha256 ({want_sri})", errors)

            if not srcinfo_path.exists():
                fail("missing packaging/aur/.SRCINFO", errors)
            else:
                si = srcinfo_path.read_text(encoding="utf-8")
                m_siver = re.search(r"^\tpkgver = (\S+)", si, re.MULTILINE)
                m_sisha = re.search(r"^\tsha256sums = (\S+)", si, re.MULTILINE)
                if not m_siver or m_siver.group(1) != pkgver:
                    fail("packaging/aur/.SRCINFO pkgver is out of sync with PKGBUILD", errors)
                if not m_sisha or m_sisha.group(1) != pbsha:
                    fail("packaging/aur/.SRCINFO sha256sums is out of sync with PKGBUILD", errors)

    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1

    print("versions.json, submodules, packaging/aur, and flake.nix are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
