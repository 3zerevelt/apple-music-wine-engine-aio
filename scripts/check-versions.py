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


def main(root: pathlib.Path = ROOT) -> int:
    errors: list[str] = []
    versions = json.loads((root / "versions.json").read_text(encoding="utf-8"))

    # 1. Submodule commits
    for key, rel in (
        ("wine_engine", "upstream/wine-engine"),
        ("sidra", "upstream/sidra"),
    ):
        want = versions["submodules"][key]["commit"]
        got = git_rev_parse(root / rel)
        if got != want:
            fail(f"versions.json submodules.{key}.commit={want}, but {rel} HEAD={got}", errors)

    # 2. setup-prefix.sh MSIX & Apple Root CA pins
    setup_sh = (root / "upstream/wine-engine/setup-prefix.sh").read_text(encoding="utf-8")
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
    fetch_sh = (root / "upstream/wine-engine/tools/fetch-metadata.sh").read_text(encoding="utf-8")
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
    req_txt = (root / "upstream/wine-engine/requirements.txt").read_text(encoding="utf-8")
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
    sidra_pkg = json.loads((root / "upstream/sidra/package.json").read_text(encoding="utf-8"))
    elec_spec = sidra_pkg["devDependencies"]["electron"]
    want_spec = f"github:{versions['frontend']['electron_repo']}#{versions['frontend']['electron_version']}"
    if elec_spec != want_spec:
        fail(f"versions.json frontend electron={want_spec} != sidra package.json={elec_spec}", errors)

    nvmrc = (root / "upstream/sidra/.nvmrc").read_text(encoding="utf-8").strip()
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
        fail("versions.json runtime_wine.sha256 is not a 64-char lowercase hex digest", errors)
    if rw.get("version") and rw.get("asset") and rw.get("url"):
        rw_ver, rw_asset, rw_url = rw["version"], rw["asset"], rw["url"]
        if rw.get("source") == "kron4ek-wow64":
            expected_asset = f"wine-{rw_ver}-amd64-wow64.tar.xz"
            if rw_asset != expected_asset:
                fail(
                    f"versions.json runtime_wine.asset={rw_asset!r} does not match runtime_wine.version={rw_ver!r} "
                    f"(expected {expected_asset!r})",
                    errors,
                )
            rw_repo = rw.get("repo", "")
            if rw_repo:
                expected_url = f"https://github.com/{rw_repo}/releases/download/{rw_ver}/{expected_asset}"
                if rw_url != expected_url:
                    fail(
                        f"versions.json runtime_wine.url={rw_url!r} does not match expected {expected_url!r}",
                        errors,
                    )
            elif rw_ver not in rw_url or rw_asset not in rw_url:
                fail(
                    f"versions.json runtime_wine.url={rw_url!r} does not reference version {rw_ver!r} / asset {rw_asset!r}",
                    errors,
                )
        else:
            if rw_ver not in rw_asset:
                fail(f"versions.json runtime_wine.asset={rw_asset!r} does not contain version {rw_ver!r}", errors)
            if rw_asset not in rw_url or rw_ver not in rw_url:
                fail(f"versions.json runtime_wine.url={rw_url!r} does not reference version/asset", errors)

    am = versions["runtime_deps"]["apple_music"]
    if not am.get("sha256") or not re.fullmatch(r"[0-9a-f]{64}", am["sha256"]):
        fail("versions.json runtime_deps.apple_music.sha256 must be a pinned 64-char lowercase hex digest", errors)
    if am.get("version") and am.get("filename") and am["version"] not in am["filename"]:
        fail(
            f"versions.json runtime_deps.apple_music.filename={am['filename']!r} "
            f"does not contain version {am['version']!r}",
            errors,
        )
    contract_path = root / "scripts/msix-abi-contract.json"
    if not contract_path.is_file():
        fail(f"missing {contract_path.relative_to(root)}", errors)
    else:
        pid = json.loads(contract_path.read_text(encoding="utf-8")).get("package_identity", {})
        am_id = am.get("identity_name")
        am_pub = am.get("publisher")
        pid_name = pid.get("name")
        pid_pub = pid.get("publisher")
        if not isinstance(am_id, str) or not am_id.strip():
            fail("versions.json runtime_deps.apple_music.identity_name must be a non-empty string", errors)
        if not isinstance(pid_name, str) or not pid_name.strip():
            fail("scripts/msix-abi-contract.json package_identity.name must be a non-empty string", errors)
        if am_id and pid_name and am_id != pid_name:
            fail(
                f"versions.json runtime_deps.apple_music.identity_name={am_id!r} "
                f"!= msix-abi-contract.json package_identity.name={pid_name!r}",
                errors,
            )
        if not isinstance(am_pub, str) or not am_pub.strip():
            fail("versions.json runtime_deps.apple_music.publisher must be a non-empty string", errors)
        if not isinstance(pid_pub, str) or not pid_pub.strip():
            fail("scripts/msix-abi-contract.json package_identity.publisher must be a non-empty string", errors)
        if am_pub and pid_pub and am_pub != pid_pub:
            fail(
                f"versions.json runtime_deps.apple_music.publisher={am_pub!r} "
                f"!= msix-abi-contract.json package_identity.publisher={pid_pub!r}",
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

    # 7. AUR PKGBUILD, .SRCINFO, and flake.nix consistency (missing files are errors)
    pkgbuild_path = root / "packaging/aur/PKGBUILD"
    srcinfo_path = root / "packaging/aur/.SRCINFO"
    flake_path = root / "flake.nix"
    if not pkgbuild_path.is_file():
        fail("missing packaging/aur/PKGBUILD", errors)
    if not flake_path.is_file():
        fail("missing flake.nix", errors)
    if not srcinfo_path.is_file():
        fail("missing packaging/aur/.SRCINFO", errors)
    if pkgbuild_path.is_file() and flake_path.is_file():
        import base64

        pb = pkgbuild_path.read_text(encoding="utf-8")
        fl = flake_path.read_text(encoding="utf-8")
        m_pkgver = re.search(r"^pkgver=(\S+)", pb, re.MULTILINE)
        m_appver = re.search(r"^_appver=(\S+)", pb, re.MULTILINE)
        m_pkgrel = re.search(r"^pkgrel=(\S+)", pb, re.MULTILINE)
        m_pburl = re.search(r'^url="([^"]+)"', pb, re.MULTILINE)
        m_pbsha = re.search(r"^sha256sums=\('([^']+)'\)", pb, re.MULTILINE)
        m_flver = re.search(r'appVersion = "([^"]+)";', fl)
        m_flhash = re.search(r'appImageHash = "([^"]+)";', fl)
        if not (m_pkgver and m_appver and m_pkgrel and m_pburl and m_pbsha and m_flver and m_flhash):
            fail("could not parse version/hash fields from packaging/aur/PKGBUILD or flake.nix", errors)
        else:
            pkgver, appver, pkgrel, pburl, pbsha = (
                m_pkgver.group(1),
                m_appver.group(1),
                m_pkgrel.group(1),
                m_pburl.group(1),
                m_pbsha.group(1),
            )
            flver, flhash = m_flver.group(1), m_flhash.group(1)
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z][0-9A-Za-z.]*)?", appver):
                fail(
                    f"PKGBUILD _appver={appver!r} must match MAJOR.MINOR.PATCH[-<letter>...] "
                    "(pre-release suffix must start with a letter for pacman vercmp)",
                    errors,
                )
            if appver != flver:
                fail(f"PKGBUILD _appver={appver} != flake.nix appVersion={flver}", errors)
            # Drop the hyphen without inserting a dot so pacman vercmp orders 0.1.0dev / 1.0.0rc.1 < final.
            expected_pkgver = appver.replace("-", "", 1)
            if pkgver != expected_pkgver:
                fail(f"PKGBUILD pkgver={pkgver} != expected {expected_pkgver} for _appver={appver}", errors)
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

            if srcinfo_path.is_file():
                si = srcinfo_path.read_text(encoding="utf-8")
                expected_asset_name = f"AppleMusicWineEngineAIO-{appver}-linux-x86_64.AppImage"
                expected_source = f"{expected_asset_name}::{pburl}/releases/download/v{appver}/{expected_asset_name}"
                for field_name, want_val in (
                    ("pkgver", pkgver),
                    ("pkgrel", pkgrel),
                    ("source", expected_source),
                    ("noextract", expected_asset_name),
                    ("sha256sums", pbsha),
                ):
                    m_si = re.search(rf"^\t{re.escape(field_name)} = (.+)$", si, re.MULTILINE)
                    if not m_si or m_si.group(1).strip() != want_val:
                        got_val = m_si.group(1).strip() if m_si else "<missing>"
                        fail(
                            f"packaging/aur/.SRCINFO {field_name}={got_val!r} is out of sync with PKGBUILD ({want_val!r})",
                            errors,
                        )

    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        return 1

    print("versions.json, submodules, packaging/aur, and flake.nix are consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
