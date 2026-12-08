#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Check live external upstream dependencies against versions.json.

Read-only drift monitor for CI (.github/workflows/track-upstream.yml) and local maintainer use.
Never downloads proprietary application payloads (only lightweight catalog/SOAP metadata, public
GitHub API JSON, and tiny public root CA certificates).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
VERSIONS_PATH = ROOT / "versions.json"

USER_AGENT = "apple-music-wine-engine-aio-upstream-tracker/1.0"
FE3_URL = "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx"
FE3_SECURED_URL = f"{FE3_URL}/secured"
SOAP_NS = "http://www.w3.org/2003/05/soap-envelope"
WU_NS = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"

DEVICE_ATTRS = (
    "E:BranchReadinessLevel=CBB&amp;DchuNvidiaGrfxExists=1&amp;"
    "ProcessorIdentifier=Intel64%20Family%206%20Model%2063%20Stepping%202&amp;"
    "CurrentBranch=rs4_release&amp;DataVer_RS5=1942&amp;FlightRing=Retail&amp;"
    "AttrDataVer=57&amp;InstallLanguage=en-US&amp;DchuAmdGrfxExists=1&amp;"
    "OSUILocale=en-US&amp;InstallationType=Client&amp;FlightingBranchName=&amp;"
    "Version_RS5=10&amp;UpgEx_RS5=Green&amp;GStatus_RS5=2&amp;OSSkuId=48&amp;"
    "App=WU&amp;InstallDate=1529700913&amp;ProcessorManufacturer=GenuineIntel&amp;"
    "AppVer=10.0.17134.471&amp;OSArchitecture=AMD64&amp;UpdateManagementGroup=2&amp;"
    "IsDeviceRetailDemo=0&amp;IsFlightingEnabled=0&amp;DchuIntelGrfxExists=1&amp;"
    "TelemetryLevel=1&amp;DefaultUserRegion=244&amp;DeferFeatureUpdatePeriodInDays=365&amp;"
    "Bios=Unknown&amp;WuClientVer=10.0.17134.471&amp;PausedFeatureStatus=1&amp;"
    "Free=8to16&amp;OSVersion=10.0.22631.3007&amp;DeviceFamily=Windows.Desktop"
)

CALLER_ATTRS = (
    "E:Interactive=1&amp;IsSeeker=1&amp;Acquisition=1&amp;SheddingAware=1&amp;"
    "Id=Acquisition%3BMicrosoft.WindowsStore_8wekyb3d8bbwe&amp;"
)


def parse_ver_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(m) for m in re.findall(r"\d+", ver)]
    return tuple(nums) if nums else (0,)


def http_get(url: str, *, accept: str | None = None, timeout: int = 25) -> bytes:
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    host = urllib.parse.urlparse(url).hostname or ""
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and host == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def http_get_json(url: str, timeout: int = 25) -> Any:
    return json.loads(http_get(url, accept="application/vnd.github+json", timeout=timeout).decode("utf-8"))


def soap_header(action: str, to_url: str) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    created = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"""
  <s:Header>
    <a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/{action}</a:Action>
    <a:MessageID>urn:uuid:00000000-0000-4000-8000-000000000001</a:MessageID>
    <a:To s:mustUnderstand="1">{to_url}</a:To>
    <o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <u:Timestamp u:Id="_0">
        <u:Created>{created}</u:Created>
        <u:Expires>{expires}</u:Expires>
      </u:Timestamp>
      <wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization">
        <TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><user/></TicketType>
        <TicketType Name="AAD" Version="1.0" Policy="MBI_SSL"/>
      </wuws:WindowsUpdateTicketsToken>
    </o:Security>
  </s:Header>"""


def build_ms_root_ssl_context(ca_url: str, expected_sha256: str) -> ssl.SSLContext:
    der = http_get(ca_url, timeout=25)
    got_sha = hashlib.sha256(der).hexdigest()
    if got_sha != expected_sha256:
        raise RuntimeError(
            f"Microsoft Root CA 2011 SHA-256 mismatch: got {got_sha}, expected {expected_sha256}"
        )
    pem = ssl.DER_cert_to_PEM_cert(der)
    return ssl.create_default_context(cadata=pem)


def fe3_soap_post(url: str, body: str, ctx: ssl.SSLContext) -> ET.Element:
    req = urllib.request.Request(
        url,
        data=body.encode("utf-8"),
        headers={
            "Content-Type": "application/soap+xml; charset=utf-8",
            "User-Agent": "Windows-Update-Agent/10.0.10011.16384 Client-Protocol/1.40",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
        return ET.fromstring(resp.read())


def check_submodule(name: str, cfg: dict[str, Any]) -> dict[str, Any]:
    repo = cfg["repo"]
    branch = cfg["branch"]
    pinned = cfg["commit"]
    data = http_get_json(f"https://api.github.com/repos/{repo}/commits/{urllib.parse.quote(branch, safe='')}")
    latest = data["sha"]
    date = data["commit"]["committer"]["date"]
    subject = data["commit"]["message"].splitlines()[0]
    drifted = latest != pinned

    issues_info = []
    for ref in cfg.get("tracking_issues", []):
        irepo, inum = ref.split("#", 1)
        idata = http_get_json(f"https://api.github.com/repos/{irepo}/issues/{inum}")
        issues_info.append(
            {
                "ref": ref,
                "state": idata.get("state"),
                "comments": idata.get("comments"),
                "updated_at": idata.get("updated_at"),
                "url": idata.get("html_url"),
            }
        )

    notes = []
    if drifted:
        notes.append(f"compare: https://github.com/{repo}/compare/{pinned[:12]}...{latest[:12]}")
        notes.append(f"latest commit ({date[:10]}): {subject}")
    else:
        notes.append(f"up to date ({date[:10]})")
    for iss in issues_info:
        notes.append(f"tracked issue {iss['ref']}: {iss['state']} ({iss['comments']} comments, updated {iss['updated_at'][:10]})")

    return {
        "component": name,
        "status": "drift" if drifted else "ok",
        "pinned": pinned[:12],
        "latest": latest[:12],
        "notes": "; ".join(notes),
        "details": {
            "repo": repo,
            "branch": branch,
            "pinned_full": pinned,
            "latest_full": latest,
            "latest_date": date,
            "latest_subject": subject,
            "tracking_issues": issues_info,
        },
    }


def parse_fe3_sync_updates(sync_resp: ET.Element) -> list[dict[str, Any]]:
    """Extract AppleInc.AppleMusicWin builds from a FE3 SyncUpdates SOAP response."""
    updates: dict[str, dict[str, Any]] = {}
    for ui in sync_resp.findall(f".//{{{WU_NS}}}NewUpdates/{{{WU_NS}}}UpdateInfo"):
        num_id = ui.findtext(f"{{{WU_NS}}}ID") or ""
        raw_xml = ui.findtext(f"{{{WU_NS}}}Xml") or ""
        try:
            # ElementTree already decoded the outer SOAP XML entities once.
            frag = ET.fromstring(f"<Root>{raw_xml}</Root>")
        except ET.ParseError as exc:
            raise RuntimeError(f"FE3 SyncUpdates NewUpdates UpdateInfo ID={num_id!r} invalid XML: {exc}") from exc
        ident = frag.find(".//UpdateIdentity")
        meta = frag.find(".//AppxPackageMetadata/AppxMetadata")
        if ident is not None:
            updates[num_id] = {
                "update_id": ident.attrib.get("UpdateID"),
                "revision": int(ident.attrib.get("RevisionNumber", "1")),
                "moniker": meta.attrib.get("PackageMoniker") if meta is not None else "",
                "files": [],
            }

    for ui in sync_resp.findall(f".//{{{WU_NS}}}ExtendedUpdateInfo/{{{WU_NS}}}Updates/{{{WU_NS}}}Update"):
        num_id = ui.findtext(f"{{{WU_NS}}}ID") or ""
        if num_id not in updates:
            continue
        raw_xml = ui.findtext(f"{{{WU_NS}}}Xml") or ""
        try:
            frag = ET.fromstring(f"<Root>{raw_xml}</Root>")
        except ET.ParseError as exc:
            raise RuntimeError(
                f"FE3 SyncUpdates ExtendedUpdateInfo Update ID={num_id!r} invalid XML: {exc}"
            ) from exc
        for fn in frag.findall(".//Files/File"):
            updates[num_id]["files"].append(dict(fn.attrib))

    apple_builds: list[dict[str, Any]] = []
    for info in updates.values():
        mon = info["moniker"] or ""
        if not mon.startswith("AppleInc.AppleMusicWin_"):
            continue
        m = re.search(r"_(\d+\.\d+\.\d+\.\d+)_", mon)
        if not m:
            continue
        bundle = next(
            (f for f in info["files"] if f.get("FileName", "").lower().endswith(".msixbundle")),
            None,
        )
        apple_builds.append(
            {
                "version": m.group(1),
                "moniker": mon,
                "update_id": info["update_id"],
                "revision": info["revision"],
                "bundle_size": int(bundle["Size"]) if bundle and bundle.get("Size") else None,
                "bundle_sha1_b64": bundle.get("Digest") if bundle else None,
            }
        )
    return apple_builds


def check_apple_music(cfg: dict[str, Any]) -> dict[str, Any]:
    prod_id = cfg["store_product_id"]
    pinned_ver = cfg["version"]
    fe3_cfg = cfg["fe3"]

    # 1. DisplayCatalog REST lookup (standard WebPKI TLS)
    cat_url = (
        f"https://displaycatalog.mp.microsoft.com/v7.0/products"
        f"?bigIds={urllib.parse.quote(prod_id)}&market=US&languages=en-us&MS-CV=DGU1mcuYo0WMMp+F.1"
    )
    cat = http_get_json(cat_url)
    products = cat.get("Products", [])
    if not products:
        raise RuntimeError(f"DisplayCatalog returned no products for {prod_id}")

    wu_category_id = None
    catalog_versions: list[str] = []
    for avail in products[0].get("DisplaySkuAvailabilities", []):
        props = avail.get("Sku", {}).get("Properties", {})
        fd_raw = props.get("FulfillmentData")
        if fd_raw:
            fd = json.loads(fd_raw) if isinstance(fd_raw, str) else fd_raw
            wu_category_id = wu_category_id or fd.get("WuCategoryId")
        for pkg in props.get("Packages", []):
            full_name = pkg.get("PackageFullName", "")
            m = re.search(r"_(\d+\.\d+\.\d+\.\d+)_", full_name)
            if m and "x64" in (pkg.get("Architectures") or []):
                catalog_versions.append(m.group(1))
    if not wu_category_id:
        raise RuntimeError("DisplayCatalog response missing WuCategoryId")

    # 2. FE3 SOAP lookup (strict TLS against SHA-256-pinned Microsoft Root CA 2011)
    ctx = build_ms_root_ssl_context(fe3_cfg["root_ca_url"], fe3_cfg["root_ca_sha256"])
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cookie_resp = fe3_soap_post(
        FE3_URL,
        f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="{SOAP_NS}" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
{soap_header("GetCookie", FE3_URL)}
  <s:Body>
    <GetCookie xmlns="{WU_NS}">
      <lastChange>2020-01-01T00:00:00Z</lastChange>
      <currentTime>{now_iso}</currentTime>
      <protocolVersion>1.81</protocolVersion>
    </GetCookie>
  </s:Body>
</s:Envelope>""",
        ctx,
    )
    exp = cookie_resp.findtext(f".//{{{WU_NS}}}Expiration")
    enc = cookie_resp.findtext(f".//{{{WU_NS}}}EncryptedData")
    if not exp or not enc:
        raise RuntimeError("FE3 GetCookie returned empty cookie")

    sync_resp = fe3_soap_post(
        FE3_URL,
        f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="{SOAP_NS}" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
{soap_header("SyncUpdates", FE3_URL)}
  <s:Body>
    <SyncUpdates xmlns="{WU_NS}">
      <cookie><Expiration>{exp}</Expiration><EncryptedData>{enc}</EncryptedData></cookie>
      <parameters>
        <ExpressQuery>false</ExpressQuery>
        <InstalledNonLeafUpdateIDs>
          <int>1</int><int>2</int><int>3</int><int>11</int><int>19</int><int>2359974</int><int>5169044</int><int>8788830</int><int>23110993</int><int>23110994</int><int>59830006</int><int>59830007</int><int>59830008</int><int>60484010</int><int>62450018</int><int>62450019</int><int>62450020</int><int>98959022</int><int>98959023</int><int>98959024</int><int>98959025</int><int>98959026</int><int>129905029</int><int>130040030</int><int>130040031</int><int>130040032</int><int>130040033</int><int>138372035</int><int>138372036</int><int>139536037</int><int>158941041</int><int>158941042</int><int>158941043</int><int>158941044</int>
        </InstalledNonLeafUpdateIDs>
        <OtherCachedUpdateIDs/>
        <SkipSoftwareSync>false</SkipSoftwareSync>
        <NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>
        <FilterAppCategoryIds><CategoryIdentifier><Id>{wu_category_id}</Id></CategoryIdentifier></FilterAppCategoryIds>
        <TreatAppCategoryIdsAsInstalled>true</TreatAppCategoryIdsAsInstalled>
        <AlsoPerformRegularSync>false</AlsoPerformRegularSync>
        <ComputerSpec/>
        <ExtendedUpdateInfoParameters>
          <XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></XmlUpdateFragmentTypes>
          <Locales><string>en-US</string><string>en</string></Locales>
        </ExtendedUpdateInfoParameters>
        <ClientPreferredLanguages><string>en-US</string></ClientPreferredLanguages>
        <ProductsParameters>
          <SyncCurrentVersionOnly>false</SyncCurrentVersionOnly>
          <DeviceAttributes>{DEVICE_ATTRS}</DeviceAttributes>
          <CallerAttributes>{CALLER_ATTRS}</CallerAttributes>
          <Products/>
        </ProductsParameters>
      </parameters>
    </SyncUpdates>
  </s:Body>
</s:Envelope>""",
        ctx,
    )

    apple_builds = parse_fe3_sync_updates(sync_resp)

    if not apple_builds:
        raise RuntimeError("FE3 SyncUpdates returned no AppleInc.AppleMusicWin builds")

    apple_builds.sort(key=lambda b: parse_ver_tuple(b["version"]))
    latest_build = apple_builds[-1]

    # 3. Verify our pinned (update_id, revision) still resolves a download URL in FE3
    ext_resp = fe3_soap_post(
        FE3_SECURED_URL,
        f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="{SOAP_NS}" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
{soap_header("GetExtendedUpdateInfo2", FE3_SECURED_URL)}
  <s:Body>
    <GetExtendedUpdateInfo2 xmlns="{WU_NS}">
      <updateIDs>
        <UpdateIdentity>
          <UpdateID>{fe3_cfg['update_id']}</UpdateID>
          <RevisionNumber>{fe3_cfg['revision']}</RevisionNumber>
        </UpdateIdentity>
      </updateIDs>
      <infoTypes>
        <XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType>
      </infoTypes>
      <deviceAttributes>{DEVICE_ATTRS}</deviceAttributes>
    </GetExtendedUpdateInfo2>
  </s:Body>
</s:Envelope>""",
        ctx,
    )
    pinned_urls = [
        loc.findtext(f"{{{WU_NS}}}Url") or ""
        for loc in ext_resp.findall(f".//{{{WU_NS}}}FileLocation")
        if loc.findtext(f"{{{WU_NS}}}FileDigest") == fe3_cfg.get("bundle_sha1_b64")
    ]
    pinned_resolvable = any(u.startswith(("http://", "https://")) for u in pinned_urls)

    notes = []
    drifted = False
    if latest_build["version"] != pinned_ver:
        drifted = True
        notes.append(
            f"new Retail build {latest_build['version']} "
            f"(update_id={latest_build['update_id']}, rev={latest_build['revision']}, "
            f"size={latest_build['bundle_size']}, sha1_b64={latest_build['bundle_sha1_b64']})"
        )
    if wu_category_id != cfg.get("wu_category_id"):
        drifted = True
        notes.append(f"WuCategoryId changed to {wu_category_id}")
    if not pinned_resolvable:
        drifted = True
        notes.append(f"ALERT: pinned FE3 update_id={fe3_cfg['update_id']} no longer resolves a CDN URL")
    else:
        notes.append("pinned FE3 revision resolves cleanly (strict MS Root CA 2011 TLS)")

    return {
        "component": "apple_music",
        "status": "drift" if drifted else "ok",
        "pinned": pinned_ver,
        "latest": latest_build["version"],
        "notes": "; ".join(notes),
        "details": {
            "wu_category_id": wu_category_id,
            "catalog_versions": sorted(set(catalog_versions), key=parse_ver_tuple),
            "fe3_builds": apple_builds,
            "pinned_fe3_resolvable": pinned_resolvable,
        },
    }


def check_runtime_wine(cfg: dict[str, Any]) -> dict[str, Any]:
    repo = cfg["repo"]
    pinned = cfg["version"]
    rels = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=20")
    candidates = []
    for rel in rels:
        tag = rel.get("tag_name", "")
        if not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", tag):
            continue
        asset_name = f"wine-{tag}-amd64-wow64.tar.xz"
        asset = next((a for a in rel.get("assets", []) if a.get("name") == asset_name), None)
        if asset:
            digest = asset.get("digest") or ""
            sha256 = digest.removeprefix("sha256:") if digest.startswith("sha256:") else None
            candidates.append(
                {
                    "version": tag,
                    "published_at": rel.get("published_at"),
                    "asset": asset_name,
                    "url": asset.get("browser_download_url"),
                    "size": asset.get("size"),
                    "sha256": sha256,
                }
            )
    if not candidates:
        raise RuntimeError(f"No matching amd64-wow64 release found in {repo}")
    candidates.sort(key=lambda c: parse_ver_tuple(c["version"]))
    latest = candidates[-1]
    drifted = latest["version"] != pinned
    if drifted:
        notes = f"asset={latest['asset']}, sha256={latest['sha256'] or 'check sha256sums.txt'}"
    else:
        notes = f"up to date (published {(latest['published_at'] or '')[:10]})"
    return {
        "component": "runtime_wine",
        "status": "drift" if drifted else "ok",
        "pinned": pinned,
        "latest": latest["version"],
        "notes": notes,
        "details": latest,
    }


def check_electron(cfg: dict[str, Any]) -> dict[str, Any]:
    repo = cfg["electron_repo"]
    pinned = cfg["electron_version"]
    rels = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=20")
    wvcus = [
        r
        for r in rels
        if not r.get("draft")
        and not r.get("prerelease")
        and r.get("tag_name", "").endswith("+wvcus")
    ]
    if not wvcus:
        raise RuntimeError(f"No stable +wvcus release found in {repo}")
    wvcus.sort(key=lambda r: parse_ver_tuple(r["tag_name"]))
    latest = wvcus[-1]
    latest_tag = latest["tag_name"]
    drifted = latest_tag != pinned
    return {
        "component": "electron",
        "status": "info" if drifted else "ok",
        "pinned": pinned,
        "latest": latest_tag,
        "notes": (
            f"upstream Sidra pin controls bump ({latest.get('html_url')})"
            if drifted
            else f"up to date (published {(latest.get('published_at') or '')[:10]})"
        ),
        "details": {
            "repo": repo,
            "latest_tag": latest_tag,
            "published_at": latest.get("published_at"),
            "html_url": latest.get("html_url"),
        },
    }


def check_vcrun2022(cfg: dict[str, Any]) -> dict[str, Any]:
    pinned_ver = cfg["version"]
    entries = http_get_json(
        "https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/m/Microsoft/VCRedist/2015+/x64"
    )
    vers = sorted(
        [e["name"] for e in entries if e.get("type") == "dir" and re.fullmatch(r"\d+(?:\.\d+)+", e["name"])],
        key=parse_ver_tuple,
    )
    if not vers:
        raise RuntimeError("No versions found in winget-pkgs for Microsoft.VCRedist.2015+.x64")
    latest_ver = vers[-1]
    files = http_get_json(
        f"https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests/m/Microsoft/VCRedist/2015+/x64/{latest_ver}"
    )
    installer = next((f for f in files if f["name"].endswith(".installer.yaml")), None)
    if not installer:
        raise RuntimeError(f"No .installer.yaml found for Microsoft.VCRedist.2015+.x64 {latest_ver}")
    yaml_txt = http_get(installer["download_url"]).decode("utf-8")
    url_m = re.search(r"^\s*InstallerUrl:\s*(\S+)", yaml_txt, re.MULTILINE)
    sha_m = re.search(r"^\s*InstallerSha256:\s*([0-9A-Fa-f]{64})", yaml_txt, re.MULTILINE)
    latest_url = url_m.group(1) if url_m else None
    latest_sha = sha_m.group(1).lower() if sha_m else None
    drifted = (latest_ver != pinned_ver) or (latest_sha != cfg["sha256"])
    notes = (
        f"url={latest_url}, sha256={latest_sha}"
        if drifted
        else "pinned immutable download.visualstudio.microsoft.com URL matches winget-pkgs"
    )
    return {
        "component": "vcrun2022",
        "status": "drift" if drifted else "ok",
        "pinned": pinned_ver,
        "latest": latest_ver,
        "notes": notes,
        "details": {"version": latest_ver, "url": latest_url, "sha256": latest_sha},
    }


def check_apple_root_ca(cfg: dict[str, Any]) -> dict[str, Any]:
    data = http_get(cfg["url"], timeout=25)
    got_sha = hashlib.sha256(data).hexdigest()
    pinned_sha = cfg["sha256"]
    drifted = got_sha != pinned_sha
    return {
        "component": "apple_root_ca",
        "status": "drift" if drifted else "ok",
        "pinned": pinned_sha[:12],
        "latest": got_sha[:12],
        "notes": f"SHA-256 changed ({got_sha})" if drifted else f"verified ({len(data)} bytes)",
        "details": {"url": cfg["url"], "sha256": got_sha, "size": len(data)},
    }


def _escape_md_cell(value: Any) -> str:
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("\\", "\\\\").replace("|", r"\|")


def _escape_md_code(value: Any) -> str:
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("|", r"\|").replace("`", "'")


def render_markdown(report: dict[str, Any]) -> str:
    icon = {"ok": "OK", "drift": "DRIFT", "info": "INFO", "error": "ERROR"}
    lines = [
        "## Upstream Dependency Status",
        "",
        f"Checked at: `{report['checked_at']}`",
        "",
        "| Component | Status | Pinned | Latest | Notes |",
        "|---|---|---|---|---|",
    ]
    for r in report["results"]:
        st = icon.get(r["status"], r["status"])
        lines.append(
            f"| `{_escape_md_code(r['component'])}` | **{st}** | `{_escape_md_code(r['pinned'])}` "
            f"| `{_escape_md_code(r['latest'])}` | {_escape_md_cell(r['notes'])} |"
        )
    drift_count = report["drift_count"]
    error_count = report["error_count"]
    info_count = report.get("info_count", sum(1 for r in report["results"] if r["status"] == "info"))
    checked_count = len(report["results"])
    total_components = report.get("total_components", checked_count)

    if drift_count == 0 and error_count == 0:
        if checked_count == total_components and total_components > 0 and info_count == 0:
            lines.extend(["", "All tracked external dependencies match `versions.json`."])
        elif checked_count == total_components and total_components > 0:
            lines.extend(
                [
                    "",
                    f"All actionable tracked pins match `versions.json` ({info_count} informational notice(s)).",
                ]
            )
        else:
            extra = f", {info_count} informational notice(s)" if info_count else ""
            lines.extend(
                [
                    "",
                    f"Checked {checked_count} of {total_components} tracked component(s): "
                    f"no actionable drift or errors detected{extra}.",
                ]
            )
    else:
        extra = f", **{info_count}** info" if info_count else ""
        lines.extend(
            [
                "",
                f"Summary: **{drift_count}** drifted, **{error_count}** error(s){extra} "
                f"(checked {checked_count} of {total_components}).",
            ]
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check upstream dependencies against versions.json")
    parser.add_argument("--versions", type=pathlib.Path, default=VERSIONS_PATH)
    parser.add_argument("--json", dest="json_out", type=pathlib.Path)
    parser.add_argument("--markdown", dest="md_out", type=pathlib.Path)
    parser.add_argument("--only", help="Comma-separated list of components to check")
    parser.add_argument("--fail-on-drift", action="store_true")
    parser.add_argument("--fail-on-error", action="store_true")
    args = parser.parse_args(argv)

    versions = json.loads(args.versions.read_text(encoding="utf-8"))
    checks = [
        ("wine_engine", lambda: check_submodule("wine_engine", versions["submodules"]["wine_engine"])),
        ("sidra", lambda: check_submodule("sidra", versions["submodules"]["sidra"])),
        ("apple_music", lambda: check_apple_music(versions["runtime_deps"]["apple_music"])),
        ("runtime_wine", lambda: check_runtime_wine(versions["runtime_wine"])),
        ("electron", lambda: check_electron(versions["frontend"])),
        ("vcrun2022", lambda: check_vcrun2022(versions["runtime_deps"]["vcrun2022"])),
        ("apple_root_ca", lambda: check_apple_root_ca(versions["runtime_deps"]["apple_root_ca"])),
    ]
    known_names = [name for name, _ in checks]

    selected: set[str] | None = None
    if args.only is not None:
        raw_parts = [s.strip() for s in args.only.split(",")]
        if not raw_parts or any(not p for p in raw_parts):
            parser.error(f"--only must be a comma-separated subset of: {', '.join(known_names)}")
        unknown = sorted(set(raw_parts) - set(known_names))
        if unknown:
            parser.error(
                f"unknown component(s) in --only: {', '.join(unknown)} "
                f"(valid: {', '.join(known_names)})"
            )
        selected = set(raw_parts)

    results: list[dict[str, Any]] = []
    for name, fn in checks:
        if selected is not None and name not in selected:
            continue
        try:
            results.append(fn())
        except Exception as exc:
            results.append(
                {
                    "component": name,
                    "status": "error",
                    "pinned": "-",
                    "latest": "-",
                    "notes": f"{type(exc).__name__}: {exc}",
                    "details": {},
                }
            )

    report = {
        "checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_components": len(checks),
        "drift_count": sum(1 for r in results if r["status"] == "drift"),
        "info_count": sum(1 for r in results if r["status"] == "info"),
        "error_count": sum(1 for r in results if r["status"] == "error"),
        "results": results,
    }
    md = render_markdown(report)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8")

    sys.stdout.write(md)

    if args.fail_on_error and report["error_count"] > 0:
        return 2
    if args.fail_on_drift and report["drift_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
