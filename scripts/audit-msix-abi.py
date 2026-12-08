#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Repeatable WinRT/COM/PE ABI & metadata diff tool for Apple Music MSIX updates.

Builds on upstream/wine-engine/tools/wmd.py and codehash.py to audit a newly
released Apple Music for Windows MSIX / MSIXBundle / unpacked directory against
the open-source interop contract in scripts/msix-abi-contract.json (and
optionally diff an old build against a new build side by side).

Never stores or emits proprietary Apple payloads. Requires dnfile + pefile only
when inspecting actual .winmd / PE files (use upstream/wine-engine/.venv/bin/python
or any Python environment with `pip install -r upstream/wine-engine/requirements.txt`).
`--verify-contract` uses the Python standard library only and runs in CI.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET
import zipfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_CONTRACT = ROOT / "scripts" / "msix-abi-contract.json"
DEFAULT_KNOWN_BUILD = ROOT / "upstream" / "wine-engine" / "tools" / "known-build.txt"
DEFAULT_WRAPPER_SRC = ROOT / "upstream" / "wine-engine" / "wrapper" / "src"
DEFAULT_IDENTITY_C = ROOT / "upstream" / "wine-engine" / "shim" / "ampkg" / "identity.c"
DEFAULT_VERSIONS = ROOT / "versions.json"

PINTERFACE_NS = uuid.UUID("11f47ad5-7b73-42c0-abae-878b1e16adee").bytes
SKIP_CODEHASH = {"applemusic.exe"}


@dataclasses.dataclass(frozen=True)
class MethodSpec:
    name: str
    params: tuple[tuple[str, str, bool], ...]  # (param_name, type_str, is_out)
    ret: str

    def format_sig(self) -> str:
        parts = [f"{'[out] ' if out else ''}{ty} {nm}" for nm, ty, out in self.params]
        if self.ret and self.ret != "void":
            parts.append(f"[retval] {self.ret}* result")
        return f"{self.name}({', '.join(parts)})"


@dataclasses.dataclass(frozen=True)
class TypeSpec:
    name: str
    short_name: str
    category: str  # interface | class | enum | struct | delegate
    guid: str | None = None
    default_interface: str | None = None
    methods: tuple[MethodSpec, ...] = ()
    enum_values: dict[str, int] = dataclasses.field(default_factory=dict)
    source_file: str = ""


@dataclasses.dataclass
class ManifestInfo:
    name: str = ""
    publisher: str = ""
    version: str = ""
    architecture: str = ""
    exe_servers: dict[str, list[tuple[str, str]]] = dataclasses.field(default_factory=dict)
    proxy_stubs: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class PeInfo:
    rel_path: str
    exports: set[str] = dataclasses.field(default_factory=set)
    imports: dict[str, set[str]] = dataclasses.field(default_factory=dict)  # dll_lower -> {sym}


@dataclasses.dataclass
class BuildSnapshot:
    label: str
    manifest: ManifestInfo | None = None
    types: dict[str, TypeSpec] = dataclasses.field(default_factory=dict)
    codehashes: dict[str, str] = dataclasses.field(default_factory=dict)
    pe_info: dict[str, PeInfo] | None = dataclasses.field(default_factory=dict)  # basename_lower -> PeInfo; None = skipped
    package_sha256: str | None = None

    def by_guid(self) -> dict[str, TypeSpec]:
        return {t.guid.lower(): t for t in self.types.values() if t.guid}

    def by_short_name(self) -> dict[str, list[TypeSpec]]:
        out: dict[str, list[TypeSpec]] = {}
        for t in self.types.values():
            out.setdefault(t.short_name, []).append(t)
        return out


# ---------------------------------------------------------------------------
# Helpers for parsing C sources (stdlib only)
# ---------------------------------------------------------------------------


def parse_c_guid(body: str) -> str | None:
    nums = [int(tok, 16) for tok in re.findall(r"0x[0-9a-fA-F]+", body)]
    if len(nums) != 11:
        return None
    d1, d2, d3 = nums[0], nums[1], nums[2]
    b = bytes(nums[3:11])
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{b[0]:02x}{b[1]:02x}-{b[2:].hex()}"


def extract_wrapper_iids(wrapper_src_dir: pathlib.Path) -> dict[str, tuple[str, list[str]]]:
    """Return {c_name: (guid_lower, [file:line, ...])} for every GUID IID_* in wrapper/src/*.c."""
    found: dict[str, tuple[str, list[str]]] = {}
    pat = re.compile(r"\bGUID\s+(IID_\w+)\s*=\s*\{([^;]+)\}\s*;")
    for path in sorted(wrapper_src_dir.glob("*.c")):
        text = path.read_text(encoding="utf-8")
        for m in pat.finditer(text):
            c_name = m.group(1)
            guid = parse_c_guid(m.group(2))
            if not guid:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            loc = f"{path.name}:{line_no}"
            if c_name in found:
                prev_guid, locs = found[c_name]
                if prev_guid != guid:
                    raise ValueError(f"Conflicting GUID for {c_name}: {prev_guid} vs {guid} at {loc}")
                locs.append(loc)
            else:
                found[c_name] = (guid, [loc])
    return found


def _parse_source_refs(src: str) -> list[tuple[str, list[int]]]:
    """Parse contract source strings like 'app.c:98,189' or 'dialogs.c:80,page.c:173'."""
    refs: list[tuple[str, list[int]]] = []
    cur_file: str | None = None
    for raw_part in src.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if ":" in part:
            fname, line_spec = part.split(":", 1)
            cur_file = fname.strip()
            line_spec = line_spec.strip()
        else:
            if cur_file is None:
                raise ValueError(f"Missing filename in source ref: {src!r}")
            line_spec = part
        if "-" in line_spec:
            lo_s, hi_s = line_spec.split("-", 1)
            lines = list(range(int(lo_s), int(hi_s) + 1))
        else:
            lines = [int(line_spec)]
        refs.append((cur_file, lines))
    return refs


def _parse_c_enum_or_names(snippet: str) -> dict[int, str] | None:
    """Extract {int_value: label} from a C enum { ... } or string array { ... } definition."""
    m_arr = re.search(r"const\s+char\s*\*\s*const\s+\w+\s*\[\s*\]\s*=\s*\{([^}]+)\}", snippet, re.DOTALL)
    if m_arr:
        items = re.findall(r'"([^"]*)"', m_arr.group(1))
        return {idx: val for idx, val in enumerate(items)}
    m_enum = re.search(r"\benum\s*(?:\w+\s*)?\{([^}]+)\}", snippet, re.DOTALL)
    if m_enum:
        out: dict[int, str] = {}
        cur = 0
        for entry in m_enum.group(1).split(","):
            entry = re.sub(r"/\*.*?\*/", "", entry, flags=re.DOTALL).strip()
            if not entry:
                continue
            if "=" in entry:
                name, val_s = entry.split("=", 1)
                cur = int(val_s.strip(), 0)
                out[cur] = name.strip()
            else:
                out[cur] = entry
            cur += 1
        return out
    return None


def _extract_c_vtable_entries(text: str, cited_lines: list[int]) -> list[str] | None:
    """Extract entries from a C `static const void *..._vtbl[] = { ... };` overlapping cited_lines."""
    pat = re.compile(r"static\s+const\s+void\s*\*\s*\w*vtbl\w*\s*\[\s*\]\s*=\s*\{([^}]+)\}\s*;", re.DOTALL)
    line_set = set(cited_lines)
    for m in pat.finditer(text):
        start_line = text.count("\n", 0, m.start()) + 1
        end_line = text.count("\n", 0, m.end()) + 1
        body = m.group(1)
        if "insp_GetIids" not in body:
            continue
        if not line_set or any(start_line <= ln <= end_line for ln in line_set):
            cleaned = re.sub(r"/\*.*?\*/", "", body, flags=re.DOTALL)
            return [tok.strip() for tok in cleaned.split(",") if tok.strip()]
    return None


def verify_contract_against_sources(
    contract: dict[str, Any],
    wrapper_src_dir: pathlib.Path = DEFAULT_WRAPPER_SRC,
    identity_c_path: pathlib.Path = DEFAULT_IDENTITY_C,
    versions_path: pathlib.Path = DEFAULT_VERSIONS,
) -> list[str]:
    """Verify scripts/msix-abi-contract.json stays in sync with upstream C sources & versions.json."""
    errors: list[str] = []
    if not wrapper_src_dir.is_dir():
        return [f"Wrapper source directory not found: {wrapper_src_dir}"]

    ignored = set(contract.get("ignored_system_iids", []))
    c_iids = extract_wrapper_iids(wrapper_src_dir)

    contract_iids: dict[str, str] = {}
    for entry in contract.get("interfaces", []):
        cn = entry.get("c_name")
        if cn:
            contract_iids[cn] = entry["guid"].lower()
    for entry in contract.get("pinterface_iids", []):
        contract_iids[entry["c_name"]] = entry["guid"].lower()

    for c_name, (guid, locs) in sorted(c_iids.items()):
        if c_name in ignored:
            continue
        if c_name not in contract_iids:
            errors.append(f"C source {c_name} ({guid}, {', '.join(locs)}) is missing from msix-abi-contract.json")
        elif contract_iids[c_name] != guid:
            errors.append(
                f"GUID mismatch for {c_name}: C source has {guid} ({', '.join(locs)}) "
                f"vs contract {contract_iids[c_name]}"
            )

    for c_name, guid in sorted(contract_iids.items()):
        if c_name not in c_iids:
            errors.append(f"Contract lists {c_name} ({guid}) which no longer exists in {wrapper_src_dir}")

    src_cache: dict[str, tuple[str, list[str]]] = {}

    def load_src(fname: str) -> tuple[str, list[str]] | None:
        if fname not in src_cache:
            p = wrapper_src_dir / fname
            if not p.is_file():
                return None
            txt = p.read_text(encoding="utf-8")
            src_cache[fname] = (txt, txt.splitlines())
        return src_cache[fname]

    # Verify activatable classes appear verbatim in their cited C sources and none in C are unlisted.
    contract_classes: set[str] = set()
    for cls in contract.get("activatable_classes", []):
        cname = cls["name"]
        contract_classes.add(cname)
        src_ref = cls.get("source", "")
        try:
            refs = _parse_source_refs(src_ref)
        except ValueError as exc:
            errors.append(f"Activatable class {cname}: {exc}")
            continue
        found_cls = False
        literal = f'L"{cname}"'
        for fname, line_nos in refs:
            loaded = load_src(fname)
            if loaded is None:
                errors.append(f"Activatable class {cname}: cited source {fname} not found")
                continue
            _, lines = loaded
            for ln in line_nos:
                if 1 <= ln <= len(lines) and literal in lines[ln - 1]:
                    found_cls = True
        if not found_cls:
            errors.append(f"Activatable class {cname} literal {literal} not found at cited source {src_ref}")

    c_files = sorted(wrapper_src_dir.glob("*.c"))
    all_c_parts: list[str] = []
    for p in c_files:
        txt = p.read_text(encoding="utf-8")
        src_cache[p.name] = (txt, txt.splitlines())
        all_c_parts.append(txt)
        for m in re.finditer(r'L"(AMP\.[A-Za-z0-9_.]+)"', txt):
            found_name = m.group(1)
            if found_name not in contract_classes:
                line_no = txt.count("\n", 0, m.start()) + 1
                errors.append(
                    f"C source {p.name}:{line_no} activates {found_name} which is missing from contract activatable_classes"
                )
    all_c = "\n".join(all_c_parts)

    # Verify interface slots and wrapper-implemented vtable lengths against cited C source lines.
    for spec in contract.get("interfaces", []):
        iid_id = spec["id"]
        slots = spec.get("slots", [])
        if spec.get("implemented_by_wrapper"):
            exp_n = spec.get("expected_method_count")
            if not isinstance(exp_n, int) or exp_n <= 0:
                errors.append(f"Wrapper-implemented interface {iid_id} missing valid expected_method_count")
                continue
            vtbl_entries: list[str] | None = None
            for src_ref in spec.get("sources", []):
                try:
                    refs = _parse_source_refs(src_ref)
                except ValueError:
                    continue
                for fname, line_nos in refs:
                    loaded = load_src(fname)
                    if loaded is None:
                        continue
                    vtbl_entries = _extract_c_vtable_entries(loaded[0], line_nos)
                    if vtbl_entries is not None:
                        break
                if vtbl_entries is not None:
                    break
            if vtbl_entries is None:
                # Fallback: search the file cited by the first source entry without line filtering.
                for src_ref in spec.get("sources", []):
                    fname = src_ref.split(":", 1)[0].strip()
                    loaded = load_src(fname)
                    if loaded is not None:
                        vtbl_entries = _extract_c_vtable_entries(loaded[0], [])
                        if vtbl_entries is not None:
                            break
            if vtbl_entries is None:
                errors.append(f"Wrapper-implemented interface {iid_id}: could not locate *_vtbl[] in {spec.get('sources')}")
                continue
            actual_methods = len(vtbl_entries) - 6
            if actual_methods != exp_n:
                errors.append(
                    f"Wrapper-implemented interface {iid_id}: contract expected_method_count={exp_n}, "
                    f"C vtable has {actual_methods} methods"
                )
            if len(slots) != exp_n:
                errors.append(
                    f"Wrapper-implemented interface {iid_id}: contract lists {len(slots)} slots, "
                    f"expected_method_count={exp_n}"
                )
            for slot_spec in slots:
                slot = slot_spec["slot"]
                pats = slot_spec["patterns"]
                if not (6 <= slot < len(vtbl_entries)):
                    errors.append(f"{iid_id} slot {slot} out of range for C vtable (len {len(vtbl_entries)})")
                elif not _name_matches(vtbl_entries[slot], pats):
                    errors.append(
                        f"{iid_id} slot {slot}: C vtable entry {vtbl_entries[slot]!r} does not match {pats}"
                    )
            continue

        for slot_spec in slots:
            slot = slot_spec["slot"]
            src_ref = slot_spec.get("source", "")
            if not src_ref:
                errors.append(f"{iid_id} slot {slot} missing source reference")
                continue
            try:
                refs = _parse_source_refs(src_ref)
            except ValueError as exc:
                errors.append(f"{iid_id} slot {slot}: {exc}")
                continue
            # Group cited lines by file so multi-line refs like 'dialogs.c:24,31' are evaluated together.
            by_file: dict[str, list[int]] = {}
            for fname, line_nos in refs:
                by_file.setdefault(fname, []).extend(line_nos)
            matched = False
            slot_re = re.compile(rf"(?<![0-9A-Za-z_]){slot}(?![0-9A-Za-z_])")
            for fname, line_nos in by_file.items():
                loaded = load_src(fname)
                if loaded is None:
                    errors.append(f"{iid_id} slot {slot}: cited source {fname} not found")
                    continue
                _, lines = loaded
                cited_texts: list[str] = []
                for ln in line_nos:
                    if not (1 <= ln <= len(lines)):
                        errors.append(f"{iid_id} slot {slot}: line {fname}:{ln} out of range")
                        continue
                    cited_texts.append(lines[ln - 1])
                joined = "\n".join(cited_texts)
                # Handle indexed property-table loop like `VT(vm)[6 + i]` paired with `names[] = { ... }`.
                if "[6 + i]" in joined and "names[]" in joined:
                    m_arr = re.search(r"names\s*\[\s*\]\s*=\s*\{([^}]+)\}", joined)
                    if m_arr:
                        raw_items = [tok.strip() for tok in m_arr.group(1).split(",") if tok.strip()]
                        idx = slot - 6
                        if 0 <= idx < len(raw_items):
                            item = raw_items[idx].strip('"')
                            if item != "NULL" and _name_matches(item, slot_spec["patterns"]):
                                matched = True
                                break
                    continue
                if slot_re.search(joined):
                    matched = True
                    break
            if not matched:
                errors.append(
                    f"{iid_id} slot {slot} ({slot_spec['patterns']}) not found at cited source {src_ref}"
                )

    # Verify enum expected_values against cited C enum / string-table definitions.
    for espec in contract.get("enums", []):
        eid = espec["id"]
        src_ref = espec.get("source", "")
        try:
            refs = _parse_source_refs(src_ref)
        except ValueError as exc:
            errors.append(f"Enum {eid}: {exc}")
            continue
        snippet_lines: list[str] = []
        for fname, line_nos in refs:
            loaded = load_src(fname)
            if loaded is None:
                errors.append(f"Enum {eid}: cited source {fname} not found")
                continue
            _, lines = loaded
            for ln in line_nos:
                if not (1 <= ln <= len(lines)):
                    errors.append(f"Enum {eid}: line {fname}:{ln} out of range")
                else:
                    snippet_lines.append(lines[ln - 1])
        c_enum = _parse_c_enum_or_names("\n".join(snippet_lines))
        if c_enum is None:
            errors.append(f"Enum {eid}: could not parse C enum/array definition at {src_ref}")
            continue
        contract_vals = {int(k) for k in espec.get("expected_values", {})}
        c_vals = set(c_enum)
        missing_in_c = sorted(contract_vals - c_vals)
        missing_in_contract = sorted(c_vals - contract_vals)
        if missing_in_c:
            errors.append(f"Enum {eid}: contract values {missing_in_c} not present in C source {src_ref} ({c_enum})")
        if missing_in_contract:
            errors.append(f"Enum {eid}: C source {src_ref} values {missing_in_contract} missing from contract")

    # Verify PE hook symbols referenced directly in wrapper/src/*.c still appear in the C sources.
    for inv in contract.get("pe_invariants", []):
        sym = inv["symbol"]
        if inv["file"] == "AMPLibraryAgent.Proxies.dll" and sym == "NdrStubCall3":
            continue  # Checked in setup-prefix.sh / tools/aio-setup
        if sym not in all_c:
            errors.append(f"Contract PE symbol {inv['file']}!{sym} not found in {wrapper_src_dir}/*.c")

    # Verify PKG_FALLBACK_VERSION and contract baseline match versions.json (missing files are errors).
    if not versions_path.is_file():
        errors.append(f"versions.json not found: {versions_path}")
    else:
        versions = json.loads(versions_path.read_text(encoding="utf-8"))
        pinned = versions["runtime_deps"]["apple_music"]["version"]
        if contract.get("baseline_msix_version") != pinned:
            errors.append(
                f"Contract baseline_msix_version={contract.get('baseline_msix_version')} != versions.json={pinned}"
            )
        if not identity_c_path.is_file():
            errors.append(f"identity.c not found: {identity_c_path}")
        else:
            id_txt = identity_c_path.read_text(encoding="utf-8")
            m = re.search(r'#define\s+PKG_FALLBACK_VERSION\s+L"([^"]+)"', id_txt)
            if not m:
                errors.append(f"Could not find PKG_FALLBACK_VERSION in {identity_c_path}")
            elif m.group(1) != pinned:
                errors.append(
                    f"identity.c PKG_FALLBACK_VERSION={m.group(1)} != versions.json={pinned}"
                )

    return errors


# ---------------------------------------------------------------------------
# Loaders for AppxManifest.xml, known-build.txt, WinMD, PE, and MSIX archives
# ---------------------------------------------------------------------------


def parse_manifest_xml(xml_bytes: bytes) -> ManifestInfo:
    root = ET.fromstring(xml_bytes)
    info = ManifestInfo()

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    for el in root.iter():
        tag = local(el.tag)
        if tag == "Identity" and not info.name:
            info.name = el.get("Name", "")
            info.publisher = el.get("Publisher", "")
            info.version = el.get("Version", "")
            info.architecture = el.get("ProcessorArchitecture", "")
        elif tag == "ExeServer":
            exe = el.get("Executable", "")
            classes = info.exe_servers.setdefault(exe, [])
            for child in el:
                if local(child.tag) == "Class" and child.get("Id"):
                    classes.append((child.get("Id", "").upper(), child.get("DisplayName", "")))
        elif tag == "ProxyStub":
            clsid = (el.get("ClassId") or "").upper()
            dll = next((c.text.strip() for c in el if local(c.tag) == "Path" and c.text), "")
            ifaces = []
            for child in el:
                if local(child.tag) == "Interface" and child.get("InterfaceId"):
                    ifaces.append((child.get("InterfaceId", "").upper(), child.get("Name", "")))
            if clsid:
                info.proxy_stubs[clsid] = {"path": dll, "interfaces": sorted(ifaces)}

    for exe in info.exe_servers:
        info.exe_servers[exe].sort()
    return info


def load_known_build(path: pathlib.Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(" ", 1)
        if len(parts) == 2:
            out[parts[1]] = parts[0]
    return out


def _extract_enum_constants(meta: Any, td_obj: Any, const_by_field_rid: dict[int, bytes]) -> dict[str, int]:
    """Read ECMA-335 Constant table values for enum fields via pre-indexed Constant map."""
    if not const_by_field_rid:
        return {}
    underlying = td_obj.enum_underlying()
    signed = underlying in ("Int8", "Int16", "Int32", "Int64")
    values: dict[str, int] = {}
    for f in td_obj.td.FieldList:
        fr = f.row
        name = str(fr.Name)
        if name == "value__":
            continue
        rid = getattr(f, "row_index", None)
        if rid is None:
            continue
        raw = const_by_field_rid.get(rid)
        if raw:
            values[name] = int.from_bytes(raw, "little", signed=signed)
    return values


def _load_winmds_from_dir(root_dir: pathlib.Path) -> dict[str, TypeSpec]:
    tools_dir = str(ROOT / "upstream" / "wine-engine" / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    try:
        import wmd  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            f"Loading .winmd metadata requires dnfile (try upstream/wine-engine/.venv/bin/python): {exc}"
        ) from exc

    class IndexedMeta(wmd.Meta):
        """O(N) indexed subclass of wmd.Meta with resilient signature decoding."""

        def __init__(self, path: str) -> None:
            super().__init__(path)
            self._attrs_idx: dict[tuple[str, int], list[tuple[str, bytes]]] = {}
            for ca in self.md.CustomAttribute or []:
                par = ca.Parent
                if par.table is None:
                    continue
                ctor = ca.Type.row
                cls = ctor.Class.row if hasattr(ctor, "Class") else None
                name = (
                    f"{cls.TypeNamespace}.{cls.TypeName}"
                    if cls is not None and hasattr(cls, "TypeName")
                    else "?"
                )
                self._attrs_idx.setdefault((par.table.name, par.row_index), []).append(
                    (name, self.blob(ca.Value))
                )

            self._ii_idx: dict[int, list[tuple[Any, bool]]] = {}
            for rid, ii in enumerate(self.md.InterfaceImpl or [], 1):
                default = any(
                    n.endswith("DefaultAttribute")
                    for n, _ in self._attrs_idx.get(("InterfaceImpl", rid), ())
                )
                self._ii_idx.setdefault(ii.Class.row_index, []).append(
                    (self.typeref_from_index(ii.Interface), default)
                )

            self.const_by_field_rid: dict[int, bytes] = {}
            for c in self.md.Constant or []:
                par = getattr(c, "Parent", None)
                if par is None or par.table is None or par.table.name != "Field":
                    continue
                raw = self.blob(c.Value)
                if raw:
                    self.const_by_field_rid[par.row_index] = raw

        def attrs_for(self, tdidx: int, table: str = "TypeDef") -> list[tuple[str, bytes]]:
            return self._attrs_idx.get((table, tdidx), [])

        def interface_impls(self, tdidx: int) -> list[tuple[Any, bool]]:
            return self._ii_idx.get(tdidx, [])

        def decode(self, b: bytes, p: list[int]) -> Any:
            t = b[p[0]]
            if t == 0x18:
                p[0] += 1
                return wmd.T("prim", "IntPtr")
            if t == 0x19:
                p[0] += 1
                return wmd.T("prim", "UIntPtr")
            if t == 0x16:
                p[0] += 1
                return wmd.T("prim", "TypedByRef")
            if t == 0x1E:
                p[0] += 1
                return wmd.T("var", index=wmd.cuint(b, p))
            if t == 0x14:  # ELEMENT_TYPE_ARRAY (multi-dim)
                p[0] += 1
                inner = self.decode(b, p)
                _rank = wmd.cuint(b, p)
                nsizes = wmd.cuint(b, p)
                for _ in range(nsizes):
                    wmd.cuint(b, p)
                nlo = wmd.cuint(b, p)
                for _ in range(nlo):
                    wmd.cuint(b, p)
                return wmd.T("array", inner=inner)
            try:
                return super().decode(b, p)
            except ValueError:
                return wmd.T("prim", f"?{t:#x}")

    types: dict[str, TypeSpec] = {}
    winmd_files = sorted(root_dir.glob("AMP.*.winmd"))
    if not winmd_files:
        winmd_files = sorted(root_dir.glob("*.winmd"))
    for wf in winmd_files:
        meta = IndexedMeta(str(wf))
        for full_name, idx in meta.types.items():
            td = wmd.TypeDef(meta, idx)
            guid_str = str(td.guid).lower() if td.guid is not None else None
            def_iface = repr(td.default_interface) if td.default_interface is not None else None
            methods: tuple[MethodSpec, ...] = ()
            if td.category in ("interface", "delegate"):
                methods = tuple(
                    MethodSpec(
                        name=m.name,
                        params=tuple((p.name, repr(p.type), bool(p.out)) for p in m.params),
                        ret=repr(m.ret),
                    )
                    for m in td.methods
                )
            enum_vals = (
                _extract_enum_constants(meta, td, meta.const_by_field_rid)
                if td.category == "enum"
                else {}
            )
            types[full_name] = TypeSpec(
                name=full_name,
                short_name=td.short,
                category=td.category,
                guid=guid_str,
                default_interface=def_iface,
                methods=methods,
                enum_values=enum_vals,
                source_file=wf.name,
            )
    return types


def _inspect_pe_and_codehashes(
    root_dir: pathlib.Path,
    interesting_pes: set[str],
) -> tuple[dict[str, str], dict[str, PeInfo]]:
    try:
        import pefile  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            f"Inspecting PE files requires pefile (try upstream/wine-engine/.venv/bin/python): {exc}"
        ) from exc

    codehashes: dict[str, str] = {}
    pe_info: dict[str, PeInfo] = {}

    for dirpath, _, files in os.walk(root_dir):
        for fn in files:
            low = fn.lower()
            if low in SKIP_CODEHASH or not low.endswith((".dll", ".exe", ".winmd")):
                continue
            full = pathlib.Path(dirpath) / fn
            rel = full.relative_to(root_dir).as_posix()
            if low.endswith(".winmd"):
                codehashes[rel] = hashlib.sha256(full.read_bytes()).hexdigest()
                continue
            try:
                pe = pefile.PE(str(full), fast_load=True)
                try:
                    h = hashlib.sha256()
                    for sec in pe.sections:
                        h.update(sec.Name.rstrip(b"\0") + b"\0")
                        h.update(sec.get_data())
                    codehashes[rel] = h.hexdigest()

                    if low in interesting_pes:
                        pe.parse_data_directories(
                            directories=[
                                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                            ]
                        )
                        exports: set[str] = set()
                        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
                            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                                if exp.name:
                                    exports.add(exp.name.decode("utf-8", "replace"))
                        imports: dict[str, set[str]] = {}
                        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                                dll = (entry.dll or b"").decode("utf-8", "replace").lower()
                                syms = imports.setdefault(dll, set())
                                for imp in entry.imports:
                                    if imp.name:
                                        syms.add(imp.name.decode("utf-8", "replace"))
                        pe_info[low] = PeInfo(rel_path=rel, exports=exports, imports=imports)
                finally:
                    pe.close()
            except pefile.PEFormatError:
                codehashes[rel] = "not-a-pe-" + hashlib.sha256(full.read_bytes()).hexdigest()

    return codehashes, pe_info


def _select_inner_x64_msix(zf: zipfile.ZipFile) -> str:
    candidates = []
    for name in zf.namelist():
        low = name.lower()
        if not low.endswith(".msix"):
            continue
        if "scale-" in low or "language-" in low or "arm64" in low or "_x86" in low:
            continue
        if "_x64" in low or "x64" in low:
            candidates.append(name)
    if not candidates:
        raise RuntimeError("No x64 .msix payload found inside .msixbundle")
    # Pick the largest x64 msix (the main application package).
    candidates.sort(key=lambda n: zf.getinfo(n).file_size, reverse=True)
    return candidates[0]


def _safe_zip_target(dest: pathlib.Path, member_name: str) -> pathlib.Path:
    """Resolve a zip member path strictly inside dest, rejecting traversal, absolute, and drive paths."""
    if "\x00" in member_name:
        raise ValueError(f"Unsafe zip member name (NUL byte): {member_name!r}")
    norm = member_name.replace("\\", "/")
    if not norm or norm.startswith("/"):
        raise ValueError(f"Unsafe absolute or empty zip member name: {member_name!r}")
    parts = [p for p in norm.split("/") if p != ""]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Unsafe zip member traversal path: {member_name!r}")
    if ":" in parts[0]:
        raise ValueError(f"Unsafe drive-prefixed zip member name: {member_name!r}")
    dest_resolved = dest.resolve()
    target = (dest_resolved / pathlib.PurePosixPath(*parts)).resolve()
    if not target.is_relative_to(dest_resolved) or target == dest_resolved:
        raise ValueError(f"Zip member escapes extraction directory: {member_name!r}")
    return target


def _extract_msix_for_audit(msix_zip: zipfile.ZipFile, dest: pathlib.Path, want_all_codehash: bool) -> None:
    for info in msix_zip.infolist():
        if info.is_dir():
            continue
        if stat.S_ISLNK(info.external_attr >> 16):
            raise ValueError(f"Refusing to extract symlink zip member: {info.filename!r}")
        rel = info.filename.replace("\\", "/")
        low = rel.lower()
        base = os.path.basename(low)
        keep = (
            low == "appxmanifest.xml"
            or base.endswith(".winmd")
            or (want_all_codehash and base.endswith((".dll", ".exe")) and base not in SKIP_CODEHASH)
        )
        if not keep:
            continue
        target = _safe_zip_target(dest, info.filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        with msix_zip.open(info, "r") as src, target.open("wb") as out:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)


def load_build_snapshot(
    target: pathlib.Path,
    contract: dict[str, Any],
    *,
    skip_codehash: bool = False,
) -> BuildSnapshot:
    interesting_pes = {inv["file"].lower() for inv in contract.get("pe_invariants", [])}

    if target.is_dir():
        return _load_snapshot_from_dir(target, str(target), interesting_pes, skip_codehash=skip_codehash)

    if not target.is_file():
        raise FileNotFoundError(f"Target not found: {target}")

    low = target.name.lower()
    if not low.endswith((".msix", ".msixbundle")):
        raise ValueError(f"Unsupported target (expected directory, .msix, or .msixbundle): {target}")

    with tempfile.TemporaryDirectory(prefix="aml-abi-audit-") as tmp_str:
        tmp = pathlib.Path(tmp_str)
        msix_path = target
        if low.endswith(".msixbundle"):
            with zipfile.ZipFile(target, "r") as outer:
                inner_name = _select_inner_x64_msix(outer)
                inner_info = outer.getinfo(inner_name)
                if stat.S_ISLNK(inner_info.external_attr >> 16):
                    raise ValueError(f"Refusing to extract symlink inner package: {inner_name!r}")
                inner_base = os.path.basename(inner_name.replace("\\", "/"))
                msix_path = _safe_zip_target(tmp, inner_base)
                with outer.open(inner_name, "r") as src, msix_path.open("wb") as out:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)

        pkg_sha = hashlib.sha256(msix_path.read_bytes()).hexdigest()
        stage = tmp / "unpacked"
        stage.mkdir()
        with zipfile.ZipFile(msix_path, "r") as inner:
            _extract_msix_for_audit(inner, stage, want_all_codehash=not skip_codehash)
        snap = _load_snapshot_from_dir(
            stage,
            target.name,
            interesting_pes,
            skip_codehash=skip_codehash,
        )
        snap.package_sha256 = pkg_sha
        return snap


def _load_snapshot_from_dir(
    root_dir: pathlib.Path,
    label: str,
    interesting_pes: set[str],
    *,
    skip_codehash: bool = False,
) -> BuildSnapshot:
    manifest_path = root_dir / "AppxManifest.xml"
    manifest = parse_manifest_xml(manifest_path.read_bytes()) if manifest_path.is_file() else None
    types = _load_winmds_from_dir(root_dir)
    if skip_codehash:
        codehashes: dict[str, str] = {}
        pe_info: dict[str, PeInfo] | None = None
    else:
        codehashes, pe_info = _inspect_pe_and_codehashes(root_dir, interesting_pes)
    return BuildSnapshot(
        label=label,
        manifest=manifest,
        types=types,
        codehashes=codehashes,
        pe_info=pe_info,
    )


# ---------------------------------------------------------------------------
# Audit & Diff Logic (pure functions over BuildSnapshot - unit-testable!)
# ---------------------------------------------------------------------------


def compute_pinterface_guid(generic_base_guid: str, elem_type: TypeSpec) -> str | None:
    if elem_type.category == "interface" and elem_type.guid:
        arg_sig = f"{{{elem_type.guid.lower()}}}"
    else:
        return None
    sig = f"pinterface({{{generic_base_guid.lower()}}};{arg_sig})"
    h = hashlib.sha1(PINTERFACE_NS + sig.encode("utf-8")).digest()
    b = bytearray(h[:16])
    b[6] = (b[6] & 0x0F) | 0x50
    b[8] = (b[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(b))).lower()


def _name_matches(method_name: str, patterns: list[str]) -> bool:
    low = method_name.lower()
    return any(p.lower() in low for p in patterns)


def _strip_type_wrappers(type_str: str) -> str:
    s = type_str.strip()
    if "<" in s:
        s = s.split("<", 1)[0]
    return s.rstrip("&*[]").strip()


def _resolve_type_to_interface(snap: BuildSnapshot, type_name: str) -> TypeSpec | None:
    clean = _strip_type_wrappers(type_name)
    td = snap.types.get(clean)
    if td is None:
        return None
    if td.category == "interface":
        return td
    if td.category == "class" and td.default_interface:
        return snap.types.get(_strip_type_wrappers(td.default_interface))
    return None


def audit_snapshot(
    snap: BuildSnapshot,
    contract: dict[str, Any],
    known_hashes: dict[str, str] | None = None,
) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    resolved_ifaces: dict[str, TypeSpec] = {}

    def add_issue(section: str, code: str, message: str, **extra: Any) -> None:
        issues.append({"severity": "error", "section": section, "code": code, "message": message, **extra})

    def add_warning(section: str, code: str, message: str, **extra: Any) -> None:
        warnings.append({"severity": "warning", "section": section, "code": code, "message": message, **extra})

    # 1. AppxManifest.xml checks
    manifest_summary: dict[str, Any] = {}
    pid = contract.get("package_identity", {})
    if snap.manifest is None:
        add_warning("manifest", "MANIFEST_MISSING", "AppxManifest.xml not present in target")
    else:
        m = snap.manifest
        manifest_summary = {
            "name": m.name,
            "publisher": m.publisher,
            "version": m.version,
            "architecture": m.architecture,
            "exe_server_count": sum(len(v) for v in m.exe_servers.values()),
            "proxy_stub_interface_count": sum(len(v["interfaces"]) for v in m.proxy_stubs.values()),
        }
        if pid.get("name") and m.name != pid["name"]:
            add_issue("manifest", "IDENTITY_NAME", f"Package Name={m.name!r}, expected {pid['name']!r}")
        if pid.get("publisher") and m.publisher != pid["publisher"]:
            add_issue("manifest", "IDENTITY_PUBLISHER", f"Publisher={m.publisher!r}, expected {pid['publisher']!r}")
        if pid.get("architecture") and m.architecture.lower() != pid["architecture"].lower():
            add_issue(
                "manifest",
                "IDENTITY_ARCH",
                f"ProcessorArchitecture={m.architecture!r}, expected {pid['architecture']!r}",
            )
        exe_keys_lower = {k.lower(): v for k, v in m.exe_servers.items()}
        for req_exe in pid.get("required_exe_servers", []):
            if not exe_keys_lower.get(req_exe.lower()):
                add_issue("manifest", "EXE_SERVER_MISSING", f"AppxManifest.xml missing com:ExeServer for {req_exe}")
        ps_paths_lower = {v["path"].lower(): v for v in m.proxy_stubs.values()}
        for req_ps in pid.get("required_proxy_stubs", []):
            entry = ps_paths_lower.get(req_ps.lower())
            if not entry or not entry["interfaces"]:
                add_issue(
                    "manifest",
                    "PROXY_STUB_MISSING",
                    f"AppxManifest.xml missing ProxyStub interfaces for {req_ps}",
                )

    # 2. Codehash delta vs known-build.txt
    codehash_summary: dict[str, Any] = {"checked": False}
    changed_files: list[str] = []
    if known_hashes is not None and snap.codehashes:
        known_set = set(known_hashes)
        got_set = set(snap.codehashes)
        added = sorted(got_set - known_set)
        removed = sorted(known_set - got_set)
        changed = sorted(f for f in (known_set & got_set) if known_hashes[f] != snap.codehashes[f])
        changed_files = changed
        critical = set(contract.get("critical_codehash_files", []))
        changed_critical = [f for f in changed if f in critical]
        removed_critical = [f for f in removed if f in critical]
        codehash_summary = {
            "checked": True,
            "identical": not (added or removed or changed),
            "added": added,
            "removed": removed,
            "changed": changed,
            "changed_critical": changed_critical,
            "removed_critical": removed_critical,
        }
        for rc in removed_critical:
            add_issue("codehash", "CRITICAL_FILE_REMOVED", f"Critical engine file removed: {rc}")

        changed_set = set(changed)
        for watch in contract.get("manual_offset_watch", []):
            if watch["file"] in changed_set:
                add_warning(
                    "manual_offset",
                    "OFFSET_RECHECK_REQUIRED",
                    f"{watch['file']} code changed - manually re-verify {watch['constant']} ({watch['source']}): {watch['note']}",
                    file=watch["file"],
                    constant=watch["constant"],
                    source=watch["source"],
                )

    # 3. Activatable classes check
    for cls in contract.get("activatable_classes", []):
        cname = cls["name"]
        td = snap.types.get(cname)
        if td is None:
            add_issue(
                "winrt_class",
                "CLASS_MISSING",
                f"Activatable class {cname} not found in WinMD metadata ({cls['source']})",
                class_name=cname,
            )
        elif td.category != "class":
            add_issue(
                "winrt_class",
                "CLASS_CATEGORY",
                f"Expected {cname} to be a runtime class, got {td.category} ({cls['source']})",
                class_name=cname,
            )

    # 4. WinRT interfaces, IIDs, and vtable slots
    by_guid = snap.by_guid()
    by_short = snap.by_short_name()
    slot_checks_total = 0
    slot_checks_ok = 0

    for spec in contract.get("interfaces", []):
        iid_id = spec["id"]
        td: TypeSpec | None = None

        if "guid" in spec:
            want_guid = spec["guid"].lower()
            td = by_guid.get(want_guid)
            if td is None:
                # Fallback by short name to distinguish GUID change from total removal.
                short_hits = [t for t in by_short.get(spec.get("short_name", ""), []) if t.category == "interface"]
                if len(short_hits) == 1:
                    td = short_hits[0]
                    add_issue(
                        "winrt_iid",
                        "IID_CHANGED",
                        f"{iid_id} ({spec.get('c_name', iid_id)}) GUID changed: "
                        f"expected {want_guid}, metadata has {td.guid} ({td.name})",
                        interface=iid_id,
                        expected_guid=want_guid,
                        actual_guid=td.guid,
                        resolved_name=td.name,
                    )
                else:
                    add_issue(
                        "winrt_iid",
                        "IID_MISSING",
                        f"{iid_id} ({spec.get('c_name', iid_id)}, {want_guid}) not found in WinMD metadata",
                        interface=iid_id,
                        expected_guid=want_guid,
                    )
                    continue
        elif "class_default" in spec:
            td = _resolve_type_to_interface(snap, spec["class_default"])
            if td is None:
                add_issue(
                    "winrt_iface",
                    "DEFAULT_IFACE_MISSING",
                    f"Could not resolve default interface for {spec['class_default']} ({iid_id})",
                    interface=iid_id,
                )
                continue
        elif "resolve_via" in spec:
            rv = spec["resolve_via"]
            parent = resolved_ifaces.get(rv["interface"])
            if parent is None:
                add_issue(
                    "winrt_iface",
                    "PARENT_UNRESOLVED",
                    f"Cannot resolve {iid_id}: parent interface {rv['interface']} was unresolved",
                    interface=iid_id,
                )
                continue
            slot_idx = rv["slot"] - 6
            if 0 <= slot_idx < len(parent.methods):
                ret_ty = parent.methods[slot_idx].ret
                td = _resolve_type_to_interface(snap, ret_ty)
                if td is None:
                    add_issue(
                        "winrt_iface",
                        "RESOLVED_TYPE_MISSING",
                        f"Cannot resolve {iid_id}: {parent.name}[{rv['slot']}] returns {ret_ty!r} which is not in WinMD",
                        interface=iid_id,
                    )
                    continue
            else:
                add_issue(
                    "winrt_iface",
                    "PARENT_SLOT_OOB",
                    f"Cannot resolve {iid_id}: slot {rv['slot']} out of range on {parent.name}",
                    interface=iid_id,
                )
                continue

        if td is None:
            continue

        resolved_ifaces[iid_id] = td

        # Implemented-by-wrapper exact vtable length check (critical for safety!)
        if spec.get("implemented_by_wrapper") and "expected_method_count" in spec:
            exp_n = spec["expected_method_count"]
            got_n = len(td.methods)
            if got_n != exp_n:
                add_issue(
                    "winrt_vtable",
                    "IMPLEMENTED_VTABLE_LEN_CHANGED",
                    f"Wrapper-implemented interface {td.name} has {got_n} methods, wrapper vtable implements {exp_n}",
                    interface=iid_id,
                    resolved_name=td.name,
                    expected_count=exp_n,
                    actual_count=got_n,
                )

        # Per-slot verification
        for slot_spec in spec.get("slots", []):
            slot_checks_total += 1
            want_slot = slot_spec["slot"]
            idx = want_slot - 6
            patterns = slot_spec["patterns"]
            want_params = slot_spec.get("param_count")
            src = slot_spec.get("source", "")

            if 0 <= idx < len(td.methods):
                actual = td.methods[idx]
                if _name_matches(actual.name, patterns):
                    if want_params is not None and len(actual.params) != want_params:
                        add_issue(
                            "winrt_vtable",
                            "PARAM_COUNT_CHANGED",
                            f"{td.name}[{want_slot}] ({actual.name}): expected {want_params} params, "
                            f"got {len(actual.params)} -> {actual.format_sig()} ({src})",
                            interface=iid_id,
                            slot=want_slot,
                            method=actual.name,
                            source=src,
                        )
                    else:
                        slot_checks_ok += 1
                    continue
                actual_desc = actual.format_sig()
            else:
                actual_desc = "<out of range>"

            # Search whole interface for a shifted slot matching patterns (and param count if possible).
            matches = [
                (6 + i, m)
                for i, m in enumerate(td.methods)
                if _name_matches(m.name, patterns)
                and (want_params is None or len(m.params) == want_params)
            ]
            if not matches:
                matches = [(6 + i, m) for i, m in enumerate(td.methods) if _name_matches(m.name, patterns)]

            if matches:
                moved_desc = ", ".join(f"slot {ns} ({m.format_sig()})" for ns, m in matches)
                add_issue(
                    "winrt_vtable",
                    "SLOT_SHIFTED",
                    f"{td.name} slot {want_slot} expected {patterns} ({src}), found {actual_desc}; "
                    f"candidate match at {moved_desc}",
                    interface=iid_id,
                    resolved_name=td.name,
                    old_slot=want_slot,
                    new_slots=[ns for ns, _ in matches],
                    source=src,
                )
            else:
                add_issue(
                    "winrt_vtable",
                    "SLOT_MISSING",
                    f"{td.name} slot {want_slot} expected {patterns} ({src}), found {actual_desc} and no matching method in interface",
                    interface=iid_id,
                    resolved_name=td.name,
                    old_slot=want_slot,
                    source=src,
                )

    # 5. Parameterized generic IIDs (e.g., IVector<IComponentModel>)
    for pspec in contract.get("pinterface_iids", []):
        elem_short = pspec["element_short_name"]
        candidates = [t for t in by_short.get(elem_short, []) if t.category == "interface"]
        if len(candidates) == 1:
            computed = compute_pinterface_guid(pspec["generic_base_guid"], candidates[0])
            want = pspec["guid"].lower()
            if computed and computed != want:
                add_issue(
                    "winrt_iid",
                    "PINTERFACE_IID_CHANGED",
                    f"{pspec['c_name']} changed: expected {want}, computed {computed} from {candidates[0].name} ({candidates[0].guid})",
                    c_name=pspec["c_name"],
                    expected_guid=want,
                    actual_guid=computed,
                )
        elif not candidates:
            add_warning(
                "winrt_iid",
                "PINTERFACE_ELEM_MISSING",
                f"Could not find {elem_short} in WinMD to recompute {pspec['c_name']}",
            )
        else:
            names = ", ".join(sorted(c.name for c in candidates))
            add_warning(
                "winrt_iid",
                "PINTERFACE_ELEM_AMBIGUOUS",
                f"Multiple WinMD interfaces named {elem_short} ({names}); cannot uniquely recompute {pspec['c_name']}",
            )

    # 6. Enum constant checks
    enum_checks_ok = 0
    enum_checks_total = 0
    for espec in contract.get("enums", []):
        enum_td: TypeSpec | None = None
        rv = espec.get("resolve_via_return")
        if rv and rv["interface"] in resolved_ifaces:
            parent = resolved_ifaces[rv["interface"]]
            idx = rv["slot"] - 6
            if 0 <= idx < len(parent.methods):
                enum_td = snap.types.get(_strip_type_wrappers(parent.methods[idx].ret))
        if enum_td is None:
            for sn in espec.get("short_names", []):
                hits = [t for t in by_short.get(sn, []) if t.category == "enum"]
                if len(hits) == 1:
                    enum_td = hits[0]
                    break
        if enum_td is None:
            add_warning(
                "winrt_enum",
                "ENUM_UNRESOLVED",
                f"Could not locate enum {espec['id']} ({espec['source']})",
            )
            continue
        if not enum_td.enum_values:
            add_warning(
                "winrt_enum",
                "ENUM_NO_CONSTANTS",
                f"Enum {enum_td.name} had no constant values parsed ({espec['source']})",
            )
            continue

        val_to_names: dict[int, list[str]] = {}
        for nm, val in enum_td.enum_values.items():
            val_to_names.setdefault(val, []).append(nm)

        for val_str, patterns in espec.get("expected_values", {}).items():
            enum_checks_total += 1
            want_val = int(val_str)
            got_names = val_to_names.get(want_val, [])
            if any(_name_matches(nm, patterns) for nm in got_names):
                enum_checks_ok += 1
            else:
                moved = [(nm, v) for nm, v in enum_td.enum_values.items() if _name_matches(nm, patterns)]
                moved_str = f"; matched {moved}" if moved else ""
                add_issue(
                    "winrt_enum",
                    "ENUM_VALUE_CHANGED",
                    f"{enum_td.name} value {want_val} expected {patterns} ({espec['source']}), "
                    f"got {got_names or '<none>'}{moved_str}",
                    enum=enum_td.name,
                    expected_value=want_val,
                    actual_names=got_names,
                )

    # 7. PE import / export invariants
    pe_checks_total = 0
    pe_checks_ok = 0
    if snap.pe_info is None:
        add_warning(
            "pe_abi",
            "PE_CHECKS_SKIPPED",
            "PE import/export invariants skipped (--skip-codehash)",
        )
    else:
        for inv in contract.get("pe_invariants", []):
            pe_checks_total += 1
            fname_low = inv["file"].lower()
            info = snap.pe_info.get(fname_low)
            if info is None:
                add_issue(
                    "pe_abi",
                    "PE_FILE_MISSING",
                    f"Expected PE file {inv['file']} missing ({inv['source']})",
                    file=inv["file"],
                )
                continue
            kind = inv["kind"]
            sym = inv["symbol"]
            if kind == "export":
                if sym in info.exports:
                    pe_checks_ok += 1
                else:
                    add_issue(
                        "pe_abi",
                        "PE_EXPORT_MISSING",
                        f"{inv['file']} missing export {sym} ({inv['source']})",
                        file=inv["file"],
                        symbol=sym,
                    )
            elif kind == "export_prefix":
                if any(e.startswith(sym) for e in info.exports):
                    pe_checks_ok += 1
                else:
                    add_issue(
                        "pe_abi",
                        "PE_EXPORT_PREFIX_MISSING",
                        f"{inv['file']} missing export starting with {sym} ({inv['source']})",
                        file=inv["file"],
                        symbol=sym,
                    )
            elif kind == "import":
                dll_low = inv["dll"].lower()
                syms = info.imports.get(dll_low, set())
                if sym in syms:
                    pe_checks_ok += 1
                else:
                    add_issue(
                        "pe_abi",
                        "PE_IMPORT_MISSING",
                        f"{inv['file']} does not import {inv['dll']}!{sym} ({inv['source']})",
                        file=inv["file"],
                        dll=inv["dll"],
                        symbol=sym,
                    )

    if issues:
        verdict = "BREAKING"
    elif codehash_summary.get("checked") and codehash_summary.get("identical"):
        verdict = "IDENTICAL_CODE"
    elif warnings:
        verdict = "COMPATIBLE_WITH_WARNINGS"
    else:
        verdict = "COMPATIBLE"

    return {
        "target": snap.label,
        "package_sha256": snap.package_sha256,
        "verdict": verdict,
        "manifest": manifest_summary,
        "codehash": codehash_summary,
        "stats": {
            "types_loaded": len(snap.types),
            "interfaces_resolved": len(resolved_ifaces),
            "interfaces_expected": len(contract.get("interfaces", [])),
            "slot_checks_ok": slot_checks_ok,
            "slot_checks_total": slot_checks_total,
            "enum_checks_ok": enum_checks_ok,
            "enum_checks_total": enum_checks_total,
            "pe_checks_ok": pe_checks_ok,
            "pe_checks_total": pe_checks_total,
            "changed_files": len(changed_files),
        },
        "issues": issues,
        "warnings": warnings,
    }


def diff_snapshots(
    old: BuildSnapshot,
    new: BuildSnapshot,
    *,
    contract_types: set[str] | None = None,
) -> dict[str, Any]:
    """Side-by-side diff of two builds (WinMD types, AppxManifest COM, codehashes)."""
    old_names = set(old.types)
    new_names = set(new.types)
    if contract_types is not None:
        old_names &= contract_types
        new_names &= contract_types

    added_types = sorted(new_names - old_names)
    removed_types = sorted(old_names - new_names)
    changed_types: list[dict[str, Any]] = []

    for name in sorted(old_names & new_names):
        a, b = old.types[name], new.types[name]
        delta: dict[str, Any] = {"name": name, "category": b.category}
        if a.guid != b.guid:
            delta["guid_changed"] = {"old": a.guid, "new": b.guid}
        if a.default_interface != b.default_interface:
            delta["default_interface_changed"] = {"old": a.default_interface, "new": b.default_interface}

        if a.category == "interface" and b.category == "interface" and a.methods != b.methods:
            old_slots = {6 + i: m for i, m in enumerate(a.methods)}
            new_slots = {6 + i: m for i, m in enumerate(b.methods)}
            new_by_name: dict[str, list[int]] = {}
            for s, m in new_slots.items():
                new_by_name.setdefault(m.name, []).append(s)

            slot_diffs = []
            max_slot = 6 + max(len(a.methods), len(b.methods))
            for slot in range(6, max_slot):
                om = old_slots.get(slot)
                nm = new_slots.get(slot)
                if om == nm:
                    continue
                entry: dict[str, Any] = {
                    "slot": slot,
                    "old": om.format_sig() if om else None,
                    "new": nm.format_sig() if nm else None,
                }
                if om is not None and om.name in new_by_name:
                    entry["old_method_now_at_slots"] = new_by_name[om.name]
                slot_diffs.append(entry)
            delta["method_count"] = {"old": len(a.methods), "new": len(b.methods)}
            delta["slot_diffs"] = slot_diffs

        if a.category == "enum" and b.category == "enum" and a.enum_values != b.enum_values:
            enum_diffs = {}
            for k in sorted(set(a.enum_values) | set(b.enum_values)):
                if a.enum_values.get(k) != b.enum_values.get(k):
                    enum_diffs[k] = {"old": a.enum_values.get(k), "new": b.enum_values.get(k)}
            delta["enum_diffs"] = enum_diffs

        if len(delta) > 2:
            changed_types.append(delta)

    codehash_diff: dict[str, Any] = {}
    if old.codehashes and new.codehashes:
        oset, nset = set(old.codehashes), set(new.codehashes)
        codehash_diff = {
            "added": sorted(nset - oset),
            "removed": sorted(oset - nset),
            "changed": sorted(f for f in (oset & nset) if old.codehashes[f] != new.codehashes[f]),
        }

    manifest_diff: dict[str, Any] = {}
    if old.manifest and new.manifest:
        if old.manifest.version != new.manifest.version:
            manifest_diff["version"] = {"old": old.manifest.version, "new": new.manifest.version}
        if old.manifest.exe_servers != new.manifest.exe_servers:
            manifest_diff["exe_servers_changed"] = True
        if old.manifest.proxy_stubs != new.manifest.proxy_stubs:
            old_ifaces = {
                iid for v in old.manifest.proxy_stubs.values() for iid, _ in v["interfaces"]
            }
            new_ifaces = {
                iid for v in new.manifest.proxy_stubs.values() for iid, _ in v["interfaces"]
            }
            manifest_diff["proxy_stub_interfaces_added"] = sorted(new_ifaces - old_ifaces)
            manifest_diff["proxy_stub_interfaces_removed"] = sorted(old_ifaces - new_ifaces)

    return {
        "old": old.label,
        "new": new.label,
        "added_types": added_types,
        "removed_types": removed_types,
        "changed_types": changed_types,
        "codehash_diff": codehash_diff,
        "manifest_diff": manifest_diff,
    }


def render_markdown(
    audit: dict[str, Any],
    side_diff: dict[str, Any] | None = None,
    *,
    versions: dict[str, Any] | None = None,
) -> str:
    st = audit["stats"]
    m = audit.get("manifest") or {}
    ch = audit.get("codehash") or {}
    lines = [
        f"# Apple Music MSIX ABI Audit - `{audit['target']}`",
        "",
        f"- **Verdict:** **{audit['verdict']}**",
    ]
    if m.get("version"):
        lines.append(f"- **MSIX Version:** `{m['version']}` ({m.get('architecture', '?')})")
    if audit.get("package_sha256"):
        lines.append(f"- **Inner x64 MSIX SHA-256:** `{audit['package_sha256']}`")
    lines.extend(
        [
            f"- **WinRT Interfaces Resolved:** `{st['interfaces_resolved']}/{st['interfaces_expected']}`",
            f"- **Vtable Slots Verified:** `{st['slot_checks_ok']}/{st['slot_checks_total']}`",
            f"- **Enum Values Verified:** `{st['enum_checks_ok']}/{st['enum_checks_total']}`",
            f"- **PE Import/Export Invariants:** `{st['pe_checks_ok']}/{st['pe_checks_total']}`",
        ]
    )

    if ch.get("checked"):
        if ch.get("identical"):
            lines.append("- **Code-hash vs `known-build.txt`:** **IDENTICAL** (re-signed package, zero code delta)")
        else:
            lines.append(
                f"- **Code-hash vs `known-build.txt`:** `{len(ch['changed'])}` changed "
                f"(`{len(ch['changed_critical'])}` critical), `{len(ch['added'])}` added, `{len(ch['removed'])}` removed"
            )
            if ch["changed_critical"]:
                lines.append(f"  - Critical changed: {', '.join(f'`{f}`' for f in ch['changed_critical'])}")

    if audit["issues"]:
        lines.extend(["", "## Breaking ABI Issues", ""])
        for it in audit["issues"]:
            lines.append(f"- **[{it['code']}]** ({it['section']}) {it['message']}")

    if audit["warnings"]:
        lines.extend(["", "## Warnings & Manual Rechecks", ""])
        for w in audit["warnings"]:
            lines.append(f"- **[{w['code']}]** ({w['section']}) {w['message']}")

    if side_diff is not None:
        lines.extend(["", f"## Side-by-Side Diff (`{side_diff['old']}` -> `{side_diff['new']}`)", ""])
        if side_diff["manifest_diff"]:
            lines.append(f"- Manifest delta: `{json.dumps(side_diff['manifest_diff'])}`")
        if side_diff["added_types"]:
            lines.append(f"- Added WinMD types ({len(side_diff['added_types'])}): " + ", ".join(f"`{t}`" for t in side_diff["added_types"][:15]))
        if side_diff["removed_types"]:
            lines.append(f"- Removed WinMD types ({len(side_diff['removed_types'])}): " + ", ".join(f"`{t}`" for t in side_diff["removed_types"][:15]))
        if side_diff["changed_types"]:
            lines.append(f"- Changed WinMD types ({len(side_diff['changed_types'])}):")
            for ct in side_diff["changed_types"]:
                lines.append(f"  - `{ct['name']}` ({ct['category']})")
                if "guid_changed" in ct:
                    lines.append(f"    - GUID: `{ct['guid_changed']['old']}` -> `{ct['guid_changed']['new']}`")
                for sd in ct.get("slot_diffs", [])[:12]:
                    moved = (
                        f" *(old method moved to slots {sd['old_method_now_at_slots']})*"
                        if sd.get("old_method_now_at_slots")
                        else ""
                    )
                    lines.append(f"    - slot `{sd['slot']}`: `{sd['old']}` -> `{sd['new']}`{moved}")
                if "enum_diffs" in ct:
                    for k, v in ct["enum_diffs"].items():
                        lines.append(f"    - enum `{k}`: `{v['old']}` -> `{v['new']}`")
        if not (side_diff["added_types"] or side_diff["removed_types"] or side_diff["changed_types"] or side_diff["manifest_diff"]):
            lines.append("- No WinMD or AppxManifest structural changes detected.")

    # Maintainer upgrade checklist
    pinned_ver = (
        versions["runtime_deps"]["apple_music"]["version"]
        if versions and "runtime_deps" in versions
        else None
    )
    new_ver = m.get("version")
    if new_ver and (not pinned_ver or new_ver != pinned_ver or audit["issues"] or audit["warnings"]):
        lines.extend(["", "## Maintainer Pin Update Checklist", ""])
        if audit["issues"]:
            lines.append("- [ ] Wait for or contribute upstream fixes for all breaking IID / vtable slot / PE issues above in `upstream/wine-engine`.")
        if any(w["code"] == "OFFSET_RECHECK_REQUIRED" for w in audit["warnings"]):
            lines.append("- [ ] Disassemble changed binary (`llvm-objdump -d`) to re-verify private struct/vtable offsets listed in Warnings.")
        lines.append(
            f"- [ ] Update `versions.json` (`runtime_deps.apple_music.version` -> `{new_ver}`, `filename`, `sha256`, `fe3.*`) "
            "and `scripts/msix-abi-contract.json` (`baseline_msix_version`)."
        )
        lines.append("- [ ] Update `upstream/wine-engine/setup-prefix.sh` (`MSIX_VERSION`, `MSIX_SHA256`), `shim/ampkg/identity.c` (`PKG_FALLBACK_VERSION`), and regenerate `upstream/wine-engine/tools/known-build.txt` via `codehash.py`.")
        lines.append("- [ ] Run `python3 scripts/check-versions.py` and `python3 scripts/audit-msix-abi.py --verify-contract`.")
        lines.append("- [ ] Smoke-test fresh prefix install, AuthKit sign-in, lossless playback, and WASAPI hot-switching.")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit or diff Apple Music Windows MSIX WinRT vtables, IIDs, COM manifest, and PE ABI"
    )
    parser.add_argument("--contract", type=pathlib.Path, default=DEFAULT_CONTRACT)
    parser.add_argument("--known-build", type=pathlib.Path, default=DEFAULT_KNOWN_BUILD)
    parser.add_argument("--versions", type=pathlib.Path, default=DEFAULT_VERSIONS)
    parser.add_argument(
        "--verify-contract",
        action="store_true",
        help="Verify scripts/msix-abi-contract.json matches upstream/wine-engine/wrapper/src/*.c (stdlib only, CI-safe)",
    )
    parser.add_argument(
        "--check",
        "--new",
        dest="target",
        type=pathlib.Path,
        help="Unpacked app directory, .msix, or .msixbundle to audit",
    )
    parser.add_argument(
        "--old",
        type=pathlib.Path,
        help="Optional baseline unpacked directory, .msix, or .msixbundle for side-by-side WinMD/manifest/codehash diff",
    )
    parser.add_argument(
        "--all-types",
        action="store_true",
        help="With --old, diff all AMP.*.winmd types rather than only contract-referenced types",
    )
    parser.add_argument(
        "--skip-codehash",
        action="store_true",
        help="Skip full PE section hashing (faster when checking WinMD + manifest only)",
    )
    parser.add_argument("--json", dest="json_out", type=pathlib.Path, help="Write JSON report to file")
    parser.add_argument("--markdown", dest="md_out", type=pathlib.Path, help="Write Markdown report to file")
    args = parser.parse_args(argv)

    contract = json.loads(args.contract.read_text(encoding="utf-8"))

    if args.verify_contract:
        errs = verify_contract_against_sources(contract, versions_path=args.versions)
        if errs:
            for e in errs:
                print(f"error: {e}", file=sys.stderr)
            return 1
        slot_total = sum(len(i.get("slots", [])) for i in contract.get("interfaces", []))
        enum_vals_total = sum(len(e.get("expected_values", {})) for e in contract.get("enums", []))
        print(
            f"msix-abi-contract.json source-verified against {DEFAULT_WRAPPER_SRC.relative_to(ROOT)} "
            f"({len(contract['activatable_classes'])} classes, {len(contract['interfaces'])} interfaces, "
            f"{slot_total} slots, {len(contract['enums'])} enums/{enum_vals_total} values, "
            f"{len(contract['pe_invariants'])} PE invariants; WinMD/PE checks require --check)"
        )
        if not args.target:
            return 0

    if not args.target:
        parser.error("specify --verify-contract and/or --check/--new <dir|msix|msixbundle>")

    known_hashes = load_known_build(args.known_build) if args.known_build.is_file() else None
    new_snap = load_build_snapshot(args.target, contract, skip_codehash=args.skip_codehash)
    audit = audit_snapshot(new_snap, contract, known_hashes=known_hashes)

    side_diff = None
    if args.old:
        old_snap = load_build_snapshot(args.old, contract, skip_codehash=args.skip_codehash)
        filter_types = None
        if not args.all_types:
            by_short = new_snap.by_short_name()
            old_short = old_snap.by_short_name()
            filter_types = set()
            for cls in contract.get("activatable_classes", []):
                filter_types.add(cls["name"])
            for iface in contract.get("interfaces", []):
                sn = iface.get("short_name", "")
                for t in by_short.get(sn, []) + old_short.get(sn, []):
                    filter_types.add(t.name)
            for en in contract.get("enums", []):
                for sn in en.get("short_names", []):
                    for t in by_short.get(sn, []) + old_short.get(sn, []):
                        filter_types.add(t.name)
        side_diff = diff_snapshots(old_snap, new_snap, contract_types=filter_types)

    versions = json.loads(args.versions.read_text(encoding="utf-8")) if args.versions.is_file() else None
    md = render_markdown(audit, side_diff, versions=versions)
    payload = {"audit": audit, "diff": side_diff}

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md, encoding="utf-8")

    sys.stdout.write(md)
    return 1 if audit["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
