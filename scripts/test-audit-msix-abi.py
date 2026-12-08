#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Synthetic unit tests for scripts/audit-msix-abi.py (zero proprietary Apple files)."""

from __future__ import annotations

import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "audit-msix-abi.py"
CONTRACT_PATH = ROOT / "scripts" / "msix-abi-contract.json"

_spec = importlib.util.spec_from_file_location("audit_msix_abi", SCRIPT)
assert _spec and _spec.loader
mod = importlib.util.module_from_spec(_spec)
import sys

sys.modules["audit_msix_abi"] = mod
_spec.loader.exec_module(mod)


def _pad_methods(slot_map: dict[int, mod.MethodSpec], total_count: int | None = None) -> tuple[mod.MethodSpec, ...]:
    max_idx = max((s - 6 for s in slot_map), default=-1)
    n = max(max_idx + 1, total_count or 0)
    out = []
    for i in range(n):
        slot = 6 + i
        out.append(slot_map.get(slot, mod.MethodSpec(f"Placeholder_{slot}", (), "void")))
    return tuple(out)


def _make_method(name: str, param_count: int = 0, ret: str = "void") -> mod.MethodSpec:
    params = tuple((f"p{i}", "Int32", False) for i in range(param_count))
    return mod.MethodSpec(name=name, params=params, ret=ret)


def build_synthetic_snapshot(contract: dict) -> tuple[mod.BuildSnapshot, dict[str, str]]:
    """Build a purely synthetic BuildSnapshot that satisfies every rule in contract."""
    types: dict[str, mod.TypeSpec] = {}

    # Synthetic IComponentModel whose GUID produces the exact pinterface IID in contract.
    # For testing pinterface calculation we use an arbitrary matching element only if needed;
    # here we directly construct all contract interfaces, classes, and enums.
    iface_return_map: dict[tuple[str, int], str] = {}
    for iface in contract["interfaces"]:
        rv = iface.get("resolve_via")
        if rv:
            iface_return_map[(rv["interface"], rv["slot"])] = f"AMP.Synthetic.{iface['id']}"
    for en in contract["enums"]:
        rv = en.get("resolve_via_return")
        if rv:
            iface_return_map[(rv["interface"], rv["slot"])] = f"AMP.Synthetic.{en['id']}"

    for iface in contract["interfaces"]:
        full_name = f"AMP.Synthetic.{iface['id']}"
        slot_map: dict[int, mod.MethodSpec] = {}
        for s in iface["slots"]:
            slot = s["slot"]
            ret = iface_return_map.get((iface["id"], slot), "void")
            slot_map[slot] = _make_method(s["patterns"][0], s.get("param_count", 0), ret)
        methods = _pad_methods(slot_map, iface.get("expected_method_count"))
        types[full_name] = mod.TypeSpec(
            name=full_name,
            short_name=iface.get("short_name", iface["id"]),
            category="interface",
            guid=iface.get("guid"),
            methods=methods,
            source_file="AMP.Services.winmd",
        )
        if "class_default" in iface:
            cls_name = iface["class_default"]
            types[cls_name] = mod.TypeSpec(
                name=cls_name,
                short_name=cls_name.rsplit(".", 1)[-1],
                category="class",
                default_interface=full_name,
                source_file="AMP.Services.winmd",
            )

    for cls in contract["activatable_classes"]:
        if cls["name"] not in types:
            types[cls["name"]] = mod.TypeSpec(
                name=cls["name"],
                short_name=cls["name"].rsplit(".", 1)[-1],
                category="class",
                source_file="AMP.Services.winmd",
            )

    for en in contract["enums"]:
        full_name = f"AMP.Synthetic.{en['id']}"
        ev = {pats[0]: int(val_s) for val_s, pats in en["expected_values"].items()}
        types[full_name] = mod.TypeSpec(
            name=full_name,
            short_name=en["short_names"][0],
            category="enum",
            enum_values=ev,
            source_file="AMP.Services.winmd",
        )

    pe_info: dict[str, mod.PeInfo] = {}
    codehashes: dict[str, str] = {}
    for inv in contract["pe_invariants"]:
        fn = inv["file"]
        low = fn.lower()
        info = pe_info.setdefault(low, mod.PeInfo(rel_path=fn))
        if inv["kind"] == "export":
            info.exports.add(inv["symbol"])
        elif inv["kind"] == "export_prefix":
            info.exports.add(inv["symbol"] + "YAXXZ")
        elif inv["kind"] == "import":
            info.imports.setdefault(inv["dll"].lower(), set()).add(inv["symbol"])
        codehashes[fn] = "0" * 64
    for cf in contract["critical_codehash_files"]:
        codehashes.setdefault(cf, "0" * 64)

    manifest = mod.ManifestInfo(
        name=contract["package_identity"]["name"],
        publisher=contract["package_identity"]["publisher"],
        version=contract["baseline_msix_version"],
        architecture=contract["package_identity"]["architecture"],
        exe_servers={"AMPLibraryAgent.exe": [("11111111-1111-1111-1111-111111111111", "Agent")]},
        proxy_stubs={
            "22222222-2222-2222-2222-222222222222": {
                "path": "AMPLibraryAgent.Proxies.dll",
                "interfaces": [("33333333-3333-3333-3333-333333333333", "IAMPLibrary")],
            }
        },
    )

    snap = mod.BuildSnapshot(
        label="synthetic-baseline",
        manifest=manifest,
        types=types,
        codehashes=dict(codehashes),
        pe_info=pe_info,
        package_sha256="a" * 64,
    )
    return snap, codehashes


class AuditMsixAbiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    def test_contract_sync_with_upstream_c_sources(self) -> None:
        errs = mod.verify_contract_against_sources(self.contract)
        self.assertEqual(errs, [], f"contract out of sync: {errs}")

    def test_clean_baseline_snapshot_passes_identical(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        self.assertEqual(res["issues"], [])
        self.assertEqual(res["verdict"], "IDENTICAL_CODE")
        self.assertEqual(res["stats"]["slot_checks_ok"], res["stats"]["slot_checks_total"])
        self.assertEqual(res["stats"]["enum_checks_ok"], res["stats"]["enum_checks_total"])
        self.assertEqual(res["stats"]["pe_checks_ok"], res["stats"]["pe_checks_total"])

    def test_detects_shifted_vtable_slot_and_reports_new_slot(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        player = snap.types["AMP.Synthetic.IPlayer"]
        # Insert an extra method right before slot 50 (index 44), shifting GetLyricsAsync 50 -> 51.
        methods = list(player.methods)
        methods.insert(44, _make_method("NewMethodBeforeLyrics", 0, "void"))
        snap.types["AMP.Synthetic.IPlayer"] = mod.TypeSpec(
            name=player.name,
            short_name=player.short_name,
            category=player.category,
            guid=player.guid,
            methods=tuple(methods),
            source_file=player.source_file,
        )
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        self.assertEqual(res["verdict"], "BREAKING")
        shifted = [i for i in res["issues"] if i["code"] == "SLOT_SHIFTED"]
        self.assertEqual(len(shifted), 1)
        self.assertEqual(shifted[0]["old_slot"], 50)
        self.assertEqual(shifted[0]["new_slots"], [51])

    def test_detects_changed_iid_and_still_audits_slots(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        li = snap.types["AMP.Synthetic.ILyricsInfo"]
        snap.types["AMP.Synthetic.ILyricsInfo"] = mod.TypeSpec(
            name=li.name,
            short_name=li.short_name,
            category=li.category,
            guid="99999999-9999-5999-9999-999999999999",
            methods=li.methods,
            source_file=li.source_file,
        )
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        codes = [i["code"] for i in res["issues"]]
        self.assertIn("IID_CHANGED", codes)
        self.assertNotIn("SLOT_MISSING", codes)

    def test_detects_wrapper_implemented_vtable_length_change(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        dlg = snap.types["AMP.Synthetic.IDialogServiceImpl"]
        snap.types["AMP.Synthetic.IDialogServiceImpl"] = mod.TypeSpec(
            name=dlg.name,
            short_name=dlg.short_name,
            category=dlg.category,
            guid=dlg.guid,
            methods=dlg.methods + (_make_method("NewModalCallback", 1, "void"),),
            source_file=dlg.source_file,
        )
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        len_errs = [i for i in res["issues"] if i["code"] == "IMPLEMENTED_VTABLE_LEN_CHANGED"]
        self.assertEqual(len(len_errs), 1)
        self.assertEqual(len_errs[0]["expected_count"], 9)
        self.assertEqual(len_errs[0]["actual_count"], 10)

    def test_detects_enum_value_shift(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        af = snap.types["AMP.Synthetic.AudioFormat"]
        snap.types["AMP.Synthetic.AudioFormat"] = mod.TypeSpec(
            name=af.name,
            short_name=af.short_name,
            category="enum",
            enum_values={"Lossless": 2, "HighRes": 3},
            source_file=af.source_file,
        )
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        en_errs = [i for i in res["issues"] if i["code"] == "ENUM_VALUE_CHANGED"]
        self.assertGreaterEqual(len(en_errs), 1)

    def test_detects_pe_import_loss_and_jsvalues_offset_warning(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        snap.codehashes["JavaScriptCoreV8.dll"] = "1" * 64
        assert snap.pe_info is not None
        snap.pe_info["amplibraryagent.proxies.dll"].imports["rpcrt4.dll"].discard("NdrStubCall3")
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        self.assertTrue(any(i["code"] == "PE_IMPORT_MISSING" for i in res["issues"]))
        self.assertTrue(
            any(w["code"] == "OFFSET_RECHECK_REQUIRED" and w["file"] == "JavaScriptCoreV8.dll" for w in res["warnings"])
        )

    def test_empty_pe_info_reports_missing_files_while_none_warns(self) -> None:
        snap_empty, known = build_synthetic_snapshot(self.contract)
        snap_empty.pe_info = {}
        res_empty = mod.audit_snapshot(snap_empty, self.contract, known_hashes=known)
        self.assertEqual(res_empty["verdict"], "BREAKING")
        self.assertEqual(res_empty["stats"]["pe_checks_total"], len(self.contract["pe_invariants"]))
        self.assertTrue(all(i["code"] == "PE_FILE_MISSING" for i in res_empty["issues"]))

        snap_skip, _ = build_synthetic_snapshot(self.contract)
        snap_skip.pe_info = None
        snap_skip.codehashes = {}
        res_skip = mod.audit_snapshot(snap_skip, self.contract, known_hashes=known)
        self.assertEqual(res_skip["verdict"], "COMPATIBLE_WITH_WARNINGS")
        self.assertTrue(any(w["code"] == "PE_CHECKS_SKIPPED" for w in res_skip["warnings"]))

    def test_ambiguous_pinterface_short_name_warns(self) -> None:
        snap, known = build_synthetic_snapshot(self.contract)
        snap.types["AMP.Synthetic.A.IComponentModel"] = mod.TypeSpec(
            name="AMP.Synthetic.A.IComponentModel",
            short_name="IComponentModel",
            category="interface",
            guid="11111111-1111-5111-1111-111111111111",
        )
        snap.types["AMP.Synthetic.B.IComponentModel"] = mod.TypeSpec(
            name="AMP.Synthetic.B.IComponentModel",
            short_name="IComponentModel",
            category="interface",
            guid="22222222-2222-5222-2222-222222222222",
        )
        res = mod.audit_snapshot(snap, self.contract, known_hashes=known)
        self.assertTrue(any(w["code"] == "PINTERFACE_ELEM_AMBIGUOUS" for w in res["warnings"]))

    def test_verify_contract_catches_slot_class_enum_vtable_and_missing_pins(self) -> None:
        # Mutating a vtable slot number fails verification.
        bad_slot = copy.deepcopy(self.contract)
        for iface in bad_slot["interfaces"]:
            if iface["id"] == "IPlayer":
                for s in iface["slots"]:
                    if s["slot"] == 50:
                        s["slot"] = 99
        self.assertTrue(mod.verify_contract_against_sources(bad_slot))

        # Mutating an activatable class name fails verification.
        bad_cls = copy.deepcopy(self.contract)
        bad_cls["activatable_classes"][0]["name"] = "AMP.Services.DoesNotExist"
        self.assertTrue(mod.verify_contract_against_sources(bad_cls))

        # Mutating wrapper-implemented expected_method_count fails verification.
        bad_vtable = copy.deepcopy(self.contract)
        for iface in bad_vtable["interfaces"]:
            if iface["id"] == "IDialogServiceImpl":
                iface["expected_method_count"] = 3
        self.assertTrue(mod.verify_contract_against_sources(bad_vtable))

        # Mutating an enum value fails verification.
        bad_enum = copy.deepcopy(self.contract)
        bad_enum["enums"][0]["expected_values"]["99"] = ["Bogus"]
        self.assertTrue(mod.verify_contract_against_sources(bad_enum))

        # Missing versions.json or identity.c fails verification (never silently skipped).
        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "does-not-exist"
            errs_v = mod.verify_contract_against_sources(self.contract, versions_path=missing)
            self.assertTrue(any("versions.json not found" in e for e in errs_v), errs_v)
            errs_i = mod.verify_contract_against_sources(self.contract, identity_c_path=missing)
            self.assertTrue(any("identity.c not found" in e for e in errs_i), errs_i)

    def test_extract_msix_rejects_zip_slip_paths(self) -> None:
        for evil_name in ("../../escape.dll", r"..\..\escape.winmd", "/tmp/evil.exe", "C:/evil.dll"):
            with tempfile.TemporaryDirectory() as tmp:
                base = pathlib.Path(tmp)
                dest = base / "stage"
                dest.mkdir()
                zpath = base / "evil.msix"
                with zipfile.ZipFile(zpath, "w") as zf:
                    zf.writestr(evil_name, b"MZ")
                with zipfile.ZipFile(zpath, "r") as zf:
                    with self.assertRaises(ValueError):
                        mod._extract_msix_for_audit(zf, dest, want_all_codehash=True)
                self.assertFalse((base / "escape.dll").exists())
                self.assertFalse((base / "escape.winmd").exists())

    def test_side_by_side_diff_and_markdown_checklist(self) -> None:
        old_snap, known = build_synthetic_snapshot(self.contract)
        new_snap, _ = build_synthetic_snapshot(self.contract)
        new_snap.label = "synthetic-1.1800.1.0"
        new_snap.manifest = copy.deepcopy(old_snap.manifest)
        assert new_snap.manifest is not None
        new_snap.manifest.version = "1.1800.1.0"
        new_snap.codehashes["JavaScriptCoreV8.dll"] = "f" * 64

        audit = mod.audit_snapshot(new_snap, self.contract, known_hashes=known)
        self.assertEqual(audit["verdict"], "COMPATIBLE_WITH_WARNINGS")
        sdiff = mod.diff_snapshots(old_snap, new_snap)
        self.assertEqual(
            sdiff["manifest_diff"]["version"],
            {"old": self.contract["baseline_msix_version"], "new": "1.1800.1.0"},
        )
        md = mod.render_markdown(audit, sdiff)
        self.assertIn("Maintainer Pin Update Checklist", md)
        self.assertIn("COUNT_OFFSET = 0x78", md)
        self.assertIn("1.1800.1.0", md)

    def test_manifest_xml_and_msixbundle_selector(self) -> None:
        xml_bytes = b"""<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10">
  <Identity Name="AppleInc.AppleMusicWin"
            Publisher="CN=5BD5593D-A41B-4F89-884E-B4F3E0FBAA75"
            Version="1.1792.39942.0"
            ProcessorArchitecture="x64" />
  <Extensions>
    <com:Extension Category="windows.comServer">
      <com:ComServer>
        <com:ExeServer Executable="AMPLibraryAgent.exe">
          <com:Class Id="aaaa-bbbb" DisplayName="Agent"/>
        </com:ExeServer>
      </com:ComServer>
    </com:Extension>
    <com:Extension Category="windows.comInterface">
      <com:ComInterface>
        <com:ProxyStub ClassId="cccc-dddd">
          <com:Path>AMPLibraryAgent.Proxies.dll</com:Path>
          <com:Interface InterfaceId="eeee-ffff" Name="IAMPLibrary"/>
        </com:ProxyStub>
      </com:ComInterface>
    </com:Extension>
  </Extensions>
</Package>"""
        parsed = mod.parse_manifest_xml(xml_bytes)
        self.assertEqual(parsed.name, "AppleInc.AppleMusicWin")
        self.assertEqual(parsed.version, "1.1792.39942.0")
        self.assertIn("AMPLibraryAgent.exe", parsed.exe_servers)
        self.assertIn("CCCC-DDDD", parsed.proxy_stubs)

        with tempfile.TemporaryDirectory() as tmp:
            bundle = pathlib.Path(tmp) / "test.msixbundle"
            with zipfile.ZipFile(bundle, "w") as zf:
                zf.writestr("MusicPackage_1.1792.39942.0_ARM64.msix", b"arm" * 100)
                zf.writestr("MusicPackage_1.1792.39942.0_scale-200.msix", b"scale" * 50)
                zf.writestr("MusicPackage_1.1792.39942.0_x64.msix", b"x64" * 200)
            with zipfile.ZipFile(bundle, "r") as zf:
                self.assertEqual(mod._select_inner_x64_msix(zf), "MusicPackage_1.1792.39942.0_x64.msix")


if __name__ == "__main__":
    unittest.main()
