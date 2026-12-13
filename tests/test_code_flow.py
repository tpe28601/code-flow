"""End-to-end tests on the fake EDK2 tree in tests/sample (standard library unittest).

Run:  python -m unittest discover -s tests -v
"""

import http.client
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import defaultdict
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from code_flow import bootlog, cscan, edkparse, indexer as indexer_mod, platforms  # noqa: E402
from code_flow.indexer import Indexer  # noqa: E402
from code_flow.paths import ToolError  # noqa: E402
from code_flow.query import Flow  # noqa: E402
import mcp_server  # noqa: E402

SAMPLE = ROOT / "tests" / "sample"


def make_repo(target):
    """Copy the sample tree; build Makefiles are stored as Makefile.txt in the repo."""
    repo = target / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    for path in (repo / "_build").rglob("Makefile.txt"):
        path.rename(path.with_name("Makefile"))
    return repo


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.data = Path(cls.tmp.name) / "data"
        repo = make_repo(Path(cls.tmp.name))
        platforms.add(cls.data, "PlatformA", repo, "_build/PlatformA/DEBUG_SAMPLE", "PlatformA/PlatformA.fdf",
                      packages_path="Override")
        (cls.data / "rules").mkdir()
        (cls.data / "rules" / "local.json").write_text(json.dumps({"calls": [
            {"name": "RegisterSampleHandler", "edge": "notify", "guidArg": 0, "fnArg": 1}]}), encoding="utf-8")
        record = platforms.get(cls.data, "PlatformA")
        cls.indexer = Indexer(record, platforms.db_path(cls.data, "PlatformA"))
        cls.meta = cls.indexer.run()
        cls.flow = Flow(cls.data, "PlatformA")

    @classmethod
    def tearDownClass(cls):
        cls.flow.close()
        cls.tmp.cleanup()


class LinkerMapRenameTests(unittest.TestCase):
    """#79 / Round-12 A1: when the preprocessor cannot tell which `#define name_c name` holds, the build's
    linker map decides the name the function was linked under."""

    def run_index(self, with_map):
        with tempfile.TemporaryDirectory() as tmp:
            data, repo = Path(tmp) / "data", make_repo(Path(tmp))
            lib = repo / "MdePkg/Library/BaseLib/BaseLib.c"
            lib.write_text(lib.read_text(encoding="utf-8") +
                           "\n#if FixedPcdGetBool (PcdSampleNotBuilt)\n#define hash_step_c hash_step_c\n#else\n"
                           "#define hash_step_c hash_step\n#endif\n"
                           "int hash_step_c (int x)\n{\n  return x;\n}\n", encoding="utf-8")
            if with_map:
                out = repo / "_build/PlatformA/DEBUG_SAMPLE/X64/PlatformA/CpuDxe/CpuDxe/DEBUG"
                out.mkdir(parents=True, exist_ok=True)
                (out / "CpuDxe.map").write_text(
                    " Address         Publics by Value              Rva+Base               Lib:Object\n"
                    " 0001:00000000       InitializeCpuDxe           0000000000000240 f   CpuDxe.obj\n"
                    " 0001:00000100       hash_step                  0000000000000340 f   BaseLib:BaseLib.obj\n",
                    encoding="utf-8")
            platforms.add(data, "PlatformA", repo, "_build/PlatformA/DEBUG_SAMPLE", "PlatformA/PlatformA.fdf",
                          packages_path="Override")
            meta = Indexer(platforms.get(data, "PlatformA"), platforms.db_path(data, "PlatformA")).run()
            flow = Flow(data, "PlatformA")
            try:
                names = {r[0] for r in flow.conn.execute("SELECT name FROM nodes WHERE name LIKE 'hash_step%'")}
            finally:
                flow.close()
            return meta, names

    def test_map_decides_an_undecided_rename(self):
        meta, names = self.run_index(False)
        self.assertEqual(names, {"hash_step_c"})
        self.assertTrue(any("hash_step_c" in w for w in meta["warnings"]))
        meta, names = self.run_index(True)
        self.assertEqual(names, {"hash_step"})
        self.assertEqual(meta["stats"].get("functions.macro_renamed_by_map"), 1)


class ImageReportTests(unittest.TestCase):
    """#76: a module that is built but not in the flash image is left out; the image gives FV and order."""

    def index(self, report, name="flash_contents.json"):
        with tempfile.TemporaryDirectory() as tmp:
            data, repo = Path(tmp) / "data", make_repo(Path(tmp))
            build = repo / "_build/PlatformA/DEBUG_SAMPLE"
            if report is not None:
                (build / name).write_text(json.dumps(report), encoding="utf-8")
            (build / "unrelated.json").write_text(json.dumps({"fds": "no"}), encoding="utf-8")
            platforms.add(data, "PlatformA", repo, "_build/PlatformA/DEBUG_SAMPLE", "PlatformA/PlatformA.fdf",
                          packages_path="Override")
            indexer = Indexer(platforms.get(data, "PlatformA"), platforms.db_path(data, "PlatformA"))
            meta = indexer.run()
            flow = Flow(data, "PlatformA")
            try:
                rows = flow.conn.execute("SELECT d.fv, d.source, n.name FROM dispatch d JOIN nodes n ON n.id = d.module "
                                         "ORDER BY d.seq").fetchall()
                return meta, [tuple(r) for r in rows]
            finally:
                flow.close()

    def test_modules_outside_the_image_are_dropped(self):
        def fv(name, parent, *files):
            return {"name": name, "parent": parent, "files": len(files),
                    "fileList": [{"guid": g.lower(), "name": n, "size": 1} for g, n in files]}
        # PlatPei: the build rewrote its FILE_GUID (#78), the name still finds it. TimerDxe sits in an FV
        # listed outside the FD regions: never dispatched here, dropped and counted.
        report = {"schema": 1, "fds": [{"name": "PLATFORMA", "fvs": [
            fv("FVPRE", "", ("00000000-2222-4B2C-9D51-0123456789AB", "PlatPei")),
            fv("FVMAIN", "FVOUTER", ("1A1E4886-9517-440e-9FDE-3BE44CEE2136", "CpuDxe"))],
            "fvsOutside": [fv("FVSPARE", "", ("F2765DEC-6B41-11D5-8E71-00902707B35E", "TimerDxe"))]}]}
        meta, rows = self.index(report)
        self.assertEqual(rows, [("FVPRE", "image", "PlatPei"), ("FVMAIN", "image", "CpuDxe")])
        self.assertEqual((meta["stats"]["image.guid_mismatch_name_matched"], meta["stats"]["image.outside_skipped"]), (1, 1))
        self.assertTrue(any("fvsOutside" in w and "TimerDxe" in w for w in meta["warnings"]))
        del report["fds"][0]["fvsOutside"]
        meta, rows = self.index(report)
        self.assertEqual([r[2] for r in rows], ["PlatPei", "CpuDxe"])
        self.assertTrue(any("TimerDxe" in w and "不在映像裡" in w for w in meta["warnings"]))
        # Without a report the FDF still decides, and TimerDxe stays.
        meta, rows = self.index(None)
        self.assertIn(("DXEFV", "fdf", "TimerDxe"), rows)

    def test_image_files_no_module_claims_are_counted_by_kind(self):
        def fv(name, parent, *files):
            return {"name": name, "parent": parent, "files": len(files),
                    "fileList": [{"guid": g.lower(), "name": n, "size": 1} for g, n in files]}
        cpu = ("1A1E4886-9517-440e-9FDE-3BE44CEE2136", "CpuDxe")
        report = {"schema": 1, "fds": [{"name": "PLATFORMA", "fvs": [
            fv("FVPRE", "", ("00000000-2222-4B2C-9D51-0123456789AB", "PlatPei"),
               ("11111111-2222-3333-4444-555555555555", "FVMAIN")),
            fv("FVMAIN", "FVPRE", cpu, cpu, ("99999999-8888-7777-6666-555555555555", "Logo"))]}]}
        meta, _ = self.index(report)
        stats = meta["stats"]
        self.assertEqual((stats["image.nested_fvs"], stats["image.duplicate_copies"], stats["image.prebuilt_ffs"]),
                         (1, 1, 1))


class ScannerTests(unittest.TestCase):
    def test_comments_strings_and_if0_are_ignored(self):
        result = cscan.scan('/* A(); */\n#if 0\nVOID Dead (VOID) { Hidden (); }\n#endif\n'
                            'VOID Live (VOID)\n{\n  // B();\n  C ("D(");\n}\n')
        self.assertEqual([f["name"] for f in result["functions"]], ["Live"])
        self.assertEqual([c["name"] for c in result["functions"][0]["calls"]], ["C"])
        self.assertEqual(result["functions"][0]["line"], 5)

    def test_struct_members_and_initializer(self):
        result = cscan.scan("typedef struct _P P;\nstruct _P { FN_A A; EFI_STATUS (EFIAPI *B)(VOID); };\n"
                            "P mP = { FuncA, FuncB };\n")
        self.assertEqual(result["structs"]["_P"], ["A", "B"])
        self.assertEqual(result["aliases"]["P"], "_P")
        self.assertEqual(result["globals"][0]["init"], ["FuncA", "FuncB"])


class ScannerRound1Tests(unittest.TestCase):
    """Cases from the first .map-based verification round."""

    def test_unbalanced_parens_across_if_else(self):
        src = ("VOID A (VOID)\n{\n#ifdef X\n  if (Check (a) &&\n#else\n  if (Check (b) &&\n#endif\n"
               "      Ready ()) {\n    Bar ();\n  }\n}\nVOID B (VOID) { Baz (); }\n")
        self.assertEqual([f["name"] for f in cscan.scan(src)["functions"]], ["A", "B"])

    def test_extern_c_namespace_and_class_bodies_are_scanned(self):
        src = ('extern "C" {\n#include <Uefi.h>\n}\nnamespace Ui {\nclass CButton : public CControl {\npublic:\n'
               '  int Width () const { return W (); }\n  ~CButton () { }\n};\n}\n'
               'EFI_STATUS CButton::SetProperty (UINT32 Id) { return Draw (); }\n'
               'CButton::CButton (int a) : mW(a), mH(2) { Init (); }\nVOID Plain (VOID) { }\n')
        names = [f["name"] for f in cscan.scan(src)["functions"]]
        self.assertEqual(names, ["CButton::Width", "CButton::~CButton", "CButton::SetProperty", "CButton::CButton", "Plain"])

    def test_comment_between_parameters_and_body(self):
        src = "VOID\nFoo (\n  VOID\n  )\n/*\n  it's a { long } \"comment\"\n*/\n{\n  Bar ();\n}\nVOID Next (VOID) { }\n"
        self.assertEqual([f["name"] for f in cscan.scan(src)["functions"]], ["Foo", "Next"])

    def test_declared_types(self):
        fn = cscan.scan("VOID F (IN SAMPLE_X *This, UINTN N)\n{\n  CButton  *Kbd;\n  Kbd->Show ();\n}\n")["functions"][0]
        self.assertEqual((fn["vars"]["This"], fn["vars"]["Kbd"], fn["vars"]["N"]), ("SAMPLE_X", "CButton", "UINTN"))

    def test_asm_exports(self):
        nasm = "global ASM_PFX(CpuSleep)\nASM_PFX(CpuSleep):\n  call ASM_PFX(Helper)\n  ret\n"
        masm = "AsmReadCr0 PROC\n  mov rax, cr0\n  ret\nAsmReadCr0 ENDP\n"
        self.assertEqual([(f["name"], [c["name"] for c in f["calls"]]) for f in cscan.scan_asm(nasm)["functions"]],
                         [("CpuSleep", ["Helper"])])
        self.assertEqual([f["name"] for f in cscan.scan_asm(masm)["functions"]], ["AsmReadCr0"])


class Round2Tests(unittest.TestCase):
    """Cases from the second .map-based verification round (Round-3 acceptance list)."""

    def test_struct_and_enum_parameters(self):
        src = ("EFI_STATUS\nFooAccept (\n  IN SOCKET * pSocket,\n  IN struct sockaddr * pAddr,\n  IN OUT int * pLen\n  )\n"
               "{\n  return EFI_SUCCESS;\n}\nVOID SetMode (IN enum Bar Mode) { Apply (Mode); }\n"
               "struct sockaddr { int a; };\n")
        result = cscan.scan(src)
        self.assertEqual([f["name"] for f in result["functions"]], ["FooAccept", "SetMode"])
        self.assertIn("sockaddr", result["structs"])

    def test_brace_opened_in_if_branch_closes_after_endif(self):
        src = ("EFI_STATUS FuncA (IN UINTN A) {\n  if (A == 1) { DoX (); }\n#if FIX == 1\n  if (A == 2) {\n"
               "    DoY ();\n#endif\n  if (A == 3) { DoZ (); }\n  return EFI_SUCCESS;\n}\n"
               "EFI_STATUS FuncB (VOID) { return EFI_SUCCESS; }\n")
        self.assertEqual([f["name"] for f in cscan.scan(src)["functions"]], ["FuncA", "FuncB"])

    def test_dead_branches_from_cpu_arch_and_fixed_pcd(self):
        known = {"MDE_CPU_X64": 1, "undefined": {"MDE_CPU_ARM", "MDE_CPU_AARCH64"}, "pcd": {"PcdShadowOpt": 0}}
        src = ("VOID Reg (VOID)\n{\n#ifdef MDE_CPU_X64\n  RegisterX64 ();\n#else\n  RegisterArm ();\n#endif\n"
               "#if FixedPcdGetBool (PcdShadowOpt) == 1\n  LocateShadow ();\n#endif\n"
               "#if FixedPcdGetBool (PcdUnknown) == 1\n  KeepMe ();\n#endif\n}\n")
        calls = [c["name"] for c in cscan.scan(src, known)["functions"][0]["calls"]]
        self.assertEqual(calls, ["RegisterX64", "KeepMe"])
        unknown = [c["name"] for c in cscan.scan(src)["functions"][0]["calls"]]
        self.assertIn("RegisterArm", unknown)  # no arch known: both branches stay

    def test_autogen_pcd_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "DEBUG").mkdir()
            (Path(tmp) / "DEBUG" / "AutoGen.h").write_text(
                "#define _PCD_VALUE_PcdShadowOpt  ((BOOLEAN)0U)\n#define _PCD_VALUE_PcdOn TRUE\n"
                "#define _PCD_VALUE_PcdSize  0x1000U\n", encoding="utf-8")
            self.assertEqual(indexer_mod.autogen_pcds(tmp), {"PcdShadowOpt": 0, "PcdOn": 1, "PcdSize": 0x1000})
            known = indexer_mod.known_macros({"arch": "X64", "buildDir": tmp})
            self.assertEqual(known["MDE_CPU_X64"], 1)
            self.assertIn("MDE_CPU_ARM", known["undefined"])

    def test_toolchain_family_filters_inf_sources(self):
        fam = indexer_mod.toolchain_families
        self.assertIn("GCC", fam({"buildDir": "Build/Plat/RELEASE_CLANGPDB"}))
        self.assertIn("MSFT", fam({"buildDir": "Build/Plat/DEBUG_VS2019"}))
        self.assertEqual(fam({"buildDir": "Build/Plat/DEBUG_SAMPLE"}), set())
        self.assertEqual(fam({"toolchainFamily": "MSFT"}), {"MSFT"})
        with tempfile.TemporaryDirectory() as tmp:
            inf = Path(tmp) / "IoLib.inf"
            inf.write_text("[Defines]\n  BASE_NAME = IoLib\n[Sources]\n  IoLib.c\n  IoLibMsc.c | MSFT\n"
                           "  IoLibGcc.c | GCC\n[Binaries.X64]\n  LIB|OpensslFullX64.lib\n", encoding="utf-8")
            info = edkparse.parse_inf(inf, "X64", {"GCC", "CLANGPDB"})
            self.assertEqual([p.name for p in info["sources"]], ["IoLib.c", "IoLibGcc.c"])
            self.assertEqual(info["skippedSources"], ["IoLibMsc.c"])
            self.assertEqual(info["binaries"], ["LIB|OpensslFullX64.lib"])
            everything = edkparse.parse_inf(inf, "X64")
            self.assertEqual(len(everything["sources"]), 3)

    def test_prebuilt_lib_copied_into_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Pkg" / "Drv").mkdir(parents=True)
            (repo / "Pkg" / "Drv" / "Drv.inf").write_text("[Defines]\n  BASE_NAME = Drv\n", encoding="utf-8")
            mod = repo / "Build" / "X64" / "Pkg" / "Drv" / "Drv"
            mod.mkdir(parents=True)
            (mod / "GNUmakefile").write_text(
                f"MODULE_FILE = Drv.inf\nMODULE_DIR = {repo / 'Pkg' / 'Drv'}\nMODULE_RELATIVE_DIR = Pkg/Drv\n"
                "ARCH = X64\nMODULE_NAME = Drv\nSTATIC_LIBRARY_FILES =  \\\n"
                "    $(BIN_DIR)/BinPkg/Openssl/1.0/RELEASE/OpensslFull/OUTPUT/OpensslFullX64.lib\n", encoding="utf-8")
            from code_flow import sources
            records = sources.from_build_dir(repo / "Build", sources.InfFinder(repo, []), [])
            self.assertEqual(records[0]["prebuilt"], ["OpensslFullX64.lib"])
            self.assertEqual(records[0]["libs"], [])


class Round3Tests(unittest.TestCase):
    def test_pruning_never_unbalances_the_file(self):
        known = {"MDE_CPU_X64": 1, "undefined": {"MDE_CPU_AARCH64"}, "pcd": {}}
        src = ('EFI_STATUS First (VOID) { return EFI_SUCCESS; }\n'
               'LOG ((EFI_D_ERROR, "Foo() - Status = %r\\n",\n#if defined (MDE_CPU_AARCH64)\n  Status));\n'
               "  RegisterArm (ArmHandler);\n#endif\n"
               "EFI_STATUS FuncA (VOID) { return EFI_SUCCESS; }\nEFI_STATUS LiveAfter (VOID) { Live (); return EFI_SUCCESS; }\n"
               "VOID Reg (VOID)\n{\n#if defined (MDE_CPU_AARCH64)\n  RegisterArm (ArmHandler);\n#endif\n}\n")
        result = cscan.scan(src, known)
        self.assertEqual([(f["name"], [c["name"] for c in f["calls"]]) for f in result["functions"]],
                         [("First", []), ("FuncA", []), ("LiveAfter", ["Live"]), ("Reg", [])])
        self.assertTrue(result.get("pruneRestored"))
        self.assertNotIn("pruneFallback", result)   # dead branches stay pruned

    def test_stray_paren_at_file_level(self):
        src = "STATIC UINTN mX = SIZE ((A);\nEFI_STATUS FuncA (VOID) { return EFI_SUCCESS; }\nVOID B (VOID) { }\n"
        self.assertEqual([f["name"] for f in cscan.scan(src)["functions"]], ["FuncA", "B"])

    def test_class_fields_are_recorded(self):
        result = cscan.scan("class CPage : public CFrame {\n  CInput  *mSpin;\n  CFont   mValue;\n};\n")
        self.assertEqual(result["classFields"], {"CPage": {"mSpin": "CInput", "mValue": "CFont"}})


class LibraryInstanceTests(unittest.TestCase):
    def test_link_list_picks_the_exact_library_instance(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            lib_dir = repo / "MdePkg" / "Library" / "PathLib"
            lib_dir.mkdir(parents=True)
            for inf in ("PathLib.inf", "PathLibBase.inf"):
                (lib_dir / inf).write_text("[Defines]\n  BASE_NAME = PathLib\n  LIBRARY_CLASS = PathLib\n", encoding="utf-8")
            (repo / "Drv").mkdir()
            (repo / "Drv" / "Drv.inf").write_text("[Defines]\n  BASE_NAME = Drv\n", encoding="utf-8")
            arch = repo / "Build" / "X64"

            def module(folder, inf_dir, inf, name):
                d = arch / folder
                d.mkdir(parents=True)
                (d / "GNUmakefile").write_text(f"MODULE_FILE = {inf}\nMODULE_DIR = {inf_dir}\nARCH = X64\n"
                                               f"MODULE_NAME = {name}\n", encoding="utf-8")
                return d
            module("MdePkg/Library/PathLib/PathLibBase", lib_dir, "PathLibBase.inf", "PathLib")
            module("MdePkg/Library/PathLib/PathLib", lib_dir, "PathLib.inf", "PathLib")
            drv = module("Drv/Drv", repo / "Drv", "Drv.inf", "Drv")
            (drv / "OUTPUT").mkdir()
            (drv / "OUTPUT" / "static_library_files.lst").write_text(
                str(arch / "MdePkg/Library/PathLib/PathLib/OUTPUT/PathLib.lib") + "\n", encoding="utf-8")
            from code_flow import sources
            records = sources.from_build_dir(repo / "Build", sources.InfFinder(repo, []), [])
            consumer = next(r for r in records if r["inf"].name == "Drv.inf")
            self.assertEqual([r["inf"].name for r in consumer["libs"]], ["PathLib.inf"])


    def test_makefile_inc_uses_workspace_from_the_environment(self):
        # Real AutoGen GNUmakefile shape: WORKSPACE is not defined in it, INC is a long `\\` continuation.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for d in ("Drv", "Vendor/Include", "MdePkg/Include", "Other/Edk2/OemPkg/Include"):
                (repo / d).mkdir(parents=True)
            (repo / "Drv" / "Drv.inf").write_text("[Defines]\n  BASE_NAME = Drv\n", encoding="utf-8")
            out = repo / "Build" / "X64" / "Drv" / "Drv"
            (out / "DEBUG").mkdir(parents=True)
            (out / "GNUmakefile").write_text(
                "MODULE_NAME = Drv\nMODULE_FILE = Drv.inf\nMODULE_DIR = $(WORKSPACE)\\Drv\nARCH = X64\n"
                f"DEBUG_DIR = {out / 'DEBUG'}\n"
                "INC =  \\\n    -I$(WORKSPACE)\\Drv \\\n    -I$(DEBUG_DIR) \\\n    -I$(WORKSPACE)\\Vendor\\Include \\\n"
                "    -I$(WORKSPACE)\\MdePkg\\Include \\\n    -I$(WORKSPACE)\\Edk2\\OemPkg\\Include \\\n"
                "    -I$(WORKSPACE)\\Gone\\Include\n", encoding="utf-8")
            from code_flow import sources
            records = sources.from_build_dir(repo / "Build", sources.InfFinder(repo, ["Other"]), [])
            rec = records[0]
            self.assertEqual(rec["makeIncTotal"], 6)
            self.assertEqual([str(p.relative_to(repo)).replace("\\", "/") for p in rec["makeInc"]],
                             ["Drv", "Build/X64/Drv/Drv/DEBUG", "Vendor/Include", "MdePkg/Include",
                              "Other/Edk2/OemPkg/Include"])


class ProjectDefineTests(unittest.TestCase):
    def test_define_facts(self):
        facts = {}
        indexer_mod.scan_defines("#ifndef GUARD_H\n#define GUARD_H\n//#define OFF_FEATURE\n#define ABI 0\n"
                                 "#define ON\n#ifdef X\n#define ONLY_IF_X 1\n#endif\n#ifndef LEVEL\n#define LEVEL (2U)\n"
                                 "#endif\n#undef GONE\n#define FN(a) a\n#endif\n", facts)
        self.assertTrue(facts["GUARD_H"]["poison"])
        self.assertTrue(facts["OFF_FEATURE"]["commented"])
        self.assertEqual((facts["ABI"]["values"], facts["ON"]["values"], facts["LEVEL"]["values"]), ({0}, {1}, {2}))
        self.assertTrue(facts["ONLY_IF_X"]["poison"])
        self.assertEqual(facts["GONE"]["undefs"], [[]])   # decided per lookup, with its conditions (#73)
        self.assertEqual(facts["FN"]["values"], {None})   # function-like: defined, no value
        local = {}
        indexer_mod.scan_defines("#define LOCAL_ONLY 1\n", local, header=False)
        self.assertTrue(local["LOCAL_ONLY"]["poison"])

    def test_translation_unit_sees_only_its_includes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in ("Mod", "Override/Include/lib", "Upstream/Include/lib", "Other"):
                (root / d).mkdir(parents=True)
            (root / "Override/Include/lib/config.h").write_text(
                "#define PSK_CAP 0\n//#define PAD_ZEROS\n//#define PAD_LEN\n", encoding="utf-8")
            (root / "Upstream/Include/lib/config.h").write_text(
                "#define PSK_CAP 1\n#define PAD_ZEROS\n", encoding="utf-8")
            (root / "Other/Platform.h").write_text("#define PLATFORM_LIST 1\n", encoding="utf-8")
            src = root / "Mod/Use.c"
            text = ("#include <lib/config.h>\nVOID F (VOID)\n{\n#if PSK_CAP\n  Psk ();\n#endif\n"
                    "#if PAD_ZEROS\n  Pad ();\n#endif\n#ifdef PLATFORM_LIST\n  List ();\n#endif\n"
                    "#if (defined (NEVER_DEFINED) && (NEVER_DEFINED))\n  Never ();\n#endif\n  Live ();\n}\n")
            src.write_text(text, encoding="utf-8")
            ix = Indexer.__new__(Indexer)
            ix.stats, ix._headers, ix._include_hits = defaultdict(int), {}, {}
            ix._project_macros = ({"PLATFORM_LIST": 1, "PAD_ZEROS": 1}, set())
            rec = {"inf": root / "Mod/Use.inf", "makefile": "GNUmakefile", "flagDefines": {},
                   "incDirs": [root / "Mod", root / "Override/Include", root / "Upstream/Include"],
                   "known": {"MDE_CPU_X64": 1, "undefined": set(), "pcd": {}}}
            fn = cscan.scan(text, ix.tu_known(rec, src, text))["functions"][0]
            self.assertEqual([c["name"] for c in fn["calls"]], ["Live"])
            rec["incDirs"] = [root / "Mod", root / "Upstream/Include", root / "Override/Include"]
            ix._headers.clear()
            fn = cscan.scan(text, ix.tu_known(rec, src, text))["functions"][0]
            self.assertEqual([c["name"] for c in fn["calls"]], ["Psk", "Pad", "Live"])

    def test_missing_header_behind_if_keeps_closure_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/Have.h").write_text("#define HAVE 1\n", encoding="utf-8")
            src = root / "Mod/Use.c"
            ix = Indexer.__new__(Indexer)
            ix.stats, ix._headers, ix._include_hits = defaultdict(int), {}, {}
            ix._missing_headers = indexer_mod.Counter()
            rec = {"inf": root / "Mod/Use.inf", "incDirs": [root / "Mod"]}
            text = '#include "Have.h"\n#ifdef OTHER_SOC\n#include "OtherSoc.h"\n#endif\n'
            _, complete, reasons = ix.tu_closure(rec, src, text)
            self.assertTrue(complete)
            self.assertIn("cond_missing_ignored", reasons)
            ix._headers.clear()
            _, complete, reasons = ix.tu_closure(rec, src, text + '#include "Gone.h"\n')
            self.assertFalse(complete)
            self.assertEqual(reasons, {"cond_missing_ignored", "not_found"})
            self.assertEqual(ix._missing_headers["Gone.h"], 1)
            _, complete, reasons = ix.tu_closure(rec, root / "Mod/Have.h", None)
            self.assertIn("header_source", reasons)

    def test_macro_defined_as_another_macro_is_evaluated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/Data.h").write_text("#define MODE_LOCAL 1\n#define MODE_REMOTE 0\n#define WORK_MODE MODE_REMOTE\n"
                                             "#define BOTH (MODE_LOCAL | 2)\n", encoding="utf-8")
            src = root / "Mod/Use.c"
            text = ('#include "Data.h"\nVOID F (VOID)\n{\n#if WORK_MODE == MODE_LOCAL\n  Emulate ();\n#endif\n'
                    "#if BOTH == 3\n  Both ();\n#endif\n#ifdef SOMETHING_UNKNOWN_X\n  Maybe ();\n#endif\n  Live ();\n}\n")
            src.write_text(text, encoding="utf-8")
            ix = Indexer.__new__(Indexer)
            ix.stats, ix._headers, ix._include_hits = defaultdict(int), {}, {}
            ix._project_macros = ({}, set())
            ix._project_seen = {"SOMETHING_UNKNOWN_X"}
            rec = {"inf": root / "Mod/Use.inf", "makefile": "", "flagDefines": {}, "incDirs": [root / "Mod"],
                   "known": {"MDE_CPU_X64": 1, "undefined": set(), "pcd": {}}}
            fn = cscan.scan(text, ix.tu_known(rec, src, text))["functions"][0]
            self.assertEqual([(c["name"], bool(c.get("undecided"))) for c in fn["calls"]],
                             [("Both", False), ("Maybe", True), ("Live", False)])

    def test_early_return_on_a_built_pcd_value_kills_the_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/Profile.h").write_text("#define BIT1 0x2\n#define IS_PROFILE_ENABLED "
                                                "((PcdGet8 (PcdProfileMask) & BIT1) != 0)\n", encoding="utf-8")
            src = root / "Mod/Use.c"
            text = ('#include "Profile.h"\nVOID Reg (VOID)\n{\n  if (!IS_PROFILE_ENABLED) {\n    return;\n  }\n'
                    "  SmiHandlerRegister (Handler, &gProfileGuid, &H);\n}\n"
                    "VOID Other (VOID)\n{\n  if (!IS_PROFILE_ENABLED) {\n    Log ();\n  }\n  Keep ();\n}\n")
            src.write_text(text, encoding="utf-8")
            ix = Indexer.__new__(Indexer)
            ix.stats, ix._headers, ix._include_hits = defaultdict(int), {}, {}
            ix._project_macros = ({}, set())
            rec = {"inf": root / "Mod/Use.inf", "makefile": "", "flagDefines": {}, "incDirs": [root / "Mod"],
                   "known": {"MDE_CPU_X64": 1, "undefined": set(), "pcd": {"PcdProfileMask": 0}}}
            fns = cscan.scan(text, ix.tu_known(rec, src, text))["functions"]
            self.assertEqual([c["name"] for c in fns[0]["calls"]], [])
            self.assertEqual([c["name"] for c in fns[1]["calls"]], ["Log", "Keep"])
            rec["known"]["pcd"] = {"PcdProfileMask": 2}
            ix._headers.clear()
            fns = cscan.scan(text, ix.tu_known(rec, src, text))["functions"]
            self.assertEqual([c["name"] for c in fns[0]["calls"]], ["SmiHandlerRegister"])

    def test_config_header_chosen_by_an_if_decides_feature_switches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/build_info.h").write_text(
                "#ifndef BUILD_INFO_H\n#define BUILD_INFO_H\n#if !defined(LIB_CONFIG_FILE)\n#include \"default_config.h\"\n"
                "#else\n#include LIB_CONFIG_FILE\n#endif\n#endif\n", encoding="utf-8")
            (root / "Mod/default_config.h").write_text("#define LIB_HASH_A_C\n#define LIB_HASH_B_C\n", encoding="utf-8")
            (root / "Mod/platform_config.h").write_text("#define LIB_HASH_B_C\n//#define LIB_HASH_A_C\n", encoding="utf-8")
            src = root / "Mod/md.c"
            text = ('#include "build_info.h"\nVOID F (VOID)\n{\n#if defined(LIB_HASH_A_C)\n  HashA ();\n#endif\n'
                    "#if defined(LIB_HASH_B_C)\n  HashB ();\n#endif\n#if defined(__unix__)\n  Posix ();\n#else\n  Fallback ();\n#endif\n}\n")
            src.write_text(text, encoding="utf-8")

            def calls(flags, raw):
                ix = Indexer.__new__(Indexer)
                ix.stats, ix._headers, ix._include_hits = defaultdict(int), {}, {}
                ix._missing_headers = indexer_mod.Counter()
                ix._project_macros = ({}, set())
                ix._project_seen = {"LIB_HASH_A_C", "LIB_HASH_B_C", "LIB_CONFIG_FILE"}
                rec = {"inf": root / "Mod/Lib.inf", "makefile": "GNUmakefile", "flagDefines": flags, "flagRaw": raw,
                       "incDirs": [root / "Mod"], "known": {"MDE_CPU_X64": 1, "undefined": set(), "pcd": {}}}
                fn = cscan.scan(text, ix.tu_known(rec, src, text))["functions"][0]
                return [(c["name"], bool(c.get("undecided"))) for c in fn["calls"]]
            self.assertEqual(calls({}, {}), [("HashA", False), ("HashB", False), ("Fallback", False)])
            self.assertEqual(calls({"LIB_CONFIG_FILE": None}, {"LIB_CONFIG_FILE": '"platform_config.h"'}),
                             [("HashB", False), ("Fallback", False)])

    def test_derived_macro_follows_its_conditions_and_multiline_if(self):
        # #68: CAN_HASH_A is defined only where its source switch is; #50: `#if A || \\` over two lines.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/config.h").write_text("//#define LIB_HASH_A_C\n//#define LIB_FAST_A\n//#define LIB_FAST_B\n"
                                               "#include \"adjust.h\"\n", encoding="utf-8")
            (root / "Mod/adjust.h").write_text(
                "#if defined(LIB_HASH_A_C)\n#define LIB_CAN_HASH_A\n#endif\n"
                "#if defined(LIB_NEED_A) && \\\n    defined(LIB_HASH_A_C)\n#define LIB_CAN_HASH_A\n#endif\n", encoding="utf-8")
            src = root / "Mod/md.c"
            text = ('#include "config.h"\nVOID F (VOID)\n{\n#if defined(LIB_CAN_HASH_A)\n  HashA ();\n#endif\n'
                    "#if defined(LIB_FAST_A) || \\\n    defined(LIB_FAST_B)\n  Neon ();\n#endif\n  Plain ();\n}\n")
            src.write_text(text, encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod"], seen={"LIB_HASH_A_C", "LIB_NEED_A", "LIB_FAST_A", "LIB_FAST_B"})
            ix._missing_headers = indexer_mod.Counter()
            self.assertEqual(self.calls_of(ix, rec, src, text), ["Plain"])
            (root / "Mod/config.h").write_text("#define LIB_HASH_A_C\n#include \"adjust.h\"\n", encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod"], seen={"LIB_HASH_A_C", "LIB_NEED_A"})
            ix._missing_headers = indexer_mod.Counter()
            self.assertEqual(self.calls_of(ix, rec, src, text)[0], "HashA")

    def test_multiline_pcd_condition_prunes_the_else(self):
        # #71: AutoGen.h values reach `#if FixedPcdGetBool (A) || \\ FixedPcdGetBool (B)`; one true side is enough.
        known = {"MDE_CPU_X64": 1, "undefined": set(), "pcd": {"PcdFamilyE": 1}}
        text = ("VOID F (VOID)\n{\n#if FixedPcdGetBool (PcdFamilyA) || \\\n    FixedPcdGetBool (PcdFamilyE)\n"
                "  New ();\n#else\n  Old ();\n#endif\n}\n")
        calls = cscan.scan(text, known)["functions"][0]["calls"]
        self.assertEqual([(c["name"], bool(c.get("undecided"))) for c in calls], [("New", False)])
        self.assertIsNone(cscan.evaluate("FixedPcdGetBool (PcdFamilyA) && defined(X)", known))
        self.assertIs(cscan.evaluate("FixedPcdGetBool (PcdFamilyA) && 0", known), False)

    def make_tu(self, root, inc_dirs, seen=()):
        ix = Indexer.__new__(Indexer)
        ix.stats, ix._headers, ix._include_hits = defaultdict(int), {}, {}
        ix._project_macros, ix._project_seen = ({}, set()), set(seen)
        rec = {"inf": root / "Mod/Use.inf", "makefile": "GNUmakefile", "flagDefines": {}, "flagRaw": {},
               "incDirs": [root / d for d in inc_dirs], "known": {"MDE_CPU_X64": 1, "undefined": set(), "pcd": {}}}
        return ix, rec

    def calls_of(self, ix, rec, src, text):
        return [c["name"] for c in cscan.scan(text, ix.tu_known(rec, src, text))["functions"][0]["calls"]]

    def test_header_source_is_not_a_closed_world(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/lib.h").write_text("#define FEATURE_INLINE 0\n", encoding="utf-8")
            (root / "Mod/lib.h.in").write_text("#cmakedefine FEATURE_INLINE\n", encoding="utf-8")
            src = root / "Mod/crc.h"
            text = "VOID Crc (VOID)\n{\n#if !defined (FEATURE_INLINE)\n  Inline ();\n#else\n  Table ();\n#endif\n}\n"
            src.write_text(text, encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod"], seen={"FEATURE_INLINE"})
            # crc.h does not include lib.h itself; whoever includes crc.h decides. Keep both branches.
            self.assertEqual(self.calls_of(ix, rec, src, text), ["Inline", "Table"])

    def test_second_copy_with_same_guard_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in ("Mod", "Override/library", "Upstream/library"):
                (root / d).mkdir(parents=True)
            (root / "Override/library/config.h").write_text(
                "#ifndef CONFIG_H\n#define CONFIG_H\n#define PSK_CAP 0\n#endif\n", encoding="utf-8")
            (root / "Upstream/library/config.h").write_text(
                "#ifndef CONFIG_H\n#define CONFIG_H\n#define PSK_CAP 1\n#endif\n", encoding="utf-8")
            (root / "Upstream/library/internal.h").write_text('#include "config.h"\n', encoding="utf-8")
            src = root / "Mod/Use.c"
            text = ("#include <library/config.h>\n#include <library/internal.h>\n"
                    "VOID F (VOID)\n{\n#if PSK_CAP\n  Psk ();\n#endif\n  Live ();\n}\n")
            src.write_text(text, encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod", "Override", "Upstream"])
            self.assertEqual(self.calls_of(ix, rec, src, text), ["Live"])

    def test_undef_in_a_dead_branch_does_not_hide_the_answer(self):
        # #73: `#if defined(NEON_A) || \` + `defined(NEON_B)` with both only commented out in the config; an
        # `#undef NEON_A` sits in a branch that is not compiled (and would undo nothing anyway).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Mod").mkdir()
            (root / "Mod/config.h").write_text("// #define NEON_A\n// #define NEON_B\n#define USE_C 1\n", encoding="utf-8")
            src = root / "Mod/Hash.c"
            text = ('#include "config.h"\n#if !USE_C\n#undef NEON_A\n#undef USE_C\n#endif\n'
                    "VOID F (VOID)\n{\n#if defined(NEON_A) || \\\n    defined(NEON_B)\n  Neon ();\n#endif\n"
                    "#if USE_C\n  Plain ();\n#endif\n}\n")
            src.write_text(text, encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod"], seen={"NEON_A", "NEON_B"})
            self.assertEqual(self.calls_of(ix, rec, src, text), ["Plain"])
            # A live #undef of a defined name still leaves it unknown.
            live = text.replace("#if !USE_C", "#if USE_C")
            src.write_text(live, encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod"], seen={"NEON_A", "NEON_B"})
            self.assertEqual(self.calls_of(ix, rec, src, live), ["Plain"])

    def test_function_renamed_by_a_live_define(self):
        # #79: `#define proc_c proc` in the compiled branch: the function is linked (and called) as `proc`.
        text = ("#if defined(PROC_IF_PRESENT)\n#define sha_process_c sha_process_c\n#else\n"
                "#define sha_process_c sha_process\n#endif\nint sha_process_c (int x)\n{\n  return x;\n}\n")
        self.assertEqual(cscan.scan(text, {"undefined": {"PROC_IF_PRESENT"}, "pcd": {}})["renames"],
                         {"sha_process_c": "sha_process"})
        self.assertEqual(cscan.scan(text)["renames"], {})   # both branches possible: keep the written name
        # Round-12 A1: a CRLF file (any Windows checkout) is read the same way.
        crlf = text.replace("\n", "\r\n")
        r = cscan.scan(crlf, {"undefined": {"PROC_IF_PRESENT"}, "pcd": {}})
        self.assertEqual(r["renames"], {"sha_process_c": "sha_process"})
        self.assertEqual(r["renameCandidates"], {"sha_process_c": ["sha_process"]})
        self.assertEqual(r["functions"][0]["line"], 6)

    def test_computed_include_and_names_defined_nowhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for d in ("Mod", "Inc/cfg"):
                (root / d).mkdir(parents=True)
            (root / "Inc/cfg/active.h").write_text("// #define ALG_A\n#define ALG_B\n", encoding="utf-8")
            src = root / "Mod/Use.c"
            text = ("#include CONFIG_FILE\n#include SOMETHING_ELSE\nVOID F (VOID)\n{\n#ifdef ALG_A\n  AlgA ();\n#endif\n"
                    "#ifdef ALG_B\n  AlgB ();\n#endif\n#if (defined (NOWHERE) && (NOWHERE))\n  Never ();\n#endif\n"
                    "#ifdef SOMEWHERE_ELSE\n  Maybe ();\n#endif\n}\n")
            src.write_text(text, encoding="utf-8")
            ix, rec = self.make_tu(root, ["Mod", "Inc"], seen={"ALG_A", "SOMEWHERE_ELSE"})
            rec["flagRaw"]["CONFIG_FILE"] = '\\"cfg/active.h\\"'
            # the closure is open (SOMETHING_ELSE), yet: ALG_A only commented in the config actually
            # included, NOWHERE defined nowhere at all; SOMEWHERE_ELSE exists elsewhere, so it stays unknown.
            self.assertEqual(self.calls_of(ix, rec, src, text), ["AlgB", "Maybe"])

    def test_evaluate_with_defined_names(self):
        known = {"ABI": 0, "defined": {"ALT"}, "undefined": {"OFF"}, "pcd": {}}
        self.assertFalse(cscan.evaluate("ABI == 1", known))
        self.assertFalse(cscan.evaluate("defined(HAVE) && !defined(ALT)", {**known, "HAVE": 1}))
        self.assertFalse(cscan.evaluate("defined (OFF)", known))
        self.assertIsNone(cscan.evaluate("ALT == 1", known))   # defined, value unknown
        self.assertIsNone(cscan.evaluate("defined(OTHER)", known))


class MemberResolutionTests(unittest.TestCase):
    """Protocol member resolution on hand-made tables (no repo needed)."""

    FNS = {"BusPoll": "bus", "BusPciRead": "bus", "BusPciWrite": "bus", "BusGetLoc": "bus", "CatchAllStub": "stub",
           "OtherPciRead": "other", "PropSet": "prop", "StoreSet": "store", "PeiGetBase": "peilib",
           "DxeGetBase": "dxelib", "ConReset": "con", "ConSetMode": "con", "DummySetMode": "boot",
           "Caller": "user", "PeiCaller": "peim", "ConCaller": "con", "SetStyle": "ui", "CppCaller": "ui",
           "OtherPciRead": "other"}

    def make(self):
        ix = Indexer.__new__(Indexer)
        ix.stats, ix.aliases, ix.limit_names = defaultdict(int), {}, 8
        ix.structs = {"FAN_PROTOCOL": ["Install", "GetFanCurrentState", "GetFirmwareInfo"],
                      "PCI_IO": ["PollMem", "Pci", "GetLocation", "Attributes"], "PCI_ACCESS": ["Read", "Write"],
                      "PROPERTY": ["SetProperty"], "CALLBACKS": ["GetBase"], "TEXT_OUT": ["Reset", "SetMode"],
                      "CON_PRIVATE": ["Signature", "TextOut"], "STYLE_OPS": ["SetStyle"]}
        ix.member_types = {"PCI_IO": {"Pci": "PCI_ACCESS"}, "CON_PRIVATE": {"TextOut": "TEXT_OUT"}}
        ix.modules = {m: {"phase": ph, "libIds": libs} for m, ph, libs in [
            ("bus", "DXE", []), ("stub", "DXE", []), ("other", "DXE", []), ("prop", "DXE", []), ("store", "DXE", []),
            ("peilib", "", []), ("dxelib", "", []), ("peim", "PEI", ["peilib"]), ("dxedrv", "DXE", ["dxelib"]),
            ("con", "DXE", []), ("boot", "BDS", []), ("user", "DXE", []), ("ui", "DXE", [])]}
        ix.fn_info = {n: {"name": n, "module": m, "file": f"{m}.c", "vars": {}, "line": 1, "end": 3, "calls": []}
                      for n, m in self.FNS.items()}
        ix.raw_lines = {"boot.c": ["VOID DummySetMode (VOID) {", "  mSaved = mOriginalConOut->SetMode;",
                                   "  mOriginalConOut->SetMode = DummySetMode;"]}
        ix.ptr_origins = defaultdict(set)
        ix.fn_info["CppCaller"].update(name="CPage::Build", file="ui.cpp")
        ix.resolve = lambda module, name, file=None: ([name], "exact") if name in self.FNS else ([], "")
        ix.globals = defaultdict(dict, {
            "bus": {"mPciIoTemplate": {"type": "PCI_IO", "init": ["BusPoll", ["BusPciRead", "BusPciWrite"], "BusGetLoc", "NULL"],
                                       "file": "bus.c", "line": 1}},
            "prop": {"mProperty": {"type": "PROPERTY", "init": ["PropSet"], "file": "prop.c", "line": 1}},
            "store": {"mStore": {"type": "PROPERTY", "init": ["StoreSet"], "file": "store.c", "line": 1}},
            "con": {"mConOut": {"type": "CON_PRIVATE", "init": ["1", ["ConReset", "ConSetMode"]], "file": "con.c", "line": 1}},
        })
        ix.service_roots = {"gBS", "gST"}
        ix.bindings = defaultdict(lambda: defaultdict(set))
        ix.bindings["user"]["PciIo"] = {"gPciIoGuid"}
        ix.bindings["user"]["mProp"] = {"gPropGuid"}
        ix.instances = {"gPciIoGuid": {("bus", "PciIo"), ("stub", "mStubPciIo")}, "gPropGuid": {("prop", "mProperty")},
                        "gStoreGuid": {("store", "mStore")}}
        ix.file_vars = {"stub.c": {"mStubPciIo": "PCI_IO"}, "other.c": {"mOther": "PCI_IO"}}
        ix.class_bases, ix.class_fields, ix.fp_assigns = {}, {}, {}
        stub_assigns = [("mStubPciIo", m) for m in ("GetLocation", "Attributes", "PollMem")] + [("mStubPciIo.Pci", "Read")]
        ix.member_assigns = [("CatchAllStub", "stub", "stub.c", t, m, "CatchAllStub") for t, m in stub_assigns]
        ix.member_assigns += [("OtherPciRead", "other", "other.c", "mOther.Pci", "Read", "OtherPciRead"),
                              ("PeiGetBase", "peilib", "peilib.c", "Cb", "GetBase", "PeiGetBase"),
                              ("DxeGetBase", "dxelib", "dxelib.c", "Cb", "GetBase", "DxeGetBase"),
                              ("DummySetMode", "boot", "boot.c", "mOriginalConOut", "SetMode", "DummySetMode"),
                              ("SetStyle", "ui", "ui.c", "mOps", "SetStyle", "SetStyle")]
        for fn in ("PeiGetBase", "DxeGetBase"):
            ix.fn_info[fn]["vars"] = {"Cb": "CALLBACKS"}
        ix.file_vars.update({"boot.c": {"mOriginalConOut": "TEXT_OUT"}, "ui.c": {"mOps": "STYLE_OPS"}})
        ix.build_providers()
        return ix

    def test_all_caps_constant_fields_reach_the_guard(self):
        # #75: `{ FEATURE_IFACE_SD_GUID, SdInquiry }` keeps the all-caps macro as the Interface constant.
        ix = self.make()
        ix.structs["DISK_INFO"] = ["Interface", "Inquiry"]
        ix.globals["prop"]["mDi"] = {"type": "DISK_INFO", "init": ["FEATURE_IFACE_SD_GUID", "PropSet"],
                                     "file": "prop.c", "line": 2}
        ix.build_providers()
        self.assertEqual(ix.fn_consts["PropSet"], {"Interface": "FEATURE_IFACE_SD_GUID"})

    def test_initializer_rows_map_by_name_or_matching_count(self):
        ix = self.make()
        ix.stats.clear()
        self.assertEqual(ix.init_map("FAN_PROTOCOL", ["FanInstallCheck", "GetFanCurrentState", "GetFirmwareInfo"])
                         ["GetFanCurrentState"], "GetFanCurrentState")
        # One field short (say, under #ifdef): never shift every member onto its neighbour.
        self.assertEqual(ix.init_map("FAN_PROTOCOL", ["GetFanCurrentState", "GetFirmwareInfo"]), {})
        self.assertEqual(ix.stats["members.init_count_mismatch"], 1)
        designated = ix.init_map("FAN_PROTOCOL", [".GetFirmwareInfo = FwInfo", ".Install = FanInstallCheck"])
        self.assertEqual(designated, {"GetFirmwareInfo": "FwInfo", "Install": "FanInstallCheck"})

    def bound(self, ix, chain, member, op="->", ops=None):
        ops = ops if ops is not None else ["->"] * (len(chain) - 1)
        return ix.bound_impls("Caller", "user", chain, ops, op, member, ["user"])

    def test_catch_all_stub_is_never_an_implementation(self):
        ix = self.make()
        self.assertEqual(ix.stub_fns[("stub", "mStubPciIo")], {"CatchAllStub"})
        self.assertEqual(self.bound(ix, ["PciIo"], "GetLocation"), ({"BusGetLoc"}, "rule"))
        self.assertEqual(self.bound(ix, ["PciIo"], "Attributes")[0], set())  # only the stub has one

    def test_nested_member_follows_the_whole_path_and_installers(self):
        ix = self.make()
        # `PciIo->Pci.Read`: the installer's Pci.Read; not the stub, not a non-installer's OtherPciRead.
        self.assertEqual(self.bound(ix, ["PciIo", "Pci"], "Read", op="."), ({"BusPciRead"}, "rule"))
        self.assertEqual(self.bound(ix, ["PciIo", "Pci"], "Write", op="."), ({"BusPciWrite"}, "rule"))

    def test_bound_protocol_uses_only_its_installers(self):
        ix = self.make()
        # Same struct type installed under another GUID (a storage agent) is not this protocol.
        self.assertEqual(self.bound(ix, ["mProp"], "SetProperty"), ({"PropSet"}, "rule"))
        self.assertIsNone(self.bound(ix, ["Unbound"], "SetProperty"))

    def test_callbacks_follow_the_callers_libraries_and_phase(self):
        ix = self.make()
        self.assertEqual(ix.typed_impls("PeiCaller", "CALLBACKS", ("GetBase",)), ({"PeiGetBase"}, "rule"))

    def test_library_nobody_links_is_not_a_candidate(self):
        self.FNS = dict(self.FNS, NullGetBase="nulllib")
        ix = self.make()
        for lib in ("peilib", "dxelib"):
            ix.modules[lib]["isLib"] = True
        ix.modules["nulllib"] = {"phase": "", "libIds": [], "isLib": True}
        ix.fn_info["NullGetBase"] = {"name": "NullGetBase", "module": "nulllib", "file": "nulllib.c", "line": 1,
                                     "end": 1, "calls": [], "vars": {"Cb": "CALLBACKS"}}
        ix.member_assigns.append(("NullGetBase", "nulllib", "nulllib.c", "Cb", "GetBase", "NullGetBase"))
        ix.build_providers()
        self.assertNotIn("NullGetBase", ix.typed_impls("Caller", "CALLBACKS", ("GetBase",))[0])

    def test_hook_on_a_located_instance_is_not_the_implementation(self):
        ix = self.make()
        self.assertEqual(ix.typed_impls("ConCaller", "TEXT_OUT", ("SetMode",)), ({"ConSetMode"}, "rule"))
        # The boot manager saves the old SetMode before replacing it: a hook, never a target.
        self.assertEqual(ix.typed_impls("Caller", "TEXT_OUT", ("SetMode",))[0], {"ConSetMode"})

    def test_patching_a_protocol_through_a_pointer_is_a_hook(self):
        self.FNS = dict(self.FNS, FastSetMode="fast", RealSetMode="vid")
        ix = self.make()
        ix.modules.update({"fast": {"phase": "DXE", "libIds": []}, "vid": {"phase": "DXE", "libIds": []}})
        ix.structs["EFI_TEXT_OUT_PROTOCOL"] = ["SetMode"]
        for n, m in (("FastSetMode", "fast"), ("RealSetMode", "vid")):
            ix.fn_info[n] = {"name": n, "module": m, "file": f"{m}.c", "line": 1, "end": 2, "calls": [],
                             "vars": {"ConOut": "EFI_TEXT_OUT_PROTOCOL"}}
        ix.globals["vid"]["mTextOut"] = {"type": "EFI_TEXT_OUT_PROTOCOL", "init": ["RealSetMode"], "file": "vid.c", "line": 1}
        ix.raw_lines["fast.c"] = ["VOID Install (EFI_TEXT_OUT_PROTOCOL *ConOut) {", "  ConOut->SetMode = FastSetMode;"]
        ix.member_assigns = [("FastSetMode", "fast", "fast.c", "ConOut", "SetMode", "FastSetMode")]
        ix.build_providers()
        self.assertEqual(ix.typed_impls("Caller", "EFI_TEXT_OUT_PROTOCOL", ("SetMode",))[0], {"RealSetMode"})

    def test_private_struct_reusing_a_protocol_part_is_not_an_implementation(self):
        ix = self.make()
        ix.structs.update({"EFI_PCI_IO_PROTOCOL": ["Pci"], "EFI_PCI_IO_PROTOCOL_ACCESS": ["Read"],
                           "PRIVATE_DEV": ["Pci"]})
        ix.member_types.update({"EFI_PCI_IO_PROTOCOL": {"Pci": "EFI_PCI_IO_PROTOCOL_ACCESS"},
                                "PRIVATE_DEV": {"Pci": "EFI_PCI_IO_PROTOCOL_ACCESS"}})
        ix.globals["bus"]["mPciIo"] = {"type": "EFI_PCI_IO_PROTOCOL", "init": [["BusPciRead"]], "file": "bus.c", "line": 1}
        ix.file_vars["other.c"] = {"mDev": "PRIVATE_DEV"}
        ix.member_assigns = [("OtherPciRead", "other", "other.c", "mDev.Pci", "Read", "OtherPciRead")]
        ix.build_providers()
        self.assertEqual(ix.typed_impls("Caller", "EFI_PCI_IO_PROTOCOL_ACCESS", ("Read",))[0], {"BusPciRead"})
        self.assertNotIn("OtherPciRead", ix.untyped_impls("Caller", "user.c", ["PciIo", "Pci"], "Read"))

    def test_private_struct_embedding_a_whole_protocol_needs_a_handoff(self):
        ix = self.make()
        ix.structs.update({"EFI_PCI_IO_PROTOCOL": ["Pci"], "EFI_PCI_IO_PROTOCOL_ACCESS": ["Read"],
                           "PRIVATE_DEV": ["Access"], "DEV_ACCESS": ["PciIo"], "BUS_DEV": ["PciIo"]})
        ix.member_types.update({"EFI_PCI_IO_PROTOCOL": {"Pci": "EFI_PCI_IO_PROTOCOL_ACCESS"},
                                "PRIVATE_DEV": {"Access": "DEV_ACCESS"}, "DEV_ACCESS": {"PciIo": "EFI_PCI_IO_PROTOCOL"},
                                "BUS_DEV": {"PciIo": "EFI_PCI_IO_PROTOCOL"}})
        ix.fn_info["OtherPciRead"]["vars"] = {"NewDev": "PRIVATE_DEV"}
        ix.fn_info["BusPciRead"]["vars"] = {"Dev": "BUS_DEV"}
        ix.member_assigns = [("OtherPciRead", "other", "other.c", "NewDev->Access.PciIo.Pci", "Read", "OtherPciRead"),
                             ("BusPciRead", "bus", "bus.c", "Dev->PciIo.Pci", "Read", "BusPciRead")]
        # Only the bus driver's object is installed: `Install (&H, &gPciIoGuid, &Dev->PciIo)`.
        ix.handed_types, ix.handed_vars = set(), set()
        ix.note_handoff("BusPciRead", "&Dev->PciIo")
        ix.build_providers()
        self.assertEqual(ix.typed_impls("Caller", "EFI_PCI_IO_PROTOCOL", ("Pci", "Read"))[0], {"BusPciRead"})
        self.assertEqual(ix.typed_impls("Caller", "EFI_PCI_IO_PROTOCOL_ACCESS", ("Read",))[0], {"BusPciRead"})
        # Handed out by a factory (`*PciIo = &NewDev->Access.PciIo;`): then it counts too.
        ix.body_handoffs = [("OtherPciRead", "NewDev->Access")]          # `*Out = &NewDev->Access;`: not an interface
        ix.build_providers()
        self.assertEqual(ix.typed_impls("Caller", "EFI_PCI_IO_PROTOCOL", ("Pci", "Read"))[0], {"BusPciRead"})
        ix.body_handoffs = [("OtherPciRead", "NewDev->Access.PciIo")]
        ix.build_providers()
        self.assertEqual(ix.typed_impls("Caller", "EFI_PCI_IO_PROTOCOL", ("Pci", "Read"))[0],
                         {"BusPciRead", "OtherPciRead"})

    def test_object_origin_picks_among_same_module_candidates(self):
        self.FNS = dict(self.FNS)
        ix = self.make()
        ix.structs.update({"REG_ACCESS": ["Read32"], "SB_ACCESS": ["Access"], "PCIE_ACCESS": ["Access"],
                           "STREAM": ["Open"]})
        ix.member_types.update({"SB_ACCESS": {"Access": "REG_ACCESS"}, "PCIE_ACCESS": {"Access": "REG_ACCESS"}})
        for n in ("SbRead32", "PcieRead32", "PortCaller", "PkgOpen", "OtherOpen", "PkgCtor", "OtherCtor", "Reads"):
            self.FNS[n] = "soc"
            ix.fn_info[n] = {"name": n, "module": "soc", "file": "soc.c", "vars": {}, "line": 1, "end": 1, "calls": []}
        ix.modules["soc"] = {"phase": "DXE", "libIds": []}
        ix.fn_info["SbRead32"]["vars"] = {"Sb": "SB_ACCESS"}
        ix.fn_info["PcieRead32"]["vars"] = {"Pcie": "PCIE_ACCESS"}
        ix.fn_info["PkgCtor"]["vars"] = {"S": "STREAM"}
        ix.fn_info["OtherCtor"]["vars"] = {"S": "STREAM"}
        ix.member_assigns = [("SbRead32", "soc", "soc.c", "Sb->Access", "Read32", "SbRead32"),
                             ("PcieRead32", "soc", "soc.c", "Pcie->Access", "Read32", "PcieRead32"),
                             ("PkgCtor", "soc", "pkg.c", "S", "Open", "PkgOpen"),
                             ("OtherCtor", "soc", "other.c", "S", "Open", "OtherOpen")]
        ix.build_providers()
        self.assertEqual(ix.typed_impls("PortCaller", "REG_ACCESS", ("Read32",))[0], {"SbRead32", "PcieRead32"})
        ix.ptr_origins["RegisterAccess"].add(("soc", "SB_ACCESS"))   # Port->RegisterAccess = &Sb.Access;
        self.assertEqual(ix.typed_impls("PortCaller", "REG_ACCESS", ("Read32",), ["Port", "RegisterAccess"])[0],
                         {"SbRead32"})
        ix.fn_info["Reads"]["callAssigns"] = {"Reader": "PkgCtor"}    # Reader = PkgCtor (...);
        self.assertEqual(ix.typed_impls("Reads", "STREAM", ("Open",), ["Reader"])[0], {"PkgOpen"})
        # `Access = &Sb.Access;` then `Access->Read32 ()`
        ix.fn_info["PortCaller"]["varAssigns"] = {"Access": "Sb.Access"}
        ix.fn_info["PortCaller"]["vars"] = {"Sb": "SB_ACCESS"}
        self.assertEqual(ix.typed_impls("PortCaller", "REG_ACCESS", ("Read32",), ["Access"])[0], {"SbRead32"})
        # `Access = Controller->RegisterAccess;` then `Access->Read32 ()`: the field's origin applies.
        ix.fn_info["Reads"]["varCopies"] = {"Cfg": "Controller->RegisterAccess"}
        self.assertEqual(ix.typed_impls("Reads", "REG_ACCESS", ("Read32",), ["Cfg"])[0], {"SbRead32"})
        # Two-level chain, field set in a library the caller does not link (`Ci->CfgAccess = &mPcie[i].Access;`).
        ix.ptr_origins["CfgAccess"].add(("ctrlinfo", "PCIE_ACCESS"))
        ix.fn_info["Reads"]["varCopies"] = {"Cfg": "Handle->Controller->CfgAccess"}
        self.assertEqual(ix.typed_impls("Reads", "REG_ACCESS", ("Read32",), ["Cfg"])[0], {"PcieRead32"})
        # `SmiCtx->Cfg.CfgAccess->Read32 ()` (cast parameter, embedded struct, pointer field)
        self.assertEqual(ix.typed_impls("Reads", "REG_ACCESS", ("Read32",), ["SmiCtx", "Cfg", "CfgAccess"])[0],
                         {"PcieRead32"})
        # Field set from a function's result: `Ci->MadeAccess = GetSbAccess ();` with `return &mSb.Access;`
        ix.fn_info["GetSb"] = {"name": "GetSb", "module": "soc", "file": "soc.c", "vars": {"mSb": "SB_ACCESS"},
                               "line": 1, "end": 1, "calls": [], "returns": ["mSb.Access"]}
        ix.ptr_makers = defaultdict(set, {"MadeAccess": {("soc", "GetSb")}})
        self.assertEqual(ix.typed_impls("Reads", "REG_ACCESS", ("Read32",), ["Dev", "MadeAccess"])[0], {"SbRead32"})

    def test_object_handed_out_by_a_member_function(self):
        self.FNS = dict(self.FNS)
        ix = self.make()
        ix.structs.update({"STREAM": ["Read"], "PKG_CTX": ["Reader"], "OTHER_CTX": ["Reader"], "PKG_API": ["GetReader"]})
        ix.member_types.update({"PKG_CTX": {"Reader": "STREAM"}, "OTHER_CTX": {"Reader": "STREAM"}})
        fns = {"PkgRead": "PKG_CTX", "OtherRead": "OTHER_CTX", "PkgGetReader": "PKG_CTX", "Use": ""}
        for n, ctx in fns.items():
            self.FNS[n] = "pkg"
            ix.fn_info[n] = {"name": n, "module": "pkg", "file": "pkg.c", "line": 1, "end": 1, "calls": [],
                             "vars": {"Ctx": ctx, "Context": ctx} if ctx else {}}
        ix.modules["pkg"] = {"phase": "DXE", "libIds": []}
        ix.globals["pkg"]["mApi"] = {"type": "PKG_API", "init": ["PkgGetReader"], "file": "pkg.c", "line": 1}
        ix.fn_info["PkgGetReader"]["returns"] = ["Context->Reader"]
        ix.member_assigns = [("PkgRead", "pkg", "pkg.c", "Ctx->Reader", "Read", "PkgRead"),
                             ("OtherRead", "pkg", "pkg.c", "Ctx->Reader", "Read", "OtherRead")]
        ix.build_providers()
        use = ix.fn_info["Use"]
        use["vars"] = {"Api": "PKG_API"}
        use["memberCallAssigns"] = {"R": "Api->GetReader"}     # R = Api->GetReader (Api);
        self.assertEqual(ix.typed_impls("Use", "STREAM", ("Read",), ["R"])[0], {"PkgRead"})
        # Passed as an argument: `Check (Api->GetReader (Api));` then `Reader->Read (...)` inside Check.
        self.FNS["Check"] = "pkg"
        ix.fn_info["Check"] = {"name": "Check", "module": "pkg", "file": "pkg.c", "line": 1, "end": 1, "calls": [],
                               "vars": {"Reader": "STREAM"}, "params": ["Reader", "Size"]}
        ix.param_args = {"Check": [("Use", 0, "Api->GetReader (Api)")]}
        self.assertEqual(ix.typed_impls("Check", "STREAM", ("Read",), ["Reader"])[0], {"PkgRead"})
        # Callee copies the parameter first: `LocalReader = Reader;  LocalReader->Read (...)`.
        ix.fn_info["Check"]["varAliases"] = {"LocalReader": "Reader"}
        self.assertEqual(ix.typed_impls("Check", "STREAM", ("Read",), ["LocalReader"])[0], {"PkgRead"})
        # Caller stores the factory result first: `R = Api->GetReader (Api);  Check (R, ...)`.
        ix.param_args = {"Check": [("Use", 0, "R")]}
        self.assertEqual(ix.typed_impls("Check", "STREAM", ("Read",), ["Reader"])[0], {"PkgRead"})
        ix.param_args = {}
        self.assertEqual(ix.typed_impls("Check", "STREAM", ("Read",), ["Reader"])[0], {"PkgRead", "OtherRead"})

    def test_static_function_is_only_visible_in_its_own_file(self):
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.modules = {"drv": {"libIds": ["iolib", "util"]}, "iolib": {"libIds": []}, "util": {"libIds": []}}
        ix.funcs = defaultdict(dict, {"iolib": {"IoWrite8": ["io"]}, "util": {"IoWrite8": ["st"], "Helper": ["hp"]},
                                      "drv": {}})
        ix.fn_info = {"io": {"file": "IoLib.c"}, "st": {"file": "Misc.c", "static": True},
                      "hp": {"file": "Inline.h", "static": True}}
        self.assertEqual(ix.resolve("drv", "IoWrite8", "Reset.c"), (["io"], "exact"))
        self.assertEqual(ix.resolve("drv", "Helper", "Reset.c"), (["hp"], "exact"))
        ix.funcs["util"]["Local"] = ["st"]
        self.assertEqual(ix.resolve("util", "Local", "Misc.c"), (["st"], "exact"))
        r = cscan.scan("STATIC\nVOID\nIoWrite8 (UINT16 P)\n{\n  Out (P);\n}\nVOID G (VOID) { }\n", None)["functions"]
        self.assertEqual([f["static"] for f in r], [True, False])

    def test_console_virtual_handle_is_the_splitter(self):
        ix = self.make()
        ix.console_setters = defaultdict(int, {"con": 6, "boot": 1})
        ix.console_vars = defaultdict(set, {"user": {"TextInEx"}})
        self.assertEqual(ix.console_modules(), {"con"})
        scope = ["user"]
        self.assertTrue(ix.console_receiver("Caller", "user", ["gST", "ConOut"], scope))
        self.assertTrue(ix.console_receiver("Caller", "user", ["TextInEx"], scope))   # HandleProtocol (gST->ConsoleInHandle)
        ix.fn_info["Caller"]["varCopies"] = {"Out": "gST->ConOut"}
        self.assertTrue(ix.console_receiver("Caller", "user", ["Out"], scope))
        self.assertFalse(ix.console_receiver("Caller", "user", ["PciIo"], scope))
        # #65 (F7): the guess may never reach the splitter; its own member is taken directly.
        ix.providers = {("con", "mTextInEx", "T"): {"module": "con", "paths": {("ReadKeyStrokeEx",): "ConRead"}},
                        ("kbd", "mKbd", "T"): {"module": "kbd", "paths": {("ReadKeyStrokeEx",): "KbdRead"}}}
        ix.fp_assigns = defaultdict(list, {"ReadKeyStrokeEx": [("con", "Priv", "ConRead2", "c.c", 3, None),
                                                               ("kbd", "Dev", "KbdRead2", "k.c", 3, None)]})
        self.assertEqual(ix.console_impls("ReadKeyStrokeEx"), {"ConRead", "ConRead2"})
        # Positional private data: no member table, the splitter's function named after the member.
        ix.providers, ix.fp_assigns = {}, defaultdict(list)
        ix.fn_info.update({"ConSplitterTextInReadKeyStrokeEx": {"name": "ConSplitterTextInReadKeyStrokeEx", "module": "con"},
                           "ConSplitterTextInReadKeyStroke": {"name": "ConSplitterTextInReadKeyStroke", "module": "con"},
                           "KbdReadKeyStrokeEx": {"name": "KbdReadKeyStrokeEx", "module": "kbd"}})
        self.assertEqual(ix.console_impls("ReadKeyStrokeEx"), {"ConSplitterTextInReadKeyStrokeEx"})
        self.assertIsNotNone(indexer_mod.CONSOLE_SET.search("  gST->ConOut = &mConOut.TextOut;"))
        self.assertIsNone(indexer_mod.CONSOLE_SET.search("  if (gST->ConOut == NULL)"))

    def test_array_slot_keeps_the_object_stored_in_it(self):
        self.FNS = dict(self.FNS)
        ix = self.make()
        ix.structs.update({"RADIO_PROTOCOL": ["RadioControl"], "RADIO_DEV": ["Ptr"]})
        ix.member_types.update({"RADIO_DEV": {"Ptr": "RADIO_PROTOCOL"}})
        for n, m in (("WlanControl", "wlan"), ("BtControl", "bt"), ("Disable", "mgr")):
            self.FNS[n] = m
            ix.fn_info[n] = {"name": n, "module": m, "file": f"{m}.c", "vars": {"P": "RADIO_PROTOCOL"},
                             "line": 1, "end": 1, "calls": []}
            ix.modules[m] = {"phase": "DXE", "libIds": []}
        ix.member_assigns = [("WlanControl", "wlan", "wlan.c", "P", "RadioControl", "WlanControl"),
                             ("BtControl", "bt", "bt.c", "P", "RadioControl", "BtControl")]
        ix.instances = {"gWlanGuid": {("wlan", "P")}, "gBtGuid": {("bt", "P")}}
        ix.globals["mgr"]["mDevs"] = {"type": "RADIO_DEV", "init": None, "file": "mgr.c", "line": 1}
        ix.build_providers()
        ix.slot_origins = {("mDevs", "DEV_WLAN", "Ptr"): {"types": set(), "guids": {"gWlanGuid"}}}
        ix.pending_members = [("Disable", "mgr", "mgr.c", {"member": "RadioControl", "receiver": "mDevs[DEV_WLAN].Ptr",
                                                            "line": 3, "args": [], "op": "->"})]
        edges = []
        ix.edge = lambda src, dst, kind, conf, *a: edges.append((src, dst, kind))
        ix.unresolved = lambda *a: None
        ix.snippet = lambda *a: ""
        ix.console_setters = {}
        ix.progress = lambda *a: None
        ix.stage_members()
        self.assertEqual({d for s, d, k in edges if s == "Disable"}, {"WlanControl"})
        edges.clear()
        ix.slot_origins = {}
        ix.stage_members()
        self.assertEqual({d for s, d, k in edges if s == "Disable"}, {"WlanControl", "BtControl"})
        # Variable index: only what was stored in some slot (BT never was).
        edges.clear()
        ix.slot_origins = {("mDevs", "DEV_WLAN", "Ptr"): {"types": set(), "guids": {"gWlanGuid"}}}
        ix.pending_members[0][3]["receiver"] = "mDevs[Index].Ptr"
        ix.stage_members()
        self.assertEqual({d for s, d, k in edges if s == "Disable"}, {"WlanControl"})

    def test_own_instance_member_goes_to_its_shim(self):
        # #77: one library builds its own device object and sets the embedded PciIo.GetLocation to its own
        # shim; another library linked into the same driver calls `Acc->PciIo.GetLocation (...)` through that
        # object type: the shim, not the bus driver's GetLocation. A bare located PciIo keeps the bus driver.
        self.FNS = dict(self.FNS)
        ix = self.make()
        ix.structs.update({"ACC_PROTOCOL": ["Revision", "PciIo"], "ACC_DEV": ["Signature", "Acc"]})
        ix.member_types.update({"ACC_PROTOCOL": {"PciIo": "PCI_IO"}, "ACC_DEV": {"Acc": "ACC_PROTOCOL"}})
        for n, m, v in (("AccGetLoc", "acclib", {}), ("AccNew", "acclib", {"Dev": "ACC_DEV"}),
                        ("TrInit", "trlib", {"Acc": "ACC_PROTOCOL"}), ("TrOther", "trlib", {"PciIo": "PCI_IO"})):
            self.FNS[n] = m
            ix.fn_info[n] = {"name": n, "module": m, "file": f"{m}.c", "vars": v, "line": 1, "end": 1, "calls": []}
        ix.modules["acclib"] = {"phase": "", "libIds": []}
        ix.modules["trlib"] = {"phase": "", "libIds": []}
        ix.modules["drv"] = {"phase": "DXE", "libIds": ["acclib", "trlib"]}
        ix.member_assigns.append(("AccNew", "acclib", "acclib.c", "Dev->Acc.PciIo", "GetLocation", "AccGetLoc"))
        ix.build_providers()
        ix.pending_members = [(fn, "trlib", "trlib.c", {"member": "GetLocation", "receiver": recv, "line": 3,
                                                         "args": [], "op": op})
                              for fn, recv, op in (("TrInit", "Acc->PciIo", "."), ("TrOther", "PciIo", "->"))]
        edges = []
        ix.edge = lambda src, dst, kind, conf, *a: edges.append((src, dst, conf))
        ix.unresolved = lambda *a: None
        ix.snippet = lambda *a: ""
        ix.console_setters = {}
        ix.progress = lambda *a: None
        ix.stage_members()
        self.assertEqual({d for s, d, c in edges if s == "TrInit"}, {"AccGetLoc"})
        self.assertNotIn("AccGetLoc", {d for s, d, c in edges if s == "TrOther"})

    def test_receiver_origin_decides_between_shims(self):
        # F2a: a PciIo handed in as a parameter is a real PCI I/O protocol; another library's private
        # PCI_IO object with its own Pci.Write proves nothing about it.
        # F2b: the caller built the object with a builder that set AndThenOr8: that one, not a same-named
        # member of another structure.
        self.FNS = dict(self.FNS)
        ix = self.make()
        ix.structs["REG_ACCESS"] = ["AndThenOr8"]
        fns = (("ShimWrite", "wake", {}, []), ("WakeInit", "wake", {}, []),
               ("Hda", "audio", {"PciIo": "PCI_IO"}, ["PciIo"]),
               ("BuildSb", "sb", {}, ["Index", "Sb"]), ("SbAndThenOr8", "sb", {}, []),
               ("PcieInit", "pcie", {}, ["Cfg"]), ("PcieAndThenOr8", "pcie", {}, []),
               ("DciEn", "dci", {"Acc": "REG_ACCESS"}, ["Acc"]), ("DciInit", "pchdrv", {"SbObj": "SB_ACCESS"}, []))
        for n, m, v, params in fns:
            self.FNS[n] = m
            ix.fn_info[n] = {"name": n, "module": m, "file": f"{m}.c", "vars": v, "params": params,
                             "line": 1, "end": 1, "calls": []}
        ix.fn_info["DciInit"]["calls"] = [{"name": "BuildSb", "args": ["1", "&SbObj"], "line": 2},
                                          {"name": "DciEn", "args": ["&SbObj.Access"], "line": 3}]
        for m in ("wake", "audio", "sb", "pcie", "dci"):
            ix.modules[m] = {"phase": "", "libIds": [], "isLib": True}
        ix.modules["pchdrv"] = {"phase": "DXE", "libIds": ["wake", "audio", "sb", "pcie", "dci", "bus"]}
        ix.globals["wake"]["mXhciPciIo"] = {"type": "PCI_IO", "init": None, "file": "wake.c", "line": 1}
        ix.member_assigns += [("WakeInit", "wake", "wake.c", "mXhciPciIo.Pci", "Write", "ShimWrite"),
                              ("BuildSb", "sb", "sb.c", "Sb", "AndThenOr8", "SbAndThenOr8"),
                              ("PcieInit", "pcie", "pcie.c", "Cfg", "AndThenOr8", "PcieAndThenOr8")]
        ix.fn_info["BuildSb"]["vars"] = {"Sb": "REG_ACCESS"}
        ix.fn_info["PcieInit"]["vars"] = {"Cfg": "REG_ACCESS"}
        ix.build_providers()
        ix.pending_members = [("Hda", "audio", "audio.c", {"member": "Write", "receiver": "PciIo->Pci", "line": 3,
                                                           "args": [], "op": "."}),
                              ("DciEn", "dci", "dci.c", {"member": "AndThenOr8", "receiver": "Acc", "line": 3,
                                                         "args": [], "op": "->"})]
        edges = []
        ix.edge = lambda src, dst, kind, conf, *a: edges.append((src, dst, conf))
        ix.unresolved = lambda *a: None
        ix.snippet = lambda *a: ""
        ix.console_setters = {}
        ix.progress = lambda *a: None
        ix.stage_members()
        self.assertNotIn("ShimWrite", {d for s, d, c in edges if s == "Hda"})
        self.assertEqual({d for s, d, c in edges if s == "DciEn"}, {"SbAndThenOr8"})
        # A4: no caller; the local pointer points at a file-level object an init function built.
        ix.fn_info["DciEn"]["params"] = []
        ix.fn_info["DciEn"]["varAssigns"] = {"Acc": "(REG_ACCESS *) &mDciAccess"}
        ix.fn_info["DciInit"]["calls"] = [{"name": "BuildSb", "args": ["1", "&mDciAccess"], "line": 2}]
        ix.fn_info["DciInit"]["module"] = "dci"
        for attr in ("_assigns_by_fn", "_calls_by_arg", "_co_linked"):
            ix.__dict__.pop(attr, None)
        ix.modules["dci"]["libIds"] = ["sb", "pcie"]
        edges.clear()
        ix.stage_members()
        self.assertEqual({d for s, d, c in edges if s == "DciEn"}, {"SbAndThenOr8"})
        # Round-12 A4: a local handed to an init function that builds it and stores it in a field; another
        # function passes that field on: `Lpm: DciEn (Handle->Acc)`, `Init: BuildSb (1, Acc); Handle->Acc = (T *) Acc;`.
        ix.fn_info["DciEn"]["params"] = ["Acc"]
        ix.fn_info["DciEn"]["varAssigns"] = {}
        ix.fn_info["DciInit"]["calls"] = []
        for n, calls, params in (("Lpm", [{"name": "DciEn", "args": ["Handle->Acc"], "line": 2}], ["Handle"]),
                                 ("InitH", [{"name": "BuildSb", "args": ["1", "Acc"], "line": 2}], ["Handle", "Acc"])):
            self.FNS[n] = "dci"
            ix.fn_info[n] = {"name": n, "module": "dci", "file": f"{n}.c", "vars": {}, "params": params,
                             "line": 1, "end": 4, "calls": calls}
        ix.raw_lines["InitH.c"] = ["VOID InitH (H *Handle, SB_ACCESS *Acc) {", "  BuildSb (1, Acc);",
                                   "  Handle->Acc = (REG_ACCESS *) Acc;", "}"]
        for attr in ("_assigns_by_fn", "_calls_by_arg", "_co_linked", "_field_stores"):
            ix.__dict__.pop(attr, None)
        edges.clear()
        ix.stage_members()
        self.assertEqual({d for s, d, c in edges if s == "DciEn"}, {"SbAndThenOr8"})

    def test_conditional_duplicate_and_comment_table_names(self):
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.fn_info = {"alt": {"file": "alt.c"}, "gen": {"file": "util.c", "conditional": True},
                      "Use": {"name": "Use", "module": "m", "file": "use.c", "line": 1, "end": 3}}
        self.assertEqual(ix.certain(["gen", "alt"]), ["alt"])
        ix.modules = {"m": {"libIds": []}}
        ix.table_index = {"unused": [("table:x.h#unused", "", "x.h", [])], "mCmds": [("table:m#mCmds", "m", "use.c", [])]}
        ix.raw_lines = {"use.c": ["VOID Use (VOID) {", "  /* the unused bits */ Run (mCmds); // unused", "}"]}
        edges = []
        ix.edge = lambda src, dst, kind, conf, *a: edges.append((dst, conf))
        ix.snippet = lambda *a: ""
        ix.table_refs("Use", ix.fn_info["Use"], "m", "use.c")
        self.assertEqual(edges, [("table:m#mCmds", "exact")])
        edges.clear()
        ix.table_index["FanData"] = [("table:x.h#FanData", "", "x.h", [])]
        ix.table_index["mDrives"] = [("table:y.h#mDrives", "", "y.h", [])]
        ix.file_vars = {"use.c": {"mDrives": "DRIVE"}}
        ix.raw_lines["use.c"][1] = "  X = Policy->Fan.FanData[1]; Y = mDrives[0];"
        ix.table_refs("Use", ix.fn_info["Use"], "m", "use.c")
        self.assertEqual(edges, [])
        r = cscan.scan("#ifdef MAYBE_ALT\nVOID Gen (VOID) { }\n#endif\nVOID Alt (VOID) { }\n", {"undefined": set()})
        self.assertEqual([(f["name"], bool(f.get("conditional"))) for f in r["functions"]], [("Gen", True), ("Alt", False)])

    def test_registrations_that_never_run_are_dropped(self):
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"lib.c": ["VOID SiliconConfig (VOID)", "{", "  Notify (&mDesc);", "}",
                                  "VOID Ctor (VOID)", "{",
                                  "  Status = gBS->LocateProtocol (&gMmBaseGuid, NULL, (VOID **) &MmBase);",
                                  "  if (!EFI_ERROR (Status)) {", "    MmBase->InMm (MmBase, &InMm);", "  }",
                                  "  if (InMm) {", "    Register (Handler, &gHGuid, &H);", "  }",
                                  "  Register (Other, &gOGuid, &H);", "}"]}
        ix.fn_info = {"host": {"name": "SiliconConfig", "module": "lib", "file": "lib.c", "line": 1, "end": 4},
                      "ctor": {"name": "Ctor", "module": "lib", "file": "lib.c", "line": 5, "end": 15}}
        ix.modules = {"lib": {"isLib": True, "info": {"entry": []}}}
        ix.instances = {"gHGuid": {("x", "y")}}
        ix.reg_sites = [("host", "lib.c", 3), ("ctor", "lib.c", 12), ("ctor", "lib.c", 14)]
        ix.in_refs = {"ctor": {"someone"}}
        ix.referenced_names = {"Ctor"}
        deleted = []
        ix.conn = type("C", (), {"execute": lambda self, sql, args: deleted.append(args)})()
        ix.unresolved = lambda *a: None
        ix.prune_dead_registrations()
        self.assertEqual(deleted, [("lib.c", 3), ("lib.c", 12)])
        self.assertEqual((ix.stats["registrations.host_unreachable"], ix.stats["registrations.guard_protocol_absent"]), (1, 1))

    def test_registration_host_nothing_reaches_is_dropped(self):
        # #72: hosts are kept only when something reachable from an entry mentions them in compiled code.
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"m.c": ["#define START_LATE() LateHost ()"]}
        fns = {"Entry": ("drv", ["Init", "mDesc"]), "Init": ("drv", ["Cfg"]), "Cfg": ("drv", []),
               "DeadHost": ("drv", ["Register"]),            # its only caller sat in a dead #else branch
               "LocalHost": ("drv", ["Register"]),           # named in a local initialiser of Init's callee
               "LateHost": ("drv", ["Register"]),            # called through a macro
               "LibHost": ("lib", ["Register"]), "LibUser": ("lib", ["LibHost"]),   # linked, but nobody calls it
               "Register": ("lib", [])}
        ix.fn_info = {n: {"name": n, "module": m, "file": f"{m}.c", "idents": i} for n, (m, i) in fns.items()}
        ix.fn_info["Cfg"]["idents"] = ["LocalHost"]
        ix.modules = {"drv": {"isLib": False, "libIds": ["lib"], "info": {"entry": ["Entry"], "sources": ["m.c"]}},
                      "lib": {"isLib": True, "libIds": [], "info": {"entry": [], "sources": ["l.c"]}}}
        ix.globals = {"drv": {"mDesc": {"init": ["1", "&gGuid"]}}}
        ix.instances = {}
        ix.in_refs = {"Entry": {"drv"}}
        ix.reg_sites = [(n, f"{fns[n][0]}.c", i) for i, n in enumerate(("DeadHost", "LocalHost", "LateHost", "LibHost"))]
        deleted = []
        ix.conn = type("C", (), {"execute": lambda self, sql, args: deleted.append(args)})()
        ix.unresolved = lambda *a: None
        ix.prune_dead_registrations()
        self.assertEqual(deleted, [("drv.c", 0), ("lib.c", 3)])
        self.assertEqual(ix.stats["registrations.host_unreachable"], 2)

    def test_pei_code_never_reaches_a_dxe_implementation(self):
        ix = self.make()
        ix.modules["peim2"] = {"phase": "PEI", "libIds": []}
        self.FNS = dict(self.FNS, PeiUser="peim2")
        ix.fn_info["PeiUser"] = {"name": "PeiUser", "module": "peim2", "file": "u.c", "vars": {}, "line": 1, "end": 1,
                                 "calls": []}
        # Only a DXE driver fills PCI_ACCESS.Read here: a PEI caller gets nothing rather than a DXE function.
        self.assertEqual(ix.typed_impls("PeiUser", "PCI_IO", ("Pci", "Read"))[0], set())
        self.assertTrue(ix.typed_impls("Caller", "PCI_IO", ("Pci", "Read"))[0])

    def test_static_pointer_never_set(self):
        ix = Indexer.__new__(Indexer)
        ix.raw_lines = {"k.c": ["STATIC KEY_EX *gpKeyEx = NULL;", "VOID P (VOID) {", "  gpKeyEx->ReadKey (gpKeyEx);", "}"],
                        "j.c": ["STATIC KEY_EX *gpKeyEx = NULL;",
                                "VOID I (VOID) { gBS->LocateProtocol (&g, NULL, (VOID **) &gpKeyEx); }"]}
        self.assertTrue(ix.static_never_set("k.c", "gpKeyEx"))
        self.assertFalse(ix.static_never_set("j.c", "gpKeyEx"))

    def test_static_pointer_tested_with_and_and_zero_init(self):
        # #58: `= 0` and `X && gp` (an `&&`, not an address-of) never count as setting it.
        ix = Indexer.__new__(Indexer)
        ix.raw_lines = {"k.c": ["STATIC EFI_KEY_EX_PROTOCOL *gpKeyEx = 0;", "VOID P (VOID) {",
                                "  if (Ready && gpKeyEx != NULL) { gpKeyEx->ReadKey (gpKeyEx, &K); }", "}"],
                        "g.c": ["KEY_EX *mKey = NULL;", "VOID P (VOID) { mKey->ReadKey (mKey); }"],
                        "h.c": ["KEY_EX *mShared = NULL;", "VOID P (VOID) { mShared->ReadKey (mShared); }"],
                        "o.c": ["VOID Q (VOID) { Locate (&mShared); }"]}
        ix.fn_info = {"a": {"module": "m", "file": "g.c"}, "b": {"module": "m", "file": "h.c"},
                      "c": {"module": "m", "file": "o.c"}}
        ix.file_externs = {}
        self.assertTrue(ix.static_never_set("k.c", "gpKeyEx"))
        self.assertTrue(ix.static_never_set("g.c", "mKey", "m"))
        self.assertFalse(ix.static_never_set("h.c", "mShared", "m"))   # another file of the module sets it
        # #74: `&gp->WaitForKey` takes the address of a member: a read of gp, not a write.
        ix.raw_lines["w.c"] = ["STATIC KEY_EX *gKbdExPtr = 0;",
                               "VOID W (VOID) { Wait (1, &gKbdExPtr->WaitForKey, &I); gKbdExPtr->ReadKey (gKbdExPtr); }"]
        self.assertTrue(ix.static_never_set("w.c", "gKbdExPtr"))

    def test_extern_in_a_c_file_still_reaches_the_table(self):
        # #64: `extern T mBoardData;` in one .c, the table defined in another .c of the same module.
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.modules = {"m": {"libIds": []}}
        ix.fn_info = {"Use": {"name": "Use", "module": "m", "file": "use.c", "line": 2, "end": 4}}
        ix.table_index = {"mBoardData": [("table:m#mBoardData", "m", "data.c", [])]}
        text = "extern BOARD_DATA mBoardData;\nVOID Use (VOID) {\n  Read (&mBoardData);\n}\n"
        r = cscan.scan(text, None)
        self.assertEqual(r["externs"], ["mBoardData"])
        ix.raw_lines = {"use.c": text.splitlines()}
        ix.file_vars = {"use.c": r["fileVars"]}
        ix.file_externs = {"use.c": set(r["externs"])}
        ix.globals = {"m": {}}
        edges = []
        ix.edge = lambda src, dst, kind, conf, *a: edges.append((dst, conf))
        ix.snippet = lambda *a: ""
        ix.table_refs("Use", ix.fn_info["Use"], "m", "use.c")
        self.assertEqual(edges, [("table:m#mBoardData", "exact")])
        ix.file_externs = {}
        edges.clear()
        ix.table_refs("Use", ix.fn_info["Use"], "m", "use.c")
        self.assertEqual(edges, [])    # a real definition of that name in use.c still shadows it

    def test_device_path_filter_and_guid_field_guard(self):
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"t.c": ["VOID Find (VOID) {",
                                "  gBS->HandleProtocol (H, &gEfiDevicePathProtocolGuid, (VOID **) &Dp);",
                                "  gBS->HandleProtocol (H, &gEfiGraphicsOutputProtocolGuid, (VOID **) &mGop);", "}"],
                        "d.c": ["VOID Id (VOID) {",
                                "  if (CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoScsiInterfaceGuid) ||",
                                "      CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoUfsInterfaceGuid)) {",
                                "    DiskInfo->Inquiry (DiskInfo, B, &S);", "  }", "}"]}
        ix.fn_info = {"Find": {"module": "u", "file": "t.c", "line": 1, "end": 4},
                      "Id": {"module": "u", "file": "d.c", "line": 1, "end": 6}}
        self.assertTrue(ix.wants_device_path("t.c", "mGop"))
        self.assertFalse(ix.wants_device_path("t.c", "Dp2"))
        ix.fn_consts = {"SdInquiry": {"Interface": "EFI_DISK_INFO_SD_MMC_INTERFACE_GUID"},
                        "ScsiInquiry": {"Interface": "EFI_DISK_INFO_SCSI_INTERFACE_GUID"}}
        call = {"line": 4}
        self.assertEqual(ix.guid_field_guard("Id", "d.c", call, ["DiskInfo"], {"SdInquiry", "ScsiInquiry", "Other"}),
                         {"ScsiInquiry", "Other"})
        # F4: an earlier `if` of the same chain does not widen the guard of the branch the call is in.
        ix.raw_lines["e.c"] = ["VOID Desc (VOID) {",
                               "  if (CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoIdeInterfaceGuid) ||",
                               "      CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoAhciInterfaceGuid)) {",
                               "    DiskInfo->Identify (DiskInfo, B, &S);",
                               "  } else if (CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoScsiInterfaceGuid)) {",
                               "    DiskInfo->Inquiry (DiskInfo, B, &S);", "  }", "}"]
        ix.fn_info["Desc"] = {"module": "u", "file": "e.c", "line": 1, "end": 8}
        ix.fn_consts["AtaInquiry"] = {"Interface": "EFI_DISK_INFO_AHCI_INTERFACE_GUID"}
        self.assertEqual(ix.guid_field_guard("Desc", "e.c", {"line": 6}, ["DiskInfo"], {"AtaInquiry", "ScsiInquiry"}),
                         {"ScsiInquiry"})
        # A2: the call sits in a nested `if` without a GUID test inside the SdMmc branch.
        ix.raw_lines["n.c"] = ["VOID Desc2 (VOID) {",
                               "  if (CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoAhciInterfaceGuid)) {",
                               "    DiskInfo->Identify (DiskInfo, B, &S);",
                               "  } else if (CompareGuid (&DiskInfo->Interface, &gEfiDiskInfoSdMmcInterfaceGuid)) {",
                               "    if (DevicePathSubType (Dp) == MSG_SD_DP) {",
                               "      Status = DiskInfo->Inquiry (DiskInfo, &Cid, &Size);", "    }", "  }", "}"]
        ix.fn_info["Desc2"] = {"module": "u", "file": "n.c", "line": 1, "end": 9}
        self.assertEqual(ix.guid_field_guard("Desc2", "n.c", {"line": 6}, ["DiskInfo"], {"AtaInquiry", "SdInquiry"}),
                         {"SdInquiry"})
        self.assertEqual(indexer_mod.guid_key("gEfiDiskInfoScsiInterfaceGuid"),
                         indexer_mod.guid_key("EFI_DISK_INFO_SCSI_INTERFACE_GUID"))

    def test_always_true_wrapper_guard_prunes_the_rest(self):
        # F5: `if (IsSkuB ()) return ...;` with IsSkuB() only returning a FixedPcd built as TRUE: the rest of
        # the body never runs (its calls, table uses and strings go too).
        lib = "BOOLEAN IsSkuB (VOID)\n{\n  return FixedPcdGetBool (PcdSkuB);\n}\n"
        drv = ("EFI_STATUS Init (VOID)\n{\n  if (IsSkuB ()) {\n    return EFI_UNSUPPORTED;\n  }\n"
               "  DEBUG ((DEBUG_INFO, \"init\\n\"));\n  Program (&mTable);\n  return EFI_SUCCESS;\n}\n")
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"lib.c": lib.splitlines(), "drv.c": drv.splitlines()}
        ix.fn_info = {}
        for file, mod, text in (("lib.c", "skulib", lib), ("drv.c", "drv", drv)):
            for f in cscan.scan(text)["functions"]:
                ix.fn_info[f["name"]] = {**f, "module": mod, "file": file}
        ix.modules = {"drv": {"libIds": ["skulib"], "known": {"pcd": {"PcdSkuB": 1}}},
                      "skulib": {"libIds": [], "known": None}}
        self.assertIn("IsSkuB", ix.const_wrappers())
        ix.fold_const_guards()
        init = ix.fn_info["Init"]
        self.assertEqual(init["liveTo"], 5)
        self.assertEqual([c["name"] for c in init["calls"]], ["IsSkuB"])
        self.assertNotIn("mTable", init["idents"])
        self.assertEqual(init["strings"], [])
        # Built as FALSE: nothing is pruned.
        for f in cscan.scan(drv)["functions"]:
            ix.fn_info[f["name"]] = {**f, "module": "drv", "file": "drv.c"}
        ix.modules["drv"]["known"] = {"pcd": {"PcdSkuB": 0}}
        ix.fold_const_guards()
        self.assertNotIn("liveTo", ix.fn_info["Init"])
        self.assertIn("Program", [c["name"] for c in ix.fn_info["Init"]["calls"]])

    def test_debug_code_follows_the_property_mask(self):
        text = ("VOID F (VOID)\n{\n  DEBUG_CODE (\n    Dump (&mA);\n  );\n"
                "  DEBUG_CODE_BEGIN ();\n  Dump2 ();\n  DEBUG_CODE_END ();\n  Work ();\n}\n")
        names = lambda known: [c["name"] for c in cscan.scan(text, known)["functions"][0]["calls"]]
        # DEBUG_PROPERTY_DEBUG_CODE_ENABLED is 0x04: 0x0f keeps the blocks, 0x03 drops them.
        self.assertIn("Dump", names({"pcd": {"PcdDebugPropertyMask": "0x0f"}, "undefined": set()}))
        self.assertEqual(names({"pcd": {"PcdDebugPropertyMask": "0x03"}, "undefined": set()}), ["Work"])
        self.assertEqual(names({"pcd": {}, "defined": {"MDEPKG_NDEBUG"}, "undefined": set()}), ["Work"])
        self.assertIn("Dump2", names(None))

    def test_console_handle_copied_to_a_local(self):
        # #65: `Handle = gST->ConsoleInHandle;  HandleProtocol (Handle, &Guid, &If)` binds If to the splitter.
        r = cscan.scan("VOID W (VOID) {\n  Handle = gST->ConsoleInHandle;\n"
                       "  gBS->HandleProtocol (Handle, &gEfiSimpleTextInputExProtocolGuid, (VOID **) &If);\n"
                       "  If->ReadKeyStrokeEx (If, &K);\n}\n", None)
        self.assertEqual(r["functions"][0]["varCopies"].get("Handle", "").replace(" ", ""), "gST->ConsoleInHandle")

    def test_console_interface_kept_in_a_global_across_functions(self):
        # #65: A() opens TextInEx on gST->ConsoleInHandle into a global (directly, or through B's OUT
        # parameter); C() calls through that global: it is the console splitter's aggregate.
        text = ("EFI_KEY_EX *gKeyEx;\nEFI_KEY_EX *gKeyEx2;\n"
                "VOID A (VOID)\n{\n  EFI_HANDLE Handle;\n  Handle = gST->ConsoleInHandle;\n"
                "  gBS->HandleProtocol (Handle, &gEfiSimpleTextInputExProtocolGuid, (VOID **) &gKeyEx);\n}\n"
                "EFI_STATUS B (OUT VOID **Out)\n{\n"
                "  return gBS->HandleProtocol (gST->ConsoleInHandle, &gEfiSimpleTextInputExProtocolGuid, Out);\n}\n"
                "VOID D (VOID)\n{\n  B ((VOID **) &gKeyEx2);\n}\n"
                "VOID E (VOID)\n{\n  EFI_KEY_EX *Local;\n"
                "  gBS->HandleProtocol (gST->ConsoleInHandle, &gEfiSimpleTextInputExProtocolGuid, (VOID **) &Local);\n}\n")
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"k.c": text.splitlines()}
        ix.fn_info = {f["name"]: {**f, "module": "m", "file": "k.c"} for f in cscan.scan(text)["functions"]}
        ix.console_taint()
        self.assertEqual(ix.console_vars["m"], {"gKeyEx", "gKeyEx2"})

    def test_console_interface_forwarded_through_a_field_and_out_parameter(self):
        # Round-12 A3: hop 1 opens TextInEx on the console handle into a field, hop 2 hands that field out
        # through an OUT parameter into a global; a third function calls through the global.
        text = ("EFI_KEY_EX *mKeyEx;\n"
                "VOID Open (DEV *Dev)\n{\n"
                "  gBS->HandleProtocol (gST->ConsoleInHandle, &gEfiSimpleTextInputExProtocolGuid, (VOID **) &Dev->TextInEx);\n}\n"
                "VOID Assign (DEV *Dev, OUT VOID **Out)\n{\n  *Out = (VOID *) Dev->TextInEx;\n}\n"
                "VOID Init (DEV *Dev)\n{\n  Assign (Dev, (VOID **) &mKeyEx);\n}\n"
                "VOID Other (DEV *Dev, EFI_KEY_EX *Kb)\n{\n  Dev->KeyIn = Kb;\n}\n")
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"k.c": text.splitlines()}
        ix.fn_info = {f["name"]: {**f, "module": "m", "file": "k.c"} for f in cscan.scan(text)["functions"]}
        ix.console_taint()
        self.assertEqual(ix.console_vars["m"], {"mKeyEx"})
        self.assertIn("TextInEx", ix.console_fields())
        self.assertNotIn("KeyIn", ix.console_fields())
        ix.console_setters = {"con": 3}
        self.assertTrue(ix.console_receiver("Init", "m", ["Private", "TextInEx"], ["m"]))

    def test_field_also_located_elsewhere_is_not_console_only(self):
        # Round-12 A3 regression: a pointer field opened on the console handle and also filled by
        # LocateProtocol may be any device's; a non-console protocol on that handle is not the console.
        text = ("VOID Open (DEV *Device)\n{\n"
                "  gBS->OpenProtocol (gST->ConsoleInHandle, &gEfiAbsolutePointerProtocolGuid, (VOID **) &(Device->AbsIf), H, NULL, 1);\n"
                "  if (Device->AbsIf == NULL) {\n"
                "    gBS->LocateProtocol (&gEfiAbsolutePointerProtocolGuid, NULL, (VOID **) &(Device->AbsIf));\n  }\n}\n"
                "VOID Path (DEV *Device)\n{\n"
                "  gBS->HandleProtocol (gST->ConsoleOutHandle, &gEfiDevicePathProtocolGuid, (VOID **) &mConPath);\n}\n")
        ix = Indexer.__new__(Indexer)
        ix.stats = defaultdict(int)
        ix.raw_lines = {"a.c": text.splitlines()}
        ix.fn_info = {f["name"]: {**f, "module": "m", "file": "a.c"} for f in cscan.scan(text)["functions"]}
        ix.console_taint()
        self.assertNotIn("AbsIf", ix.console_fields())
        self.assertEqual(ix.console_vars["m"], set())

    def test_cpp_member_call_never_reaches_a_free_function(self):
        ix = self.make()
        self.assertEqual(ix.untyped_impls("CppCaller", "ui.cpp", ["mSpin"], "SetStyle"), set())
        self.assertEqual(ix.untyped_impls("Caller", "user.c", ["mOps"], "SetStyle"), {"SetStyle"})
        ix.class_fields = {"CPage": {"mSpin": "CInput"}}
        ix.class_bases = {"CPage": ["CFrame"]}
        self.assertEqual(ix.chain_type(ix.fn_info["CppCaller"], "ui.cpp", "mSpin"), "CInput")

    def test_cpp_calls_stay_on_the_inheritance_chain(self):
        ix = self.make()
        ix.class_bases = {"CScrollableText": ["CLabel"], "CLabel": ["CText"], "CText": ["CControl"],
                          "CPage": ["CFrame"], "CFrame": ["CContainer"], "CItemList": ["CContainer"]}
        ix.fn_info = {"caller": {"name": "CScrollableText::Paint", "module": "m1"},
                      "page": {"name": "CPage::KeyPress", "module": "m1"},
                      "free": {"name": "SetStyle", "module": "m1"},
                      "frame": {"name": "CFrame::DrawBackground", "module": "m1"},
                      "ctrl": {"name": "CControl::DrawBackground", "module": "m1"},
                      "items": {"name": "CItemList::SetFocusIntoContainer", "module": "m1"},
                      "cont": {"name": "CContainer::SetFocusIntoContainer", "module": "m1"},
                      "style": {"name": "CCheckBox::SetStyle", "module": "m1"}}
        ix.modules["m1"] = {"phase": "DXE", "libIds": []}
        self.assertEqual(ix.scope_methods("caller", "DrawBackground", ["frame", "ctrl"]), ["ctrl"])
        self.assertEqual(ix.scope_methods("caller", "DrawBackground", ["frame"]), [])
        self.assertEqual(ix.scope_methods("page", "SetFocusIntoContainer", ["items", "cont"]), ["cont"])
        self.assertEqual(ix.scope_methods("free", "SetStyle", ["free", "style"]), ["free"])
        ix.funcs = {"m1": {"CCheckBox::SetStyle": ["style"]}}
        ix.class_bases["CCheckBox"] = ["CControl"]
        self.assertEqual(ix.method_lookup("m1", "CCheckBox", "SetStyle"), {"style"})
        self.assertEqual(ix.method_lookup("m1", "CCheckBox", "Missing"), set())


class PackageCopyTests(unittest.TestCase):
    def test_dec_copy_is_chosen_by_built_infs_or_packages_path(self):
        from code_flow import sources
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for tree in ("TreeA", "TreeB"):
                (repo / tree / "MdePkg" / "Library" / "X").mkdir(parents=True)
                (repo / tree / "MdePkg" / "MdePkg.dec").write_text("[Defines]\n", encoding="utf-8")
            built = repo / "TreeB" / "MdePkg" / "Library" / "X" / "X.inf"
            built.write_text("[Defines]\n", encoding="utf-8")
            indexer = Indexer.__new__(Indexer)
            indexer.warnings = []
            indexer.modules = {"m": {"inf": built.resolve()}}
            indexer.finder = sources.InfFinder(repo)
            self.assertEqual(indexer.pick_dec("MdePkg/MdePkg.dec"), (repo / "TreeB/MdePkg/MdePkg.dec").resolve())
            indexer.modules = {}
            self.assertIsNone(indexer.pick_dec("MdePkg/MdePkg.dec"))
            self.assertTrue(indexer.warnings)
            indexer.finder = sources.InfFinder(repo, ["TreeA"])
            self.assertEqual(indexer.pick_dec("MdePkg/MdePkg.dec"), (repo / "TreeA/MdePkg/MdePkg.dec").resolve())


class MacroAndCallbackTests(unittest.TestCase):
    def test_dsc_defines_follow_include_and_keep_user_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Inc.dsc").write_text("DEFINE SI_PKG = Silicon/$(CHIP)Pkg\n", encoding="utf-8")
            (root / "P.dsc").write_text("[Defines]\n  PLATFORM_NAME = P\n  DEFINE CHIP = Nova\n"
                                        "  DEFINE BOARD = Old\n!include Inc.dsc\n", encoding="utf-8")
            macros = edkparse.parse_dsc_defines(root / "P.dsc", [root], {"BOARD": "New"})
            self.assertEqual((macros["SI_PKG"], macros["BOARD"], macros["PLATFORM_NAME"]),
                             ("Silicon/NovaPkg", "New", "P"))

    def test_dec_path_expands_or_falls_back_to_tail(self):
        indexer = Indexer.__new__(Indexer)
        indexer.warnings, indexer._macros = [], {"SI_PKG": "Silicon/NovaPkg"}
        self.assertEqual(indexer.dec_path("$(SI_PKG)/SiPkg.dec"), "Silicon/NovaPkg/SiPkg.dec")
        self.assertEqual(indexer.dec_path("$(NOPE)/Board/BoardPkg.dec"), "Board/BoardPkg.dec")
        self.assertIsNone(indexer.dec_path("$(BOARD_PKG_DEC)"))
        self.assertIn("--define", indexer.warnings[0])

    def test_callback_arg_skips_tpl_and_null(self):
        indexer = Indexer.__new__(Indexer)
        indexer.stats = __import__("collections").defaultdict(int)
        self.assertEqual(indexer.callback_arg(["EVT_NOTIFY_SIGNAL", "TPL_CALLBACK", "OnEvent", "NULL"], 2), "OnEvent")
        self.assertEqual(indexer.callback_arg(["TPL_NOTIFY", "OnEvent", "NULL"], 0), "OnEvent")
        self.assertIsNone(indexer.callback_arg(["&gGuid", "NULL", "&Reg"], 1))

    def test_finish_publishes_new_db_even_if_old_one_is_held(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            folder = platforms.folder(data, "P")
            folder.mkdir(parents=True)
            (folder / "flow.db").write_text("old")
            (folder / "flow.db.tmp").write_text("new")
            # A reader holding the old file on Windows makes unlink fail: publishing must still work.
            with mock.patch.object(Path, "unlink", side_effect=PermissionError):
                result = indexer_mod.finish(platforms.db_path(data, "P"))
            self.assertEqual(platforms.db_path(data, "P").read_text(), "new")
            self.assertTrue((folder / "flow.db").exists())
            self.assertEqual(result["removed"], [])
            (folder / "flow.db.tmp").write_text("newer")
            first = result["finished"]
            result = indexer_mod.finish(platforms.db_path(data, "P"))
            self.assertEqual(platforms.db_path(data, "P").read_text(), "newer")
            # Round-12 B: the previous index stays for before/after comparisons; the legacy flow.db goes.
            self.assertEqual(sorted(p.name for p in folder.glob("flow*.db")), sorted([first, result["finished"]]))
            self.assertEqual(result["kept"], [first])
            (folder / "flow.db.tmp").write_text("newest")
            result = indexer_mod.finish(platforms.db_path(data, "P"), keep=1)
            self.assertEqual(sorted(p.name for p in folder.glob("flow*.db")), [result["finished"]])
            with self.assertRaises(ToolError):
                indexer_mod.finish(platforms.db_path(data, "P"))

    def test_scanner_keeps_one_side_of_unbalanced_if_else(self):
        result = cscan.scan("VOID A (VOID)\n{\n#if X\n  if (P) {\n#else\n  if (Q) {\n#endif\n    Foo ();\n  }\n}\n"
                            "#ifdef B\nVOID B1 (VOID) { Bar (); }\n#else\nVOID B2 (VOID) { Baz (); }\n#endif\n"
                            "VOID After (VOID) { Qux (); }\n")
        self.assertEqual([(f["name"], f["line"], f["end"]) for f in result["functions"]],
                         [("A", 1, 10), ("B1", 12, 12), ("B2", 14, 14), ("After", 16, 16)])

    def test_callback_position_by_argument_count(self):
        indexer = Indexer.__new__(Indexer)
        indexer.stats = __import__("collections").defaultdict(int)
        indexer.rule_by_name = {"AddHandler": {"name": "AddHandler", "edge": "notify", "fnArg": 4,
                                               "fnArgByCount": {"3": 1}, "event": "Ui"}}
        indexer.rules = {}
        seen = []
        indexer.snippet = lambda *a: ""
        indexer.node = lambda nid, *a, **k: nid
        indexer.notify_edge = lambda fid, module, file, line, snip, node, fn, kind: seen.append(fn)
        indexer.apply_rule("f", "m", "a.c", "AddHandler", ["Click", "OnClick", "NULL"], 1, True, "Ctrl")
        indexer.apply_rule("f", "m", "a.c", "AddHandler", ["1", "2", "3", "Click", "OnPage", "NULL"], 2, True, "Mgr")
        indexer.apply_rule("f", "m", "a.c", "AddHandler", ["1", "2"], 3, True, "Mgr")
        self.assertEqual(seen, ["OnClick", "OnPage"])
        self.assertEqual(indexer.stats["notify.arg_missing"], 1)


class IndexTests(Base):
    def test_only_build_set_is_indexed(self):
        files = {r["file"] for r in self.flow.conn.execute("SELECT file FROM nodes")}
        self.assertFalse(any(f and f.startswith("PlatformB/") for f in files))
        self.assertEqual(self.flow.resolve_module("CpuDxe")[0]["otherCopies"], 1)

    def test_function_pointer_protocol_call_is_found(self):
        callers = self.flow.callers("InitializeCpu")["results"]
        via = [r for r in callers if r["kind"] == "calls_via_protocol"]
        self.assertEqual(via[0]["node"]["name"], "TimerDriverInitialize")
        self.assertEqual(via[0]["confidence"], "rule")

    def test_library_call_and_trace(self):
        callees = self.flow.callees("InitializeCpu")["results"]
        self.assertEqual(callees[0]["node"]["name"], "SampleLibHelper")
        path = self.flow.trace("TimerDriverInitialize", "SampleLibInner")["paths"][0]
        self.assertEqual([p["name"] for p in path],
                         ["TimerDriverInitialize", "InitializeCpu", "SampleLibHelper", "SampleLibInner"])

    def test_protocol_flow(self):
        flow = self.flow.protocol_flow("gEfiCpuArchProtocolGuid")
        self.assertEqual(flow["installedBy"][0]["node"]["name"], "InitializeCpuDxe")
        self.assertEqual(flow["locatedBy"][0]["node"]["name"], "TimerDriverInitialize")
        self.assertIn("InitializeCpu", [e["node"]["name"] for e in flow["implementedBy"]])
        self.assertEqual(flow["dependedOnBy"][0]["node"]["name"], "TimerDxe")

    def test_ppi_notify_event_and_pcd(self):
        ppi = self.flow.protocol_flow("gSampleMemoryPpiGuid")
        self.assertEqual(ppi["installedBy"][0]["node"]["name"], "PlatPeiEntry")
        self.assertEqual(ppi["implementedBy"][0]["node"]["name"], "PlatGetMemorySize")
        notify = self.flow.protocol_flow("gSampleEndOfPeiPpiGuid")
        self.assertEqual(notify["notifies"][0]["node"]["name"], "PlatEndOfPeiCallback")
        event = self.flow.get_node("event:ReadyToBoot")
        self.assertEqual(event["outgoing"][0]["node"]["name"], "OnReadyToBoot")
        pcd = self.flow.get_node("pcd:PcdSampleCpuMode")
        self.assertEqual(pcd["incoming"][0]["node"]["name"], "InitializeCpuDxe")

    def test_find_entry_uses_debug_strings(self):
        result = self.flow.find_entry("end of PEI")["results"]
        self.assertEqual(result[0]["name"], "PlatEndOfPeiCallback")
        self.assertEqual(result[0]["position"], "PEI › PlatPei › PlatEndOfPeiCallback")

    def test_dispatch_from_fdf_and_children(self):
        kids = self.flow.children("phase:DXE")
        self.assertEqual([n["name"] for n in kids["nodes"]], ["CpuDxe", "TimerDxe"])
        # The page marks the phase's first and last module even when only one page is loaded.
        self.assertEqual((kids["total"], kids["first"]["name"], kids["last"]["name"]), (2, "CpuDxe", "TimerDxe"))
        page = self.flow.children("phase:DXE", limit=1)
        self.assertTrue(page["more"])
        self.assertEqual(page["last"]["name"], "TimerDxe")

    def test_macro_dec_paths_are_resolved(self):
        self.assertFalse([w for w in self.meta["warnings"] if "DEC" in w], self.meta["warnings"])
        self.assertIn("gSamplePlatformGuid", self.indexer.decinfo)   # $(PLAT_PKG) from PlatformA.dsc
        self.assertIn("gSampleIoProtocolGuid", self.indexer.decinfo)  # $(UNSET)/MdePkg/MdePkg.dec by tail

    def test_local_rules_file(self):
        self.assertEqual(len(self.meta["rules"]), 2)
        notifies = self.flow.protocol_flow("gSampleIoProtocolGuid")["notifies"]
        self.assertEqual([e["node"]["name"] for e in notifies], ["OnSampleHandler"])

    def test_nested_member_calls(self):
        bound = [r for r in self.flow.callers("SamplePciRead")["results"] if r["kind"] != "implemented_by"]
        self.assertEqual([(r["node"]["name"], r["confidence"]) for r in bound], [("TimerDriverInitialize", "rule")])
        unbound = [r for r in self.flow.callers("SampleMemWrite")["results"] if r["kind"] != "implemented_by"]
        self.assertEqual([(r["node"]["name"], r["confidence"]) for r in unbound], [("TimerDriverInitialize", "guess")])
        self.assertEqual([r for r in self.flow.callers("SamplePciWrite")["results"] if r["kind"] != "implemented_by"], [])

    def test_driver_binding_helper_links_start(self):
        callers = self.flow.callers("CpuBindingStart")["results"]
        self.assertEqual(callers[0]["node"]["id"], "guid:gEfiDriverBindingProtocolGuid")
        self.assertIn("InitializeCpuDxe",
                      [e["node"]["name"] for e in self.flow.protocol_flow("gEfiDriverBindingProtocolGuid")["installedBy"]])

    def test_implemented_by_snippet_is_source_text(self):
        rows = self.flow.conn.execute("SELECT snippet FROM edges WHERE kind='implemented_by'").fetchall()
        self.assertIn("EFI_CPU_ARCH_PROTOCOL  gCpu = {", [r[0] for r in rows])

    def test_find_entry_searches_tables_and_defines(self):
        by_value = self.flow.find_entry("0x0A51")
        self.assertEqual(by_value["defines"][0]["name"], "SAMPLE_PID_CERT")
        table = next(r for r in by_value["results"] if r["kind"] == "table")
        self.assertEqual((table["name"], table["position"]), ("mSampleMap", "DXE › CpuDxe › mSampleMap"))
        self.assertIn("BootCert", table["strings"][0])
        names = {r["name"] for r in self.flow.find_entry("0xB72")["results"]}
        self.assertTrue({"mSampleMap", "mSampleDefaults"} <= names, names)  # 0x00000B72 and 0x0B72
        header_table = self.flow.lookup("table:MdePkg/Include/Protocol/SampleIo.h#mSampleDefaults")
        self.assertTrue(any("0x0B72" in l for l in self.flow.read_code(header_table["id"])["lines"]))
        self.assertNotIn("mSampleMap", {r["name"] for r in self.flow.find_entry("12")["results"]})
        # #71: the PCD value the build used, straight from the module's AutoGen.h (no `Pcd` prefix needed).
        pcd = self.flow.find_entry("0x1234")["defines"]
        self.assertTrue(any(d["name"] == "_PCD_VALUE_SampleTimerTicks" for d in pcd), pcd)

    def test_values_wider_than_int64(self):
        masks = self.flow.find_entry("0xFFFFFFFFFFFFFFFF")
        self.assertIn("SAMPLE_ALL_ONES", [d["name"] for d in masks["defines"]])
        self.assertIn("mSampleMasks", {r["name"] for r in masks["results"]})
        self.assertIn("mSampleMasks", {r["name"] for r in self.flow.find_entry("0x8000000000000000")["results"]})
        wide = self.flow.conn.execute("SELECT num FROM defines WHERE name='SAMPLE_TOO_WIDE'").fetchone()
        self.assertIsNone(wide[0])  # indexed by name, just not searchable by value

    def edges_between(self, src_name, dst_name, kind):
        return self.flow.conn.execute(
            "SELECT e.confidence FROM edges e JOIN nodes a ON a.id=e.src JOIN nodes b ON b.id=e.dst "
            "WHERE a.name=? AND b.name=? AND e.kind=?", (src_name, dst_name, kind)).fetchall()

    def test_member_call_checks_receiver_type(self):
        self.assertEqual(self.edges_between("UseMemoryManager", "BufferManagerAllocate", "calls_via_protocol"), [])
        self.assertEqual([r[0] for r in self.edges_between("UseBufferManager", "BufferManagerAllocate", "calls_via_protocol")],
                         ["rule"])

    def test_asm_function_is_indexed_and_called(self):
        node = self.flow.conn.execute("SELECT file, attrs FROM nodes WHERE kind='function' AND name='CpuSleep'").fetchone()
        self.assertTrue(node[0].endswith("X64/CpuSleep.nasm"))
        self.assertIn("asm", node[1])
        self.assertEqual(len(self.edges_between("IdleCpu", "CpuSleep", "calls")), 1)

    def test_source_found_through_packages_path(self):
        node = self.flow.conn.execute("SELECT file FROM nodes WHERE name='CpuOverrideHook'").fetchone()
        self.assertEqual(node[0], "Override/PlatformA/CpuDxe/CpuOverride.c")
        self.assertEqual(self.meta["stats"]["sources.packages_path"], 1)

    def test_project_defines_prune_dead_branches(self):
        called = {r[0] for r in self.flow.conn.execute(
            "SELECT b.name FROM edges e JOIN nodes a ON a.id=e.src JOIN nodes b ON b.id=e.dst "
            "WHERE a.name='ConfigPaths' AND e.kind='calls'")}
        self.assertEqual(called, {"LevelTwo"})

    def test_read_code_is_limited_to_build_set(self):
        code = self.flow.read_code("InitializeCpu")
        self.assertTrue(any("InitializeCpu (" in line for line in code["lines"]))
        with self.assertRaises(Exception):
            self.flow.read_code(file="PlatformB/CpuDxe/CpuDxe.c")


    def test_data_tables_are_connected(self):
        tid = "table:PlatformA/TimerDxe/TimerDxe.inf@X64#mTimer"
        users = [n["name"] for _, n in self.flow.edges(tid, "in", ["uses_table"])[0]]
        self.assertIn("TimerDriverInitialize", users)
        listed = [n["name"] for _, n in self.flow.edges(tid, "out", ["table_fn"])[0]]
        self.assertIn("TimerDriverSetTimerPeriod", listed)


class BootlogTests(Base):
    def test_bootlog_reorders_dispatch(self):
        result = bootlog.import_log(self.data, "PlatformA", SAMPLE / "bootlog.txt")
        self.assertEqual(result["matched"], 3)
        flow = Flow(self.data, "PlatformA")
        try:
            self.assertEqual([n["name"] for n in flow.children("phase:DXE")["nodes"]], ["TimerDxe", "CpuDxe"])
        finally:
            flow.close()


class Release060Tests(Base):
    """0.6.0 review fixes."""

    def test_reset_in_pei_starts_a_new_boot(self):
        from code_flow import boots
        lines = []
        for _ in range(3):
            lines += ["Loading PEIM at 0x1 EntryPoint=0x2 PcdPeim.efi", "Loading PEIM at 0x1 EntryPoint=0x2 MemInit.efi",
                      "hang"]
        self.assertEqual(boots.split_boots(lines)["count"], 3)

    def test_log_context_resets_at_a_new_boot(self):
        text = (SAMPLE / "bootlog.txt").read_text(encoding="utf-8")
        result = self.flow.map_log(text + text, compact=True)
        loads = [line for line in result["lines"] if line["kind"] == "load"]
        self.assertEqual(len(loads), 6)
        state = result["state"]
        self.assertTrue(state["dxe"])
        # The second boot's DXE drivers resolve exactly like the first boot's.
        names = [result["nodes"][line["id"]]["name"] for line in loads]
        self.assertEqual(names[:3], names[3:])
        _, state = __import__("code_flow.logmap", fromlist=["x"]).map_lines(
            __import__("code_flow.logmap", fromlist=["x"]).matcher_for(self.flow.conn, self.flow.db_file),
            ["Loading PEIM at 0x00000FF0000 EntryPoint=0x00000FF0100 PlatPei.efi"], 1, state)
        self.assertFalse(state["dxe"])
        self.assertEqual(len(state["seen"]), 1)

    def test_search_treats_underscore_literally(self):
        self.assertFalse([r for r in self.flow.search("Timer_") if r["name"] == "TimerDxe"])
        self.assertTrue(self.flow.search("TimerDxe"))
        self.assertFalse(self.flow.search_files("Timer_c"))

    def test_bootlog_keeps_unlogged_modules_in_their_phase(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, repo = Path(tmp) / "data", make_repo(Path(tmp))
            platforms.add(data, "P", repo, "_build/PlatformA/DEBUG_SAMPLE", "PlatformA/PlatformA.fdf",
                          packages_path="Override")
            Indexer(platforms.get(data, "P"), platforms.db_path(data, "P")).run()
            before = platforms.db_path(data, "P")
            result = bootlog.import_log(data, "P", text="Loading driver at 0x1 EntryPoint=0x2 CpuDxe.efi\n", label="x.log")
            self.assertEqual(result["matched"], 1)
            after = platforms.db_path(data, "P")
            self.assertNotEqual(before, after)        # a new file, the open one is not rewritten
            flow = Flow(data, "P")
            try:
                rows = flow.conn.execute("SELECT phase FROM dispatch ORDER BY seq").fetchall()
                phases = [r["phase"] for r in rows]
                self.assertEqual(phases, sorted(phases, key=["SEC", "PEI", "DXE", "SMM", "BDS"].index))
                self.assertEqual([n["name"] for n in flow.children("phase:DXE")["nodes"]], ["CpuDxe", "TimerDxe"])
            finally:
                flow.close()
            row = platforms.list_all(data)[0]
            self.assertEqual((row["bootlog"]["modules"], row["bootlog"]["name"]), (1, "x.log"))
            self.assertEqual(row["index"]["orderSource"], "bootlog")

    def test_index_lock_keeps_a_second_run_out(self):
        from code_flow.paths import IndexLock
        folder = platforms.folder(self.data, "PlatformA")
        with IndexLock(folder):
            with self.assertRaises(ToolError) as caught:
                Indexer(platforms.get(self.data, "PlatformA"), platforms.db_path(self.data, "PlatformA")).run()
            self.assertEqual(caught.exception.code, "JOB_BUSY")
        # A lock left by a process that is gone is taken over.
        (folder / "index.lock").write_text(json.dumps({"pid": 999999999}), encoding="utf-8")
        with IndexLock(folder):
            pass
        self.assertFalse((folder / "index.lock").exists())

    def test_cancel_stops_the_run_and_keeps_the_index(self):
        import threading
        before = platforms.db_path(self.data, "PlatformA")
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ToolError) as caught:
            Indexer(platforms.get(self.data, "PlatformA"), before, cancel=stop).run()
        self.assertEqual(caught.exception.code, "CANCELLED")
        self.assertEqual(platforms.db_path(self.data, "PlatformA"), before)
        self.assertFalse(list(platforms.folder(self.data, "PlatformA").glob("*.tmp")))

    def test_git_head_reads_packed_refs_and_worktrees(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "r"
            (repo / ".git").mkdir(parents=True)
            (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
            (repo / ".git" / "packed-refs").write_text("# pack-refs\n" + "a" * 40 + " refs/heads/main\n")
            self.assertEqual(platforms.git_head(repo), "a" * 12)
            wt = Path(tmp) / "wt"
            gd = repo / ".git" / "worktrees" / "wt"
            gd.mkdir(parents=True)
            (gd / "HEAD").write_text("ref: refs/heads/main\n")
            (gd / "commondir").write_text("../..\n")
            wt.mkdir()
            (wt / ".git").write_text(f"gitdir: {gd}\n")
            self.assertEqual(platforms.git_head(wt), "a" * 12)

    def test_list_survives_a_broken_platform_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "platforms" / "Bad").mkdir(parents=True)
            (data / "platforms" / "Bad" / "platform.json").write_text("{oops")
            rows = platforms.list_all(data)
            self.assertEqual((rows[0]["name"], rows[0]["error"]["code"]), ("Bad", "INVALID_JSON"))

    def test_list_reports_index_details(self):
        row = [r for r in platforms.list_all(self.data) if r["name"] == "PlatformA"][0]
        self.assertTrue(row["index"]["createdAt"])
        self.assertGreater(row["index"]["counts"]["functions"], 0)
        self.assertIn(row["index"]["orderSource"], platforms.ORDER_SOURCES)

    def test_add_again_asks_for_confirmation_in_plain_words(self):
        record = platforms.get(self.data, "PlatformA")
        with self.assertRaises(ToolError) as caught:
            platforms.add(self.data, "PlatformA", record["repo"], record["buildDir"])
        self.assertEqual(caught.exception.code, "CONFIRM_REQUIRED")
        self.assertIn("覆蓋", str(caught.exception))

    def test_mcp_list_platforms_has_index_details(self):
        server = mcp_server.Server(self.data)
        rows = server.call("list_platforms", {})
        row = [r for r in rows if r["name"] == "PlatformA"][0]
        self.assertIn("createdAt", row)
        self.assertIn("stale", row)

    def test_open_ro_handles_special_characters_in_the_path(self):
        from code_flow import db
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "a#b?c%d"
            folder.mkdir()
            target = folder / "x.db"
            shutil.copyfile(platforms.db_path(self.data, "PlatformA"), target)
            conn = db.open_ro(target)
            try:
                self.assertTrue(conn.execute("SELECT count(*) FROM nodes").fetchone()[0])
            finally:
                conn.close()

    def test_read_code_reports_a_deleted_file(self):
        flow = Flow(self.data, "PlatformA")
        try:
            row = flow.conn.execute("SELECT file FROM nodes WHERE kind='function' LIMIT 1").fetchone()
            path = Path(flow.platform["repo"]) / row["file"]
            saved = path.read_bytes()
            path.unlink()
            try:
                with self.assertRaises(ToolError) as caught:
                    flow.read_code(file=row["file"])
                self.assertEqual(caught.exception.code, "SOURCE_MISSING")
            finally:
                path.write_bytes(saved)
        finally:
            flow.close()


class McpTests(Base):
    def test_initialize_list_and_call(self):
        server = mcp_server.Server(self.data)
        self.addCleanup(server.close)
        call = lambda m, p=None: server.dispatch(m, p or {})  # noqa: E731
        self.assertEqual(call("initialize", {"protocolVersion": "2025-06-18"})["serverInfo"]["name"], "code-flow")
        names = [t["name"] for t in call("tools/list")["tools"]]
        self.assertIn("find_entry", names)
        out = call("tools/call", {"name": "callers", "arguments": {"node": "InitializeCpu"}})
        self.assertNotIn("isError", out)
        self.assertIn("TimerDriverInitialize", out["content"][0]["text"])
        mapped = call("tools/call", {"name": "map_log", "arguments": {"log": "CpuDxe ReadyToBoot callback\n"}})
        self.assertIn("OnReadyToBoot", mapped["content"][0]["text"])
        route = json.loads(call("tools/call", {"name": "boot_paths", "arguments": {"node": "SampleLibInner"}})["content"][0]["text"])
        self.assertEqual(route["paths"][0]["nodes"][-1]["name"], "SampleLibInner")
        found = json.loads(call("tools/call", {"name": "search_files", "arguments": {"q": "TimerStrings.uni"}})["content"][0]["text"])
        self.assertEqual((found["files"], found["note"]["code"]), ([], "type_not_indexed"))
        bad = call("tools/call", {"name": "callers", "arguments": {"node": "NoSuchFunction"}})
        self.assertTrue(bad["isError"])

    def test_stdio_roundtrip(self):
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "find_entry", "arguments": {"keywords": "ReadyToBoot"}}}]
        proc = subprocess.run([sys.executable, str(ROOT / "mcp_server.py"), "--data-dir", str(self.data)],
                              input="\n".join(json.dumps(x) for x in lines) + "\n", capture_output=True,
                              text=True, encoding="utf-8", timeout=60)
        replies = [json.loads(x) for x in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2])
        self.assertIn("OnReadyToBoot", replies[1]["result"]["content"][0]["text"])


class WebTests(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.proc = subprocess.Popen([sys.executable, str(ROOT / "code_flow" / "web.py"), "--data-dir", str(cls.data),
                                     "--port", "0"], stdout=subprocess.PIPE, text=True)
        line = cls.proc.stdout.readline().strip()
        cls.port = int(line.rsplit(":", 1)[1])

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(10)
        cls.proc.stdout.close()
        super().tearDownClass()

    def request(self, method, path, body=None, headers=None, *, port=None):
        conn = http.client.HTTPConnection("127.0.0.1", port or self.port, timeout=10)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = json.loads(resp.read() or b"null") if resp.getheader("Content-Type", "").startswith("application/json") else None
        conn.close()
        return resp.status, data

    def test_health_and_children(self):
        status, data = self.request("GET", "/api/health")
        self.assertEqual((status, data["id"]), (200, "code-flow"))
        status, data = self.request("GET", "/api/platforms")
        self.assertEqual((status, data["graphQueries"]), (200, True))
        status, data = self.request("GET", "/api/children?platform=PlatformA&node=phase:PEI")
        self.assertEqual(data["nodes"][0]["name"], "PlatPei")
        status, data = self.request("GET", "/api/children?platform=PlatformA&node=phase:DXE&limit=1")
        self.assertEqual((len(data["nodes"]), data["more"]), (1, True))
        status, data = self.request("GET", "/api/children?platform=PlatformA&node=phase:DXE&limit=0")  # no limit
        self.assertEqual((len(data["nodes"]), data["more"]), (2, False))

    def test_bad_numbers_are_400(self):
        status, data = self.request("GET", "/api/children?platform=PlatformA&node=phase:DXE&offset=abc")
        self.assertEqual((status, data["error"]["code"]), (400, "INVALID_ARGUMENTS"))

    def test_remove_platform_and_stop_without_job(self):
        headers = {"Content-Type": "application/json", "X-Toolbox-Request": "1"}
        record = platforms.get(self.data, "PlatformA")
        body = json.dumps({"name": "Temp", "repo": record["repo"], "buildDir": record["buildDir"]}).encode()
        status, data = self.request("POST", "/api/platforms", body, headers)
        self.assertEqual(status, 200)
        status, data = self.request("POST", "/api/platforms", body, headers)
        self.assertEqual((status, data["error"]["code"]), (409, "CONFIRM_REQUIRED"))
        status, data = self.request("POST", "/api/platforms/remove", json.dumps({"name": "Temp"}).encode(), headers)
        self.assertEqual(status, 400)
        status, data = self.request("POST", "/api/platforms/remove",
                                    json.dumps({"name": "Temp", "confirm": True}).encode(), headers)
        self.assertEqual((status, data["removed"]), (200, "Temp"))
        status, data = self.request("POST", "/api/index/stop", b"{}", headers)
        self.assertEqual(status, 409)

    def test_stats_has_order_source(self):
        status, data = self.request("GET", "/api/stats?platform=PlatformA")
        self.assertIn(data["stats"]["orderSource"], platforms.ORDER_SOURCES)

    def test_stats_reports_phase_sizes_for_overview(self):
        status, data = self.request("GET", "/api/stats?platform=PlatformA")
        self.assertEqual(status, 200)
        phases = data["stats"]["phases"]
        self.assertEqual((phases["DXE"]["modules"], phases["PEI"]["modules"]), (2, 1))
        self.assertGreater(phases["DXE"]["functions"], 0)

    def test_node_lists_unresolved_calls_inside_function(self):
        status, data = self.request("GET", "/api/node?platform=PlatformA&node=UseMemoryManager")
        self.assertEqual(status, 200)
        self.assertEqual([(u["name"], u["reason"]) for u in data["node"]["unresolved"]],
                         [("Manager->Allocate", "member_type_mismatch")])
        status, data = self.request("GET", "/api/node?platform=PlatformA&node=IdleCpu")
        self.assertEqual(data["node"]["unresolved"], [])

    def test_logmap_points_each_line_at_its_code(self):
        log = ("Loading PEIM at 0x00FF000000 EntryPoint=0x00FF001000 PlatPei.efi\r\n"
               "PlatPei end of PEI\r\n"
               "Loading driver at 0x7E000000 EntryPoint=0x7E001000 CpuDxe.efi\n"
               "unrelated noise line\n"
               "[12.5] CPU arch InitializeCpu type 3\n"
               "ASSERT [CpuDxe] d:\\work\\PlatformA\\CpuDxe\\CpuMemory.c(37): Manager != NULL\n")
        headers = {"Content-Type": "application/json", "X-Toolbox-Request": "1"}
        body = json.dumps({"platform": "PlatformA", "text": log, "compact": False}).encode()
        status, data = self.request("POST", "/api/logmap", body=body, headers=headers)
        self.assertEqual(status, 200)
        got = {item["n"]: (item["kind"], item["node"]["name"]) for item in data["lines"]}
        self.assertEqual(got, {1: ("load", "PlatPei"), 2: ("string", "PlatEndOfPeiCallback"),
                               3: ("load", "CpuDxe"), 5: ("string", "InitializeCpu"),
                               6: ("assert", "UseMemoryManager")})
        cpu = next(item for item in data["lines"] if item["n"] == 5)
        self.assertEqual((cpu["at"], cpu["sure"], cpu["phase"]), ("PlatformA/CpuDxe/CpuDxe.c:23", True, "DXE"))
        self.assertEqual((data["total"], data["matched"]), (6, 5))
        # The page sends a long log in pieces, compact: ids only, each node once, the running module carried on.
        rows, nodes, state, first = [], {}, None, 1
        for piece in (log.splitlines()[:3], log.splitlines()[3:]):
            body = json.dumps({"platform": "PlatformA", "text": "\n".join(piece), "first": first,
                               "state": state}).encode()
            status, part = self.request("POST", "/api/logmap", body=body, headers=headers)
            self.assertEqual(status, 200)
            self.assertNotIn("node", part["lines"][0])
            for item in part["lines"]:
                item["id"] = part["nodes"][item["id"]]["id"]
                if "module" in item:
                    item["module"] = part["nodes"][item["module"]]["id"]
                rows.append(item)
                nodes[item["id"]] = part["nodes"][[n["id"] for n in part["nodes"]].index(item["id"])]
            state, first = part["state"], first + part["total"]
        self.assertEqual({item["n"]: (item["kind"], nodes[item["id"]]["name"]) for item in rows}, got)
        self.assertEqual(next(item for item in rows if item["n"] == 5)["module"], cpu["module"])
        body = json.dumps({"platform": "PlatformA", "text": log, "first": 0}).encode()
        self.assertEqual(self.request("POST", "/api/logmap", body=body, headers=headers)[0], 400)

    def test_open_source_in_editor_or_file_manager(self):
        from code_flow import web
        node = self.flow.lookup("InitializeCpu")["id"]
        path, line = self.flow.source_path(node)
        self.assertTrue(str(path).replace("\\", "/").endswith("PlatformA/CpuDxe/CpuDxe.c"))
        with self.assertRaises(ToolError):
            self.flow.source_path(file="../outside.c")
        exe = "code.cmd" if web.os.name == "nt" else "code"   # on Windows only .cmd/.exe are accepted
        with mock.patch.object(web.subprocess, "Popen") as popen, mock.patch.object(web.shutil, "which", return_value=exe), \
                mock.patch.dict(web.os.environ, {"CODE_FLOW_EDITOR": ""}):
            self.assertEqual(web.open_local(path, line, "code")["line"], line)
            self.assertEqual(popen.call_args[0][0], [exe, "-g", f"{path}:{line}"])
            web.open_local(path, line, "explorer")
            self.assertEqual(popen.call_count, 2)
            with self.assertRaises(ToolError):
                web.open_local(Path("C:/a&b/x.c"), 1, "code")
        # Windows: VS Code's bin holds an extensionless shell script `code` next to code.cmd; use code.cmd.
        found = {"code.cmd": "C:/VSCode/bin/code.cmd", "code": "C:/VSCode/bin/code"}
        with mock.patch.object(web.os, "name", "nt"), mock.patch.object(web.shutil, "which", side_effect=found.get), \
                mock.patch.dict(web.os.environ, {"CODE_FLOW_EDITOR": ""}):
            self.assertEqual(web.find_editor(), "C:/VSCode/bin/code.cmd")
        with mock.patch.object(web.os, "name", "nt"), mock.patch.object(web.shutil, "which",
                side_effect={"code": "C:/VSCode/bin/code"}.get), mock.patch.dict(web.os.environ, {"CODE_FLOW_EDITOR": ""}):
            self.assertIsNone(web.find_editor())
        # A launch that fails says so instead of an unexplained server error.
        with mock.patch.object(web.subprocess, "Popen", side_effect=OSError("bad exe")), \
                mock.patch.object(web.shutil, "which", return_value=exe), mock.patch.dict(web.os.environ, {"CODE_FLOW_EDITOR": ""}):
            with self.assertRaises(ToolError) as err:
                web.open_local(path, line, "code")
            self.assertEqual(err.exception.code, "EDITOR_FAILED")
        # The page's route answers too (a node that is not in the build set is refused).
        body = json.dumps({"platform": "PlatformA", "file": "../outside.c", "with": "explorer"}).encode()
        status, _ = self.request("POST", "/api/open", body=body,
                                 headers={"Content-Type": "application/json", "X-Toolbox-Request": "1"})
        self.assertIn(status, (400, 404))

    def test_analyze_log_summarises_a_whole_file(self):
        log = ("Loading PEIM at 0x00FF000000 EntryPoint=0x00FF001000 PlatPei.efi\n" + "noise line\n" * 300 +
               "PlatPei end of PEI\nLoading driver at 0x7E000000 EntryPoint=0x7E001000 CpuDxe.efi\n"
               "Status = Device Error while probing\n"
               "ASSERT [CpuDxe] d:\\work\\PlatformA\\CpuDxe\\CpuMemory.c(37): Manager != NULL\n"
               "[12.5] CPU arch InitializeCpu type 3\nlast words\n")
        path = Path(self.tmp.name) / "boot.log"
        path.write_text(log, encoding="utf-8")
        r = self.flow.analyze_log(str(path), tail=3)
        self.assertEqual(r["total"], 307)
        self.assertEqual(r["stopped"]["lastLine"]["text"], "last words")
        self.assertEqual(r["stopped"]["lastMapped"]["function"], "InitializeCpu")
        self.assertEqual(r["stopped"]["lastLoaded"]["loads"], "CpuDxe")
        self.assertEqual((r["asserts"][0]["function"], r["asserts"][0]["expr"]), ("UseMemoryManager", "Manager != NULL"))
        self.assertEqual([p["n"] for p in r["problems"]], [304])   # the ASSERT is listed under asserts only
        self.assertEqual([t["n"] for t in r["tail"]], [305, 306, 307])
        self.assertEqual(self.flow.analyze_log(text=log, around=302, window=1)["around"][1]["function"],
                         "PlatEndOfPeiCallback")

    def test_analyze_log_splits_boots(self):
        # Round-12 C: a PEIM after DXE drivers starts a new boot; a terminal reconnect header does not.
        def boot(cold, drivers, broken):
            out = ["Loading PEIM at 0x00FF000000 EntryPoint=0x00FF001000 PlatPei.efi", "| BIOS version [X1] |"]
            out += ["Cold boot"] if cold else []
            out += ["training %d" % k for k in range(50)]
            for d in drivers:
                out.append(f"Loading driver at 0x7E000000 EntryPoint=0x7E001000 {d}.efi")
            if broken:
                out.append("ASSERT [NetDxe] d:\\work\\Pool.c(728): Head->Signature == 0x%x" .replace("%x", "1234"))
            out.append("Press S to save the capture")
            return out
        lines = (["=~=~=~=~=~=~= Terminal log 2026.12.02 =~=~=~=~=~=~="] + boot(True, ["CpuDxe", "TimerDxe"], False)
                 + boot(False, ["CpuDxe", "TimerDxe", "NetDxe"], True) + ["=~=~=~=~=~=~= Terminal log =~=~=~=~=~=~="]
                 + boot(False, ["CpuDxe", "TimerDxe", "NetDxe"], True))
        r = self.flow.analyze_log(text="\r\n".join(lines), marker=r"BIOS version \[", ignore=r"^Press \w to")
        b = r["boots"]
        self.assertEqual(b["count"], 3)
        self.assertEqual([x["type"] for x in b["boots"]], ["cold", "warm", "warm"])
        self.assertEqual([x["drivers"] for x in b["boots"]], [2, 3, 3])
        self.assertEqual([len(x["markers"]) for x in b["boots"]], [1, 1, 1])
        self.assertEqual(b["boots"][0]["missingVsLongest"], {"count": 1, "first": ["NetDxe"]})
        self.assertEqual(len(b["sessions"]), 2)
        self.assertEqual((len(b["recurringAsserts"]), b["recurringAsserts"][0]["inBoots"]), (1, "2/3"))
        self.assertEqual([a["boot"] for a in r["asserts"]], [2, 3])
        self.assertFalse(any("Press" in p["text"] or "=~=" in p["text"] for p in r["problems"]))
        r = self.flow.analyze_log(text="\n".join(lines), boot=2)
        self.assertEqual(r["bootDetail"]["driverOrder"], ["CpuDxe", "TimerDxe", "NetDxe"])
        with self.assertRaises(ToolError):
            self.flow.analyze_log(text="\n".join(lines), boot=9)

    def test_log_line_numbers_follow_an_editor(self):
        # Round-12 D1: a lone CR ends a line in an editor; numbering must agree so a jump lands right.
        r = self.flow.analyze_log(text="one\rtwo\r\nthree\nASSERT [X] a.c(1): bad\n", tail=1)
        self.assertEqual((r["total"], r["asserts"][0]["n"]), (4, 4))

    def test_children_pages_cross_relationship_groups_without_skipping(self):
        node = self.flow.lookup("gEfiCpuArchProtocolGuid")["id"]
        path = f"/api/children?platform=PlatformA&node={node}"
        offset, kinds = 0, []
        for _ in range(5):
            status, page = self.request("GET", f"{path}&limit=1&offset={offset}")
            self.assertEqual(status, 200)
            self.assertEqual(len(page["edges"]), 1)
            kinds.append(page["edges"][0]["kind"])
            offset = page["offset"]
            if not page["more"]:
                break
        self.assertEqual(kinds, ["installs", "implemented_by", "implemented_by", "depends_on", "locates"])
        self.assertFalse(page["more"])

    def test_relations_query_both_directions_with_evidence(self):
        path = "/api/relations?platform=PlatformA&node=InitializeCpu"
        status, upstream = self.request("GET", f"{path}&direction=in")
        self.assertEqual(status, 200)
        call = next(edge for edge in upstream["relations"] if edge["kind"] == "calls_via_protocol")
        self.assertEqual(call["node"]["name"], "TimerDriverInitialize")
        self.assertTrue(call["at"])
        status, downstream = self.request("GET", f"{path}&direction=out")
        self.assertEqual(status, 200)
        self.assertIn("SampleLibHelper", [edge["node"]["name"] for edge in downstream["relations"]])
        self.assertEqual(self.request("GET", f"{path}&direction=elsewhere")[0], 400)

    def test_boot_paths_trace_library_function_to_dispatch(self):
        path = "/api/boot-paths?platform=PlatformA&node=SampleLibInner&phase=DXE"
        status, data = self.request("GET", path)
        self.assertEqual(status, 200)
        route = data["paths"][0]
        self.assertEqual(route["phase"], "DXE")
        self.assertEqual([node["name"] for node in route["nodes"]],
                         ["DXE", "TimerDxe", "TimerDriverInitialize", "InitializeCpu", "SampleLibHelper", "SampleLibInner"])
        self.assertEqual(route["edges"][0]["kind"], "dispatch")
        self.assertTrue(route["edges"][-1]["at"])
        self.assertEqual(data["membership"], [])

    def test_boot_paths_distinguish_module_membership_from_indexed_routes(self):
        path = "/api/boot-paths?platform=PlatformA&node=InitializeCpu"
        status, data = self.request("GET", f"{path}&phase=DXE")
        self.assertEqual(status, 200)
        self.assertEqual([node["name"] for node in data["membership"][0]["nodes"]],
                         ["DXE", "CpuDxe", "InitializeCpu"])
        self.assertEqual(data["membership"][0]["edges"][-1]["kind"], "contains")
        status, data = self.request("GET", f"{path}&phase=PEI")
        self.assertEqual(status, 200)
        self.assertEqual((data["paths"], data["membership"]), ([], []))
        self.assertEqual(self.request("GET", f"{path}&phase=Unknown")[0], 400)

    def test_boot_paths_without_route_show_where_the_chain_stops(self):
        status, data = self.request("GET", "/api/boot-paths?platform=PlatformA&node=LevelTwo")
        self.assertEqual(status, 200)
        self.assertEqual(data["paths"], [])
        partial = data["partial"]
        self.assertEqual(partial["nodes"][-1]["name"], "LevelTwo")
        self.assertEqual(partial["code"], "no_caller")
        # Round-14: not "nothing calls it" (arguments, initializer lists and some calls leave no edge).
        self.assertNotIn("沒有任何地方", partial["reason"])
        self.assertIn("原始碼", partial["reason"])
        self.assertEqual(len(partial["edges"]), partial["steps"])
        status, data = self.request("GET", "/api/boot-paths?platform=PlatformA&node=SampleLibInner")
        self.assertIsNone(data["partial"])

    def test_boot_paths_follow_the_installer_of_a_located_protocol(self):
        # Nothing calls the callback, but it gets a protocol that CpuDxe installs: route through the installer.
        status, data = self.request("GET", "/api/boot-paths?platform=PlatformA&node=TimerLateCallback")
        self.assertEqual(status, 200)
        self.assertEqual(data["via"], "locates")
        route = data["paths"][0]
        self.assertEqual(route["nodes"][-2]["name"], "gSampleIoProtocolGuid")
        self.assertEqual([edge["kind"] for edge in route["edges"]][-2:], ["installs", "locates"])
        last = route["edges"][-1]
        self.assertEqual((last["src"], last["dst"]), (route["nodes"][-1]["id"], route["nodes"][-2]["id"]))
        status, data = self.request("GET", "/api/boot-paths?platform=PlatformA&node=SampleLibInner&phase=DXE")
        self.assertEqual(data["via"], "")

    def test_boot_paths_explain_a_closed_loop_of_callers(self):
        status, data = self.request("GET", "/api/boot-paths?platform=PlatformA&node=TimerPingA")
        self.assertEqual(status, 200)
        self.assertEqual(data["paths"], [])
        self.assertEqual(data["partial"]["code"], "cycle")
        self.assertEqual(data["partial"]["nodes"][-1]["name"], "TimerPingA")
        self.assertIn("互相呼叫", data["partial"]["reason"])

    def test_file_search_says_why_nothing_was_found(self):
        def note(q):
            status, data = self.request("GET", "/api/search?platform=PlatformA&q=" + urllib.parse.quote(q))
            self.assertEqual(status, 200)
            self.assertEqual(data["files"], [])
            return data["fileNote"]
        self.assertEqual(note("T")["code"], "too_short")
        self.assertEqual(note("TimerTable.c")["code"], "scanned")
        self.assertEqual(note("TimerStrings.uni")["code"], "type_not_indexed")
        self.assertEqual(note("TimerMissing.c")["code"], "missing")
        self.assertEqual(note("Dsdt.asl")["code"], "type_not_indexed")
        self.assertEqual(note("NoSuchFile.c")["code"], "not_in_build")
        self.assertIn("TimerDxe", note("TimerMissing.c")["reason"])
        # A plain word that finds functions is not a file question.
        status, data = self.request("GET", "/api/search?platform=PlatformA&q=InitializeCpu")
        self.assertIsNone(data["fileNote"])

    def test_index_records_file_types_and_source_status(self):
        stats = self.meta["stats"]
        self.assertGreater(stats.get("scan.file_types.scanned.c", 0), 0)
        self.assertEqual(stats.get("scan.file_types.skipped.uni"), 1)

    def test_search_lists_source_files_with_their_functions(self):
        status, data = self.request("GET", "/api/search?platform=PlatformA&q=CpuMemory")
        self.assertEqual(status, 200)
        files = data["files"]
        self.assertEqual([f["file"].rsplit("/", 1)[-1] for f in files], ["CpuMemory.c"])
        names = [item["name"] for item in files[0]["items"]]
        self.assertIn("IdleCpu", names)
        self.assertEqual(files[0]["count"], len(names))
        self.assertEqual(files[0]["module"], "CpuDxe")
        # A path part only matches with a slash; a name part matches the file name alone.
        status, data = self.request("GET", "/api/search?platform=PlatformA&q=PlatformA/CpuDxe/")
        self.assertIn("CpuMemory.c", [f["file"].rsplit("/", 1)[-1] for f in data["files"]])
        status, data = self.request("GET", "/api/search?platform=PlatformA&q=PlatformA")
        self.assertEqual(data["files"], [])

    def test_primary_boot_order_skips_system_management_mode(self):
        base = "/api/relations?platform=PlatformA&node=phase:"
        for phase, direction, expected in [("DXE", "out", ["BDS"]), ("BDS", "in", ["DXE"]), ("SMM", "out", [])]:
            with self.subTest(phase=phase, direction=direction):
                status, data = self.request("GET", f"{base}{phase}&direction={direction}")
                self.assertEqual(status, 200)
                self.assertEqual([edge["node"]["name"] for edge in data["relations"] if edge["kind"] == "next"], expected)

    def test_system_management_mode_remains_explicitly_queryable(self):
        base = "/api/boot-paths?platform=PlatformA&node=phase:SMM"
        status, data = self.request("GET", base)
        self.assertEqual(status, 200)
        # Without a phase every phase is searched, SMM included (0.5.1).
        self.assertEqual([route["phase"] for route in data["paths"]], ["SMM"])
        status, data = self.request("GET", f"{base}&phase=SMM")
        self.assertEqual(status, 200)
        self.assertEqual(data["paths"][0]["phase"], "SMM")

    def test_dispatch_groups_and_group_specific_pages(self):
        status, data = self.request("GET", "/api/dispatch?platform=PlatformA&node=phase:DXE")
        self.assertEqual(status, 200)
        self.assertEqual(data["groups"], [{"fv": "DXEFV", "count": 2}])
        self.assertEqual(data["first"]["name"], "CpuDxe")
        self.assertEqual(data["last"]["name"], "TimerDxe")
        path = "/api/children?platform=PlatformA&node=phase:DXE&limit=1"
        status, page = self.request("GET", f"{path}&fv=DXEFV&offset=1")
        self.assertEqual(status, 200)
        self.assertEqual([node["name"] for node in page["nodes"]], ["TimerDxe"])
        status, page = self.request("GET", f"{path}&fv=PEIFV")
        self.assertEqual(status, 200)
        self.assertEqual(page["nodes"], [])

    def test_reindex_while_serving(self):
        headers = {"Content-Type": "application/json", "X-Toolbox-Request": "1"}
        self.assertEqual(self.request("GET", "/api/children?platform=PlatformA&node=phase:DXE")[0], 200)
        # This test process keeps its own connection (cls.flow) open on purpose: the rebuild must still publish.
        status, data = self.request("POST", "/api/index", body=b'{"platform": "PlatformA"}', headers=headers)
        self.assertEqual(status, 200, data)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            job = self.request("GET", "/api/job")[1]["job"]
            if job["state"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(job["state"], "done", job)
        self.assertIn("flow-", platforms.db_path(self.data, "PlatformA").name)
        self.assertEqual(self.request("GET", "/api/children?platform=PlatformA&node=phase:PEI")[1]["nodes"][0]["name"],
                         "PlatPei")

    def test_security_rules(self):
        status, data = self.request("GET", "/api/health", headers={"Host": "evil.example:80"})
        self.assertEqual((status, data["error"]["code"]), (403, "FORBIDDEN_HOST"))
        status, data = self.request("POST", "/api/index", body=b"{}", headers={"Content-Type": "application/json"})
        self.assertEqual((status, data["error"]["code"]), (403, "MISSING_TOOLBOX_HEADER"))

    def test_standalone_update_rejects_invalid_version(self):
        headers = {"Content-Type": "application/json", "X-Toolbox-Request": "1"}
        status, result = self.request("POST", "/api/standalone-update",
                                      b'{"action":"open","version":"invalid"}', headers)
        self.assertEqual(status, 200)
        self.assertFalse(result["ok"])
        self.assertIn("error", result)

    def test_hub_managed_web_skips_standalone_updates(self):
        args = [sys.executable, str(ROOT / "code_flow" / "web.py"), "--data-dir", str(self.data),
                "--port", "0", "--parent-pid", str(os.getpid())]
        with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
            try:
                line = proc.stdout.readline().strip()
                port = int(line.rsplit(":", 1)[1])
                headers = {"Content-Type": "application/json", "X-Toolbox-Request": "1"}
                status, result = self.request("POST", "/api/standalone-update",
                                              b'{"action":"check"}', headers, port=port)
                self.assertEqual((status, result), (200, {"ok": True, "update": None, "managed": True}))
                status, result = self.request("POST", "/api/standalone-update",
                                              b'{"action":"open","version":"99.0.0"}', headers, port=port)
                self.assertEqual((status, result["error"]["code"]), (403, "MANAGED_BY_HUB"))
            finally:
                proc.terminate()


if __name__ == "__main__":
    unittest.main()
