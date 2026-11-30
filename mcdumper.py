#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mcbedrock-dumper: extract module layout + MSVC RTTI class/vtable table from
Minecraft.Windows.exe (Bedrock, UWP), cs2-dumper style.

What it does:
  * locates the live Minecraft.Windows.exe process (needs admin: the game runs
    as an AppContainer/UWP process) and reads the main module image, or falls
    back to the on-disk EXE
  * parses MSVC x64 RTTI: TypeDescriptors -> class names, CompleteObjectLocators
    -> vtable addresses, ClassHierarchyDescriptors -> depth/parent
  * writes JSON / HPP / a clean RVA-space image for IDA/Ghidra

Outputs (in --out):
  offsets.json                       module base/size, module table, counts
  classes.json                       classes: mangled/demangled name, vtable VA, RVA, hierarchy
  classes.hpp                        C++ constants
  fullDump.json                      merged metadata + classes (+ dump path)
  Minecraft.Windows.exe.image.bin    loaded image in RVA space (IDA/Ghidra ready)
  fullDump.dmp                       optional full memory dump (--full-dump)
  run.log                            tool log
"""
from __future__ import annotations

import argparse
import ctypes
import glob
import json
import os
import re
import struct
import sys
import time

# ---------------------------------------------------------------- win32 glue
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
GENERIC_WRITE = 0x40000000
CREATE_ALWAYS = 2
FILE_ATTRIBUTE_NORMAL = 0x80
IMAGE_SCN_MEM_EXECUTE = 0x20000000
INVALID_HANDLE = ctypes.c_void_p(-1).value
TARGET_EXE = "Minecraft.Windows.exe"

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
k32.CloseHandle.restype = ctypes.c_int
k32.CloseHandle.argtypes = [ctypes.c_void_p]
k32.ReadProcessMemory.restype = ctypes.c_int
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
k32.CreateFileW.restype = ctypes.c_void_p
k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32), ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32), ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32), ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32), ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", ctypes.c_uint32), ("szExeFile", ctypes.c_wchar * 260),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32), ("th32ModuleID", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32), ("GlblcntUsage", ctypes.c_uint32),
        ("ProccntUsage", ctypes.c_uint32), ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", ctypes.c_uint32), ("hModule", ctypes.c_void_p),
        ("szModule", ctypes.c_wchar * 256), ("szExePath", ctypes.c_wchar * 260),
    ]


k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
k32.Module32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MODULEENTRY32W)]
k32.Module32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MODULEENTRY32W)]

_log_fh = None


def log(msg):
    line = str(msg)
    print(line, flush=True)
    if _log_fh is not None:
        _log_fh.write(line + "\n")
        _log_fh.flush()


# ---------------------------------------------------------------- win32 helpers
def find_process():
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE:
        return None
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            if pe.szExeFile.lower() == TARGET_EXE.lower():
                return int(pe.th32ProcessID)
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return None


def list_modules(pid):
    mods = []
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if not snap or snap == INVALID_HANDLE:
        return mods
    try:
        me = MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(MODULEENTRY32W)
        ok = k32.Module32FirstW(snap, ctypes.byref(me))
        while ok:
            mods.append({
                "name": me.szModule,
                "base": int(me.modBaseAddr or 0),
                "size": int(me.modBaseSize),
                "path": me.szExePath,
            })
            ok = k32.Module32NextW(snap, ctypes.byref(me))
    finally:
        k32.CloseHandle(snap)
    return mods


def _rpm(h, addr, buf, pos, n):
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr),
                               (ctypes.c_char * n).from_buffer(buf, pos), n,
                               ctypes.byref(got))
    return bool(ok) and got.value == n


def read_image(hproc, base, size):
    size = int(min(max(size, 0), 768 * 1024 * 1024))
    buf = bytearray(size)
    pos = 0
    chunk = 4 * 1024 * 1024
    while pos < size:
        n = min(chunk, size - pos)
        if _rpm(hproc, base + pos, buf, pos, n):
            pos += n
            continue
        p = pos
        end = pos + n
        while p < end:
            _rpm(hproc, base + p, buf, p, min(0x1000, end - p))
            p += 0x1000
        pos = end
    return buf


# ---------------------------------------------------------------- PE parsing
def parse_pe(data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if e + 0x18 > len(data) or data[e:e + 4] != b"PE\x00\x00":
        return None
    machine, nsec = struct.unpack_from("<HH", data, e + 4)
    optsize = struct.unpack_from("<H", data, e + 20)[0]
    opt = e + 0x18
    if opt + 0x70 > len(data):
        return None
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        return None
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    size_image = struct.unpack_from("<I", data, opt + 56)[0]
    size_headers = struct.unpack_from("<I", data, opt + 60)[0]
    sections = []
    sec = opt + optsize
    for i in range(nsec):
        o = sec + i * 40
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
        schars = struct.unpack_from("<I", data, o + 36)[0]
        sections.append({"name": name, "vsize": vsize, "vaddr": vaddr,
                         "rawsize": rawsize, "rawptr": rawptr, "chars": schars})
    return {"machine": machine, "image_base": image_base, "size_image": size_image,
            "size_headers": size_headers, "sections": sections}


def exec_ranges(pe):
    out = []
    for s in pe["sections"]:
        if s["chars"] & IMAGE_SCN_MEM_EXECUTE:
            out.append((s["vaddr"], s["vaddr"] + max(s["vsize"], s["rawsize"])))
    return out


def build_image_from_file(data, pe):
    img = bytearray(pe["size_image"])
    hdr = min(pe["size_headers"], len(data), len(img))
    img[:hdr] = data[:hdr]
    for s in pe["sections"]:
        n = min(s["rawsize"], len(img) - s["vaddr"])
        if n > 0 and s["rawptr"] + n <= len(data):
            img[s["vaddr"]:s["vaddr"] + n] = data[s["rawptr"]:s["rawptr"] + n]
    return img


# ---------------------------------------------------------------- RTTI parsing
TD_NAME_RE = re.compile(r"\.\?A[VWUT][A-Za-z0-9_@$?]*@@")


def scan_type_descriptors(img, module_base):
    """TypeDescriptor = { void* pVFTable; void* spare(0); char name[] }"""
    tds = {}
    n = len(img)
    zeros8 = b"\x00" * 8
    pos = 0
    while True:
        i = img.find(b".?A", pos)
        if i < 0 or i >= n - 8:
            break
        pos = i + 1
        t = i - 16
        if t < 0 or t % 8 != 0:
            continue
        if img[t + 8:t + 16] != zeros8:
            continue
        vf = struct.unpack_from("<Q", img, t)[0]
        if not (0 <= vf - module_base < n):
            continue
        j = img.find(b"@@", i, min(i + 520, n))
        if j < 0:
            continue
        s = img[i:j + 2].decode("ascii", "replace")
        if len(s) > 500 or not TD_NAME_RE.fullmatch(s):
            continue
        tds[t] = s
    return tds


def demangle(mangled):
    s = mangled
    for pref in (".?AV", ".?AU", ".?AT", ".?AW4", ".?AW3", ".?AW2", ".?AW1", ".?AEB"):
        if s.startswith(pref):
            s = s[len(pref):]
            break
    s = s.rstrip("@")
    return s.replace("@", "::")


def scan_classes(img, module_base, tds, xranges, with_entries=False):
    """Find CompleteObjectLocators referenced by vtable[-1] slots."""
    n = len(img)
    classes = []
    seen = set()

    def is_code(rva):
        for a, b in xranges:
            if a <= rva < b:
                return True
        return False

    def check_col(r):
        # COL: {u32 sig(0/1); u32 offset; u32 cdOffset; u32 pTD; u32 pCHD; u32 pSelf}
        if r + 24 > n:
            return None
        sig, off, cd, td, chd, selfr = struct.unpack_from("<6I", img, r)
        if sig not in (0, 1) or off > 0x100000 or cd > 0x100000:
            return None
        name = tds.get(td)
        if name is None:
            return None
        # CHD: {u32 sig(0); u32 attrs; u32 numBaseClasses; u32 pBaseClassArray}
        if chd + 16 > n:
            return None
        csig, cattrs, nbase, bca = struct.unpack_from("<4I", img, chd)
        if csig != 0 or not (1 <= nbase <= 512) or bca + 4 * nbase > n:
            return None
        # BCA: array of u32 RVAs -> BaseClassDescriptor {u32 pTD; u32 numContainedBases; PMD; attrs; u32 pCHD}
        # entry[0] is the class itself, so its pTD must match the COL's pTD.
        first_bcd = struct.unpack_from("<I", img, bca)[0]
        if first_bcd + 4 > n:
            return None
        first_td = struct.unpack_from("<I", img, first_bcd)[0]
        if first_td != td:
            return None
        if selfr not in (0, r):
            return None
        parent = None
        if nbase > 1:
            second_bcd = struct.unpack_from("<I", img, bca + 4)[0]
            if second_bcd + 4 <= n:
                prva = struct.unpack_from("<I", img, second_bcd)[0]
                if prva in tds:
                    parent = tds[prva]
        return name, off, nbase, parent

    # candidate (slot_offset, col_rva) pairs
    try:
        import numpy as np
        arr = np.frombuffer(img, dtype="<u8")
        m = (arr >= module_base) & (arr < module_base + n) & ((arr - module_base) % 8 == 0)
        idx = np.nonzero(m)[0]
        vals = arr[idx].astype(np.int64) - module_base
        ok = (vals >= 0) & (vals + 24 <= n)
        idx = idx[ok]
        vals = vals[ok]
        u32 = np.frombuffer(img, dtype="<u4")
        w = vals // 4
        keep = (u32[w] <= 1) & (u32[w + 1] <= 0x100000) & (u32[w + 2] <= 0x100000)
        pairs = list(zip(idx[keep].tolist(), vals[keep].tolist()))
    except ImportError:
        pairs = []
        for o in range(0, n - 24, 8):
            v = struct.unpack_from("<Q", img, o)[0]
            r = v - module_base
            if 0 <= r < n - 24 and r % 8 == 0:
                pairs.append((o, r))

    for o, r in pairs:
        res = check_col(r)
        if not res:
            continue
        name, off, depth, parent = res
        if o * 8 + 16 > n:
            continue
        e0 = struct.unpack_from("<Q", img, o * 8 + 8)[0] - module_base
        if not is_code(e0):
            continue
        vo = o * 8 + 8
        key = (name, vo)
        if key in seen:
            continue
        seen.add(key)
        entry = {
            "name": name,
            "demangled": demangle(name),
            "vtable": module_base + vo,
            "rva": vo,
            "offset": off,
            "depth": depth,
            "parent": demangle(parent) if parent else None,
        }
        if with_entries:
            ents = []
            ptr = vo + 8
            while ptr + 8 <= n and len(ents) < 4096:
                e = struct.unpack_from("<Q", img, ptr)[0]
                if not (module_base <= e < module_base + n):
                    break
                frva = e - module_base
                if not is_code(frva):
                    break
                ents.append(frva)
                ptr += 8
            entry["entries"] = ents
        classes.append(entry)
    return classes


# ---------------------------------------------------------------- full dump
def write_full_dump(hproc, pid, path):
    dbg = ctypes.WinDLL("dbghelp", use_last_error=True)
    dbg.MiniDumpWriteDump.restype = ctypes.c_int
    dbg.MiniDumpWriteDump.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                                      ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_void_p]
    hf = k32.CreateFileW(path, GENERIC_WRITE, 0, None, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, None)
    if not hf or hf == INVALID_HANDLE:
        raise OSError(ctypes.get_last_error(), "CreateFileW failed")
    try:
        flags = 0x2 | 0x4 | 0x800 | 0x1000  # full memory | handles | memory info | thread info
        ok = dbg.MiniDumpWriteDump(hproc, pid, hf, flags, None, None, None)
        if not ok:
            raise OSError(ctypes.get_last_error(), "MiniDumpWriteDump failed")
    finally:
        k32.CloseHandle(hf)


# ---------------------------------------------------------------- main
def locate_exe():
    patterns = (
        r"C:\Program Files\WindowsApps\Microsoft.MinecraftUWP_*\Minecraft.Windows.exe",
        r"C:\Program Files\WindowsApps\Microsoft.MinecraftWindowsBeta_*\Minecraft.Windows.exe",
    )
    for pat in patterns:
        hits = sorted(glob.glob(pat))
        if hits:
            return hits[-1]
    return None


def main(argv=None):
    global _log_fh
    ap = argparse.ArgumentParser(description="mcbedrock-dumper")
    ap.add_argument("--out", required=True)
    ap.add_argument("--exe", default=None)
    ap.add_argument("--image", default=None, help="analyse an existing RVA-space image dump")
    ap.add_argument("--base", default=None, type=lambda s: int(s, 0),
                    help="runtime base for --image (defaults to preferred base from PE)")
    ap.add_argument("--version", default="unknown")
    ap.add_argument("--mode", choices=["auto", "process", "file"], default="auto")
    ap.add_argument("--full-dump", action="store_true")
    ap.add_argument("--vtable-entries", action="store_true",
                    help="also record each vtable's function-pointer RVAs")
    ap.add_argument("--no-image", action="store_true")
    args = ap.parse_args(argv)

    outdir = os.path.abspath(args.out)
    os.makedirs(outdir, exist_ok=True)
    _log_fh = open(os.path.join(outdir, "run.log"), "w", encoding="utf-8", errors="replace")

    meta = {"tool": "mcbedrock-dumper", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "version": args.version, "source": None, "process": None,
            "module": None, "modules": [], "counts": {}, "outputs": {}}

    pid = find_process() if (args.mode != "file" and not args.image) else None
    hproc = None
    img = None
    pe = None
    base = None
    modules = []

    if args.image:
        img = open(args.image, "rb").read()
        pe = parse_pe(img)
        if args.base:
            base = args.base
            meta["source"] = "image"
            meta["module"] = {"name": TARGET_EXE, "base": base, "size": len(img), "runtimeBase": True}
        else:
            base = pe["image_base"] if pe else 0
            meta["source"] = "image"
            meta["module"] = {"name": TARGET_EXE, "base": base, "size": len(img), "runtimeBase": False}
        prev = os.path.join(outdir, "offsets.json")
        if os.path.isfile(prev):
            try:
                meta["modules"] = json.load(open(prev, encoding="utf-8")).get("modules", [])
            except (OSError, ValueError):
                pass
        log("[+] image %s base=0x%X size=%d" % (args.image, base, len(img)))

    if img is None and pid and args.mode != "file":
        log("[*] target %s pid=%d" % (TARGET_EXE, pid))
        hproc = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid)
        if not hproc:
            err = ctypes.get_last_error()
            log("[-] OpenProcess failed (Win32 %d); need admin for UWP/AppContainer process" % err)
        else:
            modules = list_modules(pid)
            main_mod = None
            for m in modules:
                if m["name"].lower() == TARGET_EXE.lower():
                    main_mod = m
                    break
            if main_mod:
                base = main_mod["base"]
                img = read_image(hproc, base, main_mod["size"])
                pe = parse_pe(img)
                meta["source"] = "process"
                meta["process"] = {"pid": pid, "name": TARGET_EXE}
                meta["module"] = {"name": TARGET_EXE, "base": base,
                                  "size": len(img), "runtimeBase": True}
                meta["modules"] = [{"name": m["name"], "base": m["base"], "size": m["size"]}
                                   for m in modules]
                log("[+] live image base=0x%X size=%d" % (base, len(img)))
            else:
                log("[-] %s not found among %d modules" % (TARGET_EXE, len(modules)))

    if img is None and args.mode != "process":
        exe = args.exe or locate_exe()
        if exe and os.path.isfile(exe):
            data = open(exe, "rb").read()
            pe = parse_pe(data)
            if pe:
                base = pe["image_base"]
                img = build_image_from_file(data, pe)
                meta["source"] = "file"
                meta["module"] = {"name": TARGET_EXE, "base": base,
                                  "size": len(img), "runtimeBase": False}
                log("[+] file image %s preferred_base=0x%X" % (exe, base))

    if img is None:
        log("[-] no source: process unreadable and no on-disk EXE")
        print("FAILED", file=sys.stderr)
        return 2

    tds = scan_type_descriptors(img, base)
    log("[+] type descriptors: %d" % len(tds))
    xr = exec_ranges(pe)
    classes = scan_classes(img, base, tds, xr, with_entries=args.vtable_entries)
    log("[+] classes/vtables: %d" % len(classes))

    if not args.no_image:
        img_path = os.path.join(outdir, "Minecraft.Windows.exe.image.bin")
        with open(img_path, "wb") as f:
            f.write(img)
        meta["outputs"]["image"] = img_path
        log("[+] image written: %s" % img_path)

    dump_path = None
    if args.full_dump and hproc:
        dump_path = os.path.join(outdir, "fullDump.dmp")
        try:
            log("[*] writing full memory dump ...")
            write_full_dump(hproc, pid, dump_path)
            meta["outputs"]["fullDump"] = dump_path
            log("[+] full dump: %s (%d bytes)" % (dump_path, os.path.getsize(dump_path)))
        except OSError as exc:
            log("[-] full dump failed: %s" % exc)

    meta["counts"] = {"typeDescriptors": len(tds), "classes": len(classes)}

    offsets = {
        "module": meta["module"],
        "version": meta["version"],
        "source": meta["source"],
        "process": meta["process"],
        "modules": meta["modules"],
        "counts": meta["counts"],
        "outputs": meta["outputs"],
    }
    with open(os.path.join(outdir, "offsets.json"), "w", encoding="utf-8") as f:
        json.dump(offsets, f, indent=2)

    classes_sorted = sorted(classes, key=lambda c: (c["demangled"] or c["name"], c["vtable"]))
    with open(os.path.join(outdir, "classes.json"), "w", encoding="utf-8") as f:
        json.dump({"module": meta["module"], "classes": classes_sorted}, f, indent=2)

    with open(os.path.join(outdir, "fullDump.json"), "w", encoding="utf-8") as f:
        json.dump({"module": meta["module"], "classes": classes_sorted,
                   "dumpFile": dump_path, "counts": meta["counts"]}, f, indent=2)

    used = {}
    hpp = ["// generated by mcbedrock-dumper",
           "// module: %s base 0x%X (source: %s)" % (
               TARGET_EXE, meta["module"]["base"], meta["source"]),
           "#pragma once", "#include <cstdint>", "", "namespace mcbedrock_rtti {"]
    for c in classes_sorted:
        ident = re.sub(r"[^0-9A-Za-z_]", "_", c["demangled"] or c["name"]) or "cls"
        ident = re.sub(r"_+", "_", ident).strip("_")
        if not ident or ident[0].isdigit():
            ident = "_" + ident
        ident = ident[:96]
        n = used.get(ident, 0) + 1
        used[ident] = n
        if n > 1:
            ident = "%s_%d" % (ident, n)
        hpp.append("    constexpr std::uintptr_t %s = 0x%X;  // RVA 0x%X" % (
            ident, c["vtable"], c["rva"]))
    hpp.append("}")
    with open(os.path.join(outdir, "classes.hpp"), "w", encoding="utf-8") as f:
        f.write("\n".join(hpp) + "\n")

    nice = [c["demangled"] for c in classes_sorted if c["demangled"]]
    log("[ok] base=0x%X size=%d version=%s" % (
        meta["module"]["base"], meta["module"]["size"], args.version))
    log("[ok] classes=%d typeDescriptors=%d" % (len(classes_sorted), len(tds)))
    if nice:
        log("[sample] " + ", ".join(nice[:20]))
    log("[out] %s" % outdir)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        import traceback
        traceback.print_exc()
        sys.exit(1)
