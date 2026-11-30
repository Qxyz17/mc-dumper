# mc-dumper

cs2-dumper-style **live** data extractor for Minecraft.Windows.exe (Bedrock).

Pure **C++17**, Win32 only — no Python, no image dumps: it attaches to the running
process and writes the offsets/classes to disk.

Extracts:

- module base / size and the full loaded-module table
- MSVC RTTI type descriptors → class names
- CompleteObjectLocators → vtable addresses (VA + RVA)
- C++ class hierarchy (depth + parent)
- per-vtable function-pointer RVAs
- optional: a full memory dump (`--full-dump`)

## Build

Visual Studio 2022 (MSVC) + CMake:

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
# binary: build\Release\mc-dumper.exe
# tests : ctest --test-dir build -C Release --output-on-failure
```

## Usage

```powershell
# auto-detect Minecraft.Windows.exe, write .\output
mc-dumper.exe

# explicit output directory
mc-dumper.exe --out D:\dumps\mc

# other process name (e.g. a launcher build) or explicit pid
mc-dumper.exe --exe Minecraft.exe --pid 1234

# also write fullDump.dmp (2-4 GB)
mc-dumper.exe --full-dump
```

The exe carries a `requireAdministrator` manifest (UAC prompt on launch): the
game runs as an AppContainer/UWP process, so reading its memory needs admin.

## Output layout (cs2-dumper style)

```
output/
  offsets.json     module base/size, module table, version, counts
  classes.json     classes: mangled/demangled name, vtable VA, RVA, hierarchy, entries
  classes.hpp      C++ constants
  fullDump.json    merged metadata + classes
  fullDump.dmp     optional full memory dump (--full-dump)
  run.log          tool log
```

## How it works

1. `OpenProcess` + `ReadProcessMemory` map the module image in RVA space.
2. Type descriptors are found as `".?AV...@@"` strings whose 16-byte header holds
   the `type_info` vtable pointer (inside the image) and a zero `spare` field.
3. Each vtable is validated through `vtable[-1]` → `CompleteObjectLocator` →
   `ClassHierarchyDescriptor` → `BaseClassArray` → `BaseClassDescriptor`
   (`pTD` of entry 0 must match the COL's `pTD`), and its first function pointer
   must land inside an executable section.

## Dump included in this repo

NetEase Minecraft for Windows **1.21.130.0**
(module: `D:\MCLDownload\MinecraftBENeteasePath\x64_mc\Minecraft.Windows.exe`)

| item | value |
|---|---|
| RTTI type descriptors | 4,697 |
| classes / vtables | 4,872 |
| vtable function entries | 150,682 |
| module base for this dump | `0x7FF798430000` |
| loaded modules | 132 |

Note: the NetEase build keeps RTTI for only a subset of the engine (mostly the
UI / screen-control layer); the international Windows build exposes far more
type descriptors.

Base addresses and RVAs change with every game update; re-run the tool after
updating the game.

## Scope

Memory-reading tool intended for reverse engineering on your own machine
(debugging, modding, RE study). Not affiliated with Mojang, Microsoft or NetEase.
Use it only on games you own.
