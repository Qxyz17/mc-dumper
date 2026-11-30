# mc-dumper

cs2-dumper-style data extractor for Minecraft.Windows.exe (Bedrock).

Pure **C++17**, Win32 only — no Python. Three modes:

1. **Live capture** (default): attaches to the running process and writes the
   offsets/classes **and** a full in-memory image dump
   `output\Minecraft.Windows.exe.image.bin` (RVA-space module image, 200+ MB).
2. **Image replay**: `--image <file> --base <addr>` parses a previously captured
   `image.bin` offline (no game running, no elevation needed for the parsing itself).
3. **Optional full memory dump**: `--full-dump` writes a MiniDump `fullDump.dmp`.

Extracted data:

- module base / size and the full loaded-module table
- MSVC RTTI type descriptors → class names
- CompleteObjectLocators → vtable addresses (VA + RVA)
- C++ class hierarchy (depth + parent)
- per-vtable function-pointer RVAs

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
# live capture -> output\*.json + output\Minecraft.Windows.exe.image.bin
mc-dumper.exe

# live capture without the big image file
mc-dumper.exe --no-image

# replay a captured image offline
mc-dumper.exe --image output\Minecraft.Windows.exe.image.bin --base 0x7FF798430000 --version 1.21.130.0

# other process name / explicit pid, optional full MiniDump
mc-dumper.exe --exe Minecraft.exe --pid 1234 --full-dump
```

The exe carries a `requireAdministrator` manifest (UAC prompt on launch): the
game runs as an AppContainer/UWP process, so reading its memory needs admin.

## Output layout

```
output/
  offsets.json                      module base/size, module table, version, counts
  classes.json                      classes: mangled/demangled name, vtable VA, RVA, hierarchy, entries
  classes.hpp                       C++ constants
  fullDump.json                     merged metadata + classes
  Minecraft.Windows.exe.image.bin   full RVA-space module image (live mode; not committed)
  fullDump.dmp                      optional MiniDump (--full-dump)
  run.log                           tool log
```

`Minecraft.Windows.exe.image.bin` is a byte-for-byte copy of the loaded module
image (headers + all sections, runtime relocations applied). Replaying it with
`--image <file> --base <runtime base>` reproduces `classes.json` / `fullDump.json`
exactly; only the header comment in `classes.hpp` differs (`source: image`).
The image exceeds GitHub's 100 MB file limit and is a copy of the game binary,
so it is git-ignored and stays local.

## How it works

1. `OpenProcess` + `ReadProcessMemory` map the module image in RVA space (or read
   it back from `image.bin` in replay mode).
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
