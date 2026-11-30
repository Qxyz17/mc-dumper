# mc-dumper

cs2-dumper-style data extractor for **Minecraft.Windows.exe** (Minecraft Bedrock, UWP).

It reads the live game process (admin required — the game runs as an
AppContainer/UWP process) or falls back to the on-disk EXE, then extracts:

- module base / size and the full loaded-module table
- MSVC RTTI type descriptors → class names
- CompleteObjectLocators → vtable addresses (VA + RVA)
- C++ class hierarchy (depth + parent)
- optional: per-vtable function-pointer RVAs and a full memory dump (`--full-dump`)

## Output layout (cs2-dumper style)

```
output/
  offsets.json                     module base/size, module table, version, counts
  classes.json                     classes: mangled/demangled name, vtable VA, RVA, hierarchy, entries
  classes.hpp                      C++ constants
  fullDump.json                    merged metadata + classes
  run.log                          tool log
  Minecraft.Windows.exe.image.bin  loaded-image dump (generated locally, not committed)
```

## Usage

```powershell
# elevated: read the live process, write ./output
.\run_mcdumper.ps1

# re-analyse a saved image offline (no elevation needed)
python mcdumper.py --out output --image output\Minecraft.Windows.exe.image.bin --base 0x7FF6A2390000 --vtable-entries

# optional full memory dump (2-4 GB)
python mcdumper.py --out output --full-dump
```

Requires Windows x64 and Python 3.8+. `numpy` is optional (used to speed up the scan).

How it works, briefly: the tool maps the module image in RVA space, scans for MSVC
`TypeDescriptor` records (`.?AV...@@` names preceded by the `type_info` vtable
pointer), then walks `CompleteObjectLocator` → `ClassHierarchyDescriptor` →
`BaseClassArray` → `BaseClassDescriptor` chains and validates each vtable by its
`vtable[-1]` back-reference and its first function pointer landing in an
executable section.

## Dump included in this repo

Game version: **1.26.5203.0** (Microsoft.MinecraftUWP)

| item | value |
|---|---|
| RTTI type descriptors | 48,195 |
| classes / vtables | 37,061 |
| vtable function entries | 313,061 |
| module base for this dump | `0x7FF6A2390000` |
| loaded image size | 227,536,896 bytes |

Base addresses and RVAs change with every game update; re-run the tool after
updating the game.

## Why `Minecraft.Windows.exe.image.bin` is not in the repo

The 217 MB loaded-image dump is generated locally by the tool and is **not**
committed:

- it exceeds GitHub's 100 MB per-file limit, and
- it is a memory image of a commercial game binary, which is not appropriate
  to redistribute publicly.

The JSON outputs do not require it — they only record RVAs, class names and
vtable addresses.

## Scope

Memory-reading tool intended for reverse engineering on your own machine
(debugging, modding, RE study). Not affiliated with Mojang or Microsoft.
Use it only on games you own.
