# mc-dumper

中文文档：[README.zh-CN.md](README.zh-CN.md)

A Windows x64 dumper for `Minecraft.Windows.exe` (Bedrock). It reads RTTI and vtables, finds RIP-relative globals, and scans x64 code for member-access, function, and pointer-chain candidates.

## Modes

Live capture is the default. It attaches to the running game and writes the dump files to `output\`.

Image replay reads a previously captured module image without starting the game.

MiniDump mode also writes `fullDump.dmp`.

## Build

Use Visual Studio 2022 with MSVC and CMake.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The executable is `build\Release\mc-dumper.exe`.

## Usage

```powershell
mc-dumper.exe
mc-dumper.exe --no-image
mc-dumper.exe --image output\Minecraft.Windows.exe.image.bin --base <runtime base>
mc-dumper.exe --exe Minecraft.Windows.exe --pid 1234 --full-dump
```

Run live capture as administrator. The game runs as an AppContainer process, so a normal user process cannot read all of its memory.

Options:

```text
--out <dir>       output directory. Default: <exe directory>\output
--exe <name>      process or module name. Default: Minecraft.Windows.exe
--pid <pid>       target process ID
--full-dump       also write fullDump.dmp
--no-image        skip Minecraft.Windows.exe.image.bin in live mode
--no-entries      skip per-vtable function-pointer RVAs
--image <file>    replay a captured image.bin
--base <addr>     runtime base for --image
--version <text>  version string recorded during image replay
--help            print the options
```

`--base` is required with `--image`.

## Output

```text
output/
  offsets.json
  classes.json
  classes.hpp
  sdk.hpp
  function_signatures.json
  member_offsets.json
  pointer_chains.json
  semantic_index.json
  world_chain.json
  call_chains.json
  fullDump.json
  globals.json
  vtables.json
  Minecraft.Windows.exe.image.bin
  fullDump.dmp
  run.log
```

`fullDump.dmp` is written only with `--full-dump`. `Minecraft.Windows.exe.image.bin` is written in live mode unless `--no-image` is used. Both files can be large.

The JSON files contain module data, RTTI classes, vtables, RIP-relative globals, function entry RVAs, member-offset candidates, and pointer-chain candidates. `sdk.hpp` and `classes.hpp` contain the generated C++ helpers.

`semantic_index.json` adds heuristic semantic candidates for world and dimension objects, entities and players, blocks, items, containers, inventories, physics, cameras, UI, rendering, input, networking, scripts, resources, audio, and platform code. It combines RTTI names, ASCII/UTF-16 strings referenced from executable code, vtable ownership, and direct or RIP-relative call edges.

`world_chain.json` is the complete runtime category view: world, entities, players, blocks, items, containers, inventories, rendering, cameras, UI, input, networking, physics, scripts, resources, audio, and platform code. Each hit carries RVA/VA fields and, when available, the inferred function signature and parameters. `call_chains.json` contains the raw call edges and bounded call chains starting from categorized functions.

These semantic records are static candidates tied to the captured build. They narrow the next reverse-engineering step; verify each class or function against the image and live process before treating it as a runtime object.

The member offsets, function signatures, and pointer chains come from static x64 analysis. They are candidates tied to the captured build. Check them against runtime data before using them. Function calls still need the correct object type and ABI.

Each run replaces the files in `output\`. Image replay uses the captured image and recorded base address, then writes a new set of analysis files.

Some NetEase builds expose RTTI for only part of the engine. Most of the names found so far are from the UI layer.
