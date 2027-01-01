# mc-dumper

Extracts RTTI classes, vtables, RIP-relative globals, static x64 member-access candidates, function-signature candidates, pointer-chain candidates and module layout from a running Minecraft.Windows.exe (Bedrock). C++17, Win32 only.

Three modes:

- live capture (default): attach to the process, write `output\*.json` and `output\Minecraft.Windows.exe.image.bin`
- image replay: `--image <file> --base <addr>` parses a captured image.bin offline
- full MiniDump: `--full-dump` writes `fullDump.dmp`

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
mc-dumper.exe                     # live capture
mc-dumper.exe --no-image          # live capture, no image.bin
mc-dumper.exe --image output\Minecraft.Windows.exe.image.bin --base <runtime base>
mc-dumper.exe --exe Minecraft.exe --pid 1234 --full-dump
```

The exe has a `requireAdministrator` manifest; reading the game process needs admin.

## Output

```
output/
  offsets.json                      module base/size, module table, version, counts
  classes.json                      classes: mangled/demangled name, vtable VA, RVA, hierarchy, entries
  classes.hpp                       ASLR-friendly vtable RVA helpers
  sdk.hpp                            generated SDK helpers, vtable RVAs, member-offset candidates and function-slot RVAs
  function_signatures.json           function RVA, AOB signature, parameter-register and return-type candidates
  member_offsets.json                class/vtable member-offset candidates aggregated from analyzed functions
  pointer_chains.json                RIP-relative global to load/LEA chain candidates
  fullDump.json                     merged metadata + classes
  globals.json                      RIP-relative data slots: rva, va, ref count, writes, sample code RVAs
  vtables.json                      vtable candidates without RTTI names (rva + function entries)
  Minecraft.Windows.exe.image.bin   full RVA-space module image (live mode; git-ignored)
  fullDump.dmp                      optional MiniDump (--full-dump)
  run.log                           tool log
```

`output/` is overwritten on every capture. The new analysis artifacts are static candidates: validate a member offset against runtime object data before using it, and treat a function signature as callable only after confirming the real ABI and object type. Replaying `image.bin` reproduces `classes.json` and `fullDump.json` byte-for-byte; `classes.hpp` differs only in its header comment. `image.bin` stays local (over 100 MB, and it is a copy of the game image).

NetEase builds expose RTTI for a subset of the engine, mostly the UI layer.
