// mc-dumper: cs2-dumper-style extractor for Minecraft.Windows.exe (Bedrock, UWP).
// Pure C++17 / Win32.
//
//   mc-dumper.exe                          live process -> output\*.json (+ image.bin)
//   mc-dumper.exe --no-image               live process, skip image.bin
//   mc-dumper.exe --image <file> --base <addr> [--version <s>]
//                                          parse a previously captured image.bin
//
// Live mode requires admin: the game runs as an AppContainer/UWP process.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <dbghelp.h>
#include <winver.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "rtti.h"

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")

namespace {

constexpr const wchar_t* kTargetExe = L"Minecraft.Windows.exe";
constexpr uint32_t kMaxImage = 768u * 1024 * 1024;

FILE* g_log = nullptr;

void Log(const std::string& s) {
    std::fputs(s.c_str(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
    if (g_log) {
        std::fputs(s.c_str(), g_log);
        std::fputc('\n', g_log);
        std::fflush(g_log);
    }
}

std::string W2A(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), &s[0], n, nullptr,
                        nullptr);
    return s;
}

std::string Hex(uint64_t v) {
    char b[32];
    std::snprintf(b, sizeof b, "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

std::string U64(uint64_t v) { return std::to_string(static_cast<unsigned long long>(v)); }

std::wstring ExeDir() {
    wchar_t p[MAX_PATH * 4] = {};
    GetModuleFileNameW(nullptr, p, static_cast<DWORD>(sizeof p / sizeof p[0]));
    std::wstring s = p;
    const size_t k = s.find_last_of(L"\\/");
    if (k != std::wstring::npos) s.resize(k);
    return s;
}

struct ModuleInfo {
    std::wstring name;
    std::wstring path;
    uint64_t base = 0;
    uint32_t size = 0;
};

DWORD FindProcess(const wchar_t* exeName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    DWORD pid = 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exeName) == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

std::vector<ModuleInfo> ListModules(DWORD pid) {
    std::vector<ModuleInfo> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof me;
    if (Module32FirstW(snap, &me)) {
        do {
            ModuleInfo m;
            m.name = me.szModule;
            m.path = me.szExePath;
            m.base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(me.modBaseAddr));
            m.size = me.modBaseSize;
            out.push_back(std::move(m));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

bool IsElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{};
    DWORD cb = 0;
    const bool r = GetTokenInformation(tok, TokenElevation, &el, sizeof el, &cb) != FALSE &&
                   el.TokenIsElevated != 0;
    CloseHandle(tok);
    return r;
}

// Fallback when the embedded manifest is missing: re-launch ourselves elevated.
int RelaunchElevated() {
    std::wstring cmd = GetCommandLineW();
    size_t i = 0;
    if (!cmd.empty() && cmd[0] == L'"') {
        const size_t q = cmd.find(L'"', 1);
        i = (q == std::wstring::npos) ? cmd.size() : q + 1;
    } else {
        const size_t sp = cmd.find(L' ');
        i = (sp == std::wstring::npos) ? cmd.size() : sp;
    }
    const std::wstring params = (i < cmd.size()) ? cmd.substr(i + 1) : std::wstring();
    wchar_t exe[MAX_PATH * 4] = {};
    GetModuleFileNameW(nullptr, exe, static_cast<DWORD>(sizeof exe / sizeof exe[0]));
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof sei;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exe;
    sei.lpParameters = params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        Log("[-] elevation failed (Win32 " + U64(GetLastError()) + ")");
        return 3;
    }
    DWORD code = 0;
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, INFINITE);
        GetExitCodeProcess(sei.hProcess, &code);
        CloseHandle(sei.hProcess);
    }
    return static_cast<int>(code);
}

std::vector<uint8_t> ReadImage(HANDLE h, uint64_t base, uint32_t size) {
    if (size > kMaxImage) size = kMaxImage;
    std::vector<uint8_t> buf(size);
    const size_t n = size;
    size_t pos = 0;
    const size_t chunk = 4u << 20;
    while (pos < n) {
        const size_t m = (std::min)(chunk, n - pos);
        SIZE_T got = 0;
        if (ReadProcessMemory(h, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base + pos)),
                              buf.data() + pos, m, &got) &&
            got == m) {
            pos += m;
            continue;
        }
        const size_t end = pos + m;
        while (pos < end) {
            SIZE_T g2 = 0;
            const size_t p = (std::min)(static_cast<size_t>(0x1000), end - pos);
            ReadProcessMemory(h, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(base + pos)),
                              buf.data() + pos, p, &g2);
            pos += p;
        }
    }
    return buf;
}

std::vector<uint8_t> ReadFileBytes(const std::wstring& path) {
    std::vector<uint8_t> out;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return out;
    LARGE_INTEGER li{};
    if (GetFileSizeEx(h, &li) && li.QuadPart > 0 && li.QuadPart <= static_cast<LONGLONG>(kMaxImage)) {
        out.resize(static_cast<size_t>(li.QuadPart));
        DWORD got = 0;
        if (!ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &got, nullptr) ||
            static_cast<size_t>(got) != out.size()) {
            out.clear();
        }
    }
    CloseHandle(h);
    return out;
}

bool WriteFileBytes(const std::wstring& path, const std::vector<uint8_t>& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written,
                              nullptr) != FALSE &&
                    static_cast<size_t>(written) == data.size();
    CloseHandle(h);
    return ok;
}

std::string FileVersion(const std::wstring& path) {
    DWORD dummy = 0;
    const DWORD size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return "unknown";
    std::vector<uint8_t> buf(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, buf.data())) return "unknown";
    VS_FIXEDFILEINFO* fi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID*>(&fi), &len) || !fi ||
        fi->dwSignature != 0xFEEF04BDu) {
        return "unknown";
    }
    char out[64];
    std::snprintf(out, sizeof out, "%u.%u.%u.%u", (fi->dwFileVersionMS >> 16) & 0xFFFFu,
                  fi->dwFileVersionMS & 0xFFFFu, (fi->dwFileVersionLS >> 16) & 0xFFFFu,
                  fi->dwFileVersionLS & 0xFFFFu);
    return out;
}

uint64_t FileSizeOf(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return 0;
    return (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
}

std::string JStr(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    o += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof b, "\\u%04x", c);
                    o += b;
                } else {
                    o += static_cast<char>(c);
                }
        }
    }
    o += '"';
    return o;
}

std::string Ident(const std::string& s) {
    std::string r;
    for (char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '_';
        r += ok ? c : '_';
    }
    std::string t;
    for (char c : r) {
        if (c == '_' && !t.empty() && t.back() == '_') continue;
        t += c;
    }
    while (!t.empty() && t.front() == '_') t.erase(t.begin());
    if (t.empty() || (t[0] >= '0' && t[0] <= '9')) t = "_" + t;
    if (t.size() > 96) t.resize(96);
    return t;
}

bool WriteFileUtf8(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written,
                              nullptr) != FALSE &&
                    static_cast<size_t>(written) == data.size();
    CloseHandle(h);
    return ok;
}

std::string ModuleObj(const std::string& name, uint64_t base, uint64_t size) {
    return "{\n    \"name\": " + JStr(name) + ",\n    \"base\": " + U64(base) +
           ",\n    \"size\": " + U64(size) + ",\n    \"runtimeBase\": true\n  }";
}

std::string ModuleJson(const ModuleInfo& m) {
    return "    {\"name\": " + JStr(W2A(m.name)) + ", \"base\": " + U64(m.base) + ", \"size\": " +
           U64(m.size) + "}";
}

int AnalyzeAndWrite(const std::wstring& outDir, const std::vector<uint8_t>& image, uint64_t base,
                    const std::string& source, const std::string& processJson,
                    const std::string& version, const std::string& moduleName,
                    const std::vector<ModuleInfo>& modules, const std::wstring& imagePath,
                    const std::wstring& dumpPath, bool entries) {
    const PEInfo pe = ParsePeImage(image);
    if (!pe.ok) {
        Log("[-] failed to parse PE image");
        return 2;
    }
    const auto tds = ScanTypeDescriptors(image, base);
    Log("[+] type descriptors: " + U64(tds.size()));
    std::vector<ClassRec> classes = ScanClasses(image, base, tds, pe, entries);
    Log("[+] classes/vtables: " + U64(classes.size()));
    if (classes.empty()) {
        Log("[-] no classes found, nothing written");
        return 2;
    }
    std::sort(classes.begin(), classes.end(), [](const ClassRec& a, const ClassRec& b) {
        if (a.demangled != b.demangled) return a.demangled < b.demangled;
        return a.rva < b.rva;
    });

    std::unordered_set<uint32_t> named;
    named.reserve(classes.size());
    for (const ClassRec& c : classes) named.insert(c.rva);
    const std::vector<GlobalRef> globals = ScanGlobalRefs(image, base, pe);
    const std::vector<VtableCand> unnamed = ScanUnnamedVtables(image, base, pe, named);
    Log("[+] globals: " + U64(globals.size()) + ", unnamed vtables: " + U64(unnamed.size()));

    std::string modArr;
    for (size_t i = 0; i < modules.size(); ++i) {
        modArr += ModuleJson(modules[i]);
        if (i + 1 < modules.size()) modArr += ",";
        modArr += "\n";
    }
    const std::string modObj = ModuleObj(moduleName, base, image.size());
    const std::string counts = "{\"typeDescriptors\": " + U64(tds.size()) +
                               ", \"classes\": " + U64(classes.size()) + "}";

    std::string arr;
    arr.reserve(classes.size() * 160);
    for (size_t i = 0; i < classes.size(); ++i) {
        const ClassRec& c = classes[i];
        arr += "    {\"name\": " + JStr(c.name) + ", \"demangled\": " + JStr(c.demangled) +
               ", \"vtable\": " + U64(c.vtable) + ", \"rva\": " + U64(c.rva) +
               ", \"offset\": " + U64(c.offset) + ", \"depth\": " + U64(c.depth) +
               ", \"parent\": " + (c.parent.empty() ? std::string("null") : JStr(c.parent));
        if (entries) {
            arr += ", \"entries\": [";
            for (size_t k = 0; k < c.entries.size(); ++k) {
                if (k) arr += ", ";
                arr += U64(c.entries[k]);
            }
            arr += "]";
        }
        arr += "}";
        if (i + 1 < classes.size()) arr += ",";
        arr += "\n";
    }

    std::string garr;
    garr.reserve(globals.size() * 96);
    for (size_t i = 0; i < globals.size(); ++i) {
        const GlobalRef& g = globals[i];
        garr += "    {\"rva\": " + U64(g.rva) + ", \"va\": " + U64(base + g.rva) +
                ", \"refs\": " + U64(g.refs) + ", \"writes\": " + U64(g.writes) +
                ", \"samples\": [";
        for (size_t k = 0; k < g.samples.size(); ++k) {
            if (k) garr += ", ";
            garr += U64(g.samples[k]);
        }
        garr += "]}";
        if (i + 1 < globals.size()) garr += ",";
        garr += "\n";
    }
    const std::string globalsJson = "{\n  \"module\": " + modObj + ",\n  \"globals\": [\n" +
                                    garr + "  ]\n}\n";

    std::string varr;
    varr.reserve(unnamed.size() * 128);
    for (size_t i = 0; i < unnamed.size(); ++i) {
        const VtableCand& v = unnamed[i];
        varr += "    {\"rva\": " + U64(v.rva) + ", \"va\": " + U64(base + v.rva) +
                ", \"entries\": [";
        for (size_t k = 0; k < v.entries.size(); ++k) {
            if (k) varr += ", ";
            varr += U64(v.entries[k]);
        }
        varr += "]}";
        if (i + 1 < unnamed.size()) varr += ",";
        varr += "\n";
    }
    const std::string vtablesJson = "{\n  \"module\": " + modObj + ",\n  \"vtables\": [\n" +
                                    varr + "  ]\n}\n";

    std::string outputs = "{";
    bool first = true;
    if (!imagePath.empty()) {
        outputs += "\"image\": " + JStr(W2A(imagePath));
        first = false;
    }
    if (!dumpPath.empty()) {
        if (!first) outputs += ", ";
        outputs += "\"fullDump\": " + JStr(W2A(dumpPath));
    }
    outputs += "}";

    std::string off;
    off += "{\n  \"module\": " + modObj + ",\n";
    off += "  \"version\": " + JStr(version) + ",\n";
    off += "  \"source\": " + JStr(source) + ",\n";
    off += "  \"process\": " + processJson + ",\n";
    off += "  \"modules\": [\n" + modArr + "  ],\n";
    off += "  \"counts\": " + counts + ",\n";
    off += "  \"outputs\": " + outputs + "\n}\n";

    const std::string clsJson = "{\n  \"module\": " + modObj + ",\n  \"classes\": [\n" + arr +
                                "  ]\n}\n";
    const std::string merged = "{\n  \"module\": " + modObj + ",\n  \"classes\": [\n" + arr +
                               "  ],\n  \"dumpFile\": " +
                               (dumpPath.empty() ? std::string("null")
                                                 : JStr(W2A(dumpPath))) +
                               ",\n  \"counts\": " + counts + "\n}\n";

    std::string hpp;
    hpp += "// generated by mc-dumper\n";
    hpp += "// module: " + moduleName + " base " + Hex(base) + " (source: " + source + ")\n";
    hpp += "#pragma once\n#include <cstdint>\n\nnamespace mcbedrock_rtti {\n";
    std::unordered_map<std::string, int> used;
    for (const ClassRec& c : classes) {
        const std::string id0 = Ident(c.demangled.empty() ? c.name : c.demangled);
        const int k = ++used[id0];
        const std::string id = (k > 1) ? id0 + "_" + std::to_string(k) : id0;
        hpp += "    constexpr std::uintptr_t " + id + " = " + Hex(c.vtable) + ";  // RVA " +
               Hex(c.rva) + "\n";
    }
    hpp += "}\n";

    const std::wstring offPath = outDir + L"\\offsets.json";
    const std::wstring clsPath = outDir + L"\\classes.json";
    const std::wstring mergedPath = outDir + L"\\fullDump.json";
    const std::wstring hppPath = outDir + L"\\classes.hpp";
    const std::wstring gPath = outDir + L"\\globals.json";
    const std::wstring vPath = outDir + L"\\vtables.json";
    if (!WriteFileUtf8(offPath, off) || !WriteFileUtf8(clsPath, clsJson) ||
        !WriteFileUtf8(mergedPath, merged) || !WriteFileUtf8(hppPath, hpp) ||
        !WriteFileUtf8(gPath, globalsJson) || !WriteFileUtf8(vPath, vtablesJson)) {
        Log("[-] failed to write output files");
        return 2;
    }

    Log("[ok] base=" + Hex(base) + " size=" + U64(image.size()) + " version=" + version);
    Log("[ok] classes=" + U64(classes.size()) + " typeDescriptors=" + U64(tds.size()));
    std::string sample;
    for (size_t i = 0; i < classes.size() && i < 20; ++i) {
        if (i) sample += ", ";
        sample += classes[i].demangled;
    }
    if (!sample.empty()) Log("[sample] " + sample);
    Log("[out] " + W2A(outDir));
    return 0;
}

int RunLive(const std::wstring& outDir, const std::wstring& targetName, DWORD pidArg,
            bool fullDump, bool writeImage, bool entries) {
    const DWORD pid = pidArg ? pidArg : FindProcess(targetName.c_str());
    if (!pid) {
        Log("[-] " + W2A(targetName) + " is not running (start the game, or pass --exe/--pid)");
        return 2;
    }
    Log("[*] target " + W2A(targetName) + " pid=" + U64(pid));

    HANDLE hproc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hproc) {
        Log("[-] OpenProcess failed (Win32 " + U64(GetLastError()) +
            "); run elevated (UWP/AppContainer process)");
        return 2;
    }

    const std::vector<ModuleInfo> modules = ListModules(pid);
    const ModuleInfo* mainMod = nullptr;
    for (const auto& m : modules) {
        if (_wcsicmp(m.name.c_str(), targetName.c_str()) == 0) {
            mainMod = &m;
            break;
        }
    }
    if (!mainMod) {
        Log("[-] " + W2A(targetName) + " module not found in process");
        CloseHandle(hproc);
        return 2;
    }
    const uint64_t base = mainMod->base;
    const uint32_t size = mainMod->size;

    const std::vector<uint8_t> image = ReadImage(hproc, base, size);
    Log("[+] live image base=" + Hex(base) + " size=" + U64(size));
    Log("[+] module path: " + W2A(mainMod->path));

    const std::string version = FileVersion(mainMod->path);
    Log("[+] version=" + version);

    std::wstring imagePath;
    if (writeImage) {
        imagePath = outDir + L"\\Minecraft.Windows.exe.image.bin";
        if (WriteFileBytes(imagePath, image)) {
            Log("[+] image: " + W2A(imagePath) + " (" + U64(image.size()) + " bytes)");
        } else {
            Log("[-] cannot write " + W2A(imagePath));
            imagePath.clear();
        }
    }

    std::wstring dumpPath;
    if (fullDump) {
        dumpPath = outDir + L"\\fullDump.dmp";
        Log("[*] writing full memory dump ...");
        HANDLE f = CreateFileW(dumpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            const BOOL ok = MiniDumpWriteDump(
                hproc, pid, f,
                static_cast<MINIDUMP_TYPE>(MiniDumpWithFullMemory | MiniDumpWithHandleData |
                                           MiniDumpWithFullMemoryInfo |
                                           MiniDumpWithThreadInfo),
                nullptr, nullptr, nullptr);
            CloseHandle(f);
            if (ok) {
                Log("[+] full dump: " + W2A(dumpPath) + " (" + U64(FileSizeOf(dumpPath)) +
                    " bytes)");
            } else {
                Log("[-] full dump failed");
                dumpPath.clear();
            }
        } else {
            Log("[-] cannot create " + W2A(dumpPath));
            dumpPath.clear();
        }
    }
    CloseHandle(hproc);

    const std::string procJson = "{\"pid\": " + U64(pid) + ", \"name\": " +
                                 JStr(W2A(mainMod->name)) + "}";
    return AnalyzeAndWrite(outDir, image, base, "process", procJson, version,
                           W2A(mainMod->name), modules, imagePath, dumpPath, entries);
}

int RunImage(const std::wstring& outDir, const std::wstring& imagePath, uint64_t base,
             const std::string& version, bool entries) {
    if (base == 0) {
        Log("[-] --base is required with --image (runtime base of the captured process)");
        return 2;
    }
    const std::vector<uint8_t> image = ReadFileBytes(imagePath);
    if (image.empty()) {
        Log("[-] cannot read image " + W2A(imagePath));
        return 2;
    }
    Log("[+] image " + W2A(imagePath) + " base=" + Hex(base) + " size=" + U64(image.size()));
    return AnalyzeAndWrite(outDir, image, base, "image", "null", version,
                           "Minecraft.Windows.exe", {}, std::wstring(), std::wstring(), entries);
}

void PrintHelp() {
    std::printf("mc-dumper - live RTTI/class/vtable dumper for Minecraft.Windows.exe (Bedrock)\n\n");
    std::printf("usage: mc-dumper.exe [--out <dir>] [--exe <name>] [--pid <pid>] [--full-dump]\n");
    std::printf("                     [--no-image] [--no-entries]\n");
    std::printf("       mc-dumper.exe --image <file> --base <addr> [--version <s>] [--out <dir>]\n\n");
    std::printf("  --out <dir>     output directory (default: <exe dir>\\output)\n");
    std::printf("  --exe <name>    process/module name to attach to (default: Minecraft.Windows.exe)\n");
    std::printf("  --pid <pid>     target process id (skips auto-detection)\n");
    std::printf("  --full-dump     also write fullDump.dmp (2-4 GB)\n");
    std::printf("  --no-image      live mode: skip Minecraft.Windows.exe.image.bin\n");
    std::printf("  --no-entries    skip per-vtable function-pointer RVAs\n");
    std::printf("  --image <file>  parse a captured image.bin instead of the live process\n");
    std::printf("  --base <addr>   runtime base recorded for that image (required with --image)\n");
    std::printf("  --version <s>   version string to record with --image\n");
    std::printf("  --help          show this text\n\n");
    std::printf("Live mode writes output\\Minecraft.Windows.exe.image.bin (full module image, RVA space).\n");
    std::printf("Live mode requires admin (the game runs as an AppContainer/UWP process).\n");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring out = ExeDir() + L"\\output";
    std::wstring imagePath;
    std::wstring targetName = kTargetExe;
    uint64_t base = 0;
    std::string version = "unknown";
    DWORD pidArg = 0;
    bool fullDump = false;
    bool writeImage = true;
    bool entries = true;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        if (a == L"--out" && i + 1 < argc) {
            out = argv[++i];
        } else if (a == L"--image" && i + 1 < argc) {
            imagePath = argv[++i];
        } else if (a == L"--base" && i + 1 < argc) {
            base = std::wcstoull(argv[++i], nullptr, 0);
        } else if (a == L"--exe" && i + 1 < argc) {
            targetName = argv[++i];
        } else if (a == L"--pid" && i + 1 < argc) {
            pidArg = static_cast<DWORD>(std::wcstoul(argv[++i], nullptr, 0));
        } else if (a == L"--version" && i + 1 < argc) {
            version = W2A(argv[++i]);
        } else if (a == L"--full-dump") {
            fullDump = true;
        } else if (a == L"--no-image") {
            writeImage = false;
        } else if (a == L"--no-entries") {
            entries = false;
        } else if (a == L"--help" || a == L"-h") {
            PrintHelp();
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %ls\n", a.c_str());
            return 1;
        }
    }
    if (imagePath.empty() && !IsElevated()) {
        Log("[*] not elevated; requesting UAC ...");
        return RelaunchElevated();
    }
    CreateDirectoryW(out.c_str(), nullptr);
    const std::wstring logPath = out + L"\\run.log";
    g_log = _wfopen(logPath.c_str(), L"w");
    int rc = 2;
    if (imagePath.empty()) {
        rc = RunLive(out, targetName, pidArg, fullDump, writeImage, entries);
    } else {
        rc = RunImage(out, imagePath, base, version, entries);
    }
    if (g_log) {
        std::fclose(g_log);
        g_log = nullptr;
    }
    return rc;
}
