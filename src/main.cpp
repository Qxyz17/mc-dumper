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
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "analysis.h"
#include "rtti.h"
#include "semantic.h"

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
    const std::vector<PointerChainCandidate> chains = ScanPointerChains(image, base, pe, globals);
    Log("[+] globals: " + U64(globals.size()) + ", unnamed vtables: " + U64(unnamed.size()) +
        ", pointer chains: " + U64(chains.size()));

    struct MemberAgg {
        uint32_t hits = 0;
        std::set<std::string> types;
        std::set<std::string> accesses;
        std::set<uint32_t> functions;
        std::set<uint32_t> instructions;
    };

    std::map<uint32_t, FunctionAnalysis> functionsByRva;
    std::map<uint32_t, std::map<uint32_t, MemberAgg>> membersByVtable;
    if (entries) {
        for (const ClassRec& c : classes) {
            for (uint32_t functionRva : c.entries) {
                if (functionRva >= image.size()) continue;
                if (functionsByRva.find(functionRva) == functionsByRva.end()) {
                    functionsByRva.emplace(functionRva,
                                            AnalyzeFunction(image, base, pe, functionRva));
                }
                const auto fit = functionsByRva.find(functionRva);
                if (fit == functionsByRva.end()) continue;
                for (const MemberAccess& m : fit->second.members) {
                    MemberAgg& agg = membersByVtable[c.rva][m.offset];
                    ++agg.hits;
                    agg.types.insert(m.type);
                    agg.accesses.insert(m.access);
                    agg.functions.insert(functionRva);
                    agg.instructions.insert(m.instructionRva);
                }
            }
        }
    }
    Log("[+] analyzed unique functions: " + U64(functionsByRva.size()) +
        ", class member candidates: " + U64(membersByVtable.size()));

    const SemanticAnalysis semantic = AnalyzeSemantic(image, pe, classes, functionsByRva);
    Log("[+] semantic hits: " + U64(semantic.hits.size()) + ", call edges: " +
        U64(semantic.calls.size()) + ", call chains: " + U64(semantic.chains.size()));
    std::string modArr;
    for (size_t i = 0; i < modules.size(); ++i) {
        modArr += ModuleJson(modules[i]);
        if (i + 1 < modules.size()) modArr += ",";
        modArr += "\n";
    }
    const std::string modObj = ModuleObj(moduleName, base, image.size());
    const std::string validationMeta =
        "\"resultStatus\": \"candidate\", \"validated\": false, "
        "\"verification\": {\"status\": \"not_validated\", "
        "\"method\": \"static_image_analysis\"}";
    std::map<std::string, size_t> semanticCounts;
    for (const SemanticHit& hit : semantic.hits) ++semanticCounts[hit.category];
    std::string semanticCountJson = "{";
    size_t semanticCountIndex = 0;
    for (const auto& item : semanticCounts) {
        if (semanticCountIndex++) semanticCountJson += ", ";
        semanticCountJson += JStr(item.first) + ": " + U64(item.second);
    }
    semanticCountJson += "}";
    const std::string counts = "{\"typeDescriptors\": " + U64(tds.size()) +
                               ", \"classes\": " + U64(classes.size()) +
                               ", \"functionsAnalyzed\": " + U64(functionsByRva.size()) +
                               ", \"pointerChains\": " + U64(chains.size()) +
                               ", \"semanticHits\": " + U64(semantic.hits.size()) +
                               ", \"callEdges\": " + U64(semantic.calls.size()) +
                               ", \"callChains\": " + U64(semantic.chains.size()) +
                               ", \"semanticCategories\": " + semanticCountJson + "}";

    std::string arr;
    arr.reserve(classes.size() * 180);
    for (size_t i = 0; i < classes.size(); ++i) {
        const ClassRec& c = classes[i];
        arr += "    {\"name\": " + JStr(c.name) + ", \"demangled\": " + JStr(c.demangled) +
               ", \"vtable\": " + U64(c.vtable) + ", \"rva\": " + U64(c.rva) + ", \"vtableRva\": " + U64(c.rva) +
               ", \"vtableRvaHex\": " + JStr(Hex(c.rva)) + ", \"offset\": " + U64(c.offset) +
               ", \"depth\": " + U64(c.depth) +
               ", \"parent\": " + (c.parent.empty() ? std::string("null") : JStr(c.parent));
        if (entries) {
            arr += ", \"entries\": [";
            for (size_t k = 0; k < c.entries.size(); ++k) {
                if (k) arr += ", ";
                arr += U64(c.entries[k]);
            }
            arr += "]";
        }
        arr += ", \"candidate\": true, \"validated\": false}";
        if (i + 1 < classes.size()) arr += ",";
        arr += "\n";
    }

    std::string garr;
    garr.reserve(globals.size() * 120);
    for (size_t i = 0; i < globals.size(); ++i) {
        const GlobalRef& g = globals[i];
        garr += "    {\"rva\": " + U64(g.rva) + ", \"rvaHex\": " + JStr(Hex(g.rva)) +
                ", \"va\": " + U64(base + g.rva) + ", \"refs\": " + U64(g.refs) +
                ", \"writes\": " + U64(g.writes) + ", \"samples\": [";
        for (size_t k = 0; k < g.samples.size(); ++k) {
            if (k) garr += ", ";
            garr += U64(g.samples[k]);
        }
        garr += "], \"candidate\": true, \"validated\": false}";
        if (i + 1 < globals.size()) garr += ",";
        garr += "\n";
    }
    const std::string globalsJson = "{\n  \"module\": " + modObj + ",\n  " +
                                    validationMeta + ",\n  \"globals\": [\n" +
                                    garr + "  ]\n}\n";

    std::string varr;
    varr.reserve(unnamed.size() * 160);
    for (size_t i = 0; i < unnamed.size(); ++i) {
        const VtableCand& v = unnamed[i];
        varr += "    {\"rva\": " + U64(v.rva) + ", \"rvaHex\": " + JStr(Hex(v.rva)) +
                ", \"va\": " + U64(base + v.rva) + ", \"entries\": [";
        for (size_t k = 0; k < v.entries.size(); ++k) {
            if (k) varr += ", ";
            varr += U64(v.entries[k]);
        }
        varr += "], \"candidate\": true, \"validated\": false}";
        if (i + 1 < unnamed.size()) varr += ",";
        varr += "\n";
    }
    const std::string vtablesJson = "{\n  \"module\": " + modObj + ",\n  " +
                                    validationMeta + ",\n  \"vtables\": [\n" +
                                    varr + "  ]\n}\n";

    std::string farr;
    farr.reserve(functionsByRva.size() * 320);
    size_t fi = 0;
    for (const auto& kv : functionsByRva) {
        const FunctionAnalysis& f = kv.second;
        farr += "    {\"rva\": " + U64(f.rva) + ", \"rvaHex\": " + JStr(Hex(f.rva)) +
                ", \"va\": " + U64(base + f.rva) + ", \"size\": " + U64(f.size) +
                ", \"signature\": " + JStr(f.signature) +
                ", \"returnType\": " + JStr(f.returnType) + ", \"candidate\": true,\n";
        farr += "      \"params\": [";
        for (size_t i = 0; i < f.params.size(); ++i) {
            if (i) farr += ", ";
            farr += JStr(f.params[i]);
        }
        farr += "],\n      \"members\": [";
        for (size_t i = 0; i < f.members.size(); ++i) {
            const MemberAccess& m = f.members[i];
            if (i) farr += ", ";
            farr += "{\"offset\": " + U64(m.offset) + ", \"offsetHex\": " +
                    JStr(Hex(m.offset)) + ", \"instructionRva\": " + U64(m.instructionRva) +
                    ", \"instructionVa\": " + U64(base + m.instructionRva) +
                    ", \"access\": " + JStr(m.access) + ", \"type\": " + JStr(m.type) +
                    ", \"width\": " + U64(m.width) + ", \"candidate\": true}";
        }
        farr += "]\n    }";
        if (++fi < functionsByRva.size()) farr += ",";
        farr += "\n";
    }
    const std::string functionJson =
        "{\n  \"module\": " + modObj +
        ",\n  " + validationMeta + ",\n  \"analysis\": \"static_x64_heuristic\",\n  \"functions\": [\n" + farr +
        "  ]\n}\n";

    std::string marr;
    marr.reserve(classes.size() * 220);
    for (size_t ci = 0; ci < classes.size(); ++ci) {
        const ClassRec& c = classes[ci];
        marr += "    {\"name\": " + JStr(c.name) + ", \"demangled\": " + JStr(c.demangled) +
                ", \"vtableRva\": " + U64(c.rva) + ", \"vtableRvaHex\": " + JStr(Hex(c.rva)) +
                ", \"members\": [";
        const auto mit = membersByVtable.find(c.rva);
        if (mit != membersByVtable.end()) {
            size_t mi = 0;
            for (const auto& mkv : mit->second) {
                const MemberAgg& m = mkv.second;
                if (mi++) marr += ", ";
                marr += "{\"offset\": " + U64(mkv.first) + ", \"offsetHex\": " +
                        JStr(Hex(mkv.first)) + ", \"hits\": " + U64(m.hits) +
                        ", \"types\": [";
                size_t n = 0;
                for (const auto& t : m.types) {
                    if (n++) marr += ", ";
                    marr += JStr(t);
                }
                marr += "], \"access\": [";
                n = 0;
                for (const auto& a : m.accesses) {
                    if (n++) marr += ", ";
                    marr += JStr(a);
                }
                marr += "], \"functions\": [";
                n = 0;
                for (uint32_t rva : m.functions) {
                    if (n++) marr += ", ";
                    marr += U64(rva);
                }
                marr += "], \"instructions\": [";
                n = 0;
                for (uint32_t rva : m.instructions) {
                    if (n++) marr += ", ";
                    marr += U64(rva);
                }
                marr += "], \"candidate\": true}";
            }
        }
        marr += "]}";
        if (ci + 1 < classes.size()) marr += ",";
        marr += "\n";
    }
    const std::string memberJson =
        "{\n  \"module\": " + modObj +
        ",\n  " + validationMeta + ",\n  \"analysis\": \"static_x64_heuristic\",\n  \"classes\": [\n" + marr +
        "  ]\n}\n";

    std::string parr;
    parr.reserve(chains.size() * 240);
    for (size_t i = 0; i < chains.size(); ++i) {
        const PointerChainCandidate& c = chains[i];
        parr += "    {\"rootRva\": " + U64(c.rootRva) + ", \"rootRvaHex\": " +
                JStr(Hex(c.rootRva)) + ", \"rootVa\": " + U64(base + c.rootRva) +
                ", \"sampleRva\": " + U64(c.sampleRva) + ", \"terminalRva\": " +
                U64(c.terminalRva) + ", \"expression\": " + JStr(c.expression) +
                ", \"candidate\": true, \"steps\": [";
        for (size_t k = 0; k < c.steps.size(); ++k) {
            if (k) parr += ", ";
            parr += JStr(c.steps[k]);
        }
        parr += "]}";
        if (i + 1 < chains.size()) parr += ",";
        parr += "\n";
    }
    const std::string pointerJson =
        "{\n  \"module\": " + modObj +
        ",\n  " + validationMeta + ",\n  \"analysis\": \"static_x64_heuristic\",\n  \"pointerChains\": [\n" + parr +
        "  ]\n}\n";

    auto SemanticHitJson = [&](const SemanticHit& hit) {
        std::string out = "{\"category\": " + JStr(hit.category) +
                          ", \"role\": " + JStr(hit.role) +
                          ", \"label\": " + JStr(hit.label) +
                          ", \"classRva\": " + U64(hit.classRva) +
                          ", \"classRvaHex\": " + JStr(Hex(hit.classRva)) +
                          ", \"functionRva\": " + U64(hit.functionRva) +
                          ", \"functionRvaHex\": " + JStr(Hex(hit.functionRva)) +
                          ", \"functionVa\": " + U64(hit.functionRva ? base + hit.functionRva : 0) +
                          ", \"rva\": " + U64(hit.rva) +
                          ", \"rvaHex\": " + JStr(Hex(hit.rva)) +
                          ", \"va\": " + U64(hit.rva ? base + hit.rva : 0) +
                          ", \"offset\": " + U64(hit.offset) +
                          ", \"offsetHex\": " + JStr(Hex(hit.offset)) +
                          ", \"score\": " + U64(static_cast<uint32_t>(hit.score)) +
                          ", \"candidate\": true, \"validated\": false";
        const auto fit = functionsByRva.find(hit.functionRva);
        if (fit != functionsByRva.end()) {
            const FunctionAnalysis& f = fit->second;
            out += ", \"functionSize\": " + U64(f.size) +
                   ", \"signature\": " + JStr(f.signature) +
                   ", \"returnType\": " + JStr(f.returnType) +
                   ", \"params\": [";
            for (size_t i = 0; i < f.params.size(); ++i) {
                if (i) out += ", ";
                out += JStr(f.params[i]);
            }
            out += "]";
        }
        const auto cit = std::find_if(classes.begin(), classes.end(), [&](const ClassRec& c) {
            return c.rva == hit.classRva;
        });
        if (cit != classes.end()) {
            out += ", \"className\": " + JStr(cit->name) +
                   ", \"classDemangled\": " + JStr(cit->demangled);
        }
        out += ", \"evidence\": [";
        for (size_t i = 0; i < hit.evidence.size(); ++i) {
            if (i) out += ", ";
            out += JStr(hit.evidence[i]);
        }
        out += "]}";
        return out;
    };
    std::string semanticHitsArr;
    for (size_t i = 0; i < semantic.hits.size(); ++i) {
        semanticHitsArr += "    " + SemanticHitJson(semantic.hits[i]);
        if (i + 1 < semantic.hits.size()) semanticHitsArr += ",";
        semanticHitsArr += "\n";
    }
    std::string callsArr;
    for (size_t i = 0; i < semantic.calls.size(); ++i) {
        const CallEdge& edge = semantic.calls[i];
        callsArr += "    {\"callerRva\": " + U64(edge.callerRva) +
                    ", \"callsiteRva\": " + U64(edge.callsiteRva) +
                    ", \"targetRva\": " + U64(edge.targetRva) +
                    ", \"kind\": " + JStr(edge.kind) +
                     ", \"candidate\": true, \"validated\": false}";
        if (i + 1 < semantic.calls.size()) callsArr += ",";
        callsArr += "\n";
    }
    std::string chainsArr;
    for (size_t i = 0; i < semantic.chains.size(); ++i) {
        const SemanticChain& chain = semantic.chains[i];
        chainsArr += "    {\"category\": " + JStr(chain.category) +
                     ", \"seedRva\": " + U64(chain.seedRva) + ", \"nodes\": [";
        for (size_t n = 0; n < chain.nodes.size(); ++n) {
            if (n) chainsArr += ", ";
            chainsArr += U64(chain.nodes[n]);
        }
        chainsArr += "], \"candidate\": true, \"validated\": false}";
        if (i + 1 < semantic.chains.size()) chainsArr += ",";
        chainsArr += "\n";
    }
    const std::string semanticJson =
        "{\n  \"module\": " + modObj +
        ",\n  " + validationMeta + ",\n  \"analysis\": \"rtti_string_and_callgraph_heuristic\",\n  \"categoryCounts\": " +
        semanticCountJson + ",\n  \"hits\": [\n" + semanticHitsArr +
        "  ],\n  \"calls\": [\n" + callsArr +
        "  ],\n  \"chains\": [\n" + chainsArr + "  ]\n}\n";

    const std::set<std::string> worldCategories = {
        "world", "entity", "player", "block", "item", "container", "inventory", "render",
        "camera", "ui", "input", "network", "physics", "script", "resource", "audio", "platform"};
    std::string worldHitsArr;
    for (const SemanticHit& hit : semantic.hits) {
        if (!worldCategories.count(hit.category)) continue;
        if (!worldHitsArr.empty()) worldHitsArr += ",\n";
        worldHitsArr += "    " + SemanticHitJson(hit);
    }
    if (!worldHitsArr.empty()) worldHitsArr += "\n";
    std::string worldChainsArr;
    for (const SemanticChain& chain : semantic.chains) {
        if (!worldCategories.count(chain.category)) continue;
        if (!worldChainsArr.empty()) worldChainsArr += ",\n";
        worldChainsArr += "    {\"category\": " + JStr(chain.category) +
                          ", \"seedRva\": " + U64(chain.seedRva) + ", \"nodes\": [";
        for (size_t n = 0; n < chain.nodes.size(); ++n) {
            if (n) worldChainsArr += ", ";
            worldChainsArr += U64(chain.nodes[n]);
        }
        worldChainsArr += "], \"candidate\": true, \"validated\": false}";
    }
    if (!worldChainsArr.empty()) worldChainsArr += "\n";
    const std::string worldJson =
        "{\n  \"module\": " + modObj +
        ",\n  " + validationMeta + ",\n  \"scope\": \"all_runtime_categories\",\n  \"hits\": [\n" +
        worldHitsArr + "  ],\n  \"chains\": [\n" + worldChainsArr + "  ]\n}\n";
    const std::string callJson =
        "{\n  \"module\": " + modObj +
        ",\n  " + validationMeta + ",\n  \"analysis\": \"direct_and_rip_relative_calls\",\n  \"calls\": [\n" + callsArr +
        "  ],\n  \"chains\": [\n" + chainsArr + "  ]\n}\n";
    std::string outputs = "{";
    bool first = true;
    if (!imagePath.empty()) {
        outputs += "\"image\": " + JStr(W2A(imagePath));
        first = false;
    }
    if (!dumpPath.empty()) {
        if (!first) outputs += ", ";
        outputs += "\"fullDump\": " + JStr(W2A(dumpPath));
        first = false;
    }
    if (!first) outputs += ", ";
    outputs += "\"classes\": \"classes.json\", \"classesHeader\": \"classes.hpp\", \"sdkHeader\": \"sdk.hpp\", \"globals\": \"globals.json\", \"vtables\": \"vtables.json\", \"functionSignatures\": \"function_signatures.json\", \"memberOffsets\": \"member_offsets.json\", \"pointerChains\": \"pointer_chains.json\", \"semanticIndex\": \"semantic_index.json\", \"worldChain\": \"world_chain.json\", \"callChains\": \"call_chains.json\"";
    outputs += "}";

    std::string off;
    off += "{\n  \"module\": " + modObj + ",\n";
    off += "  \"version\": " + JStr(version) + ",\n";
    off += "  \"source\": " + JStr(source) + ",\n";
    off += "  " + validationMeta + ",\n";
    off += "  \"process\": " + processJson + ",\n";
    off += "  \"modules\": [\n" + modArr + "  ],\n";
    off += "  \"counts\": " + counts + ",\n";
    off += "  \"outputs\": " + outputs + "\n}\n";

    const std::string clsJson = "{\n  \"module\": " + modObj + ",\n  " + validationMeta + ",\n  \"classes\": [\n" + arr +
                                "  ]\n}\n";
    const std::string merged = "{\n  \"module\": " + modObj + ",\n  " + validationMeta + ",\n  \"classes\": [\n" + arr +
                               "  ],\n  \"dumpFile\": " +
                               (dumpPath.empty() ? std::string("null")
                                                 : JStr(W2A(dumpPath))) +
                               ",\n  \"counts\": " + counts + "\n}\n";

    std::unordered_map<std::string, int> used;
    std::map<uint32_t, std::string> classIds;
    for (const ClassRec& c : classes) {
        const std::string id0 = Ident(c.demangled.empty() ? c.name : c.demangled);
        const int k = ++used[id0];
        classIds[c.rva] = (k > 1) ? id0 + "_" + std::to_string(k) : id0;
    }

    std::string classesHpp;
    classesHpp += "// generated by mc-dumper; all addresses are moduleBase + RVA\n";
    classesHpp += "// resultStatus=candidate; validated=false; static image analysis only\n";
    classesHpp += "#pragma once\n#include <cstdint>\n\nnamespace mcbedrock_rtti {\n";
    for (const ClassRec& c : classes) {
        const std::string& id = classIds[c.rva];
        classesHpp += "    inline constexpr std::uintptr_t " + id + "_vtable_rva = " +
                      Hex(c.rva) + ";\n";
        classesHpp += "    inline std::uintptr_t " + id + "_vtable(std::uintptr_t moduleBase) { return moduleBase + " +
                      id + "_vtable_rva; }\n";
    }
    classesHpp += "}\n";

    std::string sdkHpp;
    sdkHpp += "// generated by mc-dumper\n";
    sdkHpp += "// resultStatus=candidate; validated=false; this is not a verified runtime SDK\n";
    sdkHpp += "// module: " + moduleName + " snapshotBase " + Hex(base) +
              " source: " + source + "\n";
    sdkHpp += "// Member offsets and function signatures are static candidates; validate them against the target build.\n";
    sdkHpp += "#pragma once\n#include <cstdint>\n\nnamespace mcbedrock_sdk {\n";
    sdkHpp += "inline constexpr std::uintptr_t kSnapshotBase = " + Hex(base) + ";\n";
    sdkHpp += "inline constexpr std::uint32_t kImageSize = " + U64(image.size()) + "u;\n\n";
    sdkHpp += "template <class Ret, class... Args>\ninline Ret call_rva(std::uintptr_t moduleBase, std::uintptr_t rva, Args... args) {\n";
    sdkHpp += "    using Fn = Ret(*)(Args...);\n    return reinterpret_cast<Fn>(moduleBase + rva)(args...);\n}\n\n";
    sdkHpp += "namespace vtable {\n";
    for (const ClassRec& c : classes) {
        const std::string& id = classIds[c.rva];
        sdkHpp += "    inline constexpr std::uintptr_t " + id + "_rva = " + Hex(c.rva) + ";\n";
        sdkHpp += "    inline std::uintptr_t " + id + "(std::uintptr_t moduleBase) { return moduleBase + " +
                  id + "_rva; }\n";
    }
    sdkHpp += "}\n\nnamespace field_offsets {\n";
    for (const ClassRec& c : classes) {
        const auto mit = membersByVtable.find(c.rva);
        if (mit == membersByVtable.end() || mit->second.empty()) continue;
        const std::string& id = classIds[c.rva];
        sdkHpp += "namespace " + id + " {\n";
        for (const auto& mkv : mit->second) {
            sdkHpp += "    inline constexpr std::uintptr_t field_" + Hex(mkv.first).substr(2) +
                      " = " + Hex(mkv.first) + ";\n";
        }
        sdkHpp += "}\n";
    }
    sdkHpp += "}\n\nnamespace function_rva {\n";
    for (const ClassRec& c : classes) {
        if (c.entries.empty()) continue;
        const std::string& id = classIds[c.rva];
        sdkHpp += "namespace " + id + " {\n";
        for (size_t slot = 0; slot < c.entries.size(); ++slot) {
            const uint32_t rva = c.entries[slot];
            sdkHpp += "    inline constexpr std::uintptr_t slot_" + std::to_string(slot) +
                      "_rva = " + Hex(rva) + ";\n";
            const auto fit = functionsByRva.find(rva);
            if (fit != functionsByRva.end()) {
                sdkHpp += "    // return=" + fit->second.returnType + " params=";
                for (size_t pi = 0; pi < fit->second.params.size(); ++pi) {
                    if (pi) sdkHpp += ",";
                    sdkHpp += fit->second.params[pi];
                }
                sdkHpp += "\n";
            }
        }
        sdkHpp += "}\n";
    }
    sdkHpp += "}\n}\n";

    const std::wstring offPath = outDir + L"\\offsets.json";
    const std::wstring clsPath = outDir + L"\\classes.json";
    const std::wstring mergedPath = outDir + L"\\fullDump.json";
    const std::wstring hppPath = outDir + L"\\classes.hpp";
    const std::wstring semanticPath = outDir + L"\\semantic_index.json";
    const std::wstring worldPath = outDir + L"\\world_chain.json";
    const std::wstring callPath = outDir + L"\\call_chains.json";
    const std::wstring sdkPath = outDir + L"\\sdk.hpp";
    const std::wstring gPath = outDir + L"\\globals.json";
    const std::wstring vPath = outDir + L"\\vtables.json";
    const std::wstring fPath = outDir + L"\\function_signatures.json";
    const std::wstring mPath = outDir + L"\\member_offsets.json";
    const std::wstring pPath = outDir + L"\\pointer_chains.json";
    if (!WriteFileUtf8(offPath, off) || !WriteFileUtf8(clsPath, clsJson) ||
        !WriteFileUtf8(mergedPath, merged) || !WriteFileUtf8(hppPath, classesHpp) ||
        !WriteFileUtf8(sdkPath, sdkHpp) || !WriteFileUtf8(gPath, globalsJson) ||
        !WriteFileUtf8(vPath, vtablesJson) || !WriteFileUtf8(fPath, functionJson) ||
        !WriteFileUtf8(mPath, memberJson) || !WriteFileUtf8(pPath, pointerJson) ||
        !WriteFileUtf8(semanticPath, semanticJson) || !WriteFileUtf8(worldPath, worldJson) ||
        !WriteFileUtf8(callPath, callJson)) {
        Log("[-] failed to write output files");
        return 2;
    }

    Log("[ok] base=" + Hex(base) + " size=" + U64(image.size()) + " version=" + version);
    Log("[ok] classes=" + U64(classes.size()) + " typeDescriptors=" + U64(tds.size()) +
        " functions=" + U64(functionsByRva.size()) + " chains=" + U64(chains.size()));
    std::string sample;
    for (size_t i = 0; i < classes.size() && i < 20; ++i) {
        if (i) sample += ", ";
        sample += classes[i].demangled;
    }
    if (!sample.empty()) Log("[ok] sample classes: " + sample);
    Log("[ok] outputs: offsets.json classes.json classes.hpp sdk.hpp globals.json vtables.json "
        "function_signatures.json member_offsets.json pointer_chains.json semantic_index.json "
        "world_chain.json call_chains.json");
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
    std::printf("\noutputs also include sdk.hpp, function_signatures.json, member_offsets.json, pointer_chains.json\n");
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
