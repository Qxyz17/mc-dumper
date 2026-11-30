#include "rtti.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace {

constexpr uint32_t kMaxOffsetField = 0x100000u;
constexpr uint32_t kMaxBaseClasses = 512;

inline uint16_t Rd16(const uint8_t* p) { uint16_t v; std::memcpy(&v, p, 2); return v; }
inline uint32_t Rd32(const uint8_t* p) { uint32_t v; std::memcpy(&v, p, 4); return v; }
inline uint64_t Rd64(const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; }

inline bool IsNameChar(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '@' || c == '$' || c == '?';
}

inline bool IsExec(const PEInfo& pe, uint64_t rva) {
    for (const auto& r : pe.exec) {
        if (rva >= r.first && rva < r.second) return true;
    }
    return false;
}

}  // namespace

std::string DemangleName(const std::string& mangled) {
    std::string s = mangled;
    static const char* kPrefixes[] = {".?AV", ".?AU", ".?AT", ".?AW4", ".?AW3",
                                      ".?AW2", ".?AW1", ".?AEB"};
    for (const char* p : kPrefixes) {
        const size_t l = std::strlen(p);
        if (s.compare(0, l, p) == 0) {
            s.erase(0, l);
            break;
        }
    }
    while (!s.empty() && s.back() == '@') s.pop_back();
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '@') {
            out += "::";
        } else {
            out += c;
        }
    }
    return out;
}

PEInfo ParsePeImage(const std::vector<uint8_t>& image) {
    PEInfo pe;
    const size_t n = image.size();
    if (n < 0x40 || image[0] != 'M' || image[1] != 'Z') return pe;
    const uint8_t* p = image.data();
    const uint32_t e = Rd32(p + 0x3C);
    if (static_cast<size_t>(e) + 0x18 > n || std::memcmp(p + e, "PE\0\0", 4) != 0) return pe;
    const uint16_t nsec = Rd16(p + e + 6);
    const uint16_t optSize = Rd16(p + e + 20);
    const size_t opt = static_cast<size_t>(e) + 24;
    if (opt + 0x70 > n || Rd16(p + opt) != 0x20B) return pe;
    pe.sizeImage = Rd32(p + opt + 56);
    const size_t sec = opt + optSize;
    for (uint16_t i = 0; i < nsec; ++i) {
        const size_t o = sec + static_cast<size_t>(i) * 40;
        if (o + 40 > n) break;
        const uint32_t vsize = Rd32(p + o + 8);
        const uint32_t vaddr = Rd32(p + o + 12);
        const uint32_t rawsize = Rd32(p + o + 16);
        const uint32_t chars = Rd32(p + o + 36);
        if (chars & 0x20000000u) {
            pe.exec.emplace_back(vaddr, vaddr + (std::max)(vsize, rawsize));
        }
    }
    pe.ok = true;
    return pe;
}

std::unordered_map<uint32_t, std::string> ScanTypeDescriptors(const std::vector<uint8_t>& image,
                                                              uint64_t moduleBase) {
    std::unordered_map<uint32_t, std::string> tds;
    const uint8_t* p = image.data();
    const size_t n = image.size();
    size_t pos = 0;
    while (pos + 3 < n) {
        const uint8_t* dot = static_cast<const uint8_t*>(std::memchr(p + pos, '.', n - pos));
        if (!dot) break;
        const size_t i = static_cast<size_t>(dot - p);
        pos = i + 1;
        if (i + 3 > n) break;
        if (p[i + 1] != '?' || p[i + 2] != 'A') continue;
        if (i % 8 != 0 || i < 16) continue;
        const size_t t = i - 16;
        const uint64_t vf = Rd64(p + t);
        if (vf < moduleBase || vf - moduleBase >= n) continue;
        if (Rd64(p + t + 8) != 0) continue;
        const uint8_t kind = p[i + 3];
        if (kind != 'V' && kind != 'W' && kind != 'U' && kind != 'T') continue;
        size_t j = i + 4;
        bool bad = false;
        while (j + 1 < n) {
            const uint8_t c = p[j];
            if (c == '@') {
                if (p[j + 1] == '@') break;
                bad = true;
                break;
            }
            if (!IsNameChar(c)) {
                bad = true;
                break;
            }
            ++j;
        }
        if (bad || j + 1 >= n) continue;
        const size_t len = j + 2 - i;
        if (len < 5 || len > 500) continue;
        tds[static_cast<uint32_t>(t)] = std::string(reinterpret_cast<const char*>(p + i), len);
    }
    return tds;
}

std::vector<ClassRec> ScanClasses(const std::vector<uint8_t>& image, uint64_t moduleBase,
                                  const std::unordered_map<uint32_t, std::string>& tds,
                                  const PEInfo& pe, bool withEntries) {
    std::vector<ClassRec> out;
    const uint8_t* p = image.data();
    const size_t n = image.size();
    if (n < 32) return out;
    std::unordered_set<std::string> seen;
    seen.reserve(1 << 16);

    for (size_t o = 0; o + 16 <= n; o += 8) {
        const uint64_t v = Rd64(p + o);
        if (v < moduleBase) continue;
        const uint64_t rq = v - moduleBase;
        if (rq >= n - 24) continue;
        const uint32_t r = static_cast<uint32_t>(rq);
        const uint32_t sig = Rd32(p + r);
        const uint32_t off = Rd32(p + r + 4);
        const uint32_t cd = Rd32(p + r + 8);
        if (sig > 1 || off > kMaxOffsetField || cd > kMaxOffsetField) continue;
        const uint32_t td = Rd32(p + r + 12);
        const auto it = tds.find(td);
        if (it == tds.end()) continue;
        const uint32_t chd = Rd32(p + r + 16);
        if (static_cast<uint64_t>(chd) + 16 > n) continue;
        const uint32_t csig = Rd32(p + chd);
        const uint32_t nbase = Rd32(p + chd + 8);
        const uint32_t bca = Rd32(p + chd + 12);
        if (csig != 0 || nbase < 1 || nbase > kMaxBaseClasses) continue;
        if (static_cast<uint64_t>(bca) + 4ull * nbase > n) continue;
        const uint32_t self = Rd32(p + r + 20);
        if (self != 0 && self != r) continue;
        const uint32_t bcd0 = Rd32(p + bca);
        if (static_cast<uint64_t>(bcd0) + 4 > n) continue;
        if (Rd32(p + bcd0) != td) continue;
        const uint64_t e0 = Rd64(p + o + 8);
        if (e0 < moduleBase || !IsExec(pe, e0 - moduleBase)) continue;
        std::string key = it->second;
        key += '|';
        key += std::to_string(static_cast<uint32_t>(o + 8));
        if (!seen.insert(std::move(key)).second) continue;

        ClassRec c;
        c.name = it->second;
        c.demangled = DemangleName(c.name);
        c.rva = static_cast<uint32_t>(o + 8);
        c.vtable = moduleBase + c.rva;
        c.offset = off;
        c.depth = nbase;
        if (nbase > 1) {
            const uint32_t bcd1 = Rd32(p + bca + 4);
            if (static_cast<uint64_t>(bcd1) + 4 <= n) {
                const uint32_t ptd = Rd32(p + bcd1);
                const auto pit = tds.find(ptd);
                if (pit != tds.end()) c.parent = DemangleName(pit->second);
            }
        }
        if (withEntries) {
            // Entry 0 lives AT the vtable address; the COL back-reference sits
            // in the 8 bytes before it.
            size_t vo = static_cast<size_t>(c.rva);
            while (vo + 8 <= n && c.entries.size() < 4096) {
                const uint64_t e = Rd64(p + vo);
                if (e < moduleBase) break;
                const uint64_t fr = e - moduleBase;
                if (fr >= n || !IsExec(pe, fr)) break;
                c.entries.push_back(static_cast<uint32_t>(fr));
                vo += 8;
            }
        }
        out.push_back(std::move(c));
    }
    return out;
}
