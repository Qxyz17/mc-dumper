#include "analysis.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace {

struct MemOp {
    bool valid = false;
    bool rip = false;
    int base = -1;
    int index = -1;
    int scale = 1;
    int32_t disp = 0;
};

struct Decoded {
    size_t len = 1;
    bool valid = false;
    bool ret = false;
    bool branch = false;
    bool load = false;
    bool store = false;
    bool lea = false;
    bool copy = false;
    int dst = -1;
    int src = -1;
    int reg = -1;
    uint32_t width = 0;
    std::string type = "unknown";
    MemOp mem;
    int32_t immediate = 0;
};

const char* RegName(int r) {
    static constexpr const char* k[] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"};
    return (r >= 0 && r < 16) ? k[r] : "?";
}

bool InExec(const PEInfo& pe, uint32_t rva) {
    for (const auto& range : pe.exec) {
        if (rva >= range.first && rva < range.second) return true;
    }
    return false;
}

uint16_t Rd16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t Rd32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

int32_t RdS32(const uint8_t* p) { return static_cast<int32_t>(Rd32(p)); }

std::string Hex(uint64_t v) {
    char b[32] = {};
    std::snprintf(b, sizeof(b), "0x%llX", static_cast<unsigned long long>(v));
    return b;
}

std::string JoinExpr(const std::string& base, int32_t disp, int index, int scale) {
    std::string out = base;
    if (index >= 0) out += " + " + std::string(RegName(index)) + "*" + std::to_string(scale);
    if (disp > 0) out += " + " + Hex(static_cast<uint32_t>(disp));
    if (disp < 0) out += " - " + Hex(static_cast<uint32_t>(-disp));
    return out;
}

bool HasThis(const std::string& expr) {
    return expr == "this" || expr.find("this + ") == 0 || expr.find("*(this") == 0 ||
           expr.find("&(this") == 0;
}

std::string AccessType(uint8_t op0, uint8_t op1, bool rexW, bool xmm, bool store) {
    if (xmm) return op1 == 0x11 ? "f32" : "f32";
    if (op0 == 0x0F) {
        if (op1 == 0xB6 || op1 == 0xBE) return "u8";
        if (op1 == 0xB7 || op1 == 0xBF) return "u16";
        if (op1 == 0x10 || op1 == 0x11) return "f32";
    }
    if (op0 == 0xC6) return "u8";
    if (op0 == 0xC7) return "u32";
    if (op0 == 0x8B || op0 == 0x89 || op0 == 0x8D) return rexW ? "u64_or_ptr" : "u32";
    (void)store;
    return "unknown";
}

bool DecodeModRm(const uint8_t* p, size_t avail, bool rex, uint8_t rexByte, uint8_t modrm,
                 size_t& pos, MemOp& mem, int& reg, int& rmReg) {
    if (avail < pos + 1) return false;
    const int mod = (modrm >> 6) & 3;
    const int regLow = (modrm >> 3) & 7;
    const int rmLow = modrm & 7;
    reg = regLow + ((rex && (rexByte & 0x04)) ? 8 : 0);
    rmReg = rmLow + ((rex && (rexByte & 0x01)) ? 8 : 0);
    if (mod == 3) {
        mem.valid = false;
        return true;
    }
    mem.valid = true;
    mem.base = rmReg;
    mem.index = -1;
    mem.scale = 1;
    mem.disp = 0;
    if (rmLow == 4) {
        if (avail < pos + 2) return false;
        const uint8_t sib = p[pos++];
        const int ss = (sib >> 6) & 3;
        const int idxLow = (sib >> 3) & 7;
        const int baseLow = sib & 7;
        mem.scale = 1 << ss;
        if (idxLow != 4) mem.index = idxLow + ((rex && (rexByte & 0x02)) ? 8 : 0);
        mem.base = baseLow + ((rex && (rexByte & 0x01)) ? 8 : 0);
        if (mod == 0 && baseLow == 5) mem.base = -1;
    } else if (mod == 0 && rmLow == 5) {
        mem.rip = true;
        mem.base = -1;
    }
    if (mod == 1) {
        if (avail < pos + 1) return false;
        mem.disp = static_cast<int8_t>(p[pos++]);
    } else if (mod == 2 || (mod == 0 && mem.base < 0 && !mem.rip)) {
        if (avail < pos + 4) return false;
        mem.disp = RdS32(p + pos);
        pos += 4;
    }
    return true;
}

Decoded Decode(const std::vector<uint8_t>& image, size_t off) {
    Decoded d;
    if (off >= image.size()) return d;
    const uint8_t* p = image.data() + off;
    const size_t avail = image.size() - off;
    size_t pos = 0;
    bool rex = false;
    uint8_t rexByte = 0;
    while (pos < avail) {
        const uint8_t b = p[pos];
        if ((b >= 0x40 && b <= 0x4F)) {
            rex = true;
            rexByte = b;
            ++pos;
            continue;
        }
        if (b == 0xF2 || b == 0xF3 || b == 0x66 || b == 0x67 ||
            (b >= 0x2E && b <= 0x3E && (b & 1) == 0)) {
            ++pos;
            continue;
        }
        break;
    }
    if (pos >= avail) return d;
    const size_t opcodePos = pos;
    const uint8_t op0 = p[pos++];
    if (op0 == 0xC3 || op0 == 0xCC || op0 == 0x90) {
        d.valid = true;
        d.ret = op0 == 0xC3;
        d.len = pos;
        return d;
    }
    if (op0 == 0xC2) {
        if (avail < pos + 2) return d;
        d.valid = true;
        d.ret = true;
        d.len = pos + 2;
        return d;
    }
    if (op0 == 0xE8 || op0 == 0xE9) {
        if (avail < pos + 4) return d;
        d.valid = true;
        d.branch = true;
        d.len = pos + 4;
        return d;
    }
    if (op0 == 0xEB) {
        if (avail < pos + 1) return d;
        d.valid = true;
        d.branch = true;
        d.len = pos + 1;
        return d;
    }

    bool xmm = false;
    uint8_t op1 = 0;
    if (op0 == 0x0F) {
        if (avail < pos + 1) return d;
        op1 = p[pos++];
        xmm = (op1 == 0x10 || op1 == 0x11) && (opcodePos > 0 && p[opcodePos - 1] == 0xF3);
        if (!(op1 == 0x10 || op1 == 0x11 || op1 == 0xB6 || op1 == 0xB7 ||
              op1 == 0xBE || op1 == 0xBF)) {
            d.valid = true;
            d.len = pos;
            return d;
        }
    }

    const bool memoryOp = op0 == 0x8B || op0 == 0x89 || op0 == 0x8D || op0 == 0xC6 ||
                          op0 == 0xC7 || op0 == 0xFF || op0 == 0x83 || op0 == 0x81 ||
                          (op0 == 0x0F && (op1 == 0x10 || op1 == 0x11 || op1 == 0xB6 ||
                                           op1 == 0xB7 || op1 == 0xBE || op1 == 0xBF));
    if (!memoryOp || avail < pos + 1) return d;

    const uint8_t modrm = p[pos++];
    int reg = -1;
    int rmReg = -1;
    MemOp mem;
    if (!DecodeModRm(p, avail, rex, rexByte, modrm, pos, mem, reg, rmReg)) return d;
    d.valid = true;
    d.mem = mem;
    d.len = pos;
    d.dst = reg;
    d.src = reg;
    d.reg = reg;
    d.width = (rex && (rexByte & 0x08)) ? 8 : 4;
    d.type = AccessType(op0, op1, rex && (rexByte & 0x08), xmm, op0 == 0x89 || op0 == 0xC6 || op0 == 0xC7);
    if (op0 == 0x8B || (op0 == 0x0F && op1 != 0x11) || op0 == 0xFF) {
        d.load = mem.valid;
        d.copy = !mem.valid;
        if (!mem.valid) d.src = rmReg;
    } else if (op0 == 0x89 || op0 == 0xC6 || op0 == 0xC7 || (op0 == 0x0F && op1 == 0x11)) {
        d.store = mem.valid;
        d.copy = !mem.valid && op0 == 0x89;
        if (!mem.valid) d.src = rmReg;
    } else if (op0 == 0x8D) {
        d.lea = mem.valid;
        d.copy = !mem.valid;
    }
    if (op0 == 0xC6) d.width = 1;
    if (op0 == 0xC7) d.width = 4;
    if (op0 == 0x0F && (op1 == 0xB6 || op1 == 0xBE)) d.width = 1;
    if (op0 == 0x0F && (op1 == 0xB7 || op1 == 0xBF)) d.width = 2;
    if (op0 == 0x83) {
        if (avail < d.len + 1) return d;
        d.len += 1;
    } else if (op0 == 0x81 || op0 == 0xC7) {
        if (avail < d.len + 4) return d;
        d.len += 4;
    } else if (op0 == 0xC6) {
        if (avail < d.len + 1) return d;
        d.len += 1;
    }
    return d;
}

std::string Pattern(const std::vector<uint8_t>& image, size_t off, size_t length) {
    const size_t end = (std::min)(image.size(), off + length);
    std::ostringstream out;
    for (size_t i = off; i < end; ++i) {
        bool wildcard = false;
        if (i > off) {
            const uint8_t prev = image[i - 1];
            if (prev == 0xE8 || prev == 0xE9) wildcard = true;
        }
        if (i >= off + 3) {
            const uint8_t op = image[i - 3];
            if ((op == 0x8B || op == 0x89 || op == 0x8D) && image[i - 2] == 0x05) {
                wildcard = true;
            }
        }
        out << (wildcard ? "??" : [&]() {
            char b[3] = {};
            std::snprintf(b, sizeof(b), "%02X", image[i]);
            return std::string(b);
        }());
        if (i + 1 < end) out << ' ';
    }
    return out.str();
}

std::string InferReturn(const std::vector<uint8_t>& image, size_t begin, size_t end) {
    const size_t a = end > 24 ? end - 24 : begin;
    for (size_t i = a; i + 2 < end; ++i) {
        if (image[i] == 0xC3) break;
        if (image[i] == 0x33 && image[i + 1] == 0xC0) return "bool_or_u32_zero";
        if (image[i] == 0x0F && image[i + 1] == 0x57) return "f32_zero";
        if (image[i] == 0xF3 && image[i + 1] == 0x0F && image[i + 2] == 0x10) return "f32";
        if (image[i] == 0xF2 && image[i + 1] == 0x0F && image[i + 2] == 0x10) return "f64";
    }
    return "unknown";
}

void AddParam(std::set<std::string>& params, int reg) {
    switch (reg) {
        case 2: params.insert("arg1_rdx"); break;
        case 8: params.insert("arg2_r8"); break;
        case 9: params.insert("arg3_r9"); break;
        default: break;
    }
}

}  // namespace

FunctionAnalysis AnalyzeFunction(const std::vector<uint8_t>& image, uint64_t moduleBase,
                                 const PEInfo& pe, uint32_t functionRva, uint32_t maxBytes) {
    FunctionAnalysis out;
    out.rva = functionRva;
    if (functionRva >= image.size() || !InExec(pe, functionRva)) return out;
    const size_t begin = functionRva;
    const size_t limit = (std::min)(image.size(), begin + maxBytes);
    std::array<std::string, 16> expr{};
    expr[1] = "this";
    std::set<std::string> params;
    size_t pos = begin;
    size_t last = begin;
    while (pos < limit) {
        const Decoded d = Decode(image, pos);
        if (!d.valid || d.len == 0 || pos + d.len > limit) break;
        last = pos + d.len;
        if (d.src == 2 || d.src == 8 || d.src == 9) AddParam(params, d.src);
        if (d.dst == 2 || d.dst == 8 || d.dst == 9) AddParam(params, d.dst);
        if (d.mem.valid) {
            std::string baseExpr;
            if (d.mem.rip) {
                const int64_t target = static_cast<int64_t>(pos + d.len) + d.mem.disp;
                if (target >= 0 && target < static_cast<int64_t>(image.size())) {
                    baseExpr = "global[" + Hex(static_cast<uint32_t>(target)) + "]";
                }
            } else if (d.mem.base >= 0) {
                baseExpr = expr[static_cast<size_t>(d.mem.base)];
            }
            const bool thisBased = HasThis(baseExpr);
            if (thisBased && d.mem.disp >= 0 && d.mem.disp <= 0x100000) {
                MemberAccess m;
                m.offset = static_cast<uint32_t>(d.mem.disp);
                m.instructionRva = static_cast<uint32_t>(pos);
                m.access = d.store ? "write" : (d.lea ? "address" : "read");
                m.type = d.type;
                m.width = d.width;
                out.members.push_back(std::move(m));
            }
            if (d.load && d.dst >= 0) {
                expr[static_cast<size_t>(d.dst)] = "*(" + JoinExpr(baseExpr, d.mem.disp, d.mem.index,
                                                                       d.mem.scale) + ")";
            } else if (d.lea && d.dst >= 0) {
                expr[static_cast<size_t>(d.dst)] = "&(" + JoinExpr(baseExpr, d.mem.disp, d.mem.index,
                                                                      d.mem.scale) + ")";
            } else if (d.store) {
                // Keep the base expression alive for subsequent instructions.
            }
        } else if (d.copy && d.dst >= 0 && d.src >= 0) {
            expr[static_cast<size_t>(d.dst)] = expr[static_cast<size_t>(d.src)];
        }
        if (d.ret || (d.branch && image[pos] == 0xE9)) break;
        pos += d.len;
    }
    out.size = static_cast<uint32_t>(last - begin);
    out.signature = Pattern(image, begin, (std::min)(static_cast<size_t>(32), last - begin));
    out.returnType = InferReturn(image, begin, last);
    out.params.push_back("this_rcx");
    for (const auto& p : params) out.params.push_back(p);
    std::sort(out.members.begin(), out.members.end(), [](const MemberAccess& a, const MemberAccess& b) {
        if (a.offset != b.offset) return a.offset < b.offset;
        return a.instructionRva < b.instructionRva;
    });
    out.members.erase(std::unique(out.members.begin(), out.members.end(),
                                  [](const MemberAccess& a, const MemberAccess& b) {
                                      return a.offset == b.offset && a.instructionRva == b.instructionRva &&
                                             a.access == b.access && a.type == b.type;
                                  }),
                      out.members.end());
    (void)moduleBase;
    return out;
}

std::vector<PointerChainCandidate> ScanPointerChains(const std::vector<uint8_t>& image,
                                                     uint64_t moduleBase, const PEInfo& pe,
                                                     const std::vector<GlobalRef>& globals,
                                                     uint32_t maxBytes) {
    std::vector<PointerChainCandidate> out;
    std::set<std::tuple<uint32_t, uint32_t, std::string>> seen;
    for (const GlobalRef& g : globals) {
        for (uint32_t sample : g.samples) {
            if (sample >= image.size() || !InExec(pe, sample)) continue;
            std::array<std::string, 16> expr{};
            std::vector<std::string> steps;
            size_t pos = sample;
            const size_t limit = (std::min)(image.size(), pos + maxBytes);
            uint32_t terminal = sample;
            std::string lastExpr;
            for (int count = 0; pos < limit && count < 32; ++count) {
                const Decoded d = Decode(image, pos);
                if (!d.valid || d.len == 0 || pos + d.len > limit) break;
                terminal = static_cast<uint32_t>(pos);
                if (d.mem.valid) {
                    std::string baseExpr;
                    if (d.mem.rip) {
                        const int64_t target = static_cast<int64_t>(pos + d.len) + d.mem.disp;
                        if (target >= 0 && target < static_cast<int64_t>(image.size())) {
                            baseExpr = "global[" + Hex(static_cast<uint32_t>(target)) + "]";
                        }
                    } else if (d.mem.base >= 0) {
                        baseExpr = expr[static_cast<size_t>(d.mem.base)];
                    }
                    if (!baseExpr.empty() && (baseExpr.find("global[") != std::string::npos)) {
                        const std::string access = JoinExpr(baseExpr, d.mem.disp, d.mem.index, d.mem.scale);
                        if (d.load && d.dst >= 0) {
                            expr[static_cast<size_t>(d.dst)] = "*(" + access + ")";
                            lastExpr = expr[static_cast<size_t>(d.dst)];
                            steps.push_back(std::string("load ") + RegName(d.dst) + " <- " + access);
                        } else if (d.lea && d.dst >= 0) {
                            expr[static_cast<size_t>(d.dst)] = "&(" + access + ")";
                            lastExpr = expr[static_cast<size_t>(d.dst)];
                            steps.push_back(std::string("lea ") + RegName(d.dst) + " <- " + access);
                        } else if (d.store) {
                            steps.push_back(std::string("store ") + access);
                        }
                    }
                } else if (d.copy && d.dst >= 0 && d.src >= 0 && !expr[static_cast<size_t>(d.src)].empty()) {
                    expr[static_cast<size_t>(d.dst)] = expr[static_cast<size_t>(d.src)];
                }
                if (d.ret) break;
                pos += d.len;
            }
            if (steps.size() < 2 || lastExpr.empty()) continue;
            const auto key = std::make_tuple(g.rva, sample, lastExpr);
            if (!seen.insert(key).second) continue;
            PointerChainCandidate c;
            c.rootRva = g.rva;
            c.sampleRva = sample;
            c.terminalRva = terminal;
            c.expression = lastExpr;
            c.steps = std::move(steps);
            out.push_back(std::move(c));
        }
    }
    std::sort(out.begin(), out.end(), [](const PointerChainCandidate& a, const PointerChainCandidate& b) {
        if (a.rootRva != b.rootRva) return a.rootRva < b.rootRva;
        if (a.sampleRva != b.sampleRva) return a.sampleRva < b.sampleRva;
        return a.expression < b.expression;
    });
    (void)moduleBase;
    return out;
}


