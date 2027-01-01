#include "semantic.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <queue>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace {

struct Rule {
    const char* category;
    const char* role;
    std::vector<const char*> keywords;
};

const std::vector<Rule>& Rules() {
    static const std::vector<Rule> rules = {
        {"world", "world / dimension / level", {"world", "dimension", "level", "region", "chunk", "subchunk", "blocksource", "serverlevel", "clientlevel", "gamelevel"}},
        {"entity", "actor / entity / mob", {"actor", "entity", "mob", "npc", "projectile", "itementity", "pawn", "character"}},
        {"player", "player / local player / camera owner", {"player", "localplayer", "clientplayer", "serverplayer", "playercontroller", "cameraowner"}},
        {"block", "block / block entity / chunk", {"block", "blockentity", "blocksource", "chunk", "subchunk", "palette", "levelchunk"}},
        {"item", "item / item stack / equipment", {"item", "itemstack", "itemregistry", "equipment", "armor", "weapon", "hotbar", "hand"}},
        {"container", "container / chest / block inventory", {"container", "chest", "barrel", "shulker", "hopper", "furnace", "dispenser", "dropper", "brewing", "crate", "storage"}},
        {"inventory", "inventory / slots / contents", {"inventory", "inventorytransaction", "slot", "slots", "contents", "containercontroller", "container_screen", "screencontroller", "recipe"}},
        {"render", "render / graphics / draw entry", {"render", "renderer", "rendering", "graphics", "rendercontext", "renderchunk", "mesh", "vertex", "shader", "texture", "material", "tessellator", "screencontext", "mce"}},
        {"camera", "camera / projection", {"camera", "viewport", "projection", "viewmatrix", "view_matrix", "frustum", "fov"}},
        {"ui", "screen / HUD / UI", {"screen", "hud", "ui", "layout", "control", "button", "imagebutton", "textedit", "font", "menu"}},
        {"input", "keyboard / mouse / controller input", {"input", "keyboard", "mouse", "controller", "gamepad", "touch", "keybind", "rawinput", "inputmanager", "buttonpressed", "keydown"}},
        {"network", "packet / connection / network", {"packet", "network", "connection", "socket", "raknet", "clientnetwork", "servernetwork", "protocol"}},
        {"physics", "collision / movement / physics", {"physics", "collision", "movement", "velocity", "raycast", "hitresult", "aabb", "boundingbox"}},
        {"script", "script / command / automation", {"script", "scripting", "command", "functionregistry", "behaviorpack", "jsonui", "lua"}},
        {"resource", "resource / asset / texture", {"resource", "resourcepack", "asset", "texture", "geometry", "model", "font", "skin", "pack"}},
        {"audio", "sound / music / voice", {"sound", "music", "audio", "voice", "listener", "soundengine"}},
        {"platform", "platform / client / application", {"clientinstance", "minecraftgame", "appplatform", "application", "window", "swapchain", "dxgi", "d3d11"}}
    };
    return rules;
}

std::string Lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool IsPrintable(uint8_t c) {
    return c >= 0x20 && c <= 0x7E;
}

bool InExec(const PEInfo& pe, uint32_t rva) {
    for (const auto& range : pe.exec) {
        if (rva >= range.first && rva < range.second) return true;
    }
    return false;
}

int FunctionFor(const std::map<uint32_t, FunctionAnalysis>& functions, uint32_t rva) {
    const auto it = functions.upper_bound(rva);
    if (it == functions.begin()) return 0;
    auto prev = it;
    --prev;
    const uint32_t size = (std::max)(prev->second.size, 1u);
    if (rva < prev->first + size) return static_cast<int>(prev->first);
    return 0;
}

std::vector<std::pair<std::string, std::pair<int, std::string>>> MatchRules(const std::string& text) {
    const std::string lower = Lower(text);
    std::vector<std::pair<std::string, std::pair<int, std::string>>> out;
    for (const Rule& rule : Rules()) {
        int score = 0;
        std::string evidence;
        for (const char* keyword : rule.keywords) {
            const std::string key = Lower(keyword);
            if (lower.find(key) == std::string::npos) continue;
            score += key.size() >= 7 ? 3 : 2;
            if (!evidence.empty()) evidence += ",";
            evidence += keyword;
        }
        if (score > 0) out.push_back({rule.category, {score, evidence}});
    }
    return out;
}

const Rule* FindRule(const std::string& category) {
    for (const Rule& rule : Rules()) {
        if (category == rule.category) return &rule;
    }
    return nullptr;
}

std::vector<std::pair<uint32_t, std::string>> ScanStrings(const std::vector<uint8_t>& image,
                                                          const PEInfo& pe) {
    std::vector<std::pair<uint32_t, std::string>> out;
    std::set<std::pair<uint32_t, std::string>> seen;
    const auto add = [&](uint32_t rva, const std::string& text) {
        if (text.size() < 4 || text.size() > 160) return;
        if (seen.insert({rva, text}).second) out.push_back({rva, text});
    };
    for (const auto& section : pe.sections) {
        if (section.exec) continue;
        const size_t begin = section.vaddr;
        const size_t end = (std::min)(image.size(), begin + section.vsize);
        size_t i = begin;
        while (i < end) {
            if (i + 1 < end && IsPrintable(image[i]) && image[i + 1] == 0) {
                const size_t start = i;
                std::string text;
                while (i + 1 < end && IsPrintable(image[i]) && image[i + 1] == 0) {
                    text.push_back(static_cast<char>(image[i]));
                    i += 2;
                }
                if (text.size() >= 4) add(static_cast<uint32_t>(start), text);
                continue;
            }
            if (IsPrintable(image[i])) {
                const size_t start = i++;
                while (i < end && IsPrintable(image[i])) ++i;
                if (i - start >= 4) add(static_cast<uint32_t>(start),
                                         std::string(reinterpret_cast<const char*>(image.data() + start), i - start));
                continue;
            }
            ++i;
        }
    }
    return out;
}

using RipRefMap = std::unordered_map<uint32_t, std::vector<uint32_t>>;

RipRefMap ScanRipRefs(const std::vector<uint8_t>& image, const PEInfo& pe) {
    RipRefMap refs;
    for (const auto& range : pe.exec) {
        const size_t begin = range.first;
        const size_t end = (std::min)(image.size(), static_cast<size_t>(range.second));
        for (size_t i = begin; i + 7 <= end; ++i) {
            size_t p = i;
            if (image[p] >= 0x40 && image[p] <= 0x4F) ++p;
            if (p + 6 > end) continue;
            const uint8_t op = image[p];
            if (op != 0x8B && op != 0x8D && op != 0x89) continue;
            const uint8_t modrm = image[p + 1];
            if ((modrm & 0xC7) != 0x05) continue;
            int32_t disp = 0;
            std::memcpy(&disp, image.data() + p + 2, sizeof(disp));
            const int64_t target = static_cast<int64_t>(p + 6) + disp;
            if (target < 0 || target >= static_cast<int64_t>(image.size())) continue;
            refs[static_cast<uint32_t>(target)].push_back(static_cast<uint32_t>(i));
        }
    }
    return refs;
}

std::vector<CallEdge> ScanCalls(const std::vector<uint8_t>& image, const PEInfo& pe,
                                const std::map<uint32_t, FunctionAnalysis>& functions) {
    std::vector<CallEdge> out;
    std::set<std::tuple<uint32_t, uint32_t, uint32_t, std::string>> seen;
    for (const auto& kv : functions) {
        const FunctionAnalysis& f = kv.second;
        if (f.rva >= image.size()) continue;
        const size_t begin = f.rva;
        const size_t end = (std::min)(image.size(), begin + (std::max)(f.size, 1u));
        for (size_t p = begin; p + 5 <= end; ++p) {
            if (image[p] == 0xE8) {
                int32_t disp = 0;
                std::memcpy(&disp, image.data() + p + 1, sizeof(disp));
                const int64_t target = static_cast<int64_t>(p + 5) + disp;
                if (target < 0 || target >= static_cast<int64_t>(image.size()) ||
                    !InExec(pe, static_cast<uint32_t>(target))) continue;
                CallEdge edge{f.rva, static_cast<uint32_t>(p), static_cast<uint32_t>(target), "direct"};
                if (seen.insert({edge.callerRva, edge.callsiteRva, edge.targetRva, edge.kind}).second) {
                    out.push_back(std::move(edge));
                }
            } else if (p + 6 <= end && image[p] == 0xFF && image[p + 1] == 0x15) {
                int32_t disp = 0;
                std::memcpy(&disp, image.data() + p + 2, sizeof(disp));
                const int64_t slot = static_cast<int64_t>(p + 6) + disp;
                if (slot < 0 || slot >= static_cast<int64_t>(image.size())) continue;
                CallEdge edge{f.rva, static_cast<uint32_t>(p), static_cast<uint32_t>(slot), "indirect_rip"};
                if (seen.insert({edge.callerRva, edge.callsiteRva, edge.targetRva, edge.kind}).second) {
                    out.push_back(std::move(edge));
                }
            }
        }
    }
    return out;
}

}  // namespace

SemanticAnalysis AnalyzeSemantic(const std::vector<uint8_t>& image, const PEInfo& pe,
                                 const std::vector<ClassRec>& classes,
                                 const std::map<uint32_t, FunctionAnalysis>& functionsByRva) {
    SemanticAnalysis result;
    std::set<std::tuple<std::string, uint32_t, uint32_t, uint32_t, std::string>> seen;
    const auto addHit = [&](SemanticHit hit) {
        const auto key = std::make_tuple(hit.category, hit.classRva, hit.functionRva, hit.offset, hit.label);
        if (seen.insert(key).second) result.hits.push_back(std::move(hit));
    };

    std::unordered_map<uint32_t, std::vector<const ClassRec*>> owners;
    for (const ClassRec& c : classes) {
        const std::string text = c.demangled + " " + c.name;
        for (const auto& match : MatchRules(text)) {
            const Rule* rule = FindRule(match.first);
            if (!rule) continue;
            addHit({match.first, rule->role, c.demangled, c.rva, 0, c.rva, 0, match.second.first,
                    {"RTTI:" + match.second.second}});
        }
        for (uint32_t entry : c.entries) owners[entry].push_back(&c);
    }

    result.calls = ScanCalls(image, pe, functionsByRva);
    for (const auto& kv : functionsByRva) {
        const FunctionAnalysis& f = kv.second;
        const auto owner = owners.find(f.rva);
        if (owner == owners.end()) continue;
        for (const ClassRec* c : owner->second) {
            for (const auto& match : MatchRules(c->demangled + " " + c->name)) {
                const Rule* rule = FindRule(match.first);
                if (!rule) continue;
                addHit({match.first, rule->role, c->demangled, c->rva, f.rva, f.rva,
                        f.members.empty() ? 0u : f.members.front().offset, match.second.first,
                        {"vtable_entry", "owner_rtti:" + match.second.second}});
            }
        }
    }

    const auto strings = ScanStrings(image, pe);
    const RipRefMap ripRefs = ScanRipRefs(image, pe);
    for (const auto& stringPair : strings) {
        const auto matches = MatchRules(stringPair.second);
        if (matches.empty()) continue;
        const auto refIt = ripRefs.find(stringPair.first);
        if (refIt == ripRefs.end()) continue;
        for (uint32_t ref : refIt->second) {
            const int functionRva = FunctionFor(functionsByRva, ref);
            for (const auto& match : matches) {
                const Rule* rule = FindRule(match.first);
                if (!rule) continue;
                SemanticHit hit{match.first, rule->role, stringPair.second, 0,
                                functionRva > 0 ? static_cast<uint32_t>(functionRva) : 0u,
                                ref, 0, match.second.first + 2,
                                {"string_ref:" + stringPair.second, "ref_rva:" + std::to_string(ref)}};
                addHit(std::move(hit));
            }
        }
    }

    std::map<std::string, std::set<uint32_t>> seeds;
    for (const SemanticHit& hit : result.hits) {
        if (hit.functionRva != 0) seeds[hit.category].insert(hit.functionRva);
    }
    std::unordered_map<uint32_t, std::vector<uint32_t>> graph;
    for (const CallEdge& edge : result.calls) {
        if (edge.kind == "direct") graph[edge.callerRva].push_back(edge.targetRva);
    }
    for (const auto& categorySeeds : seeds) {
        for (uint32_t seed : categorySeeds.second) {
            SemanticChain chain;
            chain.category = categorySeeds.first;
            chain.seedRva = seed;
            std::queue<std::pair<uint32_t, int>> q;
            std::set<uint32_t> visited;
            q.push({seed, 0});
            visited.insert(seed);
            while (!q.empty() && chain.nodes.size() < 16) {
                const auto [node, depth] = q.front();
                q.pop();
                chain.nodes.push_back(node);
                if (depth >= 3) continue;
                for (uint32_t next : graph[node]) {
                    if (visited.insert(next).second) q.push({next, depth + 1});
                }
            }
            if (chain.nodes.size() > 1) result.chains.push_back(std::move(chain));
        }
    }

    std::sort(result.hits.begin(), result.hits.end(), [](const SemanticHit& a, const SemanticHit& b) {
        if (a.category != b.category) return a.category < b.category;
        if (a.score != b.score) return a.score > b.score;
        if (a.functionRva != b.functionRva) return a.functionRva < b.functionRva;
        return a.label < b.label;
    });
    std::sort(result.calls.begin(), result.calls.end(), [](const CallEdge& a, const CallEdge& b) {
        if (a.callerRva != b.callerRva) return a.callerRva < b.callerRva;
        return a.callsiteRva < b.callsiteRva;
    });
    return result;
}
