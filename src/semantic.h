#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "analysis.h"
#include "rtti.h"

struct CallEdge {
    uint32_t callerRva = 0;
    uint32_t callsiteRva = 0;
    uint32_t targetRva = 0;
    std::string kind;
};

struct SemanticHit {
    std::string category;
    std::string role;
    std::string label;
    uint32_t classRva = 0;
    uint32_t functionRva = 0;
    uint32_t rva = 0;
    uint32_t offset = 0;
    int score = 0;
    std::vector<std::string> evidence;
};

struct SemanticChain {
    std::string category;
    uint32_t seedRva = 0;
    std::vector<uint32_t> nodes;
};

struct SemanticAnalysis {
    std::vector<SemanticHit> hits;
    std::vector<CallEdge> calls;
    std::vector<SemanticChain> chains;
};

SemanticAnalysis AnalyzeSemantic(const std::vector<uint8_t>& image, const PEInfo& pe,
                                 const std::vector<ClassRec>& classes,
                                 const std::map<uint32_t, FunctionAnalysis>& functionsByRva);
