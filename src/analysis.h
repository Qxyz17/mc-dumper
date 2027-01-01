#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "rtti.h"

struct MemberAccess {
    uint32_t offset = 0;
    uint32_t instructionRva = 0;
    std::string access;
    std::string type;
    uint32_t width = 0;
};

struct FunctionAnalysis {
    uint32_t rva = 0;
    uint32_t size = 0;
    std::string signature;
    std::string returnType;
    std::vector<std::string> params;
    std::vector<MemberAccess> members;
};

struct PointerChainCandidate {
    uint32_t rootRva = 0;
    uint32_t sampleRva = 0;
    uint32_t terminalRva = 0;
    std::string expression;
    std::vector<std::string> steps;
};

FunctionAnalysis AnalyzeFunction(const std::vector<uint8_t>& image, uint64_t moduleBase,
                                 const PEInfo& pe, uint32_t functionRva,
                                 uint32_t maxBytes = 0x600);

std::vector<PointerChainCandidate> ScanPointerChains(const std::vector<uint8_t>& image,
                                                     uint64_t moduleBase, const PEInfo& pe,
                                                     const std::vector<GlobalRef>& globals,
                                                     uint32_t maxBytes = 96);
