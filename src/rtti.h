#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

// One RTTI vtable/class record.
struct ClassRec {
    std::string name;                // mangled name, e.g. ".?AVClientInstance@@"
    std::string demangled;           // best-effort, e.g. "ClientInstance"
    std::string parent;              // demangled parent class (empty if none)
    uint64_t vtable = 0;             // runtime VA = moduleBase + rva
    uint32_t rva = 0;                // vtable RVA inside the module
    uint32_t offset = 0;             // COL offset (this-adjustment)
    uint32_t depth = 0;              // number of entries in the base-class array
    std::vector<uint32_t> entries;   // vtable function-pointer RVAs (optional)
};

struct PEInfo {
    bool ok = false;
    uint32_t sizeImage = 0;
    std::vector<std::pair<uint32_t, uint32_t>> exec;  // [begin,end) RVAs of executable sections
};

// Parses a PE32+ image that is mapped in RVA space (i.e. read from a live process).
PEInfo ParsePeImage(const std::vector<uint8_t>& image);

// Scans MSVC RTTI TypeDescriptors (".?AV...@@" with the type_info vtable pointer
// and zero 'spare' field in front). Returns RVA -> mangled name.
std::unordered_map<uint32_t, std::string> ScanTypeDescriptors(const std::vector<uint8_t>& image,
                                                              uint64_t moduleBase);

// Walks CompleteObjectLocator -> ClassHierarchyDescriptor -> BaseClassArray and
// validates every class by its vtable[-1] back-reference and its first function
// pointer landing inside an executable section.
std::vector<ClassRec> ScanClasses(const std::vector<uint8_t>& image, uint64_t moduleBase,
                                  const std::unordered_map<uint32_t, std::string>& tds,
                                  const PEInfo& pe, bool withEntries);

std::string DemangleName(const std::string& mangled);
