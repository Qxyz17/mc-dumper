// Synthetic-image test for the RTTI / global-ref / vtable scanners (no game needed).
#include "rtti.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

#define CHECK(x)                                                    \
    do {                                                            \
        if (!(x)) {                                                 \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #x); \
            return 1;                                               \
        }                                                           \
    } while (0)

static void Put16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    std::memcpy(b.data() + off, &v, 2);
}
static void Put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    std::memcpy(b.data() + off, &v, 4);
}
static void Put64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    std::memcpy(b.data() + off, &v, 8);
}
static void PutStr(std::vector<uint8_t>& b, size_t off, const char* s) {
    std::memcpy(b.data() + off, s, std::strlen(s) + 1);
}

// Layout (RVA):
//   0x1000..0x1200  .text (executable)         -> function bodies
//   0x1200..0x8000  .rdata                     -> vftables / RTTI / globals
//   0x1010  mov rcx, [rip+0x3FE9]              -> global at 0x5000
//   0x3000  vtable child        [-1] -> COL 0x4000
//   0x3200  vtable parent       [-1] -> COL 0x4100
//   0x4000  COL child   pTD 0x6000, pCHD 0x4200, self 0x4000
//   0x4100  COL parent  pTD 0x6100, pCHD 0x4600, self 0x4100
//   0x4200  CHD child   sig 0, nbase 2, BCA 0x4300
//   0x4300  BCA child   [BCD 0x4400, BCD 0x4500]
//   0x4400  BCD child   pTD 0x6000
//   0x4500  BCD parent  pTD 0x6100
//   0x4600  CHD parent  sig 0, nbase 1, BCA 0x4700
//   0x4700  BCA parent  [BCD 0x4800]
//   0x4800  BCD parent  pTD 0x6100
//   0x6000  TD child    vfptr | 0 | ".?AVTestChild@@"
//   0x6100  TD parent   vfptr | 0 | ".?AVTestParent@@"
//   0x7000  unnamed vtable: two code pointers (0x1000, 0x1020)
static std::vector<uint8_t> MakeSyntheticImage(uint64_t base) {
    const size_t kSize = 0x8000;
    std::vector<uint8_t> img(kSize, 0);

    img[0] = 'M';
    img[1] = 'Z';
    Put32(img, 0x3C, 0x80);
    const size_t e = 0x80;
    std::memcpy(img.data() + e, "PE\0\0", 4);
    Put16(img, e + 4, 0x8664);   // machine x64
    Put16(img, e + 6, 2);        // sections
    Put16(img, e + 20, 0xF0);    // SizeOfOptionalHeader (PE32+ = 240)
    const size_t opt = e + 24;
    Put16(img, opt, 0x20B);      // PE32+ magic
    Put32(img, opt + 56, static_cast<uint32_t>(kSize));  // SizeOfImage
    const size_t sec = opt + 0xF0;
    // .text, executable
    std::memcpy(img.data() + sec, ".text", 5);
    Put32(img, sec + 8, 0x200);   // VirtualSize
    Put32(img, sec + 12, 0x1000); // VirtualAddress
    Put32(img, sec + 16, 0x200);  // SizeOfRawData
    Put32(img, sec + 20, 0x400);  // PointerToRawData
    Put32(img, sec + 36, 0x60000020);  // IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ
    // .rdata
    std::memcpy(img.data() + sec + 40, ".rdata", 6);
    Put32(img, sec + 48, 0x6E00);
    Put32(img, sec + 52, 0x1200);
    Put32(img, sec + 56, 0x6E00);
    Put32(img, sec + 60, 0x600);
    Put32(img, sec + 76, 0x40000040);  // IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_READ

    // 48 8B 0D E9 3F 00 00: mov rcx, [rip+0x3FE9] -> next 0x1017 + 0x3FE9 = 0x5000
    Put16(img, 0x1010, 0x8B48);
    img[0x1012] = 0x0D;
    Put32(img, 0x1013, 0x00003FE9);

    // vtables: [-1] slot holds the COL VA; entries are function VAs; a non-exec
    // value terminates the walk.
    Put64(img, 0x3000, base + 0x4000);
    Put64(img, 0x3008, base + 0x1000);
    Put64(img, 0x3010, base + 0x1020);
    Put64(img, 0x3018, base + 0x5000);
    Put64(img, 0x3200, base + 0x4100);
    Put64(img, 0x3208, base + 0x1040);
    Put64(img, 0x3210, base + 0x5000);

    // COL child
    Put32(img, 0x4000, 1);
    Put32(img, 0x4004, 0);
    Put32(img, 0x4008, 0);
    Put32(img, 0x400C, 0x6000);
    Put32(img, 0x4010, 0x4200);
    Put32(img, 0x4014, 0x4000);
    // COL parent
    Put32(img, 0x4100, 1);
    Put32(img, 0x4104, 0);
    Put32(img, 0x4108, 0);
    Put32(img, 0x410C, 0x6100);
    Put32(img, 0x4110, 0x4600);
    Put32(img, 0x4114, 0x4100);

    // CHD child
    Put32(img, 0x4200, 0);
    Put32(img, 0x4204, 1);
    Put32(img, 0x4208, 2);
    Put32(img, 0x420C, 0x4300);
    // BCA child -> BCD child, BCD parent
    Put32(img, 0x4300, 0x4400);
    Put32(img, 0x4304, 0x4500);
    Put32(img, 0x4400, 0x6000);  // BCD.pTD (child itself)
    Put32(img, 0x4404, 1);       // numContainedBases
    Put32(img, 0x4500, 0x6100);  // BCD.pTD (parent)
    Put32(img, 0x4504, 1);
    // CHD parent
    Put32(img, 0x4600, 0);
    Put32(img, 0x4604, 0);
    Put32(img, 0x4608, 1);
    Put32(img, 0x460C, 0x4700);
    Put32(img, 0x4700, 0x4800);
    Put32(img, 0x4800, 0x6100);
    Put32(img, 0x4804, 1);

    // TypeDescriptors: vfptr | 0 | name
    Put64(img, 0x6000, base + 0x1200);
    Put64(img, 0x6008, 0);
    PutStr(img, 0x6010, ".?AVTestChild@@");
    Put64(img, 0x6100, base + 0x1200);
    Put64(img, 0x6108, 0);
    PutStr(img, 0x6110, ".?AVTestParent@@");

    // unnamed vtable candidate
    Put64(img, 0x7000, base + 0x1000);
    Put64(img, 0x7008, base + 0x1020);
    Put64(img, 0x7010, base + 0x5000);
    return img;
}

int main() {
    const uint64_t base = 0x180000000ull;
    const std::vector<uint8_t> img = MakeSyntheticImage(base);

    const PEInfo pe = ParsePeImage(img);
    CHECK(pe.ok);
    CHECK(pe.exec.size() == 1);
    CHECK(pe.exec[0].first == 0x1000 && pe.exec[0].second == 0x1200);

    const auto tds = ScanTypeDescriptors(img, base);
    CHECK(tds.size() == 2);
    CHECK(tds.find(0x6000) != tds.end());
    CHECK(tds.at(0x6000) == ".?AVTestChild@@");
    CHECK(tds.find(0x6100) != tds.end());
    CHECK(DemangleName(tds.at(0x6000)) == "TestChild");

    std::vector<ClassRec> classes = ScanClasses(img, base, tds, pe, true);
    CHECK(classes.size() == 2);

    const ClassRec* child = nullptr;
    const ClassRec* parent = nullptr;
    for (const ClassRec& c : classes) {
        if (c.name == ".?AVTestChild@@") child = &c;
        if (c.name == ".?AVTestParent@@") parent = &c;
    }
    CHECK(child != nullptr);
    CHECK(parent != nullptr);
    CHECK(child->rva == 0x3008);
    CHECK(child->vtable == base + 0x3008);
    CHECK(child->depth == 2);
    CHECK(child->parent == "TestParent");
    CHECK(child->entries.size() == 2);
    CHECK(child->entries[0] == 0x1000);
    CHECK(child->entries[1] == 0x1020);
    CHECK(parent->depth == 1);
    CHECK(parent->parent.empty());
    CHECK(parent->entries.size() == 1);
    CHECK(parent->entries[0] == 0x1040);

    const auto globals = ScanGlobalRefs(img, base, pe);
    CHECK(globals.size() == 1);
    CHECK(globals[0].rva == 0x5000);
    CHECK(globals[0].refs >= 1);

    std::unordered_set<uint32_t> named;
    for (const ClassRec& c : classes) named.insert(c.rva);
    const auto vtabs = ScanUnnamedVtables(img, base, pe, named);
    CHECK(vtabs.size() == 1);
    CHECK(vtabs[0].rva == 0x7000);
    CHECK(vtabs[0].entries.size() == 2);
    CHECK(vtabs[0].entries[0] == 0x1000);
    CHECK(vtabs[0].entries[1] == 0x1020);

    // Degenerate inputs must not crash and must report failure.
    const std::vector<uint8_t> tiny(16, 0);
    CHECK(!ParsePeImage(tiny).ok);
    const std::vector<uint8_t> empty;
    CHECK(ScanTypeDescriptors(empty, base).empty());
    CHECK(ScanClasses(empty, base, tds, pe, true).empty());
    CHECK(ScanGlobalRefs(empty, base, pe).empty());
    CHECK(ScanUnnamedVtables(empty, base, pe, named).empty());
    std::printf("ok: synthetic scans passed\n");
    return 0;
}
