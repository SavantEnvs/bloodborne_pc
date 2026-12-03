// libFuzzer harness: the game's trophy data (gpu/shim/bbport_trophy_data.h) — the trophy00.trp
// package's entry table, npbind.dat's NP communication ID, the decrypted ESFM padding strip, the
// TROP.XML trophy list (then the platinum rule over it) and the trophy key's hex text.
// The first byte selects the reader; the rest is the file's bytes.
#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <string_view>

#include "bbport_trophy_data.h"

using namespace BbTrophy;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) return 0;
    const uint8_t selector = data[0];
    const std::span<const uint8_t> rest{data + 1, size - 1};
    const std::string_view text{reinterpret_cast<const char*>(data + 1), size - 1};
    switch (selector % 5) {
    case 0: {
        const auto entries = ReadTrpEntries(rest);
        for (const auto& e : entries) {
            // Readers then slice the package at each entry (bbport_trophies.cpp).
            if (e.offset > rest.size() || e.size > rest.size() - e.offset) __builtin_trap();
            volatile uint8_t sink = e.size ? rest[e.offset + e.size - 1] : 0;
            (void)sink;
        }
        break;
    }
    case 1:
        (void)NpCommId(rest);
        break;
    case 2: {
        // A decrypted ESFM: padding stripped, then parsed as the trophy list.
        const std::string xml = StripPadding(rest);
        (void)ParseTrophies(xml);
        break;
    }
    case 3: {
        const auto trophies = ParseTrophies(text);
        std::set<int> unlocked;
        for (const auto& t : trophies) (void)Unlock(trophies, unlocked, t.id);
        (void)Unlock(trophies, unlocked, selector);
        break;
    }
    case 4:
        (void)ParseKey(text);
        break;
    }
    return 0;
}
