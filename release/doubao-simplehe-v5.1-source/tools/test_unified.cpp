#include "../src/unified_index.h"

#include <fstream>
#include <iostream>
#include <string>

int main() {
    doubao_table::UnifiedIndex index;
    if (!index.Load(L"E:\\CCSpace\\projects\\2026\\09\\豆包五笔词表逆向\\doubao-hook-next\\data\\unified.bin")) {
        std::cerr << "load failed\n";
        return 1;
    }

    std::ofstream out("E:\\CCSpace\\test_unified.out", std::ios::binary);
    for (const std::string base : {"uiui", "uiuizi", "vuum", "ijhyy"}) {
        const auto entries = index.Lookup(base);
        out << base << "\t" << entries.size() << "\n";
        for (const auto& entry : entries) {
            out << base << "\t" << entry.word << "\t" << static_cast<int>(entry.source)
                << "\t" << entry.char_len << "\t" << entry.aux_mask << "\t" << entry.rank << "\n";
        }
    }
    std::cout << "ok\n";
    return 0;
}
