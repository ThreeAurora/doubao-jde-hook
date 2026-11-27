#include "../src/code_table.cpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool Contains(const std::vector<std::string>& values, const std::string& expected) {
    return std::find(values.begin(), values.end(), expected) != values.end();
}

void Require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << message << '\n';
        std::exit(1);
    }
}

}  // namespace

int main(int argc, char** argv) {
    Require(argc == 2, "usage: test_code_table_alias <code_table.txt>");
    doubao_table::CodeTable table;
    Require(table.Load(std::filesystem::path(argv[1]).wstring()), "load failed");

    const auto canonical = doubao_table::AliasVariants("baxq");
    Require(canonical.size() == 1 && canonical[0] == "baxq", "canonical code changed");
    const auto alias = doubao_table::AliasVariants("baxo");
    Require(Contains(alias, "baxo") && Contains(alias, "baxq"), "four-code alias missing");
    const auto ignored = doubao_table::AliasVariants("abcxo");
    Require(ignored.size() == 1 && ignored[0] == "abcxo", "fifth-key boundary mapped");
    const auto six = doubao_table::AliasVariants("abcdxo");
    Require(Contains(six, "abcdxq"), "six-code third pair missing");
    const auto seven = doubao_table::AliasVariants("abcdxoa");
    Require(Contains(seven, "abcdxqa"), "seven-code third pair missing");
    const auto eight = doubao_table::AliasVariants("abcdxoab");
    Require(Contains(eight, "abcdxqab"), "eight-code third pair missing");

    const auto merged = table.Matches("bkxo", 3);
    Require(Contains(merged, "冰袖"), "original candidate lost");
    Require(!Contains(merged, "不可小觑"), "abbreviated alias candidate leaked");
    const auto normal_alias = table.Matches("cluh", 3);
    Require(Contains(normal_alias, "从商"), "original cluh candidate lost");
    Require(Contains(normal_alias, "从上"), "normal alias candidate missing");
    std::cout << "alias tests passed\n";
    return 0;
}
