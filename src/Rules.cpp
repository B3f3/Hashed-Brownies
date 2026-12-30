#include "./headers/Rules.h"

#include <cctype>
#include <string>
#include <vector>

static std::string capitalize(std::string word) {
    if (!word.empty())
        word[0] = std::toupper(static_cast<unsigned char>(word[0]));
    return word;
}

static std::vector<std::string> appendDigits(const std::string& word) {
    std::vector<std::string> out;
    for (char d = '0'; d <= '9'; ++d)
        out.push_back(word + d);
    return out;
}

static std::string reverseWord(const std::string& word) {
    return std::string(word.rbegin(), word.rend());
}

std::vector<std::string> applyRules(const std::string& word) {
    std::vector<std::string> out = { word };   // original first
    out.push_back(capitalize(word));
    out.push_back(reverseWord(word));

    for (const std::string& w : appendDigits(word))
        out.push_back(w);

    return out;
}
