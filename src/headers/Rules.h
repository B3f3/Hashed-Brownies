#pragma once

#include <string>
#include <vector>

// Returns the original word plus every mangled variant of it.
std::vector<std::string> applyRules(const std::string& word);
