#pragma once
#include <cstddef>
#include <string>
#include <vector>

// Everything the program prints lives here, so the rest of the code never has
// to think about layout or colour. Colour is only used on a real terminal, and
// is turned off when the NO_COLOR environment variable is set.
namespace Output {

// What the start-of-run summary shows.
struct RunInfo {
    std::string hashFile;
    std::size_t hashCount = 0;
    std::string format;
    bool        autoDetected = false;
    std::string attack;              // e.g. "wordlist (rockyou.txt)"
};

void usage(const std::string& prog);
void runInfo(const RunInfo& info);
void crack(const std::string& password, const std::vector<std::string>& users);
void summary(std::size_t cracked, std::size_t total, double seconds);
void error(const std::string& message);   // goes to stderr

}
