#include "./headers/Output.h"

#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <unistd.h>

namespace {

const char* const BOLD   = "1";
const char* const DIM    = "2";
const char* const RED    = "1;31";
const char* const GREEN  = "1;32";
const char* const YELLOW = "1;33";
const char* const CYAN   = "36";

bool colourEnabled(int fd) {
    const char* noColor = std::getenv("NO_COLOR");
    return isatty(fd) && (noColor == nullptr || *noColor == '\0');
}

// Wrap text in an ANSI colour code, or return it untouched if colour is off.
std::string paint(const std::string& text, const char* code, int fd = STDOUT_FILENO) {
    if (!colourEnabled(fd)) return text;
    return std::string("\033[") + code + "m" + text + "\033[0m";
}

// Pad BEFORE painting: colour codes would otherwise count towards the width.
std::string pad(std::string text, std::size_t width) {
    if (text.size() < width) text.resize(width, ' ');
    return text;
}

void heading(const std::string& text) {
    std::cout << "\n  " << paint(text, BOLD) << "\n";
}

void option(const std::string& flag, const std::string& description) {
    std::cout << "    " << paint(pad(flag, 20), CYAN) << description << "\n";
}

void field(const std::string& label, const std::string& value) {
    std::cout << "  " << paint(pad(label, 10), DIM) << value << "\n";
}

std::string formatDuration(double seconds) {
    std::ostringstream out;
    if (seconds < 60) {
        out << std::fixed << std::setprecision(2) << seconds << "s";
    } else {
        long whole = static_cast<long>(seconds);
        if (whole >= 3600) out << whole / 3600 << "h ";
        out << (whole / 60) % 60 << "m " << whole % 60 << "s";
    }
    return out.str();
}

}

namespace Output {

void usage(const std::string& prog) {
    std::cout << "\n  " << paint("HASHED BROWNIES", YELLOW)
              << paint("  password hash cracker", DIM) << "\n";

    heading("Usage");
    std::cout << "    " << prog << " --wordlist=<PATH> [options] <HASHES>\n"
              << "    " << prog << " --mode=brute [options] <HASHES>\n";

    heading("Arguments");
    option("<HASHES>", "File of target hashes, one 'username:hash' or 'hash' per line");

    heading("General options");
    option("--mode=<name>",   "Attack mode: wordlist or brute (default: wordlist)");
    option("--format=<name>", "Hash type: md5 or sha256 (default: auto-detect)");
    option("-h, --help",      "Show this help");

    heading("Wordlist mode");
    option("--wordlist=<PATH>", "File of candidate passwords, one per line (required)");
    option("--rules",           "Also try variants: capitalized, reversed, digit added");

    heading("Brute-force mode");
    option("--charset=<mask>", "Characters to try (default: ?l?d)");
    option("--max-len=<N>",    "Longest password to try (default: 6)");

    heading("Charset tokens");
    option("?l", "a-z");
    option("?u", "A-Z");
    option("?d", "0-9");
    option("?s", "Symbols and space");
    option("??", "A literal '?'");
    std::cout << "    Anything else is taken literally, so '?d_' means digits and '_'.\n";

    heading("Examples");
    std::cout << "    " << prog << " --wordlist=data/rockyou.txt data/hashes\n"
              << "    " << prog << " --mode=brute --charset='?l?d' --max-len=4 data/hashes\n\n";
}

void runInfo(const RunInfo& info) {
    std::cout << "\n  " << paint("HASHED BROWNIES", YELLOW) << "\n\n";
    field("Targets", info.hashFile + " (" + std::to_string(info.hashCount) + " unique "
                     + (info.hashCount == 1 ? "hash" : "hashes") + ")");
    field("Format", info.format + (info.autoDetected ? " (auto-detected)" : ""));
    field("Attack", info.attack);
    std::cout << std::endl;    // flush, so this shows before a long run starts
}

void crack(const std::string& password, const std::vector<std::string>& users) {
    for (const std::string& user : users)
        std::cout << "  " << paint("[+]", GREEN) << " " << paint(pad(password, 20), BOLD)
                  << " " << user << "\n";
    std::cout << std::flush;   // show each crack as soon as it is found
}

void summary(std::size_t cracked, std::size_t total, double seconds) {
    const char* colour = cracked == 0 ? RED : (cracked == total ? GREEN : YELLOW);
    std::string score = std::to_string(cracked) + "/" + std::to_string(total) + " cracked";
    if (cracked > 0) std::cout << "\n";
    std::cout << "  " << paint(score, colour) << " in " << formatDuration(seconds) << "\n\n";
}

void error(const std::string& message) {
    std::cerr << paint("error:", RED, STDERR_FILENO) << " " << message << "\n";
}

}
