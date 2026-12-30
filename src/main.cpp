#include "./headers/Md5Format.h"
#include "./headers/Output.h"
#include "./headers/Rules.h"
#include "./headers/Sha256Format.h"

#include <fstream>
#include <unordered_map>
#include <memory>
#include <vector>
#include <chrono>
#include <utility>
#include <string>

// digest -> list of identifiers (usernames) that share that digest
using TargetMap = std::unordered_map<std::string, std::vector<std::string>>;


// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// Remove a trailing CR/LF left by getline on Windows-formatted files.
static void stripLineEnding(std::string& s) {
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n'))
        s.pop_back();
}

// Split "username:hash" on the LAST ':' so colons in the username are safe.
// A line with no ':' is treated as all-hash, with identifier "?".
static std::pair<std::string, std::string> splitTarget(const std::string& line) {
    std::size_t pos = line.rfind(':');
    if (pos == std::string::npos) return { "?", line };
    return { line.substr(0, pos), line.substr(pos + 1) };
}

// Expand hashcat-style mask tokens into a literal charset:
//   ?l = lowercase   ?u = uppercase   ?d = digits   ?s = symbols   ?? = literal '?'
// Anything else is taken literally, so "?d_?l" -> digits + '_' + lowercase.
static std::string expandCharset(const std::string& mask) {
    static const std::string LOWER   = "abcdefghijklmnopqrstuvwxyz";
    static const std::string UPPER   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const std::string DIGITS  = "0123456789";
    static const std::string SYMBOLS = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

    std::string out;
    for (std::size_t i = 0; i < mask.size(); ++i) {
        if (mask[i] == '?' && i + 1 < mask.size()) {
            switch (mask[++i]) {               // consume the token char
                case 'l': out += LOWER;   break;
                case 'u': out += UPPER;   break;
                case 'd': out += DIGITS;  break;
                case 's': out += SYMBOLS; break;
                case '?': out += '?';     break;   // "??" -> a literal question mark
                default:  out += '?'; out += mask[i]; break;  // unknown token: keep as-is
            }
        } else {
            out += mask[i];                    // ordinary literal character
        }
    }
    return out;
}


// ---------------------------------------------------------------------------
// Command-line options
// ---------------------------------------------------------------------------

struct Options {
    std::string wordlist;
    std::string hashes;
    std::string format;              // empty => auto-detect
    std::string mode = "wordlist";   // "wordlist" or "brute"

    std::string charset = "?l?d"; // default charset mask (lowercase + digits)
    std::string max_len = "6";    // default max length
    bool rules = false;           // also try mangled variants of each word
    bool help = false;
};

static Options parseArgs(int argc, char* argv[]) {
    Options opt;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help")        opt.help     = true;
        else if (arg == "--rules")                 opt.rules    = true;
        else if (arg.rfind("--wordlist=", 0) == 0) opt.wordlist = arg.substr(arg.find('=') + 1);
        else if (arg.rfind("--format=", 0) == 0)   opt.format   = arg.substr(arg.find('=') + 1);
        else if (arg.rfind("--mode=", 0) == 0)     opt.mode     = arg.substr(arg.find('=') + 1);
        else if (arg.rfind("--charset=", 0) == 0)     opt.charset     = arg.substr(arg.find('=') + 1);
        else if (arg.rfind("--max-len=", 0) == 0)     opt.max_len     = arg.substr(arg.find('=') + 1);
        else                                       opt.hashes   = arg;   // the bare positional
    }
    return opt;
}


// ---------------------------------------------------------------------------
// Hash-format selection
// ---------------------------------------------------------------------------

static std::unique_ptr<HashFormat> makeFormat(const std::string& name) {
    if (name == "md5")    return std::make_unique<Md5Format>();
    if (name == "sha256") return std::make_unique<Sha256Format>();
    return nullptr;
}

// Name the format whose digest size matches the hash length ("" if none does).
static std::string detectFormat(const std::string& hashLine) {
    for (const char* name : { "md5", "sha256" }) {
        auto fmt = makeFormat(name);
        if (fmt && hashLine.size() == fmt->digest_size())
            return name;
    }
    return "";
}

// Use the explicit name if given; otherwise auto-detect from the first target hash
// and store the detected name in `name`.
// Leaves hashFile rewound to the start so the loader can read every line.
static std::unique_ptr<HashFormat> selectFormat(std::string& name, std::ifstream& hashFile) {
    if (!name.empty())
        return makeFormat(name);

    std::string firstLine;
    if (getline(hashFile, firstLine)) {
        stripLineEnding(firstLine);
        std::string firstHash = splitTarget(firstLine).second;   // detect on the hash part only
        name = detectFormat(firstHash);
    }
    hashFile.clear();     // reset EOF flag
    hashFile.seekg(0);    // rewind for the loader
    return makeFormat(name);
}


// ---------------------------------------------------------------------------
// Loading targets and running the attack
// ---------------------------------------------------------------------------

static TargetMap loadTargets(std::ifstream& hashFile, const HashFormat& fmt) {
    TargetMap targets;
    std::string line;
    while (getline(hashFile, line)) {
        auto [id, rawHash] = splitTarget(line);
        std::string digest = fmt.parse(rawHash);     // trim + lowercase to canonical form
        if (!digest.empty()) targets[digest].push_back(id);
    }
    return targets;
}

// Hash each wordlist candidate once and check it against all targets.
// With useRules, every mangled variant of each word is tried as well.
// Returns the number of hashes cracked; prints each crack as it is found.
static std::size_t runWordlistAttack(std::ifstream& wordlistFile, const HashFormat& fmt, TargetMap& targets,
                                     bool useRules) {
    std::size_t cracked = 0;
    std::string word;
    while (getline(wordlistFile, word)) {
        stripLineEnding(word);                       // don't lowercase — passwords are case-sensitive

        std::vector<std::string> candidates = { word };
        if (useRules) candidates = applyRules(word);

        for (const std::string& candidate : candidates) {
            auto it = targets.find(fmt.hash(candidate));
            if (it != targets.end()) {
                Output::crack(candidate, it->second);
                cracked++;
                targets.erase(it);                   // avoid re-reporting; enables early stop
                if (targets.empty()) return cracked;
            }
        }
    }
    return cracked;
}

static std::size_t runBruteforce(const HashFormat& fmt, TargetMap& targets,
                                 std::string charset, int max_len) {
    std::size_t cracked = 0;
    if (charset.empty() || max_len < 1) return cracked;

    const int base = static_cast<int>(charset.size());

    for (int len = 1; len <= max_len; ++len) {
        std::vector<int> idx(len, 0);          // one index per position, all starting at charset[0]

        while (true) {
            // 1. Build the candidate string from the current odometer state.
            std::string candidate(len, ' ');
            for (int k = 0; k < len; ++k)
                candidate[k] = charset[idx[k]];

            // 2. Check it against the targets (same logic as the wordlist attack).
            auto it = targets.find(fmt.hash(candidate));
            if (it != targets.end()) {
                Output::crack(candidate, it->second);
                cracked++;
                targets.erase(it);
                if (targets.empty()) return cracked;   // everything cracked, stop early
            }

            // 3. Advance the odometer: bump the rightmost position; on overflow
            //    reset it to 0 and carry one to the left.
            int pos = len - 1;
            while (pos >= 0) {
                if (++idx[pos] < base) break;   // stayed in range -> next candidate ready
                idx[pos] = 0;                   // overflowed -> roll over and carry left
                --pos;
            }
            if (pos < 0) break;                 // carried off the left end -> this length is done
        }
    }
    return cracked;
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

int main(int argc, char* argv[]) {
    Options opt = parseArgs(argc, argv);

    if (opt.help) {
        Output::usage(argv[0]);
        return 0;
    }

    // hashes always required; a wordlist is only needed in wordlist mode.
    if (opt.hashes.empty() || (opt.mode != "brute" && opt.wordlist.empty())) {
        Output::usage(argv[0]);
        return 0;
    }

    std::ifstream hashFile(opt.hashes);
    if (!hashFile) { Output::error("cannot open hashes: " + opt.hashes); return 1; }

    const bool autoDetected = opt.format.empty();
    std::unique_ptr<HashFormat> fmt = selectFormat(opt.format, hashFile);
    if (!fmt) { Output::error("could not determine hash format"); return 1; }

    TargetMap targets = loadTargets(hashFile, *fmt);
    std::size_t total = targets.size();

    // Validate the attack's inputs before announcing the run.
    const bool brute = opt.mode == "brute";
    std::ifstream wordlistFile;
    std::string charset;
    int maxLen = 0;
    std::string attack;

    if (brute) {
        charset = expandCharset(opt.charset);   // ?l?d -> literal characters
        try {
            maxLen = std::stoi(opt.max_len);
        } catch (...) {
            Output::error("invalid --max-len: " + opt.max_len);
            return 1;
        }
        attack = "brute force (charset " + opt.charset + ", up to "
               + std::to_string(maxLen) + (maxLen == 1 ? " character)" : " characters)");
    } else {
        wordlistFile.open(opt.wordlist);
        if (!wordlistFile) { Output::error("cannot open wordlist: " + opt.wordlist); return 1; }
        attack = "wordlist (" + opt.wordlist + (opt.rules ? ", with rules)" : ")");
    }

    Output::runInfo({ opt.hashes, total, opt.format, autoDetected, attack });

    auto start = std::chrono::steady_clock::now();
    std::size_t cracked = brute ? runBruteforce(*fmt, targets, charset, maxLen)
                                : runWordlistAttack(wordlistFile, *fmt, targets, opt.rules);
    std::chrono::duration<double> elapsed = std::chrono::steady_clock::now() - start;

    Output::summary(cracked, total, elapsed.count());

    return 0;
}
