#pragma once

#include "core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace proteus {

struct ZeroApeLeafInfo {
    bool present = false;
    size_t slot_offset = 0;
    size_t code_offset = 0;
    size_t used_bytes = 0;
    size_t capacity = 0;
    std::string sha256;
    std::vector<uint8_t> code;
};

struct ZeroApeRuleInfo {
    uint8_t verdict = 0;
    std::string action;  // "continue", "ask", "deny", "allow"
    std::string json;
};

struct ZeroApeInspection {
    std::string path;
    size_t total_bytes = 0;
    ZeroApeLeafInfo x86_64;
    ZeroApeLeafInfo aarch64;
    std::vector<size_t> rule_slot_offsets;
    bool rule_slots_synced = true;
    std::string hook_name;
    std::vector<ZeroApeRuleInfo> rules;
};

struct ZeroApeVerifyResult {
    ZeroApeInspection inspection;
    bool zero_cli_used = false;
    std::string zero_cli_path;
    bool x86_verified = false;
    bool arm64_verified = false;
};

struct ZeroApePatchOptions {
    std::string base_ape_path;
    std::string x86_leaf_path;   // .hex or raw .bin
    std::string arm_leaf_path;   // optional .hex or raw .bin
    std::string rules_json_path; // optional rules.json
    std::string output_path;
    std::string zero_bin;        // optional explicit path to `zero` CLI
    bool skip_zero = false;      // bypass `zero verify-leaf` preflight
    bool require_zero = false;   // fail if `zero` CLI is unavailable
};

struct ZeroApePatchResult {
    std::string output_path;
    size_t total_bytes = 0;
    size_t x86_bytes = 0;
    size_t arm64_bytes = 0;
    size_t rule_slots_patched = 0;
    bool zero_verified = false;
    std::string x86_sha256;
    std::string arm64_sha256;
};

// Parses Zerolang instruction-framed `.hex` source (`0000: 31 c0 ; comment`) into raw bytes.
Result<std::vector<uint8_t>> parse_zerolang_hex(std::string_view text);

// Inspects an APE binary for embedded zero-ape leaf slots and verdict rule tables.
Result<ZeroApeInspection> inspect_zero_ape(const std::string& ape_path);

// Verifies structural slot invariants and (when `zero` CLI is available) runs `zero verify-leaf`
// directly on the raw x86-64 and AArch64 machine-code bytes extracted from the APE binary.
Result<ZeroApeVerifyResult> verify_zero_ape(const std::string& ape_path,
                                            const std::string& zero_bin = "",
                                            bool require_zero = false);

// Compiler-free minting: verifies new Zerolang leaf bytes, splices them and optional verdict
// rules into a template zero-ape binary, and writes a new standalone fat APE atomically.
Result<ZeroApePatchResult> patch_zero_ape(const ZeroApePatchOptions& opts);

}  // namespace proteus
