#pragma once

#include "core/result.hpp"

#include <cstddef>
#include <string>
#include <string_view>

// What another program or a file sends to `proteus --print`, as in: git diff | proteus --print "Review this."

namespace proteus {

class AgentLoop;

// More piped input than this is an error. Some servers would cut it without a word.
struct PipedLimit {
    size_t bytes = 0;
    std::string why;  // for the user
};
PipedLimit piped_limit(AgentLoop& agent);

struct PrintPrompt {
    std::string text;
    std::string remark;  // for the user, "" if there is nothing to say
};

// Returns what --print sends: `prompt`, and after it what is piped in, marked as such. "-" stands for the input alone.
//
// Many scripts leave stdin open without ever sending anything. So if nothing arrives within 3 seconds, the prompt goes
// without it. Once something has arrived, all of it is read, however long that takes.
Result<PrintPrompt> read_print_prompt(const std::string& prompt, const PipedLimit& limit);

// The part of a prompt that the user has written.
std::string_view before_piped_input(std::string_view prompt);

// Whether `bytes` are UTF-8, maybe with some damage, and not text in one of the old code pages of Windows. Read as UTF-8,
// such text has more bad bytes than characters outside of ASCII. A NUL says nothing about that.
bool mostly_utf8(std::string_view bytes);

}  // namespace proteus
