// What people type after `proteus`, apart from the options.
#pragma once

#include <string>
#include <vector>

namespace proteus {

// The five things that people do most, for the start of `proteus --help`.
std::string common_uses();

// The words as one text, with a space between them.
std::string join_words(const std::vector<std::string>& words);

struct CommandWords {
    std::string prompt;   // what the words say to the model
    std::string problem;  // or why they are no prompt, and what to write instead
};

enum class PromptGoes { ToTui, ToChat, Nowhere };  // Nowhere: there is no terminal

// Reads the words that belong to no option. `proteus "fix the bug"` and `proteus fix the bug` are prompts. A subcommand
// with a typo or after an option isn't, and neither are the name of an option without its dashes or of a folder. The caller
// has already looked for mcp, auth and models, because they work after options, too.
CommandWords read_command_words(const std::vector<std::string>& words, PromptGoes where);

}  // namespace proteus
