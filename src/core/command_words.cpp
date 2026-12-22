#include "core/command_words.hpp"

#include "core/process_util.hpp"
#include "core/result.hpp"
#include "core/typos.hpp"
#include "security/permissions.hpp"

#include <algorithm>
#include <cctype>
#include <string_view>
#include <sys/stat.h>
#include <utility>

namespace proteus {

namespace {

const std::vector<std::string> kCommandWords = {"sessions", "models", "auth", "mcp", "trust", "watch", "pack", "hook", "serve-mcp"};

// Words that people try as a command, because they are options here or because other programs have such a command.
constexpr std::pair<std::string_view, std::string_view> kCommandWordsMeaning[] = {
    {"version", "--version"},   {"info", "--info"},     {"skills", "--skills"},    {"chat", "--chat"},
    {"continue", "--continue"}, {"resume", "--resume"}, {"login", "auth copilot"}, {"logout", "auth logout copilot"},
};

// A text to copy, in double quotes. If one of the shells would change something in it, `other` stands there instead.
std::string command_words_quoted(const std::string& text, const char* other) {
    const bool plain = text.size() <= 60 && sanitize_terminal_preview(text) == text && std::all_of(text.begin(), text.end(), [](unsigned char c) {
        return std::isalnum(c) || c >= 0x80 || std::string_view(" .,:;-_/+=@()?'").find(static_cast<char>(c)) != std::string_view::npos;
    });
    return "\"" + (plain ? text : other) + "\"";
}

// What `word` was meant to be, after `proteus`. Empty if it is nothing like that.
std::string command_words_meant(const std::string& word, bool alone) {
    const std::string typed = to_lower(word);
    if (alone) {
        for (const auto& [name, meaning] : kCommandWordsMeaning) {
            if (typed == name) return std::string(meaning);
        }
    }
    std::string meant = closest_word(typed, kCommandWords);
    if (alone || meant.empty()) return meant;
    // The first of several words is often an ordinary one: "look", "patch", "pick" or "modules". So only one letter that is
    // missing, too much or swapped counts, and a wrong one only inside of a longer name.
    const bool wrong_letter = typed.size() == meant.size() && !std::is_permutation(typed.begin(), typed.end(), meant.begin());
    const bool close = typed[0] == meant[0] && count_typos(typed, meant) < 2 && !(wrong_letter && meant.size() < 5);
    return close ? meant : "";
}

std::string command_words_problem(const std::string& first, bool alone) {
    const std::string shown = "\"" + sanitize_terminal_preview(first) + "\"";
    const bool name = std::all_of(first.begin(), first.end(), [](unsigned char c) { return std::isalnum(c) || c == '-' || c == '_'; });
    if (name && std::find(kCommandWords.begin(), kCommandWords.end(), first) != kCommandWords.end()) {
        return first + " has to come right after `proteus`, before all options.";
    }
    if (const std::string meant = name ? command_words_meant(first, alone) : ""; !meant.empty()) {
        return "There is no command " + shown + ". Did you mean `proteus " + meant + "`?";
    }
    struct stat st {};
    if (alone && stat(first.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
        const std::string folder = native_path(first);
        return "\"" + sanitize_terminal_preview(folder) + "\" is a folder. To work there, write: proteus -C " +
               command_words_quoted(folder, "<folder>");
    }
    return "";
}

}  // namespace

std::string common_uses() {
    return "What people do most:\n"
           "  proteus                          Work on the project in this folder\n"
           "  proteus \"fix the failing test\"   The same, starting with a prompt\n"
           "  proteus --continue               Go on with the last session of this folder\n"
           "  proteus --print \"what is new?\"   Only print the answer, for scripts\n"
           "  proteus auth copilot             Use a GitHub Copilot subscription instead of an API key\n"
           "\n"
           "In a session, /help lists all commands and keys.\n";
}

std::string join_words(const std::vector<std::string>& words) {
    std::string text;
    for (const std::string& word : words) text += (text.empty() ? "" : " ") + word;
    return text;
}

CommandWords read_command_words(const std::vector<std::string>& words, PromptGoes where) {
    const std::string prompt = trim(join_words(words));
    const std::string quoted = command_words_quoted(prompt, "<prompt>");
    const bool alone = words.size() == 1;
    if (prompt.empty()) return {"", "The prompt is empty."};
    if (std::string problem = command_words_problem(words[0], alone); !problem.empty()) {
        return {"", problem + (alone ? "\nIf it is a prompt, write: proteus -i " : "\nIf it is a prompt, put it in quotes: proteus ") + quoted};
    }
    if (where == PromptGoes::ToChat) {
        return {"", "--chat takes its prompts from the input, not from the command line. For the TUI, write: proteus " + quoted};
    }
    if (where == PromptGoes::Nowhere) {
        return {"", "There is no terminal here for a conversation. To print only the answer, write: proteus --print " + quoted};
    }
    return {prompt, ""};
}

}  // namespace proteus
