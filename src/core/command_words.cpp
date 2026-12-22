#include "core/command_words.hpp"

namespace proteus {

std::string common_uses() {
    return "What people do most:\n"
           "  proteus                            Work on the project in this folder\n"
           "  proteus -i \"fix the failing test\"  The same, starting with a prompt\n"
           "  proteus --continue                 Go on with the last session of this folder\n"
           "  proteus --print \"what is new?\"     Only print the answer, for scripts\n"
           "  proteus auth copilot               Use a GitHub Copilot subscription instead of an API key\n"
           "\n"
           "In a session, /help lists all commands and keys.\n";
}

}  // namespace proteus
