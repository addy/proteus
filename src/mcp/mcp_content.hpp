#pragma once

#include "tools/tools.hpp"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

struct yyjson_val;

namespace proteus {

// What a tool or a resource of an MCP server returns.
struct McpContent {
    std::string text;                     // for the model
    std::vector<ImageAttachment> images;  // next to the text. Each has the name of its file as the label, which is in the text, too
    std::string data;                     // JSON for scripts and plugins, if there is something better than the text

    const std::string& for_scripts() const { return data.empty() ? text : data; }
};

// Puts the parts of a result together. Each part that isn't text becomes a line which says what it is, like
//
//     [Image: image/png, 1280x720 px, 215 KB, saved as /tmp/proteus-spill-1/image_1.png]
//
// `folder` is where images, sounds and other files are saved. Without one, the text only mentions them.
//
// `data` is what the server has sent as data next to the parts (`structuredContent`). Scripts get it with these lines in
// the field "_attachments", because they don't see the text.
McpContent read_mcp_content(yyjson_val* parts, const std::string& folder, yyjson_val* data = nullptr);

// Words of a server in a line of ours: without line breaks and control characters, and not longer than this.
std::string mcp_line(std::string_view text, size_t most_bytes = 300);

}  // namespace proteus
