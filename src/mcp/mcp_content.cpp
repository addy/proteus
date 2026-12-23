#include "mcp/mcp_content.hpp"

#include "core/json_compact.hpp"
#include "core/utf8.hpp"
#include "llm/provider.hpp"
#include "mcp/oauth.hpp"
#include "security/permissions.hpp"
#include "store/store.hpp"
#include "tools/feedback.hpp"

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <utility>

namespace proteus {

namespace {

constexpr size_t kMccMostFiles = 50;           // that one result can save, and images that it can have
constexpr size_t kMccMostUnknownBytes = 2000;  // of a part that Proteus doesn't know

// The type of a part, if the server names one. A strange one could look like something else in our line.
std::string mcc_type(yyjson_val* part) {
    std::string type = to_lower(json_str(part, "mimeType"));
    type = trim(type.substr(0, type.find(';')));  // a charset can follow
    const bool is_type = type.size() <= 100 && type.find('/') != std::string::npos &&
                         type.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789/.+-") == std::string::npos;
    return is_type ? type : "unknown type";
}

// The server doesn't choose the name of a file, and none of these types runs when somebody opens the file.
std::string_view mcc_extension(std::string_view type) {
    static constexpr std::pair<std::string_view, std::string_view> kExtensions[] = {
        {"image/png", ".png"},        {"image/jpeg", ".jpg"},       {"image/gif", ".gif"},       {"image/webp", ".webp"},
        {"image/bmp", ".bmp"},        {"image/tiff", ".tiff"},      {"audio/wav", ".wav"},       {"audio/x-wav", ".wav"},
        {"audio/mpeg", ".mp3"},       {"audio/mp3", ".mp3"},        {"audio/mp4", ".m4a"},       {"audio/ogg", ".ogg"},
        {"audio/flac", ".flac"},      {"audio/webm", ".webm"},      {"video/mp4", ".mp4"},       {"video/webm", ".webm"},
        {"application/pdf", ".pdf"},  {"application/zip", ".zip"},  {"application/json", ".json"}, {"text/plain", ".txt"},
        {"text/markdown", ".md"},     {"text/csv", ".csv"},
    };
    for (const auto& [known, extension] : kExtensions) {
        if (known == type) return extension;
    }
    return ".bin";
}

std::string mcc_json(yyjson_val* value) {
    size_t size = 0;
    char* raw = yyjson_val_write(value, 0, &size);
    std::string json(raw ? raw : "", size);
    std::free(raw);
    return json;
}

class MccReader {
public:
    explicit MccReader(const std::string& folder) : folder_(folder) {}

    void read(yyjson_val* part) {
        // The parts of a resource have no type of their own.
        const std::string type = yyjson_obj_get(part, "type") ? json_str(part, "type") : "contents";
        const size_t start = out_.text.empty() ? 0 : out_.text.size() + 1;
        if (type == "text") add_line(json_str(part, "text"));
        else if (type == "image") read_file("Image", yyjson_obj_get(part, "data"), part, "");
        else if (type == "audio") read_file("Audio", yyjson_obj_get(part, "data"), part, "");
        else if (type == "resource") read_resource(yyjson_obj_get(part, "resource"), true);
        else if (type == "contents") read_resource(part, false);
        else if (type == "resource_link") read_link(part);
        else read_unknown(part);
        (type == "text" ? texts_ : others_).push_back({start, out_.text.size() - std::min(start, out_.text.size())});
    }

    McpContent take(yyjson_val* data) {
        if (yyjson_is_obj(data) || yyjson_is_arr(data)) {
            if (!is_wrapped_text(data)) out_.data = with_attachments(data);
            // The server should have sent a text with the same meaning. The model needs one.
            if (std::all_of(texts_.begin(), texts_.end(), [](const Place& place) { return place.size == 0; })) {
                out_.text = mcc_json(data) + (out_.text.empty() ? "" : "\n") + out_.text;
            }
        }
        return std::move(out_);
    }

private:
    struct Place {
        size_t start, size;  // in the text
    };

    std::string_view at(const Place& place) const { return std::string_view(out_.text).substr(place.start, place.size); }

    // Servers in Python wrap everything that isn't an object, as in {"result": "the text"}. For a simple value, that says
    // no more than the text next to it.
    bool is_wrapped_text(yyjson_val* data) const {
        yyjson_val* value = yyjson_obj_get(data, "result");
        if (yyjson_obj_size(data) != 1 || !value || yyjson_is_ctn(value) || texts_.size() != 1) return false;
        const std::string_view text = at(texts_[0]);
        return yyjson_is_str(value) ? yyjson_equals_strn(value, text.data(), text.size()) : mcc_json(value) == text;
    }

    std::string with_attachments(yyjson_val* data) const {
        constexpr const char* kField = "_attachments";
        if (others_.empty() || !yyjson_is_obj(data) || yyjson_obj_get(data, kField)) return mcc_json(data);
        yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
        yyjson_mut_val* root = yyjson_val_mut_copy(doc, data);
        yyjson_mut_doc_set_root(doc, root);
        yyjson_mut_val* lines = yyjson_mut_arr(doc);
        for (const Place& place : others_) yyjson_mut_arr_add_strn(doc, lines, at(place).data(), place.size);
        yyjson_mut_obj_add_val(doc, root, kField, lines);
        const std::string json = serialize_mut(doc);
        yyjson_mut_doc_free(doc);
        return json;
    }

    void add_line(std::string_view text) {
        if (!out_.text.empty()) out_.text.push_back('\n');
        out_.text += text;
    }

    // Adds the file that is Base64 in `data`, and returns whether there is one.
    void read_file(const char* what, yyjson_val* data, yyjson_val* part, const std::string& uri) {
        std::string type = mcc_type(part);
        const std::string from = uri.empty() ? "" : ", from " + mcp_line(uri);
        const auto raw = yyjson_is_str(data) ? base64_decode({yyjson_get_str(data), yyjson_get_len(data)}) : std::nullopt;
        if (!raw || (raw->empty() && std::string_view(what) != "File")) {  // a file can be empty, a picture can't
            add_line("[" + std::string(what) + ": " + type + from + ", its data can't be read]");
            return;
        }
        const std::string image_type = detect_image_mime(*raw);
        const bool is_image = !image_type.empty() || std::string_view(what) == "Image";
        if (is_image) what = "Image";
        if (!image_type.empty()) type = image_type;  // the server can be wrong about it
        else if (type == "image/png" || type == "image/jpeg" || type == "image/gif" || type == "image/webp") type = "unknown type";
        const auto [width, height] = image_dimensions(*raw);
        const std::string size = (width > 0 ? ", " + std::to_string(width) + "x" + std::to_string(height) + " px" : "") + ", " +
                                 format_image_size(raw->size());
        std::string name;
        const std::string saved = folder_.empty() ? "" : save(*raw, to_lower(what), type, &name);
        add_line("[" + std::string(what) + ": " + type + size + from + saved + "]");
        if (!is_image || name.empty()) return;
        out_.images.push_back({type, base64_encode(reinterpret_cast<const unsigned char*>(raw->data()), raw->size()), name, raw->size(), width, height});
    }

    // Returns the end of the line about a file.
    std::string save(const std::string& raw, const std::string& label, const std::string& type, std::string* name) {
        if (files_ == kMccMostFiles) return ", not saved, because the result has more than " + std::to_string(kMccMostFiles) + " files";
        ++files_;
        const std::string path = save_output(raw, folder_, label, mcc_extension(type));
        *name = path.empty() ? generate_id(label) : path.substr(path.find_last_of("/\\") + 1);
        return path.empty() ? ", " + *name + " couldn't be saved" : ", saved as " + path;
    }

    // A resource by itself is what the model has asked for. As a part of a result, its address says what it is.
    void read_resource(yyjson_val* resource, bool with_address) {
        const std::string uri = with_address ? json_str(resource, "uri") : "";
        yyjson_val* text = yyjson_obj_get(resource, "text");
        yyjson_val* blob = yyjson_obj_get(resource, "blob");
        if (yyjson_is_str(text)) {
            if (with_address) add_line("[Resource " + mcp_line(uri) + "]");
            add_line({yyjson_get_str(text), yyjson_get_len(text)});
        } else if (blob) {
            read_file("File", blob, resource, uri);
        } else {
            read_unknown(resource);
        }
    }

    void read_link(yyjson_val* link) {
        std::string line = "[Link to the resource " + mcp_line(json_str(link, "uri"));
        for (const char* key : {"name", "description"}) {
            if (const std::string words = mcp_line(json_str(link, key)); !words.empty()) line += (*key == 'n' ? ", " : ": ") + words;
        }
        add_line(line + "]");
    }

    void read_unknown(yyjson_val* part) {
        const std::string json = mcc_json(part);
        add_line(utf8_prefix(json, kMccMostUnknownBytes));
        if (json.size() > kMccMostUnknownBytes) out_.text += "... (" + std::to_string(json.size()) + " bytes)";
    }

    const std::string folder_;
    McpContent out_;
    std::vector<Place> texts_, others_;  // where the parts are
    size_t files_ = 0;
};

}  // namespace

McpContent read_mcp_content(yyjson_val* parts, const std::string& folder, yyjson_val* data) {
    MccReader reader(folder);
    size_t i = 0, max = 0;
    yyjson_val* part = nullptr;
    yyjson_arr_foreach(parts, i, max, part) reader.read(part);
    return reader.take(data);
}

std::string mcp_line(std::string_view text, size_t most_bytes) {
    std::string out;
    for (const char c : utf8_prefix(text, most_bytes * 4)) {
        const bool blank = c == ' ' || c == '\t' || c == '\r' || c == '\n';
        if (!blank) out.push_back(c);
        else if (!out.empty() && out.back() != ' ') out.push_back(' ');
    }
    if (out.ends_with(' ')) out.pop_back();
    out = sanitize_terminal_preview(out);
    if (out.size() <= most_bytes) return out;
    utf8_truncate(out, most_bytes);
    return out + "...";
}

}  // namespace proteus
