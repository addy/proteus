#include "core/utf8.hpp"

#include "yyjson.h"

#include <cstdint>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>

namespace proteus {

namespace {

// Cleans the text in `doc` that isn't valid UTF-8, which yyjson refuses to write.
void clean_json_strings(yyjson_mut_doc* doc) {
    std::vector<yyjson_mut_val*> todo{yyjson_mut_doc_get_root(doc)};
    while (!todo.empty()) {
        yyjson_mut_val* val = todo.back();
        todo.pop_back();
        if (yyjson_mut_is_str(val)) {
            const std::string_view raw{yyjson_mut_get_str(val), yyjson_mut_get_len(val)};
            const std::string text = to_valid_utf8(std::string(raw));
            yyjson_mut_val* copy = text == raw ? nullptr : yyjson_mut_strncpy(doc, text.data(), text.size());
            if (copy) (void)yyjson_mut_set_strn(val, yyjson_mut_get_str(copy), text.size());
        } else if (yyjson_mut_is_arr(val)) {
            yyjson_mut_arr_iter it;
            yyjson_mut_arr_iter_init(val, &it);
            while (yyjson_mut_val* item = yyjson_mut_arr_iter_next(&it)) todo.push_back(item);
        } else if (yyjson_mut_is_obj(val)) {
            yyjson_mut_obj_iter it;
            yyjson_mut_obj_iter_init(val, &it);
            while (yyjson_mut_val* key = yyjson_mut_obj_iter_next(&it)) {
                todo.push_back(key);
                todo.push_back(yyjson_mut_obj_iter_get_val(key));
            }
        }
    }
}

}  // namespace

std::string json_str(yyjson_val* obj, const char* key) {
    if (!obj) return "";
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_str(v) ? yyjson_get_str(v) : "";
}

int64_t json_i64(yyjson_val* obj, const char* key, int64_t def) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    if (yyjson_is_sint(v)) return yyjson_get_sint(v);
    if (yyjson_is_uint(v)) return static_cast<int64_t>(yyjson_get_uint(v));
    if (yyjson_is_real(v)) return static_cast<int64_t>(yyjson_get_real(v));
    return def;
}

bool json_bool(yyjson_val* obj, const char* key, bool def) {
    if (!obj) return def;
    yyjson_val* v = yyjson_obj_get(obj, key);
    return yyjson_is_bool(v) ? yyjson_get_bool(v) : def;
}

std::string ascii_json(std::string_view json) {
    std::string out;
    out.reserve(json.size());
    const auto add = [&](char32_t unit) {
        out += "\\u";
        for (int shift = 12; shift >= 0; shift -= 4) out += "0123456789abcdef"[unit >> shift & 15];
    };
    for (size_t pos = 0; pos < json.size();) {
        if (static_cast<unsigned char>(json[pos]) < 0x80) {
            out += json[pos++];
            continue;
        }
        const char32_t c = utf8_next(json, pos);
        if (c < 0x10000) {
            add(c);
        } else {
            add(0xD800 + ((c - 0x10000) >> 10));
            add(0xDC00 + ((c - 0x10000) & 0x3FF));
        }
    }
    return out;
}

std::string serialize_mut(yyjson_mut_doc* doc) {
    size_t len = 0;
    char* raw = yyjson_mut_write(doc, 0, &len);
    if (!raw) {
        clean_json_strings(doc);
        raw = yyjson_mut_write(doc, 0, &len);
    }
    std::string out;
    if (raw) {
        out.assign(raw, len);
        std::free(raw);
    }
    return out;
}

std::string json_quoted(std::string_view text) {
    yyjson_mut_doc* doc = yyjson_mut_doc_new(nullptr);
    yyjson_mut_doc_set_root(doc, yyjson_mut_strncpy(doc, text.data(), text.size()));
    std::string out = serialize_mut(doc);
    yyjson_mut_doc_free(doc);
    return out;
}

}  // namespace proteus

extern "C" {

yyjson_val* proteus_yyjson_obj_get(const yyjson_val* obj, const char* key) {
    return yyjson_obj_get(obj, key);
}

yyjson_mut_val* proteus_yyjson_mut_obj_get(const yyjson_mut_val* obj, const char* key) {
    return yyjson_mut_obj_get(obj, key);
}

yyjson_mut_val* proteus_yyjson_mut_obj(yyjson_mut_doc* doc) {
    return yyjson_mut_obj(doc);
}

yyjson_mut_val* proteus_yyjson_mut_arr(yyjson_mut_doc* doc) {
    return yyjson_mut_arr(doc);
}

bool proteus_yyjson_mut_arr_append(yyjson_mut_val* arr, yyjson_mut_val* val) {
    return yyjson_mut_arr_append(arr, val);
}

bool proteus_yyjson_mut_arr_add_str(yyjson_mut_doc* doc, yyjson_mut_val* arr, const char* val) {
    return yyjson_mut_arr_add_str(doc, arr, val);
}

bool proteus_yyjson_mut_obj_add_null(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key) {
    return yyjson_mut_obj_add_null(doc, obj, key);
}

bool proteus_yyjson_mut_obj_add_bool(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, bool val) {
    return yyjson_mut_obj_add_bool(doc, obj, key, val);
}

bool proteus_yyjson_mut_obj_add_sint(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, int64_t val) {
    return yyjson_mut_obj_add_sint(doc, obj, key, val);
}

bool proteus_yyjson_mut_obj_add_int(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, int64_t val) {
    return yyjson_mut_obj_add_int(doc, obj, key, val);
}

bool proteus_yyjson_mut_obj_add_real(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, double val) {
    return yyjson_mut_obj_add_real(doc, obj, key, val);
}

bool proteus_yyjson_mut_obj_add_str(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, const char* val) {
    return yyjson_mut_obj_add_str(doc, obj, key, val);
}

bool proteus_yyjson_mut_obj_add_strcpy(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, const char* val) {
    return yyjson_mut_obj_add_strcpy(doc, obj, key, val);
}

bool proteus_yyjson_mut_obj_add_val(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, yyjson_mut_val* val) {
    return yyjson_mut_obj_add_val(doc, obj, key, val);
}

yyjson_mut_val* proteus_yyjson_mut_obj_remove_str(yyjson_mut_val* obj, const char* key) {
    return yyjson_mut_obj_remove_str(obj, key);
}

char* proteus_yyjson_val_write(const yyjson_val* val, yyjson_write_flag flg, size_t* len) {
    if (!val) return nullptr;
    yyjson_mut_doc* md = yyjson_mut_doc_new(nullptr);
    if (!md) return nullptr;
    yyjson_mut_val* mv = yyjson_val_mut_copy(md, val);
    if (!mv) {
        yyjson_mut_doc_free(md);
        return nullptr;
    }
    yyjson_mut_doc_set_root(md, mv);
    char* out = yyjson_mut_write(md, flg, len);
    yyjson_mut_doc_free(md);
    return out;
}

}  // extern "C"
