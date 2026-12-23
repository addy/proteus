#pragma once

#include "yyjson.h"

#include <cstdint>
#include <string>
#include <string_view>

// Out-of-line wrappers for hot static-inline yyjson builders/accessors.
// Collapses ~1,000+ inlined call sites across src/ into compact calls and
// routes yyjson_val_write() through yyjson_mut_write() so yyjson's immutable
// writer (~40 KB fat) is dead-stripped.

namespace proteus {
std::string json_str(yyjson_val* obj, const char* key);
int64_t json_i64(yyjson_val* obj, const char* key, int64_t def = 0);
bool json_bool(yyjson_val* obj, const char* key, bool def = false);
// Bytes in `doc` that aren't valid UTF-8 are written as U+FFFD.
std::string serialize_mut(yyjson_mut_doc* doc);
// A text as JSON, with the quotation marks around it.
std::string json_quoted(std::string_view text);
// The same JSON in ASCII, with \u00fc for ü. `json` has to be UTF-8.
std::string ascii_json(std::string_view json);
}  // namespace proteus

extern "C" {
yyjson_val* proteus_yyjson_obj_get(const yyjson_val* obj, const char* key);
yyjson_mut_val* proteus_yyjson_mut_obj_get(const yyjson_mut_val* obj, const char* key);
yyjson_mut_val* proteus_yyjson_mut_obj(yyjson_mut_doc* doc);
yyjson_mut_val* proteus_yyjson_mut_arr(yyjson_mut_doc* doc);
bool proteus_yyjson_mut_arr_append(yyjson_mut_val* arr, yyjson_mut_val* val);
bool proteus_yyjson_mut_arr_add_str(yyjson_mut_doc* doc, yyjson_mut_val* arr, const char* val);
bool proteus_yyjson_mut_obj_add_null(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key);
bool proteus_yyjson_mut_obj_add_bool(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, bool val);
bool proteus_yyjson_mut_obj_add_sint(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, int64_t val);
bool proteus_yyjson_mut_obj_add_int(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, int64_t val);
bool proteus_yyjson_mut_obj_add_real(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, double val);
bool proteus_yyjson_mut_obj_add_str(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, const char* val);
bool proteus_yyjson_mut_obj_add_strcpy(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, const char* val);
bool proteus_yyjson_mut_obj_add_val(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, yyjson_mut_val* val);
yyjson_mut_val* proteus_yyjson_mut_obj_remove_str(yyjson_mut_val* obj, const char* key);
char* proteus_yyjson_val_write(const yyjson_val* val, yyjson_write_flag flg, size_t* len);
}  // extern "C"

#define yyjson_obj_get            proteus_yyjson_obj_get
#define yyjson_mut_obj_get        proteus_yyjson_mut_obj_get
#define yyjson_mut_obj            proteus_yyjson_mut_obj
#define yyjson_mut_arr            proteus_yyjson_mut_arr
#define yyjson_mut_arr_append     proteus_yyjson_mut_arr_append
#define yyjson_mut_arr_add_str    proteus_yyjson_mut_arr_add_str
#define yyjson_mut_obj_add_null   proteus_yyjson_mut_obj_add_null
#define yyjson_mut_obj_add_bool   proteus_yyjson_mut_obj_add_bool
#define yyjson_mut_obj_add_sint   proteus_yyjson_mut_obj_add_sint
#define yyjson_mut_obj_add_int    proteus_yyjson_mut_obj_add_int
#define yyjson_mut_obj_add_real   proteus_yyjson_mut_obj_add_real
#define yyjson_mut_obj_add_str    proteus_yyjson_mut_obj_add_str
#define yyjson_mut_obj_add_strcpy proteus_yyjson_mut_obj_add_strcpy
#define yyjson_mut_obj_add_val    proteus_yyjson_mut_obj_add_val
#define yyjson_mut_obj_remove_str proteus_yyjson_mut_obj_remove_str
#define yyjson_val_write          proteus_yyjson_val_write
