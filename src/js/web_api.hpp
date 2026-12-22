#pragma once

#include "quickjs.h"

namespace proteus {

// Adds structuredClone, TextEncoder, TextDecoder, URL and URLSearchParams, which browsers and Node.js have, but JavaScript
// itself doesn't. Leaves an exception in `ctx` and returns false if that fails.
bool add_web_apis(JSContext* ctx);

}  // namespace proteus
