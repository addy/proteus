#pragma once

#include <cstddef>

namespace proteus {

// How deep a script may go in the current thread, in bytes of its stack: at most `wanted`, and so much less that there is
// room for what the script calls. The size of a stack is fixed. Whoever goes beyond its end ends the whole program, so a
// script engine has to know in time.
size_t stack_for_script(size_t wanted);

}  // namespace proteus
