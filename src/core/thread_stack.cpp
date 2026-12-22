#include "core/thread_stack.hpp"

#include <algorithm>
#include <cstdint>
#include <pthread.h>
#include <unistd.h>

#ifdef __COSMOPOLITAN__
// std::thread can't say how much stack it needs. Cosmopolitan gives it 80 KB then, too little for a script that walks a
// tree of 30 levels. pthread_create() asks this function for the size, and with this version, every thread has 2 MiB. The
// system only provides memory for the part that is used.
extern "C" [[gnu::used, gnu::retain]] int pthread_attr_init(pthread_attr_t* attr) {
    *attr = pthread_attr_t{};
    attr->__stacksize = 2 * 1024 * 1024;
    attr->__guardsize = static_cast<size_t>(getpagesize());
    return 0;
}
#endif

namespace proteus {

size_t stack_for_script(size_t wanted) {
    constexpr size_t kForCalls = 256 * 1024;  // a tool of ours takes less than 80 KB
    constexpr size_t kLeast = 16 * 1024;      // enough for the engine to say that it's too little
    pthread_attr_t attr;
    if (pthread_getattr_np(pthread_self(), &attr) != 0) return wanted;
    void* lowest = nullptr;
    size_t size = 0, guard = 0;
    (void)pthread_attr_getstack(&attr, &lowest, &size);
    (void)pthread_attr_getguardsize(&attr, &guard);
    (void)pthread_attr_destroy(&attr);
    const uintptr_t start = reinterpret_cast<uintptr_t>(lowest) + guard;
    const uintptr_t here = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    // The first thread has 8 MB, but not every system says where they are.
    if (lowest == nullptr || here < start || here - start > size) return wanted;
    const size_t left = here - start;
    return std::min(wanted, left > kForCalls + kLeast ? left - kForCalls : kLeast);
}

}  // namespace proteus
