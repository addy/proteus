// Corrects close() of Cosmopolitan 4.0.2.
//
// Cosmopolitan has a table with an entry for each open file: on Windows for every file, elsewhere only for those
// in /zip. close() cleared the entry when the file's number was already free again. If another thread opened a
// file in between and got that number, its new entry was lost: it read from the wrong file, or crashed.
//
// The linker's --wrap flag sends the two calls below to our versions (see the Makefile and
// scripts/link_compact.py). Cosmopolitan has corrected this itself since. The last part came on 2026-12-14, in
// commit f09032f86f, after release 5.1.0. This file can go when we build with a version that has it.

#ifdef __COSMOPOLITAN__
#include <cerrno>
#include <cosmo.h>
#include <cstddef>
#include <cstring>
#include <pthread.h>
#include <unistd.h>

#define _Atomic(type) type  // C++ doesn't have it, and Cosmopolitan's header for the table uses it
#include <libc/intrin/fds.h>
#undef _Atomic

extern "C" {

extern struct Fds g_fds;
int sys_close(int fd);
int __real___zipos_close(int fd);
void __real___releasefd(int fd);

// The attributes keep both functions in the program, so a build without the --wrap flags doesn't link.

// close() calls this for a file in /zip, while it holds the lock that opening one takes too.
[[gnu::used, gnu::retain]] int __wrap___zipos_close(int fd) {
    if (IsWindows()) return __real___zipos_close(fd);
    const int saved_errno = errno;
    // This removes the entry while the number is still taken. To the system, a file in /zip is a copy of
    // stderr anyway.
    if (dup2(STDERR_FILENO, fd) == fd) return sys_close(fd);
    // A new process that still shares our memory gets ENOTSUP, because the entry isn't its own.
    const bool shares_memory = errno == ENOTSUP;
    errno = saved_errno;
    const int rc = __real___zipos_close(fd);
    if (!shares_memory) __real___releasefd(fd);
    return rc;
}

// close() calls this last, for every file. Only Windows needs it: there, Cosmopolitan gives out the numbers
// itself, by this table. Elsewhere only files in /zip have an entry, and theirs is gone by now.
[[gnu::used, gnu::retain]] void __wrap___releasefd(int fd) {
    if (!IsWindows() || fd < 0 || static_cast<size_t>(fd) >= g_fds.n) return;
    struct Fd* entry = g_fds.p + fd;
    static_assert(offsetof(struct Fd, kind) == 0 && sizeof(entry->kind) == 1);
    // Another thread can take the number as soon as the kind says that it is free, so that comes last.
    __atomic_store_n(&entry->kind, char{kFdReserved}, __ATOMIC_RELAXED);
    std::memset(reinterpret_cast<char*>(entry) + 1, 0, sizeof(*entry) - 1);
    __atomic_store_n(&entry->kind, char{kFdEmpty}, __ATOMIC_RELEASE);
    // The search for a free number starts at g_fds.f.
    int first = __atomic_load_n(&g_fds.f, __ATOMIC_RELAXED);
    while (fd < first && !__atomic_compare_exchange_n(&g_fds.f, &first, fd, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
    }
}

}  // extern "C"
#endif
