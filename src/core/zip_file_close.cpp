// Corrects close() of Cosmopolitan 4.0.2 on Linux and macOS.
//
// Cosmopolitan keeps a table of the file descriptors that stand for a file in /zip. For every other file,
// close() cleared the table's entry too, and only after the system had given the number back. If another
// thread opened a /zip file in between and got that number, its entry was lost: it read from the wrong file,
// or crashed when it closed its own.
//
// The linker's --wrap flag sends the two calls below to our versions (see the Makefile and
// scripts/link_compact.py). Cosmopolitan has corrected this itself since. The last part came on 2026-12-14, in
// commit f09032f86f, after release 5.1.0. This file can go when we build with a version that has it.

#ifdef __COSMOPOLITAN__
#include <cerrno>
#include <cosmo.h>
#include <unistd.h>

extern "C" {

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
    if (IsWindows()) __real___releasefd(fd);
}

}  // extern "C"
#endif
