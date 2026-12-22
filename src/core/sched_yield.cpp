// Corrects sched_yield() of Cosmopolitan 4.0.2 on x86-64.
//
// A thread that waits a moment for another one gives up its time on the processor. Cosmopolitan has two versions
// of the function for that, and the linker takes the one that comes first in the library. In the small library,
// which releases use, that is the wrong one: it passes a number that isn't a system call on macOS, so on Intel
// Macs the program ended with "Bad system call". On Windows it does nothing.
//
// With this version the linker needs neither of the two. Cosmopolitan has removed the wrong one in commit
// 5ddb5c2ada. This file can go when we build with release 5.0.0 or later.

#if defined(__COSMOPOLITAN__) && defined(__x86_64__)
#include <cosmo.h>
#include <cstdint>
#include <libc/sysv/consts/nr.h>

// From libc/nt/synchronization.h, which C++ can't include.
extern "C" uint32_t SleepEx(uint32_t milliseconds, int32_t alertable);

// The mutexes and threads of the library call it.
extern "C" [[gnu::used, gnu::retain]] int sys_sched_yield() {
    if (IsWindows()) {
        (void)SleepEx(0, 0);
        return 0;
    }
    // On macOS, the number stands for select(). Without files and with no time to wait, that does the same.
    // Elsewhere the call takes no arguments.
    const long no_time[2] = {0, 0};
    long number = __NR_sched_yield, files = 0, readable = 0, writable = 0;
    asm volatile(
        "xor\t%%r10d,%%r10d\n\t"
        "mov\t%[no_time],%%r8\n\t"
        "clc\n\t"
        "syscall"
        : "+a"(number), "+D"(files), "+S"(readable), "+d"(writable)
        : [no_time] "r"(no_time)
        : "rcx", "r8", "r9", "r10", "r11", "memory", "cc");
    return 0;
}
#endif
