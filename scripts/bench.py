#!/usr/bin/env python3
"""Benchmark Proteus against installed terminal coding harnesses (size, startup latency, RSS)."""

import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time


def dir_size_bytes(path: str) -> int:
    total = 0
    for r, _, fs in os.walk(path):
        for f in fs:
            fp = os.path.join(r, f)
            if not os.path.islink(fp):
                try:
                    total += os.path.getsize(fp)
                except OSError:
                    pass
    return total


def find_codex_native() -> str | None:
    os_hint = "darwin" if platform.system() == "Darwin" else "linux"
    arch_hint = "arm64" if platform.machine() in ("arm64", "aarch64") else "x64"
    roots = [
        os.path.expanduser("~/.bun/install/global/node_modules/@openai"),
        "/opt/homebrew/lib/node_modules/@openai",
        "/usr/local/lib/node_modules/@openai",
    ]
    for root in roots:
        if not os.path.isdir(root):
            continue
        for r, _, fs in os.walk(root):
            if "codex" in fs and os_hint in r and (arch_hint in r or "aarch64" in r):
                p = os.path.join(r, "codex")
                if os.access(p, os.X_OK) and os.path.getsize(p) > 1_000_000:
                    return p
    return None


def measure_cmd(cmd: list[str], warmup: int = 3, runs: int = 15):
    times = []
    for i in range(warmup + runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        dt = (time.perf_counter() - t0) * 1000.0
        if p.returncode != 0:
            return None
        if i >= warmup:
            times.append(dt)

    rss_mb = None
    if platform.system() == "Darwin":
        tp = subprocess.run(["/usr/bin/time", "-l"] + cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        m = re.search(r"(\d+)\s+maximum resident set size", tp.stderr)
        if m:
            rss_mb = int(m.group(1)) / (1024 * 1024)
    elif os.path.exists("/usr/bin/time"):
        tp = subprocess.run(["/usr/bin/time", "-v"] + cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        m = re.search(r"Maximum resident set size.*?:\s*(\d+)", tp.stderr)
        if m:
            rss_mb = int(m.group(1)) / 1024.0

    times.sort()
    p95_idx = min(len(times) - 1, int(len(times) * 0.95))
    return {
        "median": statistics.median(times),
        "min": times[0],
        "p95": times[p95_idx],
        "rss_mb": rss_mb,
    }


def main():
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    fat_ape = os.path.join(repo, "build", "proteus.com")
    host_ape = os.path.join(repo, "build", "proteus-host.com")
    installed = shutil.which("proteus")

    targets = []
    if installed and os.path.exists(fat_ape):
        targets.append(("proteus (installed)", [installed, "--version"], os.path.getsize(fat_ape)))
    if os.path.exists(host_ape):
        # Prefer direct APE loader if installed in ~/.local/libexec/proteus
        loader = os.path.expanduser("~/.local/libexec/proteus")
        cmd = [loader, host_ape, "--version"] if os.path.exists(loader) else ["/bin/sh", host_ape, "--version"]
        targets.append(("proteus (host single-arch)", cmd, os.path.getsize(host_ape)))
    if os.path.exists(fat_ape):
        loader = os.path.expanduser("~/.local/libexec/proteus")
        if os.path.exists(loader):
            targets.append(("proteus (fat APE, direct)", [loader, fat_ape, "--version"], os.path.getsize(fat_ape)))
        targets.append(("proteus (fat APE, /bin/sh)", ["/bin/sh", fat_ape, "--version"], os.path.getsize(fat_ape)))

    codex_bin = find_codex_native()
    if codex_bin:
        targets.append(("codex (native binary)", [codex_bin, "--version"], os.path.getsize(codex_bin)))
    if (p := shutil.which("codex")):
        sz = os.path.getsize(codex_bin) if codex_bin else os.path.getsize(os.path.realpath(p))
        targets.append(("codex (CLI entrypoint)", [p, "--version"], sz))
    if (p := shutil.which("claude")):
        targets.append(("claude", [p, "--version"], os.path.getsize(os.path.realpath(p))))
    if (p := shutil.which("copilot")):
        targets.append(("copilot", [p, "--version"], os.path.getsize(os.path.realpath(p))))
    if (p := shutil.which("tau")):
        pkg_dir = os.path.dirname(os.path.realpath(p))
        targets.append(("tau (node pkg)", [p, "--version"], dir_size_bytes(pkg_dir)))
    if (p := shutil.which("pikachu")):
        targets.append(("pikachu", [p, "--version"], os.path.getsize(os.path.realpath(p))))

    print(f"Host: {platform.system()} {platform.machine()}  (15 warm runs per target)")
    print(f"{'Harness':<28} {'Size':>9} {'Median':>10} {'Min':>9} {'p95':>9} {'Peak RSS':>10}")
    print("-" * 80)
    for name, cmd, sz in targets:
        res = measure_cmd(cmd)
        mb = sz / (1024 * 1024)
        if not res:
            print(f"{name:<28} {mb:>7.1f} MB {'ERR':>10}")
            continue
        rss = f"{res['rss_mb']:.1f} MB" if res["rss_mb"] is not None else "n/a"
        print(
            f"{name:<28} {mb:>7.1f} MB {res['median']:>7.1f} ms {res['min']:>6.1f} ms "
            f"{res['p95']:>6.1f} ms {rss:>10}"
        )


if __name__ == "__main__":
    main()
