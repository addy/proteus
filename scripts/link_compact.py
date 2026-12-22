#!/usr/bin/env python3
"""Compact APE release linker that discards dead .eh_frame/.gcc_except_table sections
from Cosmopolitan's tiny libc/libcxx archives when linking -fno-exceptions binaries."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import os
import platform
import re
import subprocess
import sys

# Closing files on Linux and macOS: src/core/zip_file_close.cpp
WRAP_CLOSE = ["-Wl,--wrap=__zipos_close", "-Wl,--wrap=__releasefd"]


def ape_runner(cosmo_bin: str) -> list[str]:
    """Return prefix command to execute APE host tools (handles Linux without binfmt_misc & macOS)."""
    probe = os.path.join(cosmo_bin, "pecheck")
    try:
        subprocess.run([probe, "--help"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return []
    except OSError:
        if platform.system() == "Linux":
            mach = platform.machine()
            loader = "ape-aarch64.elf" if mach in ("arm64", "aarch64") else "ape-x86_64.elf"
            loader_path = os.path.join(cosmo_bin, loader)
            if os.path.exists(loader_path):
                return [loader_path]
        return ["/bin/sh"]


def make_noeh_lds(src_path: str, dst_path: str) -> None:
    with open(src_path, "r", encoding="utf-8") as f:
        txt = f.read()
    txt = re.sub(r"KEEP\(\*\(\.eh_frame\)\)", "", txt)
    txt = re.sub(r"\*\(\.eh_frame\.\*\)", "", txt)
    txt = re.sub(r"\*\(\.eh_frame\)", "", txt)
    txt = re.sub(r"\*\(\.eh_frame_hdr\)", "", txt)
    txt = re.sub(r"\*\(\.eh_frame_entry[^)]*\)", "", txt)
    txt = re.sub(r"\*\(\.gcc_except_table[^)]*\)", "", txt)
    txt = re.sub(r"\*\(\.exception_ranges\*\)", "", txt)
    discard = "*(.eh_frame .eh_frame.* .eh_frame_hdr .eh_frame_entry* .gcc_except_table .gcc_except_table.* .exception_ranges*)"
    if "/DISCARD/" in txt:
        txt = txt.replace("/DISCARD/ : {", f"/DISCARD/ : {{\n    {discard}", 1)
    else:
        txt = txt.rsplit("}", 1)[0] + f"\n  /DISCARD/ : {{ {discard} }}\n}}\n"
    os.makedirs(os.path.dirname(dst_path) or ".", exist_ok=True)
    with open(dst_path, "w", encoding="utf-8") as f:
        f.write(txt)


def aarch64_path(p: str) -> str:
    d, b = os.path.split(p)
    return os.path.join(d, ".aarch64", b) if d else os.path.join(".aarch64", b)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cosmo-bin", required=True)
    ap.add_argument("--mode", choices=["fat", "x86_64", "aarch64"], required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("inputs", nargs="+")
    args = ap.parse_args()

    cosmo_bin = os.path.abspath(args.cosmo_bin)
    cosmo_root = os.path.dirname(cosmo_bin)
    run_prefix = ape_runner(cosmo_bin)
    os.makedirs(args.work_dir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)

    elfs: list[str] = []
    apelink_loaders: list[str] = []

    def build_x86() -> tuple[str, list[str]]:
        lib_tiny = os.path.join(cosmo_root, "x86_64-linux-cosmo", "lib", "tiny")
        lib_base = os.path.join(cosmo_root, "x86_64-linux-cosmo", "lib")
        lds = os.path.join(args.work_dir, "ape-noeh.lds")
        make_noeh_lds(os.path.join(lib_tiny, "ape.lds"), lds)
        x86_out = (
            args.output[:-4] + ".com.dbg"
            if args.output.endswith(".com")
            else args.output + ".dbg"
        )
        subprocess.check_call([
            *run_prefix, os.path.join(cosmo_bin, "x86_64-linux-cosmo-g++"),
            "-o", x86_out,
            os.path.join(lib_tiny, "ape.o"),
            os.path.join(lib_tiny, "crt.o"),
            "-static", "-nostdlib", "-no-pie", "-fuse-ld=bfd",
            "-Wl,-z,noexecstack", "-Wl,-z,norelro",
            "-Wl,--gc-sections", "-Wl,--sort-section=alignment",
            f"-L{lib_tiny}", f"-L{lib_base}",
            f"-Wl,-T,{lds}",
            "-Wl,-z,common-page-size=4096", "-Wl,-z,max-page-size=16384",
            # exit codes, files and starting programs on Windows: src/core/win_process.cpp
            "-Wl,--wrap=TerminateThisProcess", "-Wl,--wrap=ntspawn", "-Wl,--wrap=CreateNamedPipe",
            "-Wl,--wrap=IsWindowsExecutable",
            *WRAP_CLOSE,
            *args.inputs,
            "-lcxx", "-lcosmo",
        ])
        subprocess.check_call([*run_prefix, os.path.join(cosmo_bin, "fixupobj"), x86_out])
        return x86_out, ["-l", os.path.join(cosmo_bin, "ape-x86_64.elf")]

    def build_arm() -> tuple[str, list[str]]:
        lib_tiny = os.path.join(cosmo_root, "aarch64-linux-cosmo", "lib", "tiny")
        lib_base = os.path.join(cosmo_root, "aarch64-linux-cosmo", "lib")
        lds = os.path.join(args.work_dir, "aarch64-noeh.lds")
        make_noeh_lds(os.path.join(lib_tiny, "aarch64.lds"), lds)
        arm_out = (
            args.output[:-4] + ".aarch64.elf"
            if args.output.endswith(".com")
            else args.output + ".aarch64.elf"
        )
        arm_inputs = [aarch64_path(p) for p in args.inputs]
        subprocess.check_call([
            *run_prefix, os.path.join(cosmo_bin, "aarch64-linux-cosmo-g++"),
            "-o", arm_out,
            os.path.join(lib_tiny, "crt.o"),
            "-static", "-nostdlib", "-no-pie", "-fuse-ld=bfd",
            "-Wl,-z,noexecstack", "-Wl,-z,norelro",
            "-Wl,--gc-sections", "-Wl,--sort-section=alignment",
            f"-L{lib_tiny}", f"-L{lib_base}",
            f"-Wl,-T,{lds}",
            "-Wl,-z,common-page-size=16384", "-Wl,-z,max-page-size=16384",
            *WRAP_CLOSE,
            *arm_inputs,
            "-lcxx", "-lcosmo",
        ])
        subprocess.check_call([*run_prefix, os.path.join(cosmo_bin, "fixupobj"), arm_out])
        return arm_out, [
            "-l", os.path.join(cosmo_bin, "ape-aarch64.elf"),
            "-M", os.path.join(cosmo_bin, "ape-m1.c"),
        ]

    if args.mode == "fat":
        with ThreadPoolExecutor(max_workers=2) as pool:
            fx = pool.submit(build_x86)
            fa = pool.submit(build_arm)
            x86_out, x86_loaders = fx.result()
            arm_out, arm_loaders = fa.result()
        elfs.extend([x86_out, arm_out])
        apelink_loaders.extend(x86_loaders + arm_loaders)
    elif args.mode == "x86_64":
        x86_out, x86_loaders = build_x86()
        elfs.append(x86_out)
        apelink_loaders.extend(x86_loaders)
    elif args.mode == "aarch64":
        arm_out, arm_loaders = build_arm()
        elfs.append(arm_out)
        apelink_loaders.extend(arm_loaders)

    subprocess.check_call([
        *run_prefix, os.path.join(cosmo_bin, "apelink"),
        "-V", "-1",
        *apelink_loaders,
        "-s",
        "-o", args.output,
        *elfs,
    ])
    if args.mode != "aarch64":  # a program for arm64 alone has no Windows header
        subprocess.check_call([*run_prefix, os.path.join(cosmo_bin, "pecheck"), args.output])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
