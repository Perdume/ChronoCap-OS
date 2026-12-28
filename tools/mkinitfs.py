#!/usr/bin/env python3
"""Pack compiled RISC-V U-mode ELF64 binaries and initial docs into CCAPFS01 initfs.bin."""
import os
import struct
import sys

MAGIC = b"CCAPFS01"

def main():
    if len(sys.argv) < 3:
        print("usage: mkinitfs.py <out.bin> <user_target_release_dir>", file=sys.stderr)
        sys.exit(1)

    out_path = sys.argv[1]
    bin_dir = sys.argv[2]

    bins = [
        "init",
        "sh",
        "capdemo",
        "faulttest",
        "ipc_demo",
        "ipc_worker",
        "detbench",
        "stress",
        "kvd",
        "kv",
    ]
    entries = []

    for name in bins:
        p = os.path.join(bin_dir, name)
        with open(p, "rb") as f:
            data = f.read()
        entries.append((False, True, f"bin/{name}", data))

    welcome = (
        "Welcome to ChronoCap OS v0.2!\n"
        "-----------------------------\n"
        "1. Zero-Trust Capabilities + Automatic GC: No root, no global '/', zero leaks.\n"
        "2. Bare-Metal RV64IMAC Framekernel: Modular #![forbid(unsafe_code)] core.\n"
        "3. Extensible VFS, Pluggable Devices & Userspace Services (kvd/kv, --mount).\n"
        "4. Deterministic Time-Travel: Instant CoW snapshots, rewind, branches & replay.\n"
        "\n"
        "Try: devices, syscalls, caps, start kvd, kv set a b, run stress, snap s1\n"
    ).encode("utf-8")
    entries.append((False, False, "work/welcome.txt", welcome))

    with open(out_path, "wb") as out:
        out.write(MAGIC)
        out.write(struct.pack("<I", len(entries)))
        for is_dir, is_exec, path, data in entries:
            pb = path.encode("utf-8")
            out.write(struct.pack("<BBHI", 1 if is_dir else 0, 1 if is_exec else 0, len(pb), len(data)))
            out.write(pb)
            out.write(data)

    total_sz = os.path.getsize(out_path)
    print(f"[mkinitfs] Packed {len(entries)} entries ({total_sz} bytes) -> {out_path}")

if __name__ == "__main__":
    main()
