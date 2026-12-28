#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
TARGET_RV="riscv64imac-unknown-none-elf"

echo "[1/5] Building 10 RISC-V 64-bit U-mode ELF64 userland binaries..."
RUSTFLAGS="-C link-arg=-T${ROOT}/user/user.ld" \
  cargo build --manifest-path "${ROOT}/user/Cargo.toml" \
  --target "${TARGET_RV}" --release

echo "[2/5] Building standalone external SDK app (sdk/examples/hello)..."
RUSTFLAGS="-C link-arg=-T${ROOT}/user/user.ld" \
  cargo build --manifest-path "${ROOT}/sdk/examples/hello/Cargo.toml" \
  --target "${TARGET_RV}" --release
mkdir -p "${ROOT}/crates/chronocap-cli/apps"
cp "${ROOT}/sdk/examples/hello/target/${TARGET_RV}/release/hello" \
   "${ROOT}/crates/chronocap-cli/apps/hello.elf"

echo "[3/5] Packing initfs.bin (excluding external SDK apps)..."
python3 "${ROOT}/tools/mkinitfs.py" \
  "${ROOT}/crates/kernel/initfs.bin" \
  "${ROOT}/user/target/${TARGET_RV}/release"

echo "[4/5] Building bare-metal RV64IMAC Rust Framekernel (#![forbid(unsafe_code)] core)..."
RUSTFLAGS="-C link-arg=-T${ROOT}/crates/kernel/kernel.ld" \
  cargo build --manifest-path "${ROOT}/crates/kernel/Cargo.toml" \
  --target "${TARGET_RV}" --release

cp "${ROOT}/crates/kernel/target/${TARGET_RV}/release/chronocap-kernel" \
   "${ROOT}/crates/chronocap-cli/kernel.elf"

echo "[5/5] Building single-binary portable ChronoCap host executable (zero QEMU / zero KVM)..."
cargo build --manifest-path "${ROOT}/Cargo.toml" --release -p chronocap-cli

DIST="${ROOT}/dist/chronocap-portable"
mkdir -p "${DIST}/apps"
rm -f "${DIST}/chronocap"
cp "${ROOT}/target/release/chronocap" "${DIST}/chronocap"
cp "${ROOT}/crates/chronocap-cli/kernel.elf" "${DIST}/kernel.elf"
cp "${ROOT}/crates/chronocap-cli/apps/hello.elf" "${DIST}/apps/hello"
cp "${ROOT}/README.md" "${DIST}/README.md"
chmod +x "${DIST}/chronocap"

echo ""
echo "Build complete! Portable bundle ready at: ${DIST}/"
ls -lh "${DIST}/" "${DIST}/apps/"
