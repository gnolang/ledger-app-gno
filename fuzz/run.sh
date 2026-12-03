#!/usr/bin/env bash
# Runs a fuzz target locally: ./fuzz/run.sh <target> [seconds]
#
# The repository's .cargo/config.toml builds for the device (custom target,
# build-std), and cargo applies it to every build below the repository root.
# The fuzzers are host builds, so they are built from a copy outside the tree,
# exactly as .clusterfuzzlite/build.sh does in CI. Needs rustup, a nightly
# toolchain (FUZZ_TOOLCHAIN, default "nightly") and cargo-fuzz on PATH. The
# corpus and any crash artifacts are kept in fuzz/work/.
set -euo pipefail

target="${1:?usage: run.sh <fuzz_parser|fuzz_der|fuzz_source> [seconds]}"
seconds="${2:-60}"
# libFuzzer takes 0 for "no limit", and reads the number into 32 bits.
if ! [[ "${seconds}" =~ ^[1-9][0-9]{0,9}$ ]] || (( seconds > 2147483647 )); then
  echo "seconds must be a number from 1 to 2147483647, not '${seconds}'" >&2
  exit 1
fi
toolchain="${FUZZ_TOOLCHAIN:-nightly}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="${repo}/fuzz/work"
copy="$(mktemp -d)"
trap 'rm -rf "${copy}"' EXIT

mkdir -p "${copy}/tests" "${work}"
# Build products, corpora and findings stay behind: they are large and not
# sources.
tar -C "${repo}" \
  --exclude=./host-tests/target --exclude=./fuzz/work --exclude=./fuzz/target \
  --exclude=./fuzz/corpus --exclude=./fuzz/artifacts --exclude=./fuzz/coverage \
  -cf - ./src ./host-tests ./fuzz ./tests/vectors | tar -C "${copy}" -xf -

python3 "${repo}/fuzz/make_corpus.py" "${repo}" "${work}/corpus"
args=(-max_total_time="${seconds}" -artifact_prefix="${work}/")
if [[ "${target}" == fuzz_parser ]]; then
  args+=("-dict=${copy}/fuzz/fuzz_parser.dict")
fi

# Put the toolchain first on PATH: cargo-fuzz calls `cargo` and `rustc` by name.
cargo_path="$(rustup which cargo --toolchain "${toolchain}")"
PATH="$(dirname "${cargo_path}"):${PATH}"
export PATH

cd "${copy}/fuzz"
cargo fuzz run --fuzz-dir . "${target}" "${work}/corpus/${target}" -- "${args[@]}"
