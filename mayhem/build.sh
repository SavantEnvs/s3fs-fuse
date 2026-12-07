#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Fuzz targets: mayhem/harnesses/fuzz_<name>.cpp -> /mayhem/fuzz-<name> (+ -standalone).
TARGETS="xml_listing xml_mpu stat_cache metaheader string_util cred_response addhead curl_util mime_types page_list"

# 0) Generate the autotools build system (upstream's autogen.sh minus `autoupdate`, which would rewrite
#    the tracked configure.ac). The outputs (configure, Makefile.in, config.h.in, ...) are gitignored
#    upstream, so this runs again after `git clean -ffdX`. No network is needed.
if [ ! -x configure ] || [ ! -f src/Makefile.in ]; then
  aclocal && autoheader && automake --add-missing && autoconf
fi

# Two out-of-tree builds under mayhem/build/ (gitignored by mayhem/.gitignore):
#   build/test : the project's NORMAL flags -> upstream's unit tests + the known-answer oracle (test.sh)
#   build/fuzz : $SANITIZER_FLAGS $DEBUG_FLAGS -> the objects the harnesses link
B="$SRC/mayhem/build"
mkdir -p "$B/test" "$B/fuzz"

# 1) Sanitized project build. -fsanitize=fuzzer-no-link adds SanCov to the project objects so the
#    fuzzer sees edges inside s3fs code, not just the harness.
FUZZ_CXXFLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
if [ ! -f "$B/fuzz/config.status" ]; then
  (cd "$B/fuzz" && CXX="$CXX" CXXFLAGS="$FUZZ_CXXFLAGS" "$SRC/configure")
fi
make -C "$B/fuzz" -j"$MAYHEM_JOBS"

# s3fs.cpp holds the globals the other objects reference (bucket, mount_prefix, ...); relink it with
# main renamed so it can live in a fuzzer binary.
FUZZ_INC=(-I"$B/fuzz/src" -I"$SRC/src" -D_FILE_OFFSET_BITS=64 -std=c++17 $(pkg-config --cflags libxml-2.0 fuse3 libcurl))
FUZZ_LIBS=($(pkg-config --libs libxml-2.0 libcurl libcrypto fuse3) -lpthread)
$CXX $FUZZ_CXXFLAGS "${FUZZ_INC[@]}" -Dmain=s3fs_main -c "$SRC/src/s3fs.cpp" -o "$B/fuzz/s3fs_nomain.o"
PROJECT_OBJS=()
for o in "$B"/fuzz/src/*.o; do
  case "$(basename "$o")" in test_*|s3fs.o) ;; *) PROJECT_OBJS+=("$o");; esac
done
PROJECT_OBJS+=("$B/fuzz/s3fs_nomain.o")

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# 2) Each harness twice: libFuzzer binary + run-once standalone reproducer.
for t in $TARGETS; do
  h="$SRC/mayhem/harnesses/fuzz_${t}.cpp"
  n="fuzz-${t//_/-}"
  $CXX $FUZZ_CXXFLAGS "${FUZZ_INC[@]}" -c "$h" -o "$B/fuzz/harness_${t}.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/harness_${t}.o" "${PROJECT_OBJS[@]}" \
      "$B/fuzz/lsan_off.o" "${FUZZ_LIBS[@]}" -o "/mayhem/$n"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/harness_${t}.o" "${PROJECT_OBJS[@]}" \
      "$B/fuzz/lsan_off.o" "${FUZZ_LIBS[@]}" -o "/mayhem/$n-standalone"
done

# 3) Test build with the project's normal flags: upstream's unit tests (src/test_*) and the
#    known-answer oracle mayhem/oracle/s3fs_kat.cpp, linked against the same normal objects.
if [ ! -f "$B/test/config.status" ]; then
  (cd "$B/test" && env -u CXXFLAGS -u LDFLAGS "$SRC/configure" CXXFLAGS="-g -O2 $COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS")
fi
make -C "$B/test" -j"$MAYHEM_JOBS"
TEST_OBJS=()
for o in "$B"/test/src/*.o; do
  case "$(basename "$o")" in test_*|s3fs.o) ;; *) TEST_OBJS+=("$o");; esac
done
$CXX -g -O2 $COVERAGE_FLAGS -I"$B/test/src" -I"$SRC/src" -D_FILE_OFFSET_BITS=64 -std=c++17 \
    $(pkg-config --cflags libxml-2.0 fuse3 libcurl) -Dmain=s3fs_main -c "$SRC/src/s3fs.cpp" -o "$B/test/s3fs_nomain.o"
$CXX -g -O2 $COVERAGE_FLAGS -I"$B/test/src" -I"$SRC/src" -D_FILE_OFFSET_BITS=64 -std=c++17 \
    $(pkg-config --cflags libxml-2.0 fuse3 libcurl) "$SRC/mayhem/oracle/s3fs_kat.cpp" \
    "${TEST_OBJS[@]}" "$B/test/s3fs_nomain.o" "${FUZZ_LIBS[@]}" $COVERAGE_FLAGS -o "$B/test/s3fs_kat"
