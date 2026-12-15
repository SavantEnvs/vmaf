#!/usr/bin/env bash
#
# mayhem/build.sh — build libvmaf's fuzz harnesses and its own test suite.
#
#   build/fuzz  libvmaf (static, float features + x86 asm/AVX2/AVX-512 on) with $SANITIZER_FLAGS,
#               linked into each mayhem/harnesses/*.c target (libFuzzer + -standalone).
#   build/test  upstream's normal meson build (tests + the `vmaf` CLI) for mayhem/test.sh.
# Both directories live under build/, which upstream's .gitignore already ignores.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# UBSan checks relaxed because they fire on EVERY input of the targets below on benign patterns,
# which would hide all deeper findings (ASan and every other UBSan check stay on and halting):
#   function    tools/vidinput.c calls y4m_input_open & co. through a generic vtable pointer type
#   alignment   upstream type mismatch in src/feature/cambi.c: CambiState declares `uint16_t window_size`
#               and `uint16_t max_log_contrast`, but their option entries use VMAF_OPT_TYPE_INT, so
#               src/opt.c set_option_int() does a 4-byte int store into a 2-byte field; the store to
#               max_log_contrast is misaligned and fires whenever cambi is initialised (defaults included).
#               Global, not per-file: meson builds opt.c with the library's one c_args.
#   shift-base  src/feature/x86/adm_avx512.c:3027 builds filter constants with `negative << 16`
SANITIZER_FLAGS="${SANITIZER_FLAGS:+$SANITIZER_FLAGS -fno-sanitize=function,alignment,shift-base}"

# meson setup, or reconfigure an existing (re-run) build dir with the same options.
meson_setup() {
  local dir="$1"; shift
  if [ -f "$dir/build.ninja" ]; then
    meson setup --reconfigure "$dir" libvmaf "$@"
  else
    meson setup "$dir" libvmaf "$@"
  fi
}

# 1) Sanitized libvmaf for the harnesses. -fsanitize=fuzzer-no-link adds the SanCov edges
#    libFuzzer/Mayhem need on the library itself.
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
meson_setup build/fuzz \
  --buildtype=plain --default-library=static \
  -Denable_tests=false -Denable_docs=false -Denable_tools=false \
  -Denable_float=true -Denable_asm=true -Denable_avx512=true -Dbuilt_in_models=true \
  -Db_lundef=false \
  -Dc_args="$FUZZ_CFLAGS" -Dcpp_args="$FUZZ_CFLAGS" \
  -Dc_link_args="$SANITIZER_FLAGS" -Dcpp_link_args="$SANITIZER_FLAGS"
ninja -C build/fuzz -j"$MAYHEM_JOBS"

LIB=build/fuzz/src/libvmaf.a
INC=(-Ilibvmaf/include -Ibuild/fuzz/include -Ilibvmaf/tools -Imayhem/harnesses)
HFLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1 -D_GNU_SOURCE)
OBJ=build/fuzz/mayhem
mkdir -p "$OBJ"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"
$CC "${HFLAGS[@]}" -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
# The CLI's video readers (tools/), instrumented like the library, for fuzz_y4m.
TOOL_OBJS=()
for f in y4m_input vidinput yuv_input; do
  $CC "${HFLAGS[@]}" -fsanitize=fuzzer-no-link "${INC[@]}" -c "libvmaf/tools/$f.c" -o "$OBJ/$f.o"
  TOOL_OBJS+=("$OBJ/$f.o")
done

# link <target> <harness.c> [extra cflags...]
link() {
  local name="$1" src="$2"; shift 2
  $CC "${HFLAGS[@]}" "$@" "${INC[@]}" -c "$src" -o "$OBJ/$name.o"
  local extra=()
  [ "$name" = fuzz_y4m ] && extra=("${TOOL_OBJS[@]}")
  $CXX "${HFLAGS[@]}" $LIB_FUZZING_ENGINE "$OBJ/$name.o" "${extra[@]}" "$OBJ/lsan_off.o" \
    "$LIB" -lpthread -lm -o "/mayhem/$name"
  $CXX "${HFLAGS[@]}" "$OBJ/standalone_main.o" "$OBJ/$name.o" "${extra[@]}" "$OBJ/lsan_off.o" \
    "$LIB" -lpthread -lm -o "/mayhem/$name-standalone"
}

link fuzz_model            mayhem/harnesses/fuzz_model.c
link fuzz_model_collection mayhem/harnesses/fuzz_model_collection.c
link fuzz_y4m              mayhem/harnesses/fuzz_y4m.c
link fuzz_feature_opts     mayhem/harnesses/fuzz_feature_opts.c
link fuzz_integer_features mayhem/harnesses/fuzz_pictures.c -DFEATURE_SET=1
link fuzz_speed            mayhem/harnesses/fuzz_pictures.c -DFEATURE_SET=2
link fuzz_cambi            mayhem/harnesses/fuzz_pictures.c -DFEATURE_SET=3
link fuzz_float_features   mayhem/harnesses/fuzz_pictures.c -DFEATURE_SET=4
link fuzz_psnr_ssim_ciede  mayhem/harnesses/fuzz_pictures.c -DFEATURE_SET=5

# 2) Upstream's own build with its normal flags: unit tests + the `vmaf` CLI used by test.sh.
meson_setup build/test \
  --buildtype=release \
  -Denable_tests=true -Denable_docs=false -Denable_tools=true -Denable_float=true \
  -Dc_args="$COVERAGE_FLAGS" -Dcpp_args="$COVERAGE_FLAGS" \
  -Dc_link_args="$COVERAGE_FLAGS" -Dcpp_link_args="$COVERAGE_FLAGS"
ninja -C build/test -j"$MAYHEM_JOBS"
