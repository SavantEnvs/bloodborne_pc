#!/usr/bin/env bash
#
# mayhem/build.sh — bloodborne_pc (bbport): libFuzzer harnesses over the parsers that build without a
# GPU (the PM4 command-buffer decoder, the trophy data readers, the bbport.ini settings loader, the
# shader cache's record and specialization readers), and
# upstream's own unit tests for them (normal flags) for mayhem/test.sh.
#
# The upstream build (build.sh -> gpu/CMakeLists.txt) links the whole Vulkan renderer (libbbgpu); these
# parsers are self-contained translation units upstream's tests already compile on their own
# (tests/test_cp_decoder.cpp, tests/test_trophies.cpp), so the harnesses compile the same sources.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"          # gitignored by upstream's `out/` pattern
OBJ="$OUT/obj"
mkdir -p "$OUT" "$OBJ" "$OUT/tests"

CXXSTD="-std=c++23 -UNDEBUG"
FUZZ_CXXFLAGS="$CXXSTD -O1 $SANITIZER_FLAGS $DEBUG_FLAGS"
# Coverage instrumentation (SanCov) on the project and harness objects; the libFuzzer runtime is
# linked only into the fuzzer binaries.
COV_FLAGS="-fsanitize=fuzzer-no-link"

# Shared objects: the standalone driver (as C) and the LSan-off hook.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
$CXX $FUZZ_CXXFLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"

# build_target <name> <harness> <include flags> <project sources...>
build_target() {
    local name="$1" harness="$2" incs="$3"; shift 3
    local objs=()
    for src in "$@"; do
        local o="$OBJ/${name}_$(basename "${src%.*}").o"
        # The project code itself, sanitized and with DWARF 3.
        $CXX $FUZZ_CXXFLAGS $COV_FLAGS $incs -c "$src" -o "$o"
        objs+=("$o")
    done
    $CXX $FUZZ_CXXFLAGS $COV_FLAGS $incs -c "$harness" -o "$OBJ/${name}_harness.o"
    $CXX $FUZZ_CXXFLAGS $LIB_FUZZING_ENGINE "$OBJ/${name}_harness.o" "${objs[@]}" "$OBJ/lsan_off.o" \
        -o "$OUT/$name"
    $CXX $FUZZ_CXXFLAGS "$OBJ/standalone_main.o" "$OBJ/${name}_harness.o" "${objs[@]}" "$OBJ/lsan_off.o" \
        -o "$OUT/$name-standalone"
}

build_target cp-decoder mayhem/harnesses/fuzz_cp_decoder.cpp "-Igpu/cp -Igpu" gpu/cp/cp_decoder.cpp
build_target trophy-data mayhem/harnesses/fuzz_trophy_data.cpp "-Igpu/shim" gpu/shim/bbport_trophy_data.cpp
# The settings harness #includes gpu/shim/bbport_settings.cpp itself (to reset its file-private
# anti_aliasing_seen latch per input), so it has no separate project source.
build_target settings-ini mayhem/harnesses/fuzz_settings.cpp "-I. -Igpu -Igpu/shim"

# The shader cache's readers (gpu/render/shader_capture.cpp, gpu/shader/serialization.cpp over
# gpu/common/serdes.h) link against the shader translator they belong to: gpu/shader/**, gpu/gcn,
# gpu/common and the vendored sirit, as gpu/CMakeLists.txt puts them in libbbgpu, without the Vulkan
# renderer. fmt, boost, xbyak, Zydis, xxhash and robin-map come from apt, magic_enum from the pinned
# headers the Dockerfile installs under /opt/toolchains/deps.
: "${MAGIC_ENUM_INC:=/opt/toolchains/deps/magic_enum-0.9.7/include}"
SHADER_INCS="-Igpu -Igpu/shim -Igpu/third_party/gcn/include -Igpu/third_party/half/include \
 -Igpu/third_party/sirit/include -Igpu/third_party/sirit/src \
 -Igpu/third_party/sirit/externals/SPIRV-Headers/include -I$MAGIC_ENUM_INC"
# gpu/CMakeLists.txt: the translator's generated tables nest deeper than clang's default limit.
SHADER_CXXFLAGS="$FUZZ_CXXFLAGS $COV_FLAGS -fbracket-depth=1024 $SHADER_INCS"
mkdir -p "$OBJ/shader"
mapfile -t SHADER_SRCS < <( { find gpu/shader -name '*.cpp'; ls gpu/gcn/*.cpp gpu/common/*.cpp \
    gpu/common/logging/*.cpp gpu/third_party/sirit/src/*.cpp gpu/third_party/sirit/src/instructions/*.cpp; \
    echo gpu/render/shader_capture.cpp; } | LC_ALL=C sort)
export SHADER_CXXFLAGS OBJ
printf '%s\0' "${SHADER_SRCS[@]}" | xargs -0 -P "$MAYHEM_JOBS" -I{} \
    bash -c 'src="$1"; extra=
        # shader_capture.cpp In::Raw copies a zero-length array with memcpy(vector.data(), p, 0),
        # and an empty vector'"'"'s data() is null: UBSan nonnull-attribute fires on every record with
        # an empty word list. Relaxed for this one file only; ASan and the rest of UBSan stay on.
        [ "$src" = gpu/render/shader_capture.cpp ] && extra=-fno-sanitize=nonnull-attribute
        $CXX $SHADER_CXXFLAGS $extra -c "$src" -o "$OBJ/shader/$(echo "${src%.*}" | tr / _).o"' _ {}
SHADER_OBJS=()
for src in "${SHADER_SRCS[@]}"; do SHADER_OBJS+=("$OBJ/shader/$(echo "${src%.*}" | tr / _).o"); done
SHADER_LIBS="-lfmt -lZydis -lxxhash"
$CXX $SHADER_CXXFLAGS -c mayhem/harnesses/fuzz_shader_cache.cpp -o "$OBJ/shader-cache_harness.o"
$CXX $FUZZ_CXXFLAGS $LIB_FUZZING_ENGINE "$OBJ/shader-cache_harness.o" "${SHADER_OBJS[@]}" "$OBJ/lsan_off.o" \
    $SHADER_LIBS -o "$OUT/shader-cache"
$CXX $FUZZ_CXXFLAGS "$OBJ/standalone_main.o" "$OBJ/shader-cache_harness.o" "${SHADER_OBJS[@]}" \
    "$OBJ/lsan_off.o" $SHADER_LIBS -o "$OUT/shader-cache-standalone"

# Upstream's unit tests for the same code, NORMAL flags (no sanitizers), asserts on.
$CXX $CXXSTD -O1 $COVERAGE_FLAGS -Igpu/cp -Igpu tests/test_cp_decoder.cpp gpu/cp/cp_decoder.cpp \
    -o "$OUT/tests/test_cp_decoder"
$CXX $CXXSTD -O1 $COVERAGE_FLAGS -Igpu/shim tests/test_trophies.cpp gpu/shim/bbport_trophy_data.cpp \
    -o "$OUT/tests/test_trophies"
