// libFuzzer harness: the shader cache's readers, the code the mining commit daa7165 ("shader cache
// fixes") made robust to damaged files (now gpu/render/shader_capture.cpp, gpu/shader/serialization.cpp
// and gpu/common/serdes.h). The first byte selects the reader; the rest is the stored bytes.
//
//  0: BbShaderCapture::ReadInput, the BBSI record of a compilation's inputs that the pipeline cache
//     keeps per permutation and BB_SHADER_CAPTURE writes (read back by render/shader_rebuild.cpp and
//     render/shader_predict.cpp), both as a full record and as a recipe without code. A record it
//     accepts must write back byte for byte (WriteInput is its exact inverse: same fields, same
//     order, and ReadInput requires every byte to be consumed).
//  1: Shader::StageSpecialization::Deserialize, a cached permutation's specialization in the shader
//     metadata (render/pipeline_store.cpp LoadShaderMeta), then Serialize again. Damage is reported
//     by throwing (Serialization::CorruptData, std::bitset's invalid_argument); the cache's callers
//     catch std::exception and drop the entry, and so does this harness.
//
// Shader::Info::Deserialize (the rest of LoadShaderMeta) is not called: it registers the stored SRT
// walker as executable code, which installs the port's SIGSEGV handler in the fuzzing process. The
// translator itself (Shader::TranslateProgram) is not fuzzed: it reads guest memory through raw
// host pointers taken from the user data (Shader::Info::ReadUdReg), see the integration's PR.
//
// State kept across inputs: none; every value is local to the call.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>
#include <vector>

#include "common/serdes.h"
#include "render/shader_capture.h"
#include "shader/specialization.h"

// The port's optimization toggles (gpu/shim/bbport_toggles.h), a variable of the C runtime
// (src/runtime_memory/gpu_interface.c) the translator links against: none disabled.
extern "C" std::uint64_t runtime_disabled_optimizations = 0;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) return -1;
    const std::span<const uint8_t> rest{data + 1, size - 1};
    switch (data[0] % 2) {
    case 0: {
        BbShaderCapture::Input full;
        (void)BbShaderCapture::ReadInput(rest, full);
        BbShaderCapture::Input recipe;
        if (BbShaderCapture::ReadInput(rest, recipe, true)) {
            const std::vector<uint8_t> again = BbShaderCapture::WriteInput(recipe);
            if (again.size() != rest.size() ||
                !std::equal(again.begin(), again.end(), rest.begin()))
                __builtin_trap();
        }
        break;
    }
    case 1: {
        Serialization::Archive in{std::vector<uint8_t>(rest.begin(), rest.end())};
        Shader::StageSpecialization spec;
        try {
            spec.Deserialize(in);
        } catch (const std::exception&) {
            break;
        }
        Serialization::Archive out{};
        spec.Serialize(out);
        break;
    }
    }
    return 0;
}
