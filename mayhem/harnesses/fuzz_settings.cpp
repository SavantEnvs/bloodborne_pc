// libFuzzer harness: bbport.ini, the settings file the launcher and the in-game menu write and the
// port reads at start (gpu/shim/bbport_settings.cpp: BbSettings::Load, then Save's rewrite that
// keeps the keys it does not know). The input is the file: it is written to a private temp file
// named by BB_CONFIG, the port's own way to point Load at a settings file.
//
// State kept across inputs: none. BbSettings::Get() is a process-global; it is reconstructed to its
// defaults before every input. The library's file-private latch `anti_aliasing_seen` (set by any
// file with an anti_aliasing key, which Save() always writes) is cleared before every Load(): the
// library source is compiled into this translation unit (build.sh does not compile it separately)
// so the harness can see its anonymous namespace.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string>
#include <unistd.h>

#include "bbport_settings.h"
// The library itself, in this TU so its file-private state can be reset per input.
#include "../../gpu/shim/bbport_settings.cpp"

static std::string g_path;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    const char* tmp = std::getenv("TMPDIR");
    std::string tmpl = std::string(tmp && *tmp ? tmp : "/tmp") + "/bbport-fuzz-XXXXXX";
    const int fd = mkstemp(tmpl.data());
    if (fd < 0) std::abort();
    close(fd);
    g_path = tmpl;
    setenv("BB_CONFIG", g_path.c_str(), 1);
    // Load() also reads environment overrides; keep them out so the file alone decides.
    for (const char* v : {"BB_UPSCALER", "BB_FSR_SHARPNESS", "BB_JITTER", "BB_REACTIVE",
                          "BB_REACTIVE_SCALE", "BB_REACTIVE_THRESHOLD", "BB_REACTIVE_MAX",
                          "BB_UPSCALE_PRESET", "BB_OBJECT_MOTION", "BB_FRAME_GEN",
                          "BB_FRAME_GEN_MULTIPLIER", "BB_LOW_LATENCY", "BB_OUTPUT_RES",
                          "BB_RENDER_RES", "BB_MONITOR_SIZE", "BB_LIVE_HYBRID"})
        unsetenv(v);
    setenv("BB_MENU_LANGUAGE", "en", 1);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FILE* f = std::fopen(g_path.c_str(), "wb");
    if (!f) std::abort();
    if (size) std::fwrite(data, 1, size, f);
    std::fclose(f);

    BbSettings::Values& v = BbSettings::Get();
    v.~Values();
    new (&v) BbSettings::Values();

    BbSettings::anti_aliasing_seen = false;
    BbSettings::Load();
    (void)BbSettings::CurrentOutput();
    (void)BbSettings::RenderPreset();
    BbSettings::Save();
    // Read the rewrite back: Save's output must load again, as a fresh start of the port would.
    BbSettings::anti_aliasing_seen = false;
    BbSettings::Load();
    return 0;
}
