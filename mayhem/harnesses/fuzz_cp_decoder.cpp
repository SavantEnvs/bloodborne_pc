// libFuzzer harness: the translator's PM4 command-buffer decoder (gpu/cp/cp_decoder.h).
// The input is a graphics command buffer (little-endian dwords). Indirect buffers resolve to a
// slice of the same input (never to a guest address), COND_EXEC answers come from the header's
// bits, so each run depends only on its input. Both entry points are driven: Decoder::Decode and
// the step-by-step Cursor (with and without descending into indirect buffers).
#include <cstddef>
#include <cstdint>
#include <array>
#include <cstring>
#include <vector>

#include "cp_decoder.h"

using namespace BbCp;

namespace {

struct FuzzSink : Sink {
    std::span<const u32> all;
    u64 sum = 0;
    int resolved = 0;

    void OnPacket(const Packet& packet) override {
        // Touch the whole body the decoder handed out.
        for (u32 w : packet.body) sum += w;
        sum += u32(packet.Opcode());
    }
    void OnDraw(const Draw& draw) override {
        sum += draw.index_count + draw.index_offset + draw.draw_initiator + u32(draw.kind);
        if (draw.packet) sum += draw.packet->Word(0);
    }
    void OnDispatch(const Dispatch& d) override {
        sum += d.x + d.y + d.z + d.data_offset + d.dispatch_initiator;
        if (d.packet) sum += d.packet->Word(0);
    }
    std::span<const u32> ResolveIndirectBuffer(u64 address, u32 dwords) override {
        // Bounded so a buffer that names itself does not fan out 8 levels deep (an empty span is
        // the Sink contract's "not descended into").
        if (all.empty() || ++resolved > 16) return {};
        const size_t start = static_cast<size_t>(address % all.size());
        const size_t count = std::min<size_t>(dwords, all.size() - start);
        return all.subspan(start, count);
    }
    u32 ConditionalSkip(u64 address, u32 exec_count, const Packet&) override {
        return (address & 1) ? exec_count : 0;
    }
    void OnBadPacket(std::span<const u32> rest, const char*, int depth) override {
        sum += rest.size() + depth;
    }
};

struct FuzzObserver : RegisterObserver {
    u64 sum = 0;
    void OnRegisterPacket(std::span<const u32> words, std::span<const RegisterWrite> writes,
                          bool clear_state) override {
        sum += words.size() + clear_state;
        for (const auto& w : writes) sum += w.index + w.count;
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) return 0;
    const uint8_t mode = data[0];
    data += 1;
    size -= 1;
    std::vector<u32> words(size / 4);
    if (!words.empty()) std::memcpy(words.data(), data, words.size() * 4);
    const std::span<const u32> buffer{words};

    FuzzSink sink;
    sink.all = buffer;
    FuzzObserver observer;

    if ((mode & 3) == 0) {
        Decoder decoder;
        decoder.SetObserver(&observer);
        decoder.Decode(buffer, sink);
    } else if ((mode & 3) == 1) {
        // Registers in the owner's storage, compute SH writes left to the owner.
        static std::array<u32, Bank::End> storage;
        storage.fill(0);
        DecoderOptions options;
        options.compute_sh_to_owner = true;
        options.compute_words = mode >> 2;
        Decoder decoder{std::span<u32, Bank::End>{storage}, options};
        decoder.SetObserver(&observer);
        if (!buffer.empty()) decoder.Registers().SetDefaults(buffer.subspan(0, std::min<size_t>(buffer.size(), 64)));
        decoder.Decode(buffer, sink);
        decoder.Registers().ClearState();
    } else {
        Decoder decoder;
        decoder.SetObserver(&observer);
        Cursor cursor{decoder, buffer, sink, 0, (mode & 3) == 2};
        while (const Packet* packet = cursor.Next()) {
            if (packet->Opcode() == Op::CondExec && (mode & 0x80)) cursor.Skip(packet->Word(2));
        }
    }
    return 0;
}
