// Small IPv4 helpers shared by the parser, the packet builder and the engine
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nt {

using TimeNs = uint64_t;  // nanoseconds since the Unix epoch
constexpr TimeNs kNsPerSec = 1000000000ULL;

inline uint16_t rd16(const uint8_t* p) { return uint16_t(p[0] << 8 | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
inline void wr16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline void wr32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}

std::string ip_to_string(uint32_t ip);

// A set of IPv4 ranges (merged, sorted)
class PrefixSet {
public:
    struct Range { uint32_t first, last; };

    // Comma or space separated addresses / prefixes - a prefix must be written as its network (no host bits)
    bool parse(const std::string& text, std::string& err);
    void add(uint32_t first, uint32_t last);
    bool contains(uint32_t ip) const;
    bool empty() const { return ranges_.empty(); }
    const std::vector<Range>& ranges() const { return ranges_; }
    std::string to_string() const;

private:
    std::vector<Range> ranges_;
};

// Sources we never answer (private, loopback, link-local, CGNAT, multicast, reserved)
const PrefixSet& bogon_sources();

// Internet checksum helpers.
uint32_t csum_add(uint32_t sum, const uint8_t* data, size_t len);
uint16_t csum_fold(uint32_t sum);

// Random numbers for ISNs, IP IDs and keys. seed == 0: the kernel's CSPRNG (getrandom)
// seed != 0: a splitmix64 sequence, only for reproducible offline replays
class Rng {
public:
    explicit Rng(uint64_t seed) : s_(seed), secure_(seed == 0) {}
    uint32_t u32() {
        if (!secure_) return uint32_t(splitmix() >> 32);
        if (pos_ == kBuf) refill();
        return buf_[pos_++];
    }
    uint64_t u64() { return uint64_t(u32()) << 32 | u32(); }

private:
    static constexpr size_t kBuf = 1024;
    uint64_t splitmix() {
        uint64_t z = (s_ += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    void refill();

    uint64_t s_;
    bool secure_;
    uint32_t buf_[kBuf];
    size_t pos_ = kBuf;
};

// SipHash-2-4 with a 128-bit key (Linux kernel uses for ISNs and timestamp offsets)
struct SipKey { uint64_t k0 = 0, k1 = 0; };
uint64_t siphash(const SipKey& key, const uint8_t* data, size_t len);

// Max "rate" events per second, with bursts of a tenth of a second's worth (at least 10)
class TokenBucket {
public:
    explicit TokenBucket(uint32_t rate) : rate_(rate), burst_(rate / 10.0 < 10 ? 10 : rate / 10.0), tokens_(burst_) {}
    bool take(TimeNs now) {
        if (now > last_) {
            tokens_ += double(now - last_) * rate_ / 1e9;
            if (tokens_ > burst_) tokens_ = burst_;
            last_ = now;
        }
        if (tokens_ < 1) return false;
        tokens_ -= 1;
        return true;
    }

private:
    double rate_, burst_, tokens_;
    TimeNs last_ = 0;
};

}  // namespace nt
