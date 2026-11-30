// The decision engine: what to answer, when and how, per branch
#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "net.hpp"
#include "packet.hpp"

namespace nt {

enum class Branch : uint8_t { kNone, kIrregular, kRegular };
const char* branch_name(Branch b);

enum class Action : uint8_t { kSynAck, kAck, kRst };
const char* action_name(Action a);

// TPACKET status flags (kernel's TCP packet checksum check)
//   kValid - already checked by NIC
//   kNotReady - checksum field not filled in yet (the data itself is fine)
//   kUnchecked - nothing known, we check it ourselves
enum class Csum : uint8_t { kUnchecked, kValid, kNotReady };

struct EngineConfig {
    PrefixSet irregular;              // R_IRREGULAR_ADDRS
    PrefixSet regular;                // R_REGULAR_ADDRS
    uint8_t ttl = 64;
    uint16_t mss = 1460;              // r-regular SYN-ACK MSS (Linux: the interface MTU - 40)
    uint8_t wscale = 7;               // r-regular window scale (Linux: from tcp_rmem / rmem_max, see live.cpp)
    bool ts_per_flow = false;         // r-regular timestamp offset per connection (newer kernels) or per address pair
    TimeNs rst_delay = 5 * kNsPerSec;
    uint32_t rst_count_irregular = 2;
    uint32_t rst_count_regular = 1;
    uint32_t max_pps = 20000;
    size_t max_conns = 250000;
    uint32_t payload_max = 0;
};

// One packet the engine sends
struct Reply {
    const uint8_t* pkt;
    size_t len;
    Branch branch;
    Action action;
    TimeNs trigger_ts;  // arrival of the packet that caused it
    TimeNs ts;          // time of the engine's decision
};

class EngineOutput {
public:
    virtual ~EngineOutput() = default;
    // Queues (live) or takes (replay) a reply; false if it cannot be sent
    virtual bool transmit(const Reply& r) = 0;
    // Sends what was queued
    virtual void flush() {}
    virtual void record(TimeNs, const uint8_t*, uint32_t, uint32_t) {}
};

#define NT_ENGINE_STATS(X)                                                                                  \
    X(frames) X(not_ipv4) X(not_tcp) X(fragments) X(malformed) X(not_answered_addr) X(bogon_src)            \
    X(bad_checksum_ignored) X(bad_checksum_answered)                                                        \
    X(syn) X(syn_irregular) X(synack_sent) X(syn_gated)                                                     \
    X(ack) X(data_segments) X(proven) X(acks_sent)                                                          \
    X(rst_scheduled) X(rst_already_scheduled) X(conn_table_full) X(rst_sent) X(rst_gated)                   \
    X(peer_rst) X(rst_cancelled) X(other) X(cap_dropped) X(send_errors)

struct EngineStats {
#define NT_X(name) uint64_t name = 0;
    NT_ENGINE_STATS(NT_X)
#undef NT_X
    std::string to_string() const;
};

class Engine {
public:
    Engine(const EngineConfig& cfg, EngineOutput& out, uint64_t seed);

    // Fires the RSTs that are due at "now"
    void advance(TimeNs now);
    void on_frame(TimeNs now, int linktype, const uint8_t* frame, uint32_t caplen, Csum csum = Csum::kUnchecked);
    // Sends the queued replies and releases their targets
    void flush();
    // Fires all remaining RSTs
    void drain() {
        advance(~TimeNs(0));
        flush();
    }

    TimeNs next_due() const { return rst_timers_.empty() ? 0 : rst_timers_.front().due; }  // 0 = nothing scheduled
    Branch branch_of(uint32_t ip) const;
    const EngineStats& stats() const { return stats_; }
    size_t conns() const { return conns_.size(); }

private:
    // r-irregular: the peer's (IP, port) only (our side is 0)
    // r-regular: the whole connection
    struct ConnKey {
        uint32_t peer_ip, our_ip;
        uint16_t peer_port, our_port;
        bool operator==(const ConnKey& o) const {
            return peer_ip == o.peer_ip && our_ip == o.our_ip && peer_port == o.peer_port && our_port == o.our_port;
        }
    };
    struct ConnKeyHash {
        size_t operator()(const ConnKey& k) const noexcept {
            uint64_t z = (uint64_t(k.peer_ip) << 32 | k.our_ip) ^ ((uint64_t(k.peer_port) << 16 | k.our_port) * 0x9e3779b97f4a7c15ULL);
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            return size_t(z ^ (z >> 31));
        }
    };
    struct Conn {
        TimeNs due;
        uint64_t gen;
        Branch branch;
        uint32_t our_ip;
        uint16_t our_port;
        uint32_t snd_nxt;      // the peer's ACK number = the sequence number of our RST
        // r-regular, connections proven to answer our SYN-ACK only
        bool proven = false;
        bool wscale = false;   // window scaling was agreed (carried in the lowest bit of our ISN)
        bool ts = false;       // timestamps were agreed
        uint32_t rcv_nxt = 0;  // what we acknowledge
        uint32_t ts_recent = 0;
        uint16_t ip_id = 0;
    };
    struct Timer { ConnKey key; TimeNs due; uint64_t gen; };

    // The gate's target_key {scanner_IP, irregular_packet?, branch}; RST uses regular_packet key
    static uint64_t target(uint32_t ip, bool irregular_syn, Branch b) {
        return uint64_t(ip) << 3 | uint64_t(b) << 1 | (irregular_syn ? 1 : 0);
    }
    static ConnKey conn_key(const TcpPacket& p, Branch b) {
        return b == Branch::kRegular ? ConnKey{p.saddr, p.daddr, p.sport, p.dport} : ConnKey{p.saddr, 0, p.sport, 0};
    }

    bool claim_target(uint64_t key);
    void on_syn(TimeNs now, const TcpPacket& p, Branch b);
    void on_ack(TimeNs now, const TcpPacket& p, Branch b);
    void on_regular_segment(TimeNs now, const TcpPacket& p, Conn& c);
    void fire_rst(TimeNs now, const ConnKey& key, Conn& c);
    bool send(TimeNs now, TimeNs trigger, Branch b, Action a, const uint8_t* pkt, size_t len);

    // r-regular:
    //  ISN = SipHash(addresses, ports) + 64 ns clock (secure_tcp_seq)
    //  timestamps = ms clock + secret offset, per address pair (secure_tcp_ts_off, kernels since 2017) or per connection (newer kernels)
    uint32_t isn_hash(uint32_t our_ip, uint32_t peer_ip, uint16_t our_port, uint16_t peer_port) const;
    uint32_t ts_clock(TimeNs now, uint32_t our_ip, uint32_t peer_ip, uint16_t our_port, uint16_t peer_port) const;
    bool isn_proves(TimeNs now, const TcpPacket& p, bool& wscale) const;
    uint16_t base_window(bool ts) const;
    // Linux __tcp_select_window: with scaling, the window is rounded up to a whole scale unit
    uint16_t conn_window(const Conn& c) const {
        uint32_t w = base_window(c.ts);
        if (!c.wscale) return uint16_t(w);
        uint32_t unit = 1u << cfg_.wscale;
        return uint16_t((w + unit - 1) >> cfg_.wscale);
    }

    EngineConfig cfg_;
    EngineOutput& out_;
    Rng rng_;
    SipKey isn_key_, ts_key_;
    TokenBucket bucket_;
    EngineStats stats_;

    // targets with a reply queued since the last flush (no queueing of a second probe to the same target)
    std::unordered_set<uint64_t> pending_;
    std::vector<uint64_t> pending_list_;
    // connections waiting for their RST; due times are FIFO because rst_delay is constant
    std::unordered_map<ConnKey, Conn, ConnKeyHash> conns_;
    std::deque<Timer> rst_timers_;
    uint64_t next_gen_ = 0;
};

}  // namespace nt
