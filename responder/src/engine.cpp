#include "engine.hpp"

namespace nt {

namespace {

constexpr uint32_t kProofTicks = uint32_t(3 * kNsPerSec / 64) + 1;

}  // namespace

const char* branch_name(Branch b) {
    switch (b) {
        case Branch::kIrregular: return "r-irregular";
        case Branch::kRegular: return "r-regular";
        default: return "passive";
    }
}

const char* action_name(Action a) {
    switch (a) {
        case Action::kSynAck: return "synack";
        case Action::kAck: return "ack";
        default: return "rst";
    }
}

std::string EngineStats::to_string() const {
    std::string s;
#define NT_X(name) s += std::string(#name) + "=" + std::to_string(name) + "\n";
    NT_ENGINE_STATS(NT_X)
#undef NT_X
    return s;
}

Engine::Engine(const EngineConfig& cfg, EngineOutput& out, uint64_t seed)
    : cfg_(cfg), out_(out), rng_(seed), bucket_(cfg.max_pps) {
    isn_key_ = {rng_.u64(), rng_.u64()};
    ts_key_ = {rng_.u64(), rng_.u64()};
}

Branch Engine::branch_of(uint32_t ip) const {
    if (cfg_.irregular.contains(ip)) return Branch::kIrregular;
    if (cfg_.regular.contains(ip)) return Branch::kRegular;
    return Branch::kNone;
}

uint32_t Engine::isn_hash(uint32_t our_ip, uint32_t peer_ip, uint16_t our_port, uint16_t peer_port) const {
    uint8_t b[12];
    wr32(b, our_ip);
    wr32(b + 4, peer_ip);
    wr16(b + 8, our_port);
    wr16(b + 10, peer_port);
    return uint32_t(siphash(isn_key_, b, sizeof b));
}

uint32_t Engine::ts_clock(TimeNs now, uint32_t our_ip, uint32_t peer_ip, uint16_t our_port, uint16_t peer_port) const {
    uint8_t b[12];
    wr32(b, our_ip);
    wr32(b + 4, peer_ip);
    wr16(b + 8, our_port);
    wr16(b + 10, peer_port);
    return uint32_t(now / 1000000) + uint32_t(siphash(ts_key_, b, cfg_.ts_per_flow ? 12 : 8));
}

bool Engine::isn_proves(TimeNs now, const TcpPacket& p, bool& wscale) const {
    uint32_t isn = p.ack - 1;
    uint32_t sent_ticks = (isn & ~1u) - isn_hash(p.daddr, p.saddr, p.dport, p.sport);
    uint32_t age = uint32_t(now >> 6) - sent_ticks;
    wscale = (isn & 1) != 0;
    return age <= kProofTicks;
}

uint16_t Engine::base_window(bool ts) const {
    // Linux (tcp_select_initial_window): 64 KiB rounded down to whole segments; timestamps take 12 bytes of each
    uint32_t mss = cfg_.mss - (ts ? 12u : 0u);
    return uint16_t(65535 - 65535 % mss);
}

bool Engine::send(TimeNs now, TimeNs trigger, Branch b, Action a, const uint8_t* pkt, size_t len) {
    if (!bucket_.take(now)) { ++stats_.cap_dropped; return false; }
    if (!out_.transmit(Reply{pkt, len, b, a, trigger, now})) { ++stats_.send_errors; return false; }
    return true;
}

bool Engine::claim_target(uint64_t key) {
    if (!pending_.insert(key).second) return false;
    pending_list_.push_back(key);
    return true;
}

void Engine::flush() {
    out_.flush();
    for (uint64_t key : pending_list_) pending_.erase(key);
    pending_list_.clear();
}

void Engine::advance(TimeNs now) {
    while (!rst_timers_.empty() && rst_timers_.front().due <= now) {
        Timer t = rst_timers_.front();
        rst_timers_.pop_front();
        auto it = conns_.find(t.key);
        if (it == conns_.end() || it->second.gen != t.gen) continue;  // cancelled by a peer RST
        Conn c = it->second;
        conns_.erase(it);
        fire_rst(t.due, t.key, c);
    }
}

void Engine::fire_rst(TimeNs now, const ConnKey& key, Conn& c) {
    // A reply to the same target (in this branch) is still queued -> this RST is dropped, not queued
    if (!claim_target(target(key.peer_ip, false, c.branch))) { ++stats_.rst_gated; return; }
    Segment s;
    s.saddr = c.our_ip;
    s.daddr = key.peer_ip;
    s.sport = c.our_port;
    s.dport = key.peer_port;
    s.seq = c.snd_nxt;
    s.ttl = cfg_.ttl;
    s.flags = kRst;
    uint32_t count = cfg_.rst_count_regular;
    uint8_t opts[12];
    if (c.branch == Branch::kIrregular) {
        // r-irregular: RST only, seq = the peer's ACK number, ack 0
        count = cfg_.rst_count_irregular;
    } else if (c.proven) {
        // Linux tcp_send_active_reset: RST+ACK of what it received, with its window, ts and IP ID counter
        s.flags = kRst | kAck;
        s.ack = c.rcv_nxt;
        s.window = conn_window(c);
        s.df = true;
        if (c.ts) {
            s.opts = opts;
            s.opts_len = linux_ts_option(opts, ts_clock(now, c.our_ip, key.peer_ip, c.our_port, key.peer_port), c.ts_recent);
        }
    } else {
        // Linux tcp_v4_send_reset (answering a segment of no connection): RST, seq = its ACK number, DF, IP ID 0
        s.df = true;
    }
    uint8_t buf[kMaxReplyLen];
    TimeNs trigger = now - cfg_.rst_delay;
    for (uint32_t i = 0; i < count; ++i) {
        if (c.branch == Branch::kIrregular) s.ip_id = uint16_t(rng_.u32());
        else if (c.proven) s.ip_id = c.ip_id++;
        size_t len = build_segment(buf, s);
        if (send(now, trigger, c.branch, Action::kRst, buf, len)) ++stats_.rst_sent;
    }
}

void Engine::on_frame(TimeNs now, int linktype, const uint8_t* frame, uint32_t caplen, Csum csum) {
    ++stats_.frames;
    uint32_t ip_caplen = 0;
    const uint8_t* ip = skip_link_header(linktype, frame, caplen, ip_caplen);
    if (!ip) { ++stats_.not_ipv4; return; }
    TcpPacket p;
    switch (parse_ipv4_tcp(ip, ip_caplen, p)) {
        case ParseResult::kOk: break;
        case ParseResult::kNotIpv4: ++stats_.not_ipv4; return;
        case ParseResult::kNotTcp: ++stats_.not_tcp; return;
        case ParseResult::kFragment: ++stats_.fragments; return;
        case ParseResult::kMalformed: ++stats_.malformed; return;
    }
    Branch b = branch_of(p.daddr);
    if (b == Branch::kNone) { ++stats_.not_answered_addr; return; }

    uint32_t keep = cfg_.payload_max ? uint32_t(p.ip_hl) + p.tcp_hl + cfg_.payload_max : p.ip_caplen;
    out_.record(now, p.ip, p.ip_caplen < keep ? p.ip_caplen : keep, p.ip_len);

    // Never answered: sources that cannot be real peers (incl. our own answered addresses).
    if (bogon_sources().contains(p.saddr) || branch_of(p.saddr) != Branch::kNone) { ++stats_.bogon_src; return; }

    if (csum == Csum::kUnchecked && !tcp_checksum_ok(p)) {
        if (b == Branch::kRegular) { ++stats_.bad_checksum_ignored; return; }  // r-regular drops it without a word
        ++stats_.bad_checksum_answered;                                         // r-irregular does not check
    }

    bool syn = p.has(kSyn), ack = p.has(kAck), rst = p.has(kRst);
    if (syn && !ack && !rst) {
        on_syn(now, p, b);
    } else if (!syn && ack && !rst) {
        on_ack(now, p, b);  // incl. data and FIN+ACK (r-irregular: !syn && ack)
    } else if (rst) {
        ++stats_.peer_rst;
        if (conns_.erase(conn_key(p, b))) ++stats_.rst_cancelled;
    } else {
        ++stats_.other;  // FIN without ACK, SYN+ACK, NULL, ...: recorded by dumpcap, not answered
    }
}

void Engine::on_syn(TimeNs now, const TcpPacket& p, Branch b) {
    ++stats_.syn;
    bool irregular = p.irregular();
    if (irregular) ++stats_.syn_irregular;
    if (!claim_target(target(p.saddr, irregular, b))) { ++stats_.syn_gated; return; }  // not queued, just not answered

    Segment s;
    s.saddr = p.daddr;
    s.daddr = p.saddr;
    s.sport = p.dport;
    s.dport = p.sport;
    s.flags = kSyn | kAck;
    s.ttl = cfg_.ttl;
    uint8_t opts[40];
    if (b == Branch::kIrregular) {
        // r-irregular: random ISN, ack = their seq + payload + 1, window 65535, no options
        s.seq = rng_.u32();
        s.ack = p.seq + p.payload_len + 1;
        s.window = 65535;
        s.ip_id = uint16_t(rng_.u32());
    } else {
        TcpOptions so = parse_tcp_options(p);
        // Linux secure_tcp_seq; the lowest bit remembers whether window scaling was agreed (invisible: 64 ns)
        s.seq = ((isn_hash(p.daddr, p.saddr, p.dport, p.sport) + uint32_t(now >> 6)) & ~1u) | (so.wscale ? 1u : 0u);
        s.ack = p.seq + 1;  // Linux ignores data on a SYN (no TCP Fast Open cookie)
        s.window = base_window(so.ts);
        s.df = true;        // Linux ip_build_and_send_pkt: DF and IP ID 0
        s.ip_id = 0;
        // Linux (tcp_ecn_create_request, tcp_ecn = 2): ECN when the SYN asks for it and is not ECN-marked itself
        if (p.has(kEce) && p.has(kCwr) && (p.ip_ecn == 0 || p.tcp_res != 0)) s.flags |= kEce;
        s.opts = opts;
        s.opts_len = linux_synack_options(opts, so, cfg_.mss, cfg_.wscale, ts_clock(now, p.daddr, p.saddr, p.dport, p.sport));
    }
    uint8_t buf[kMaxReplyLen];
    size_t len = build_segment(buf, s);
    if (send(now, now, b, Action::kSynAck, buf, len)) ++stats_.synack_sent;
}

void Engine::on_ack(TimeNs now, const TcpPacket& p, Branch b) {
    ++stats_.ack;
    if (p.payload_len) ++stats_.data_segments;
    ConnKey key = conn_key(p, b);
    auto it = conns_.find(key);
    if (it == conns_.end()) {
        if (conns_.size() >= cfg_.max_conns || rst_timers_.size() >= cfg_.max_conns) { ++stats_.conn_table_full; return; }
        Conn c;
        c.due = now + cfg_.rst_delay;
        c.gen = ++next_gen_;
        c.branch = b;
        c.our_ip = p.daddr;
        c.our_port = p.dport;
        c.snd_nxt = p.ack;
        it = conns_.emplace(key, c).first;
        rst_timers_.push_back({key, c.due, c.gen});
        ++stats_.rst_scheduled;
    } else {
        ++stats_.rst_already_scheduled;  // r-irregular: one RST per peer endpoint at a time
        if (b == Branch::kIrregular) return;
    }
    if (b == Branch::kRegular) on_regular_segment(now, p, it->second);
}

void Engine::on_regular_segment(TimeNs now, const TcpPacket& p, Conn& c) {
    if (!c.proven) {
        bool wscale = false;
        if (!isn_proves(now, p, wscale)) return;  // stray - not an answer to our SYN-ACK (or too late)
        c.proven = true;
        c.wscale = wscale;
        c.snd_nxt = p.ack;
        c.rcv_nxt = p.seq;
        c.ip_id = uint16_t(rng_.u32());
        ++stats_.proven;
    } else if (p.ack != c.snd_nxt) {
        return;  // packet of this connection always carries the same ACK number
    }
    TcpOptions o = parse_tcp_options(p);
    if (o.ts) c.ts = true;
    uint32_t len = p.payload_len + (p.has(kFin) ? 1 : 0);
    if (!len) return;  // a bare ACK is not acknowledged
    uint32_t end = p.seq + len;
    if (int32_t(p.seq - c.rcv_nxt) <= 0 && int32_t(end - c.rcv_nxt) > 0) {
        c.rcv_nxt = end;  // in order (or overlapping what we have): taken
        if (o.ts) c.ts_recent = o.ts_val;
    }
    // Otherwise out of order or a repeat: answer with a duplicate ACK of what we have
    Segment s;
    s.saddr = c.our_ip;
    s.daddr = p.saddr;
    s.sport = c.our_port;
    s.dport = p.sport;
    s.seq = c.snd_nxt;
    s.ack = c.rcv_nxt;
    s.flags = kAck;
    s.window = conn_window(c);
    s.df = true;
    s.ttl = cfg_.ttl;
    s.ip_id = c.ip_id++;
    uint8_t opts[12];
    if (c.ts) {
        s.opts = opts;
        s.opts_len = linux_ts_option(opts, ts_clock(now, c.our_ip, p.saddr, c.our_port, p.sport), c.ts_recent);
    }
    uint8_t buf[kMaxReplyLen];
    size_t blen = build_segment(buf, s);
    // Not gated (a proven connection can be forged only by a blind guess, ~1 in 90 (in 3s window): kProofTicks)
    if (send(now, now, Branch::kRegular, Action::kAck, buf, blen)) ++stats_.acks_sent;
}

}  // namespace nt
