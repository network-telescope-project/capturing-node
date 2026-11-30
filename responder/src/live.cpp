#include "live.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <algorithm>
#include <vector>

#include "eventlog.hpp"

#ifndef PACKET_IGNORE_OUTGOING
#define PACKET_IGNORE_OUTGOING 23
#endif
#ifndef TP_STATUS_CSUM_VALID
#define TP_STATUS_CSUM_VALID (1 << 7)
#endif

namespace nt {

namespace {

volatile sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

TimeNs realtime_now() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return TimeNs(ts.tv_sec) * kNsPerSec + TimeNs(ts.tv_nsec);
}

void log_err(const std::string& msg) { std::fprintf(stderr, "nt-responder: %s\n", msg.c_str()); }

// BPF kernel-side filter
std::vector<sock_filter> build_filter(const EngineConfig& cfg) {
    PrefixSet all;
    for (const auto& r : cfg.irregular.ranges()) all.add(r.first, r.last);
    for (const auto& r : cfg.regular.ranges()) all.add(r.first, r.last);
    const uint32_t accept = 0x40000;
    std::vector<sock_filter> f = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),             // IPv4 protocol
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 1, 0),      // TCP?
        BPF_STMT(BPF_RET | BPF_K, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 16),            // destination address
    };
    for (const auto& r : all.ranges()) {
        if (r.first == r.last) {
            f.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, r.first, 0, 1));
        } else {
            f.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, r.first, 0, 2));
            f.push_back(BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, r.last, 1, 0));
        }
        f.push_back(BPF_STMT(BPF_RET | BPF_K, accept));
    }
    f.push_back(BPF_STMT(BPF_RET | BPF_K, 0));
    if (f.size() > BPF_MAXINSNS) {
        f = {
            BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 6, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, accept),
            BPF_STMT(BPF_RET | BPF_K, 0),
        };
    }
    return f;
}

// TPACKET_V2 receive ring - per packet wake-ups (multiple packets serving under loads)
class RxRing {
public:
    struct Frame {
        TimeNs ts;
        const uint8_t* data;
        uint32_t caplen;
        Csum csum;
    };

    ~RxRing() {
        if (ring_ != MAP_FAILED) munmap(ring_, size_);
        if (fd_ >= 0) ::close(fd_);
    }

    bool open(int ifindex, const std::vector<sock_filter>& filter, std::string& err) {
        fd_ = socket(AF_PACKET, SOCK_DGRAM, 0);
        if (fd_ < 0) return fail(err, "AF_PACKET socket");
        int v = TPACKET_V2;
        if (setsockopt(fd_, SOL_PACKET, PACKET_VERSION, &v, sizeof v) < 0) return fail(err, "PACKET_VERSION");
        sock_fprog prog{uint16_t(filter.size()), const_cast<sock_filter*>(filter.data())};
        if (setsockopt(fd_, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) < 0) return fail(err, "SO_ATTACH_FILTER");
        int one = 1;
        setsockopt(fd_, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof one);  // old kernels: checked per frame
        tpacket_req req{};
        req.tp_block_size = 1 << 20;
        req.tp_block_nr = 8;
        req.tp_frame_size = 2048;
        req.tp_frame_nr = req.tp_block_size / req.tp_frame_size * req.tp_block_nr;
        if (setsockopt(fd_, SOL_PACKET, PACKET_RX_RING, &req, sizeof req) < 0) return fail(err, "PACKET_RX_RING");
        size_ = size_t(req.tp_block_size) * req.tp_block_nr;
        frame_size_ = req.tp_frame_size;
        frames_ = req.tp_frame_nr;
        ring_ = mmap(nullptr, size_, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
        if (ring_ == MAP_FAILED) return fail(err, "mmap");
        sockaddr_ll sll{};
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_IP);
        sll.sll_ifindex = ifindex;
        if (bind(fd_, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) return fail(err, "bind");
        return true;
    }

    int fd() const { return fd_; }

    // The current frame, if the kernel has filled it
    bool next(Frame& f) {
        for (;;) {
            auto* h = header();
            if (!(h->tp_status & TP_STATUS_USER)) return false;
            auto* sll = reinterpret_cast<sockaddr_ll*>(reinterpret_cast<uint8_t*>(h) + TPACKET_ALIGN(sizeof(tpacket2_hdr)));
            if (sll->sll_pkttype == PACKET_OUTGOING) { release(); continue; }
            f.ts = TimeNs(h->tp_sec) * kNsPerSec + h->tp_nsec;
            f.data = reinterpret_cast<uint8_t*>(h) + h->tp_net;
            f.caplen = h->tp_snaplen;
            f.csum = (h->tp_status & TP_STATUS_CSUM_VALID) ? Csum::kValid
                     : (h->tp_status & TP_STATUS_CSUMNOTREADY) ? Csum::kNotReady : Csum::kUnchecked;
            return true;
        }
    }

    void release() {
        header()->tp_status = TP_STATUS_KERNEL;
        __sync_synchronize();
        idx_ = (idx_ + 1) % frames_;
    }

    // Packets the kernel dropped because the ring was full (accumulated; the kernel resets its counter on each read)
    uint64_t drops() {
        tpacket_stats st{};
        socklen_t len = sizeof st;
        if (getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) drops_ += st.tp_drops;
        return drops_;
    }

private:
    tpacket2_hdr* header() { return reinterpret_cast<tpacket2_hdr*>(static_cast<uint8_t*>(ring_) + size_t(idx_) * frame_size_); }
    bool fail(std::string& err, const char* what) {
        err = std::string(what) + ": " + std::strerror(errno);
        return false;
    }

    int fd_ = -1;
    void* ring_ = MAP_FAILED;
    size_t size_ = 0, frame_size_ = 0;
    unsigned frames_ = 0, idx_ = 0;
    uint64_t drops_ = 0;
};

// Queues the engine's replies and sends them with one sendmmsg() per wake-up, then writes them to the event log
class LiveOutput : public EngineOutput {
public:
    LiveOutput(int fd, bool dry_run, EventLog& log) : fd_(fd), dry_run_(dry_run), log_(log) { q_.reserve(kBatch); }

    bool transmit(const Reply& r) override {
        if (q_.size() >= kBatch) flush();
        Item it;
        std::memcpy(it.pkt, r.pkt, r.len);
        it.len = r.len;
        it.branch = r.branch;
        it.action = r.action;
        it.trigger = r.trigger_ts;
        q_.push_back(it);
        return true;
    }

    void flush() override {
        if (q_.empty()) return;
        size_t n = q_.size();
        if (!dry_run_) {
            mmsghdr msgs[kBatch];
            iovec iov[kBatch];
            sockaddr_in dst[kBatch];
            std::memset(msgs, 0, sizeof(mmsghdr) * n);
            for (size_t i = 0; i < n; ++i) {
                iov[i] = {q_[i].pkt, q_[i].len};
                dst[i] = {};
                dst[i].sin_family = AF_INET;
                std::memcpy(&dst[i].sin_addr, q_[i].pkt + 16, 4);  // already in network order
                msgs[i].msg_hdr.msg_name = &dst[i];
                msgs[i].msg_hdr.msg_namelen = sizeof dst[i];
                msgs[i].msg_hdr.msg_iov = &iov[i];
                msgs[i].msg_hdr.msg_iovlen = 1;
            }
            size_t i = 0;
            while (i < n) {
                int r = sendmmsg(fd_, msgs + i, unsigned(n - i), 0);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    q_[i].ok = false;  // this one failed (e.g. EPERM from the firewall) - try the rest
                    ++errors_;
                    last_errno_ = errno;
                    ++i;
                } else {
                    i += size_t(r);
                }
            }
        }
        TimeNs ts = realtime_now();
        for (const Item& it : q_) {
            if (!it.ok) continue;
            ++sent_;
            if (!log_.write(ts, dry_run_, it.branch, it.action, it.pkt, it.len, ts > it.trigger ? ts - it.trigger : 0))
                log_failed_ = true;
        }
        log_.flush();
        q_.clear();
    }

    uint64_t sent() const { return sent_; }
    uint64_t errors() const { return errors_; }
    int last_errno() const { return last_errno_; }
    bool log_failed() const { return log_failed_; }

private:
    static constexpr size_t kBatch = 64;
    struct Item {
        uint8_t pkt[kMaxReplyLen];
        size_t len;
        Branch branch;
        Action action;
        TimeNs trigger;
        bool ok = true;
    };
    int fd_;
    bool dry_run_;
    EventLog& log_;
    std::vector<Item> q_;
    uint64_t sent_ = 0, errors_ = 0;
    int last_errno_ = 0;
    bool log_failed_ = false;
};

bool write_metrics(const std::string& path, const EngineStats& st, const LiveOutput& out, uint64_t drops, size_t conns,
                   bool dry_run, TimeNs now) {
    std::string tmp = path + ".tmp";
    FILE* f = std::fopen(tmp.c_str(), "w");
    if (!f) return false;
    std::fputs("# HELP nt_responder_events_total Responder counters since it started\n"
               "# TYPE nt_responder_events_total counter\n", f);
#define NT_X(name) std::fprintf(f, "nt_responder_events_total{event=\"" #name "\"} %llu\n", (unsigned long long)st.name);
    NT_ENGINE_STATS(NT_X)
#undef NT_X
    std::fprintf(f,
                 "# HELP nt_responder_packets_sent_total Packets handed to the kernel (in dry-run: that would have been)\n"
                 "# TYPE nt_responder_packets_sent_total counter\nnt_responder_packets_sent_total %llu\n"
                 "# HELP nt_responder_send_failures_total Packets the kernel refused to send\n"
                 "# TYPE nt_responder_send_failures_total counter\nnt_responder_send_failures_total %llu\n"
                 "# HELP nt_responder_ring_drops_total Packets lost because the receive ring was full\n"
                 "# TYPE nt_responder_ring_drops_total counter\nnt_responder_ring_drops_total %llu\n"
                 "# HELP nt_responder_connections Connections waiting for their RST\n"
                 "# TYPE nt_responder_connections gauge\nnt_responder_connections %zu\n"
                 "# HELP nt_responder_dry_run 1 = deciding and logging only, nothing is sent\n"
                 "# TYPE nt_responder_dry_run gauge\nnt_responder_dry_run %d\n"
                 "# HELP nt_responder_updated_seconds When these metrics were written (unix time)\n"
                 "# TYPE nt_responder_updated_seconds gauge\nnt_responder_updated_seconds %llu\n",
                 (unsigned long long)out.sent(), (unsigned long long)out.errors(), (unsigned long long)drops, conns,
                 dry_run ? 1 : 0, (unsigned long long)(now / kNsPerSec));
    bool ok = std::fclose(f) == 0;
    return ok && std::rename(tmp.c_str(), path.c_str()) == 0;
}

// The largest number in a /proc/sys file (0 if unreadable)
uint64_t sysctl_max(const char* path) {
    FILE* f = std::fopen(path, "r");
    if (!f) return 0;
    uint64_t best = 0;
    unsigned long long v;
    while (std::fscanf(f, "%llu", &v) == 1) best = v > best ? v : best;
    std::fclose(f);
    return best;
}

// Linux (tcp_select_initial_window): window scale = log2(max(tcp_rmem[2], rmem_max)) - 15, within 0..14
uint8_t linux_wscale() {
    uint64_t space = std::max(sysctl_max("/proc/sys/net/ipv4/tcp_rmem"), sysctl_max("/proc/sys/net/core/rmem_max"));
    if (!space) return 7;
    int log2 = 63 - __builtin_clzll(space);
    return uint8_t(std::min(14, std::max(0, log2 - 15)));
}

// Kernel-version specific timestamp setting definition
int kernel_ts_per_flow() {
    int srv = socket(AF_INET, SOCK_STREAM, 0), cap = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    int cli[2] = {-1, -1};
    int result = -1;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof a;
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IP);
    sll.sll_ifindex = int(if_nametoindex("lo"));
    timeval tv{1, 0};
    if (srv >= 0 && cap >= 0 && sll.sll_ifindex && bind(srv, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 &&
        listen(srv, 4) == 0 && getsockname(srv, reinterpret_cast<sockaddr*>(&a), &alen) == 0 &&
        bind(cap, reinterpret_cast<sockaddr*>(&sll), sizeof sll) == 0 &&
        setsockopt(cap, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0) {
        for (int& c : cli) {
            c = socket(AF_INET, SOCK_STREAM, 0);
            if (c >= 0) connect(c, reinterpret_cast<sockaddr*>(&a), sizeof a);
        }
        uint32_t ts[2];
        int found = 0;
        uint8_t buf[2048];
        for (int tries = 0; tries < 64 && found < 2; ++tries) {
            ssize_t n = recv(cap, buf, sizeof buf, 0);
            if (n <= 0) break;
            TcpPacket p;
            if (parse_ipv4_tcp(buf, uint32_t(n), p) != ParseResult::kOk) continue;
            if (p.sport != ntohs(a.sin_port) || (p.flags & (kSyn | kAck)) != (kSyn | kAck)) continue;
            TcpOptions o = parse_tcp_options(p);
            if (o.ts && (found == 0 || o.ts_val != ts[0])) ts[found++] = o.ts_val;
        }
        if (found == 2) {
            uint32_t d = ts[1] - ts[0];
            result = (d < 1000 || d > 0xffffffffu - 1000) ? 0 : 1;
        }
    }
    for (int c : cli) if (c >= 0) ::close(c);
    if (srv >= 0) ::close(srv);
    if (cap >= 0) ::close(cap);
    return result;
}

int ms_until(TimeNs when, TimeNs now, int cap) {
    if (!when) return cap;
    if (when <= now) return 0;
    TimeNs ms = (when - now + 999999) / 1000000;
    return ms < TimeNs(cap) ? int(ms) : cap;
}

}  // namespace

int run_live(EngineConfig cfg, const LiveConfig& lc, uint64_t seed, bool mss_given, bool wscale_given) {
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);

    unsigned ifindex = if_nametoindex(lc.interface.c_str());
    if (!ifindex) { log_err("interface " + lc.interface + ": " + std::strerror(errno)); return 2; }
    if (!mss_given) {  // r-regular as Linux: MSS = MTU - 40
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        ifreq ifr{};
        std::snprintf(ifr.ifr_name, IFNAMSIZ, "%s", lc.interface.c_str());
        if (s >= 0 && ioctl(s, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu > 576) cfg.mss = uint16_t(ifr.ifr_mtu - 40);
        if (s >= 0) ::close(s);
    }
    if (!wscale_given) cfg.wscale = linux_wscale();
    if (lc.ts_offset == "auto") {
        int per_flow = kernel_ts_per_flow();
        if (per_flow < 0) log_err("could not ask the kernel how it sets TCP timestamps: using one offset per connection");
        cfg.ts_per_flow = per_flow != 0;
    } else {
        cfg.ts_per_flow = lc.ts_offset == "flow";
    }

    int tx = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (tx < 0) { log_err(std::string("raw socket: ") + std::strerror(errno)); return 2; }
    if (setsockopt(tx, SOL_SOCKET, SO_BINDTODEVICE, lc.interface.c_str(), socklen_t(lc.interface.size())) < 0) {
        log_err(std::string("SO_BINDTODEVICE: ") + std::strerror(errno));
        return 2;
    }
    if (lc.mark && setsockopt(tx, SOL_SOCKET, SO_MARK, &lc.mark, sizeof lc.mark) < 0) {
        log_err(std::string("SO_MARK: ") + std::strerror(errno));
        return 2;
    }

    RxRing ring;
    std::string err;
    auto filter = build_filter(cfg);
    if (!ring.open(int(ifindex), filter, err)) { log_err(err); return 2; }

    EventLog log(lc.out_dir, lc.prefix, lc.duration);
    if (!log.open(realtime_now())) { log_err(log.error()); return 2; }
    LiveOutput out(tx, lc.dry_run, log);
    Engine engine(cfg, out, seed);

    std::fprintf(stderr,
                 "nt-responder: live on %s%s, r-irregular %s, r-regular %s, mss %u, wscale %u, timestamps per %s, "
                 "max %u packets/s, %zu connections, kernel filter %zu instructions\n",
                 lc.interface.c_str(), lc.dry_run ? " (DRY-RUN: nothing is sent)" : "", cfg.irregular.to_string().c_str(),
                 cfg.regular.to_string().c_str(), cfg.mss, cfg.wscale, cfg.ts_per_flow ? "connection" : "address pair",
                 cfg.max_pps, cfg.max_conns, filter.size());

    const TimeNs metrics_every = 10 * kNsPerSec;
    TimeNs next_metrics = 0;
    uint64_t reported_errors = 0;
    TimeNs reported_at = 0;
    bool busy = false;
    int rc = 0;
    while (!g_stop) {
        TimeNs now = realtime_now();
        int timeout = busy ? 0 : 1000;
        timeout = ms_until(engine.next_due(), now, timeout);
        timeout = ms_until(log.next_rotation(), now, timeout);
        pollfd pfd{ring.fd(), POLLIN, 0};
        if (poll(&pfd, 1, timeout) < 0 && errno != EINTR) { log_err(std::string("poll: ") + std::strerror(errno)); rc = 1; break; }

        now = realtime_now();
        engine.advance(now);
        RxRing::Frame f;
        int n = 0;
        while (n < 1024 && ring.next(f)) {  // bounded - due RSTs and the log are never starved
            engine.on_frame(f.ts, kLinkRaw, f.data, f.caplen, f.csum);
            ring.release();
            ++n;
        }
        busy = n == 1024;
        engine.flush();
        if (out.log_failed() || !log.rotate_if_due(now)) { log_err(log.error()); rc = 1; break; }
        if (out.errors() > reported_errors && now - reported_at > 60 * kNsPerSec) {
            log_err("sending failed " + std::to_string(out.errors() - reported_errors) + " times: " + std::strerror(out.last_errno()));
            reported_errors = out.errors();
            reported_at = now;
        }
        if (!lc.metrics_file.empty() && now >= next_metrics) {
            if (!write_metrics(lc.metrics_file, engine.stats(), out, ring.drops(), engine.conns(), lc.dry_run, now))
                log_err("cannot write " + lc.metrics_file);
            next_metrics = now + metrics_every;
        }
    }
    engine.flush();
    log.close();
    if (!lc.metrics_file.empty())
        write_metrics(lc.metrics_file, engine.stats(), out, ring.drops(), engine.conns(), lc.dry_run, realtime_now());
    std::fprintf(stderr, "nt-responder: stopped\n%s", engine.stats().to_string().c_str());
    ::close(tx);
    return rc;
}

}  // namespace nt
