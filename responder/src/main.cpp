// nt-responder: reactive telescope - answers TCP SYNs to the r-irregular addresses with simple-crafted (irregular)
// packets and to the r-regular addresses as a Linux host does
//
// live:   reads the interface, answers (or, with --dry-run, only decides and logs)
// replay: drives the decision engine from pcap/pcapng files instead of the network (nothing is sent). Inbound packets
//         and the replies that would have been sent go into active_<seq>_<ts>.pcap, the events into the TSV log
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/random.h>
#include <sys/stat.h>
#include <vector>

#include "engine.hpp"
#include "eventlog.hpp"
#include "live.hpp"
#include "pcap_io.hpp"

namespace {

const char* kUsage =
    "usage: nt-responder live   --interface IF --out-dir DIR [options]\n"
    "       nt-responder replay --out-dir DIR [options] FILE...\n"
    "\n"
    "branches (at least one):\n"
    "  --irregular LIST         addresses answered with simple-crafted packets (R_IRREGULAR_ADDRS), comma separated\n"
    "  --regular LIST           addresses answered like a Linux host (R_REGULAR_ADDRS)\n"
    "both modes:\n"
    "  --out-dir DIR            where the event log responder_<seq>_<ts>.tsv (and in replay the pcaps) go\n"
    "  --duration S             start a new file every S seconds (default 3600)\n"
    "  --max-pps N              cap on everything sent, packets per second (default 20000)\n"
    "  --max-conns N            cap on connections waiting for their RST (default 250000)\n"
    "  --rst-delay S            seconds from the peer's ACK to our RST (default 5)\n"
    "  --ttl N                  TTL of our packets (default 64)\n"
    "  --mss N                  r-regular SYN-ACK MSS (default: the interface MTU - 40; replay 1460)\n"
    "  --wscale N               r-regular window scale (default: from the kernel's tcp_rmem / rmem_max; replay 7)\n"
    "  --seed N                 reproducible random numbers, 0 = the kernel's random generator (default 0)\n"
    "live:\n"
    "  --interface IF           the interface the telescope traffic arrives on\n"
    "  --dry-run                decide and log (dry_run = 1), send nothing\n"
    "  --metrics-file PATH      Prometheus textfile with the counters, rewritten every 10 s\n"
    "  --mark N                 SO_MARK on our packets (for the firewall rules), 0 = none (default 0)\n"
    "  --ts-offset M            r-regular TCP timestamp offsets: auto = ask this kernel, flow = per connection,\n"
    "                           host = per address pair (default auto; replay: flow or host, default host)\n"
    "replay:\n"
    "  --prefix NAME            pcap file name prefix (default active)\n"
    "  --files N                keep at most N pcap files, 0 = no limit (default 0)\n"
    "  --payload-max N          payload bytes kept per inbound packet in the pcap, 0 = all (default 0)\n";

[[noreturn]] void die(const std::string& msg) {
    std::fprintf(stderr, "nt-responder: %s\n", msg.c_str());
    std::exit(2);
}

uint64_t parse_uint(const std::string& opt, const char* v, uint64_t min, uint64_t max) {
    char* end = nullptr;
    errno = 0;
    unsigned long long n = std::strtoull(v, &end, 10);
    if (errno || end == v || *end || v[0] == '-' || n < min || n > max) die("invalid value for " + opt + ": " + v);
    return n;
}

class ReplayOutput : public nt::EngineOutput {
public:
    ReplayOutput(nt::PcapWriter& w, nt::EventLog& log) : writer_(w), log_(log) {}
    bool transmit(const nt::Reply& r) override {
        if (!log_.write(r.ts, false, r.branch, r.action, r.pkt, r.len, r.ts - r.trigger_ts)) die(log_.error());
        record(r.ts, r.pkt, uint32_t(r.len), uint32_t(r.len));
        return true;
    }
    void record(nt::TimeNs ts, const uint8_t* ip, uint32_t caplen, uint32_t wirelen) override {
        if (!writer_.write(ts, ip, caplen, wirelen)) die(writer_.error());
    }

private:
    nt::PcapWriter& writer_;
    nt::EventLog& log_;
};

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || (std::strcmp(argv[1], "replay") != 0 && std::strcmp(argv[1], "live") != 0)) {
        std::fputs(kUsage, stderr);
        return 2;
    }
    const bool live = std::strcmp(argv[1], "live") == 0;

    nt::EngineConfig cfg;
    nt::LiveConfig lc;
    std::string out_dir, prefix = "active", irregular_text, regular_text;
    uint32_t duration = 3600, max_files = 0;
    uint64_t seed = 0;
    bool mss_given = false, wscale_given = false;
    std::vector<std::string> inputs;

    for (int i = 2; i < argc; ++i) {
        std::string opt = argv[i];
        if (opt.rfind("--", 0) != 0) {
            if (live) die("unexpected argument " + opt);
            inputs.push_back(opt);
            continue;
        }
        if (opt == "--dry-run") {
            if (!live) die("--dry-run is for live mode (replay never sends)");
            lc.dry_run = true;
            continue;
        }
        if (i + 1 >= argc) die("missing value for " + opt);
        const char* v = argv[++i];
        if (opt == "--irregular") irregular_text = v;
        else if (opt == "--regular") regular_text = v;
        else if (opt == "--out-dir") out_dir = v;
        else if (opt == "--duration") duration = uint32_t(parse_uint(opt, v, 1, 86400 * 7));
        else if (opt == "--max-pps") cfg.max_pps = uint32_t(parse_uint(opt, v, 1, 10000000));
        else if (opt == "--max-conns") cfg.max_conns = parse_uint(opt, v, 1, 1ULL << 28);
        else if (opt == "--ttl") cfg.ttl = uint8_t(parse_uint(opt, v, 1, 255));
        else if (opt == "--mss") { cfg.mss = uint16_t(parse_uint(opt, v, 536, 65495)); mss_given = true; }
        else if (opt == "--wscale") { cfg.wscale = uint8_t(parse_uint(opt, v, 0, 14)); wscale_given = true; }
        else if (opt == "--seed") seed = parse_uint(opt, v, 0, ~0ULL);
        else if (opt == "--rst-delay") {
            char* end = nullptr;
            double s = std::strtod(v, &end);
            if (end == v || *end || !(s >= 0 && s <= 3600)) die("invalid value for --rst-delay: " + std::string(v));
            cfg.rst_delay = nt::TimeNs(s * 1e9);
        } else if (live && opt == "--interface") lc.interface = v;
        else if (live && opt == "--metrics-file") lc.metrics_file = v;
        else if (live && opt == "--mark") lc.mark = uint32_t(parse_uint(opt, v, 0, 0xffffffffULL));
        else if (live && opt == "--ts-offset") {
            lc.ts_offset = v;
            if (lc.ts_offset != "auto" && lc.ts_offset != "flow" && lc.ts_offset != "host") die("--ts-offset must be auto, flow or host");
        } else if (!live && opt == "--ts-offset") {
            if (std::strcmp(v, "flow") != 0 && std::strcmp(v, "host") != 0) die("--ts-offset must be flow or host in replay");
            cfg.ts_per_flow = std::strcmp(v, "flow") == 0;
        }
        else if (!live && opt == "--prefix") prefix = v;
        else if (!live && opt == "--files") max_files = uint32_t(parse_uint(opt, v, 0, 1000000));
        else if (!live && opt == "--payload-max") cfg.payload_max = uint32_t(parse_uint(opt, v, 0, 65535));
        else die("unknown option " + opt + " for " + argv[1]);
    }

    std::string err;
    if (!cfg.irregular.parse(irregular_text, err)) die("--irregular: " + err);
    if (!cfg.regular.parse(regular_text, err)) die("--regular: " + err);
    if (cfg.irregular.empty() && cfg.regular.empty()) die("no addresses to answer for (--irregular / --regular are empty)");
    for (const auto& r : cfg.irregular.ranges())
        for (uint64_t ip = r.first; ip <= r.last; ++ip)
            if (cfg.regular.contains(uint32_t(ip))) die(nt::ip_to_string(uint32_t(ip)) + " is in both branches");
    if (out_dir.empty()) die("--out-dir is required");
    struct stat st;
    if (stat(out_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) die(out_dir + " is not a directory");

    if (live) {
        if (lc.interface.empty()) die("--interface is required");
        lc.out_dir = out_dir;
        lc.duration = duration;
        return nt::run_live(cfg, lc, seed, mss_given, wscale_given);
    }

    if (inputs.empty()) die("no input files");
    nt::PcapWriter writer(out_dir, prefix, duration, max_files);
    nt::EventLog log(out_dir, "responder", duration);
    ReplayOutput out(writer, log);
    nt::Engine engine(cfg, out, seed);

    nt::TimeNs now = 0;
    for (const auto& path : inputs) {
        nt::PcapReader reader;
        if (!reader.open(path, err)) die(err);
        nt::FrameRecord rec;
        while (reader.next(rec, err)) {
            if (rec.ts > now) now = rec.ts;
            engine.advance(now);
            engine.on_frame(now, rec.linktype, rec.data, rec.caplen);
            engine.flush();  // replay: every frame is its own send batch
        }
        if (!err.empty()) die(path + ": " + err);
    }
    engine.drain();
    writer.close();
    log.close();

    std::fprintf(stdout, "r_irregular=%s\nr_regular=%s\npcap_files=%llu\nlog_files=%llu\n%s",
                 cfg.irregular.to_string().c_str(), cfg.regular.to_string().c_str(),
                 (unsigned long long)writer.files_written(), (unsigned long long)log.files_written(),
                 engine.stats().to_string().c_str());
    return 0;
}
