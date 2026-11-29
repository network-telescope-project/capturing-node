// Live mode: reads the interface through an AF_PACKET ring, answers through a raw IPv4 socket
#pragma once

#include <string>

#include "engine.hpp"

namespace nt {

struct LiveConfig {
    std::string interface;
    std::string out_dir;
    std::string prefix = "responder";
    uint32_t duration = 3600;   // seconds per event log file
    std::string metrics_file;   // Prometheus textfile ("" = none)
    bool dry_run = false;
    uint32_t mark = 0;          // SO_MARK on responder's packets for the firewall (0 = none)
    std::string ts_offset = "auto";  // r-regular timestamp offsets: auto (ask the kernel) | flow | host
};

// mss / wscale not given: taken from the interface MTU and the kernel's buffer sysctls
int run_live(EngineConfig cfg, const LiveConfig& lc, uint64_t seed, bool mss_given, bool wscale_given);

}  // namespace nt
