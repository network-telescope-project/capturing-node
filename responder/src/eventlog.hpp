// The responder's event log: one TSV line per packet sent, in hourly rotating files (responder_<seq>_<YYYYMMDDHHMMSS>.tsv)
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "engine.hpp"

namespace nt {

class EventLog {
public:
    static constexpr const char* kHeader =
        "ts\tdry_run\tbranch\taction\tlocal_ip\tlocal_port\tpeer_ip\tpeer_port\tseq\tack\tbytes\tlatency_us\n";

    EventLog(std::string dir, std::string prefix, uint32_t duration_s);
    ~EventLog();

    bool write(TimeNs ts, bool dry_run, Branch b, Action a, const uint8_t* ip, size_t len, TimeNs latency);
    bool open(TimeNs now);
    bool rotate_if_due(TimeNs now);
    TimeNs next_rotation() const { return f_ ? file_start_ + duration_ns_ : 0; }
    void flush();
    void close();
    uint64_t files_written() const { return seq_; }
    const std::string& error() const { return err_; }

private:
    std::string dir_, prefix_;
    TimeNs duration_ns_;
    FILE* f_ = nullptr;
    std::vector<char> iobuf_;
    TimeNs file_start_ = 0;
    uint64_t seq_ = 0;
    std::string err_;
};

}  // namespace nt
