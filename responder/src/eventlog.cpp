#include "eventlog.hpp"

#include <cerrno>
#include <cstring>
#include <ctime>

namespace nt {

EventLog::EventLog(std::string dir, std::string prefix, uint32_t duration_s)
    : dir_(std::move(dir)), prefix_(std::move(prefix)), duration_ns_(TimeNs(duration_s) * kNsPerSec), iobuf_(1 << 16) {}

EventLog::~EventLog() { close(); }

bool EventLog::open(TimeNs now) {
    close();
    time_t secs = time_t(now / kNsPerSec);
    struct tm tm;
    localtime_r(&secs, &tm);
    char stamp[32], name[96];
    std::strftime(stamp, sizeof stamp, "%Y%m%d%H%M%S", &tm);
    std::string path;
    for (int attempt = 0; attempt < 100 && !f_; ++attempt) {  // never overwrite (a restart within the same second)
        ++seq_;
        std::snprintf(name, sizeof name, "%s_%05llu_%s.tsv", prefix_.c_str(), (unsigned long long)seq_, stamp);
        path = dir_ + "/" + name;
        f_ = std::fopen(path.c_str(), "wx");
        if (!f_ && errno != EEXIST) break;
    }
    if (!f_) { err_ = path + ": " + std::strerror(errno); return false; }
    std::setvbuf(f_, iobuf_.data(), _IOFBF, iobuf_.size());
    std::fputs(kHeader, f_);
    file_start_ = now;
    return true;
}

bool EventLog::rotate_if_due(TimeNs now) {
    if (f_ && now >= file_start_ + duration_ns_) return open(now);
    return true;
}

bool EventLog::write(TimeNs ts, bool dry_run, Branch b, Action a, const uint8_t* ip, size_t len, TimeNs latency) {
    if (!f_ || ts >= file_start_ + duration_ns_) {
        if (!open(ts)) return false;
    }
    time_t secs = time_t(ts / kNsPerSec);
    struct tm tm;
    gmtime_r(&secs, &tm);
    char when[32];
    std::strftime(when, sizeof when, "%Y-%m-%d %H:%M:%S", &tm);
    const uint8_t* tcp = ip + 20;
    std::fprintf(f_, "%s.%06u\t%d\t%s\t%s\t%s\t%u\t%s\t%u\t%u\t%u\t%zu\t%llu\n", when, unsigned(ts % kNsPerSec / 1000),
                 dry_run ? 1 : 0, branch_name(b), action_name(a), ip_to_string(rd32(ip + 12)).c_str(), rd16(tcp),
                 ip_to_string(rd32(ip + 16)).c_str(), rd16(tcp + 2), rd32(tcp + 4), rd32(tcp + 8), len,
                 (unsigned long long)(latency / 1000));
    if (std::ferror(f_)) { err_ = std::string("event log write: ") + std::strerror(errno); return false; }
    return true;
}

void EventLog::flush() {
    if (f_) std::fflush(f_);
}

void EventLog::close() {
    if (f_) std::fclose(f_);
    f_ = nullptr;
}

}  // namespace nt
