// Parsing of captured frames into IPv4/TCP fields, and building of responder's replies
#pragma once

#include <cstddef>
#include <cstdint>

#include "net.hpp"

namespace nt {

// pcap link types the reader/parser understands
constexpr int kLinkEthernet = 1;
constexpr int kLinkRaw = 101;
constexpr int kLinkLinuxSll = 113;
constexpr int kLinkLinuxSll2 = 276;

enum TcpFlag : uint8_t {
    kFin = 0x01, kSyn = 0x02, kRst = 0x04, kPsh = 0x08, kAck = 0x10, kUrg = 0x20, kEce = 0x40, kCwr = 0x80
};

struct TcpPacket {
    const uint8_t* ip = nullptr;   // start of the IPv4 header in the capture buffer
    uint32_t ip_caplen = 0;        // captured bytes from the IPv4 header on
    uint32_t ip_len = 0;           // IPv4 total length (on the wire)
    uint32_t saddr = 0, daddr = 0;
    uint16_t sport = 0, dport = 0;
    uint32_t seq = 0, ack = 0;
    uint16_t ip_id = 0;
    uint8_t ttl = 0;
    uint8_t ip_ecn = 0;             // the ECN bits of the IPv4 TOS byte
    uint8_t flags = 0;
    uint8_t tcp_res = 0;            // the 4 reserved bits in front of the flags
    uint16_t window = 0;
    uint8_t ip_hl = 0, tcp_hl = 0;  // header lengths in bytes
    uint32_t payload_len = 0;       // on the wire (may be more than was captured)
    const uint8_t* tcp_opts = nullptr;
    uint8_t tcp_opts_len = 0;

    // r-irregular: IP ID 54321 || TTL > 200 || no TCP options
    bool irregular() const { return ip_id == 54321 || ttl > 200 || tcp_hl == 20; }
    bool has(uint8_t f) const { return (flags & f) != 0; }
};

enum class ParseResult { kOk, kNotIpv4, kNotTcp, kFragment, kMalformed };

// Locates the IPv4 header behind the link layer header
const uint8_t* skip_link_header(int linktype, const uint8_t* frame, uint32_t caplen, uint32_t& ip_caplen);

ParseResult parse_ipv4_tcp(const uint8_t* ip, uint32_t caplen, TcpPacket& out);

struct TcpOptions {
    bool sack_perm = false;
    bool wscale = false;
    bool ts = false;
    uint32_t ts_val = 0;
};
TcpOptions parse_tcp_options(const TcpPacket& p);

// True when the TCP checksum is correct or when it cannot be checked (packet not captured whole)
bool tcp_checksum_ok(const TcpPacket& p);

// One IPv4/TCP packet responder sends
struct Segment {
    uint32_t saddr = 0, daddr = 0;
    uint16_t sport = 0, dport = 0;
    uint32_t seq = 0, ack = 0;
    uint8_t flags = 0;
    uint16_t window = 0;
    bool df = false;
    uint8_t ttl = 64;
    uint16_t ip_id = 0;
    const uint8_t* opts = nullptr;
    size_t opts_len = 0;  // a multiple of 4, at most 40
};

constexpr size_t kMaxReplyLen = 20 + 60;

// Returns the packet length; buf must hold kMaxReplyLen bytes. Both checksums are filled in.
size_t build_segment(uint8_t* buf, const Segment& s);

// TCP options as Linux (tcp_options_write)
// SYN-ACK: MSS always, SACK / timestamps / window scale only if the SYN offered them
size_t linux_synack_options(uint8_t* out, const TcpOptions& syn, uint16_t mss, uint8_t wscale, uint32_t ts_val);
// Other segments of a connection with timestamps: NOP NOP TS
size_t linux_ts_option(uint8_t* out, uint32_t ts_val, uint32_t ts_ecr);

}  // namespace nt
