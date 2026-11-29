#include "packet.hpp"

#include <cstring>

namespace nt {

const uint8_t* skip_link_header(int linktype, const uint8_t* frame, uint32_t caplen, uint32_t& ip_caplen) {
    uint32_t off = 0;
    uint16_t proto = 0;
    switch (linktype) {
        case kLinkEthernet:
            off = 14;
            if (caplen < off) return nullptr;
            proto = rd16(frame + 12);
            while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {  // VLAN tags
                if (caplen < off + 4) return nullptr;
                proto = rd16(frame + off + 2);
                off += 4;
            }
            break;
        case kLinkLinuxSll:
            off = 16;
            if (caplen < off) return nullptr;
            proto = rd16(frame + 14);
            break;
        case kLinkLinuxSll2:
            off = 20;
            if (caplen < off) return nullptr;
            proto = rd16(frame);
            break;
        case kLinkRaw:
            if (caplen < 1 || (frame[0] >> 4) != 4) return nullptr;
            proto = 0x0800;
            break;
        default:
            return nullptr;
    }
    if (proto != 0x0800) return nullptr;
    ip_caplen = caplen - off;
    return frame + off;
}

ParseResult parse_ipv4_tcp(const uint8_t* ip, uint32_t caplen, TcpPacket& out) {
    if (caplen < 20 || (ip[0] >> 4) != 4) return ParseResult::kNotIpv4;
    uint8_t ihl = uint8_t((ip[0] & 0x0f) * 4);
    uint16_t total = rd16(ip + 2);
    if (ihl < 20 || total < ihl || caplen < ihl) return ParseResult::kMalformed;
    if (ip[9] != 6) return ParseResult::kNotTcp;
    uint16_t frag = rd16(ip + 6);
    if (frag & 0x3fff) return ParseResult::kFragment;  // MF set or offset != 0
    if (total < ihl + 20u || caplen < ihl + 20u) return ParseResult::kMalformed;
    const uint8_t* tcp = ip + ihl;
    uint8_t thl = uint8_t((tcp[12] >> 4) * 4);
    if (thl < 20 || total < ihl + thl || caplen < uint32_t(ihl + thl)) return ParseResult::kMalformed;

    out.ip = ip;
    out.ip_caplen = caplen < total ? caplen : total;
    out.ip_len = total;
    out.ip_id = rd16(ip + 4);
    out.ttl = ip[8];
    out.ip_ecn = ip[1] & 0x03;
    out.saddr = rd32(ip + 12);
    out.daddr = rd32(ip + 16);
    out.sport = rd16(tcp);
    out.dport = rd16(tcp + 2);
    out.seq = rd32(tcp + 4);
    out.ack = rd32(tcp + 8);
    out.tcp_res = tcp[12] & 0x0f;
    out.flags = tcp[13];
    out.window = rd16(tcp + 14);
    out.ip_hl = ihl;
    out.tcp_hl = thl;
    out.payload_len = uint32_t(total - ihl - thl);
    out.tcp_opts = tcp + 20;
    out.tcp_opts_len = uint8_t(thl - 20);
    return ParseResult::kOk;
}

TcpOptions parse_tcp_options(const TcpPacket& p) {
    TcpOptions o;
    const uint8_t* opt = p.tcp_opts;
    size_t n = p.tcp_opts_len, i = 0;
    while (i < n) {
        uint8_t kind = opt[i];
        if (kind == 0) break;
        if (kind == 1) { ++i; continue; }
        if (i + 1 >= n || opt[i + 1] < 2 || i + opt[i + 1] > n) break;
        uint8_t len = opt[i + 1];
        if (kind == 3 && len == 3) o.wscale = true;
        else if (kind == 4 && len == 2) o.sack_perm = true;
        else if (kind == 8 && len == 10) { o.ts = true; o.ts_val = rd32(opt + i + 2); }
        i += len;
    }
    return o;
}

bool tcp_checksum_ok(const TcpPacket& p) {
    if (p.ip_caplen < p.ip_len) return true;  // not captured whole - cannot be checked
    uint32_t tcp_len = p.ip_len - p.ip_hl;
    uint8_t pseudo[12];
    wr32(pseudo, p.saddr);
    wr32(pseudo + 4, p.daddr);
    pseudo[8] = 0;
    pseudo[9] = 6;
    wr16(pseudo + 10, uint16_t(tcp_len));
    return csum_fold(csum_add(csum_add(0, pseudo, 12), p.ip + p.ip_hl, tcp_len)) == 0;
}

size_t build_segment(uint8_t* buf, const Segment& s) {
    size_t tcp_len = 20 + s.opts_len;
    size_t total = 20 + tcp_len;
    uint8_t* ip = buf;
    std::memset(ip, 0, total);
    ip[0] = 0x45;
    wr16(ip + 2, uint16_t(total));
    wr16(ip + 4, s.ip_id);
    wr16(ip + 6, s.df ? 0x4000 : 0);
    ip[8] = s.ttl;
    ip[9] = 6;
    wr32(ip + 12, s.saddr);
    wr32(ip + 16, s.daddr);
    wr16(ip + 10, csum_fold(csum_add(0, ip, 20)));

    uint8_t* tcp = ip + 20;
    wr16(tcp, s.sport);
    wr16(tcp + 2, s.dport);
    wr32(tcp + 4, s.seq);
    wr32(tcp + 8, s.ack);
    tcp[12] = uint8_t((tcp_len / 4) << 4);
    tcp[13] = s.flags;
    wr16(tcp + 14, s.window);
    if (s.opts_len) std::memcpy(tcp + 20, s.opts, s.opts_len);

    uint8_t pseudo[12];
    wr32(pseudo, s.saddr);
    wr32(pseudo + 4, s.daddr);
    pseudo[8] = 0;
    pseudo[9] = 6;
    wr16(pseudo + 10, uint16_t(tcp_len));
    wr16(tcp + 16, csum_fold(csum_add(csum_add(0, pseudo, 12), tcp, tcp_len)));
    return total;
}

size_t linux_synack_options(uint8_t* o, const TcpOptions& syn, uint16_t mss, uint8_t wscale, uint32_t ts_val) {
    size_t n = 0;
    o[n++] = 2; o[n++] = 4; wr16(o + n, mss); n += 2;
    if (syn.ts) {
        if (syn.sack_perm) { o[n++] = 4; o[n++] = 2; }
        else { o[n++] = 1; o[n++] = 1; }
        o[n++] = 8; o[n++] = 10;
        wr32(o + n, ts_val); wr32(o + n + 4, syn.ts_val); n += 8;
    } else if (syn.sack_perm) {
        o[n++] = 1; o[n++] = 1; o[n++] = 4; o[n++] = 2;
    }
    if (syn.wscale) { o[n++] = 1; o[n++] = 3; o[n++] = 3; o[n++] = wscale; }
    return n;
}

size_t linux_ts_option(uint8_t* o, uint32_t ts_val, uint32_t ts_ecr) {
    o[0] = 1; o[1] = 1; o[2] = 8; o[3] = 10;
    wr32(o + 4, ts_val);
    wr32(o + 8, ts_ecr);
    return 12;
}

}  // namespace nt
