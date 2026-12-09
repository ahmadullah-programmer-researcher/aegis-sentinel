#include "packet_parser.hpp"
#include <cstdio>

namespace aegis {

namespace {
constexpr size_t ETH_HEADER_LEN = 14;
constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;

std::string format_ipv4(const uint8_t* ptr) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ptr[0], ptr[1], ptr[2], ptr[3]);
    return std::string(buf);
}
} // namespace

std::optional<PacketMetadata> RawPacketParser::parse_ethernet_ipv4(
    const uint8_t* buffer,
    size_t length,
    double timestamp
) {
    if (!buffer || length < ETH_HEADER_LEN + 20) {
        return std::nullopt;
    }

    uint16_t ethertype = (static_cast<uint16_t>(buffer[12]) << 8) | buffer[13];
    if (ethertype != ETHERTYPE_IPV4) {
        return std::nullopt;
    }

    const uint8_t* ip = buffer + ETH_HEADER_LEN;
    uint8_t version = (ip[0] >> 4) & 0x0F;
    uint8_t ihl = (ip[0] & 0x0F) * 4;
    if (version != 4 || ihl < 20 || length < ETH_HEADER_LEN + ihl) {
        return std::nullopt;
    }

    uint16_t total_len = (static_cast<uint16_t>(ip[2]) << 8) | ip[3];
    uint8_t protocol = ip[9];
    std::string src_ip = format_ipv4(ip + 12);
    std::string dst_ip = format_ipv4(ip + 16);

    const uint8_t* l4 = ip + ihl;
    size_t l4_avail = length - (ETH_HEADER_LEN + ihl);

    PacketMetadata meta{};
    meta.timestamp = timestamp;
    meta.src_ip = src_ip;
    meta.dst_ip = dst_ip;
    meta.protocol = protocol;
    meta.src_port = 0;
    meta.dst_port = 0;
    meta.tcp_flags = 0;
    meta.payload_bytes = (total_len > ihl) ? (total_len - ihl) : 0;

    if (protocol == 6) { // TCP
        if (l4_avail < 20) return std::nullopt;
        meta.src_port = (static_cast<uint16_t>(l4[0]) << 8) | l4[1];
        meta.dst_port = (static_cast<uint16_t>(l4[2]) << 8) | l4[3];
        uint8_t tcp_hdr_len = ((l4[12] >> 4) & 0x0F) * 4;
        meta.tcp_flags = l4[13];
        if (meta.payload_bytes >= tcp_hdr_len) {
            meta.payload_bytes -= tcp_hdr_len;
        }
    } else if (protocol == 17) { // UDP
        if (l4_avail < 8) return std::nullopt;
        meta.src_port = (static_cast<uint16_t>(l4[0]) << 8) | l4[1];
        meta.dst_port = (static_cast<uint16_t>(l4[2]) << 8) | l4[3];
        if (meta.payload_bytes >= 8) {
            meta.payload_bytes -= 8;
        }
    }

    return meta;
}

} // namespace aegis
