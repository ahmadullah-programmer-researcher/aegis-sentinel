#pragma once

#include "flow_extractor.hpp"
#include <cstddef>
#include <cstdint>
#include <optional>

namespace aegis {

class RawPacketParser {
public:
    // Parses Ethernet II -> IPv4 -> TCP/UDP headers safely with strict bounds checks
    static std::optional<PacketMetadata> parse_ethernet_ipv4(
        const uint8_t* buffer,
        size_t length,
        double timestamp
    );
};

} // namespace aegis
