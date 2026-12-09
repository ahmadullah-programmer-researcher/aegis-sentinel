#include "flow_extractor.hpp"
#include "packet_parser.hpp"
#include <cassert>
#include <iostream>
#include <vector>

int main() {
    aegis::FlowAggregator agg(30.0);

    aegis::PacketMetadata p1{1000.0, "10.0.1.15", "192.168.1.50", 54321, 443, 6, 120, 0x02}; // SYN
    aegis::PacketMetadata p2{1000.05, "192.168.1.50", "10.0.1.15", 443, 54321, 6, 120, 0x12}; // SYN-ACK
    aegis::PacketMetadata p3{1000.10, "10.0.1.15", "192.168.1.50", 54321, 443, 6, 1400, 0x18}; // PSH-ACK

    agg.ingest_packet(p1);
    agg.ingest_packet(p2);
    agg.ingest_packet(p3);

    assert(agg.active_flow_count() == 1);
    auto flows = agg.flush_all();
    assert(flows.size() == 1);
    assert(flows[0].fwd_packets == 2);
    assert(flows[0].bwd_packets == 1);
    assert(flows[0].fwd_bytes == 1520);
    assert(flows[0].bwd_bytes == 120);
    assert(flows[0].syn_count == 2);
    assert(flows[0].psh_count == 1);

    // Test RawPacketParser bounds and Ethernet/IPv4/TCP parsing
    std::vector<uint8_t> eth_frame(54, 0);
    eth_frame[12] = 0x08; eth_frame[13] = 0x00; // IPv4
    eth_frame[14] = 0x45; // v4, IHL=20
    eth_frame[16] = 0x00; eth_frame[17] = 40; // Total len 40
    eth_frame[23] = 6; // TCP
    eth_frame[26] = 10; eth_frame[27] = 0; eth_frame[28] = 0; eth_frame[29] = 1; // 10.0.0.1
    eth_frame[30] = 10; eth_frame[31] = 0; eth_frame[32] = 0; eth_frame[33] = 2; // 10.0.0.2
    eth_frame[34] = 0x1F; eth_frame[35] = 0x90; // src port 8080
    eth_frame[36] = 0x01; eth_frame[37] = 0xBB; // dst port 443
    eth_frame[46] = 0x50; // TCP data offset 20
    eth_frame[47] = 0x02; // SYN

    auto parsed = aegis::RawPacketParser::parse_ethernet_ipv4(eth_frame.data(), eth_frame.size(), 2000.0);
    assert(parsed.has_value());
    assert(parsed->src_ip == "10.0.0.1");
    assert(parsed->dst_ip == "10.0.0.2");
    assert(parsed->src_port == 8080);
    assert(parsed->dst_port == 443);
    assert(parsed->tcp_flags == 0x02);

    std::cout << "All C++ FlowExtractor & RawPacketParser tests passed!\n";
    return 0;
}
