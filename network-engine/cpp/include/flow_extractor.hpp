#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>
#include <cmath>

namespace aegis {

struct PacketMetadata {
    double timestamp;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol; // 6 = TCP, 17 = UDP, 1 = ICMP
    uint32_t payload_bytes;
    uint8_t tcp_flags; // FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
};

struct FlowFeatures {
    std::string flow_id;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    double duration_sec;
    uint64_t fwd_packets;
    uint64_t bwd_packets;
    uint64_t fwd_bytes;
    uint64_t bwd_bytes;
    double bytes_per_sec;
    double packets_per_sec;
    double pkt_len_mean;
    double pkt_len_std;
    double iat_mean;
    double iat_std;
    uint32_t syn_count;
    uint32_t fin_count;
    uint32_t rst_count;
    uint32_t ack_count;
    uint32_t psh_count;
    double fwd_bwd_byte_ratio;
};

class FlowAggregator {
public:
    explicit FlowAggregator(double flow_timeout_sec = 60.0);

    void ingest_packet(const PacketMetadata& pkt);
    std::vector<FlowFeatures> flush_all();
    std::vector<FlowFeatures> flush_expired(double current_timestamp);
    size_t active_flow_count() const;

private:
    struct InternalFlowState {
        std::string flow_id;
        std::string initiator_ip;
        std::string responder_ip;
        uint16_t initiator_port;
        uint16_t responder_port;
        uint8_t protocol;
        double start_time;
        double last_seen;
        uint64_t fwd_packets = 0;
        uint64_t bwd_packets = 0;
        uint64_t fwd_bytes = 0;
        uint64_t bwd_bytes = 0;
        uint32_t syn_count = 0;
        uint32_t fin_count = 0;
        uint32_t rst_count = 0;
        uint32_t ack_count = 0;
        uint32_t psh_count = 0;
        std::vector<double> packet_lengths;
        std::vector<double> inter_arrival_times;
    };

    double flow_timeout_sec_;
    std::unordered_map<std::string, InternalFlowState> flows_;

    static std::string make_canonical_key(const PacketMetadata& pkt, bool& is_forward);
    static FlowFeatures finalize_flow(const InternalFlowState& state);
};

} // namespace aegis
