#include "flow_extractor.hpp"
#include <algorithm>
#include <numeric>
#include <sstream>

namespace aegis {

FlowAggregator::FlowAggregator(double flow_timeout_sec)
    : flow_timeout_sec_(flow_timeout_sec) {}

std::string FlowAggregator::make_canonical_key(const PacketMetadata& pkt, bool& is_forward) {
    std::ostringstream fwd, bwd;
    fwd << pkt.src_ip << ":" << pkt.src_port << "-" << pkt.dst_ip << ":" << pkt.dst_port << "-" << static_cast<int>(pkt.protocol);
    bwd << pkt.dst_ip << ":" << pkt.dst_port << "-" << pkt.src_ip << ":" << pkt.src_port << "-" << static_cast<int>(pkt.protocol);

    if (fwd.str() <= bwd.str()) {
        is_forward = true;
        return fwd.str();
    } else {
        is_forward = false;
        return bwd.str();
    }
}

void FlowAggregator::ingest_packet(const PacketMetadata& pkt) {
    bool canonical_dir = true;
    std::string key = make_canonical_key(pkt, canonical_dir);

    auto it = flows_.find(key);
    if (it == flows_.end()) {
        InternalFlowState state;
        state.flow_id = key;
        state.initiator_ip = pkt.src_ip;
        state.responder_ip = pkt.dst_ip;
        state.initiator_port = pkt.src_port;
        state.responder_port = pkt.dst_port;
        state.protocol = pkt.protocol;
        state.start_time = pkt.timestamp;
        state.last_seen = pkt.timestamp;
        it = flows_.emplace(key, std::move(state)).first;
    } else {
        double iat = std::max(0.0, pkt.timestamp - it->second.last_seen);
        it->second.inter_arrival_times.push_back(iat);
        it->second.last_seen = std::max(it->second.last_seen, pkt.timestamp);
    }

    InternalFlowState& st = it->second;
    bool is_fwd = (pkt.src_ip == st.initiator_ip && pkt.src_port == st.initiator_port);
    if (is_fwd) {
        st.fwd_packets += 1;
        st.fwd_bytes += pkt.payload_bytes;
    } else {
        st.bwd_packets += 1;
        st.bwd_bytes += pkt.payload_bytes;
    }

    st.packet_lengths.push_back(static_cast<double>(pkt.payload_bytes));

    if (pkt.protocol == 6) {
        if (pkt.tcp_flags & 0x01) st.fin_count++;
        if (pkt.tcp_flags & 0x02) st.syn_count++;
        if (pkt.tcp_flags & 0x04) st.rst_count++;
        if (pkt.tcp_flags & 0x08) st.psh_count++;
        if (pkt.tcp_flags & 0x10) st.ack_count++;
    }
}

FlowFeatures FlowAggregator::finalize_flow(const InternalFlowState& state) {
    FlowFeatures feat{};
    feat.flow_id = state.flow_id;
    feat.src_ip = state.initiator_ip;
    feat.dst_ip = state.responder_ip;
    feat.src_port = state.initiator_port;
    feat.dst_port = state.responder_port;
    feat.protocol = state.protocol;

    double raw_dur = state.last_seen - state.start_time;
    feat.duration_sec = raw_dur;
    double safe_dur = std::max(raw_dur, 1e-6);

    feat.fwd_packets = state.fwd_packets;
    feat.bwd_packets = state.bwd_packets;
    feat.fwd_bytes = state.fwd_bytes;
    feat.bwd_bytes = state.bwd_bytes;

    uint64_t total_bytes = state.fwd_bytes + state.bwd_bytes;
    uint64_t total_pkts = state.fwd_packets + state.bwd_packets;

    feat.bytes_per_sec = static_cast<double>(total_bytes) / safe_dur;
    feat.packets_per_sec = static_cast<double>(total_pkts) / safe_dur;

    auto compute_stats = [](const std::vector<double>& vals) -> std::pair<double, double> {
        if (vals.empty()) return {0.0, 0.0};
        double sum = std::accumulate(vals.begin(), vals.end(), 0.0);
        double mean = sum / static_cast<double>(vals.size());
        double sq_sum = 0.0;
        for (double v : vals) {
            sq_sum += (v - mean) * (v - mean);
        }
        double std_dev = std::sqrt(sq_sum / static_cast<double>(vals.size()));
        return {mean, std_dev};
    };

    auto [len_mean, len_std] = compute_stats(state.packet_lengths);
    feat.pkt_len_mean = len_mean;
    feat.pkt_len_std = len_std;

    auto [iat_mean, iat_std] = compute_stats(state.inter_arrival_times);
    feat.iat_mean = iat_mean;
    feat.iat_std = iat_std;

    feat.syn_count = state.syn_count;
    feat.fin_count = state.fin_count;
    feat.rst_count = state.rst_count;
    feat.ack_count = state.ack_count;
    feat.psh_count = state.psh_count;
    feat.fwd_bwd_byte_ratio = static_cast<double>(state.fwd_bytes + 1) / static_cast<double>(state.bwd_bytes + 1);

    return feat;
}

std::vector<FlowFeatures> FlowAggregator::flush_all() {
    std::vector<FlowFeatures> result;
    result.reserve(flows_.size());
    for (const auto& kv : flows_) {
        result.push_back(finalize_flow(kv.second));
    }
    flows_.clear();
    return result;
}

std::vector<FlowFeatures> FlowAggregator::flush_expired(double current_timestamp) {
    std::vector<FlowFeatures> expired;
    for (auto it = flows_.begin(); it != flows_.end();) {
        if ((current_timestamp - it->second.last_seen) >= flow_timeout_sec_) {
            expired.push_back(finalize_flow(it->second));
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
    return expired;
}

size_t FlowAggregator::active_flow_count() const {
    return flows_.size();
}

} // namespace aegis
