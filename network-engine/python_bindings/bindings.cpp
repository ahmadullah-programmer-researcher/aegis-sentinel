#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include "flow_extractor.hpp"
#include "packet_parser.hpp"

namespace py = pybind11;

PYBIND11_MODULE(aegis_net_cpp, m) {
    m.doc() = "AegisSentinel C++17 High-Throughput Network Flow & Packet Parser";

    py::class_<aegis::PacketMetadata>(m, "PacketMetadata")
        .def(py::init<>())
        .def_readwrite("timestamp", &aegis::PacketMetadata::timestamp)
        .def_readwrite("src_ip", &aegis::PacketMetadata::src_ip)
        .def_readwrite("dst_ip", &aegis::PacketMetadata::dst_ip)
        .def_readwrite("src_port", &aegis::PacketMetadata::src_port)
        .def_readwrite("dst_port", &aegis::PacketMetadata::dst_port)
        .def_readwrite("protocol", &aegis::PacketMetadata::protocol)
        .def_readwrite("payload_bytes", &aegis::PacketMetadata::payload_bytes)
        .def_readwrite("tcp_flags", &aegis::PacketMetadata::tcp_flags);

    py::class_<aegis::FlowFeatures>(m, "FlowFeatures")
        .def_readonly("flow_id", &aegis::FlowFeatures::flow_id)
        .def_readonly("src_ip", &aegis::FlowFeatures::src_ip)
        .def_readonly("dst_ip", &aegis::FlowFeatures::dst_ip)
        .def_readonly("src_port", &aegis::FlowFeatures::src_port)
        .def_readonly("dst_port", &aegis::FlowFeatures::dst_port)
        .def_readonly("protocol", &aegis::FlowFeatures::protocol)
        .def_readonly("duration_sec", &aegis::FlowFeatures::duration_sec)
        .def_readonly("fwd_packets", &aegis::FlowFeatures::fwd_packets)
        .def_readonly("bwd_packets", &aegis::FlowFeatures::bwd_packets)
        .def_readonly("fwd_bytes", &aegis::FlowFeatures::fwd_bytes)
        .def_readonly("bwd_bytes", &aegis::FlowFeatures::bwd_bytes)
        .def_readonly("bytes_per_sec", &aegis::FlowFeatures::bytes_per_sec)
        .def_readonly("packets_per_sec", &aegis::FlowFeatures::packets_per_sec)
        .def_readonly("pkt_len_mean", &aegis::FlowFeatures::pkt_len_mean)
        .def_readonly("pkt_len_std", &aegis::FlowFeatures::pkt_len_std)
        .def_readonly("iat_mean", &aegis::FlowFeatures::iat_mean)
        .def_readonly("iat_std", &aegis::FlowFeatures::iat_std)
        .def_readonly("syn_count", &aegis::FlowFeatures::syn_count)
        .def_readonly("fin_count", &aegis::FlowFeatures::fin_count)
        .def_readonly("rst_count", &aegis::FlowFeatures::rst_count)
        .def_readonly("ack_count", &aegis::FlowFeatures::ack_count)
        .def_readonly("psh_count", &aegis::FlowFeatures::psh_count)
        .def_readonly("fwd_bwd_byte_ratio", &aegis::FlowFeatures::fwd_bwd_byte_ratio);

    py::class_<aegis::FlowAggregator>(m, "FlowAggregator")
        .def(py::init<double>(), py::arg("flow_timeout_sec") = 60.0)
        .def("ingest_packet", &aegis::FlowAggregator::ingest_packet)
        .def("flush_all", &aegis::FlowAggregator::flush_all)
        .def("flush_expired", &aegis::FlowAggregator::flush_expired)
        .def("active_flow_count", &aegis::FlowAggregator::active_flow_count);

    m.def("parse_ethernet_ipv4", [](py::bytes raw, double ts) {
        std::string buf = raw;
        return aegis::RawPacketParser::parse_ethernet_ipv4(
            reinterpret_cast<const uint8_t*>(buf.data()), buf.size(), ts
        );
    }, "Parse raw Ethernet II IPv4 frame into PacketMetadata");
}
