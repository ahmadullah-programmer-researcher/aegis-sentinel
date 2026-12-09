"""Authorized PCAP Forensic Ingestion using Scapy."""

import io
from typing import Any, Dict, List
from scapy.all import IP, TCP, UDP, DNS, DNSQR, rdpcap


def parse_pcap_bytes(pcap_bytes: bytes, max_packets: int = 2000) -> List[Dict[str, Any]]:
    """Parses uploaded PCAP bytes into flow summaries safely without storing raw payload secrets."""
    packets = rdpcap(io.BytesIO(pcap_bytes), count=max_packets)
    flows: Dict[str, Dict[str, Any]] = {}

    for pkt in packets:
        if IP not in pkt:
            continue
        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = "OTHER"
        sport = 0
        dport = 0
        syn = fin = rst = ack = psh = 0
        dns_q = None

        if TCP in pkt:
            proto = "TCP"
            sport = int(pkt[TCP].sport)
            dport = int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)
            fin = 1 if (flags & 0x01) else 0
            syn = 1 if (flags & 0x02) else 0
            rst = 1 if (flags & 0x04) else 0
            psh = 1 if (flags & 0x08) else 0
            ack = 1 if (flags & 0x10) else 0
        elif UDP in pkt:
            proto = "UDP"
            sport = int(pkt[UDP].sport)
            dport = int(pkt[UDP].dport)
            if DNS in pkt and pkt[DNS].qd and isinstance(pkt[DNS].qd, DNSQR):
                proto = "DNS"
                try:
                    dns_q = pkt[DNS].qd.qname.decode("utf-8", errors="ignore").rstrip(".")
                except Exception:
                    dns_q = None

        key = f"{src_ip}:{sport}->{dst_ip}:{dport}:{proto}"
        pkt_len = len(pkt)
        ts = float(pkt.time)

        if key not in flows:
            flows[key] = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": sport,
                "dst_port": dport,
                "protocol": proto,
                "fwd_packets": 1,
                "bwd_packets": 0,
                "fwd_bytes": pkt_len,
                "bwd_bytes": 0,
                "start_ts": ts,
                "end_ts": ts,
                "syn_count": syn,
                "fin_count": fin,
                "rst_count": rst,
                "ack_count": ack,
                "psh_count": psh,
                "dns_query": dns_q,
            }
        else:
            f = flows[key]
            f["fwd_packets"] += 1
            f["fwd_bytes"] += pkt_len
            f["end_ts"] = max(f["end_ts"], ts)
            f["syn_count"] += syn
            f["fin_count"] += fin
            f["rst_count"] += rst
            f["ack_count"] += ack
            f["psh_count"] += psh
            if dns_q and not f["dns_query"]:
                f["dns_query"] = dns_q

    results: List[Dict[str, Any]] = []
    for f in flows.values():
        dur = max(f["end_ts"] - f["start_ts"], 0.001)
        f["duration_sec"] = round(dur, 4)
        del f["start_ts"]
        del f["end_ts"]
        results.append(f)

    return results
