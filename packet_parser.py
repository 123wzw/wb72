from scapy.all import PcapReader, IP, TCP, UDP, ICMP
from dataclasses import dataclass
from typing import List, Optional, Iterator
from datetime import datetime


@dataclass
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    payload_size: int = 0
    flags: Optional[str] = None

    @property
    def datetime_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")


class PacketParser:
    def __init__(self, file_path: str, stream_mode: bool = True):
        self.file_path = file_path
        self.packets: List[PacketInfo] = []
        self.stream_mode = stream_mode

    def _parse_packet(self, pkt) -> Optional[PacketInfo]:
        if IP not in pkt:
            return None

        info = PacketInfo(
            timestamp=float(pkt.time),
            src_ip=pkt[IP].src,
            dst_ip=pkt[IP].dst,
            protocol=pkt[IP].proto,
            payload_size=len(pkt[IP].payload),
        )

        if TCP in pkt:
            info.protocol = "TCP"
            info.src_port = pkt[TCP].sport
            info.dst_port = pkt[TCP].dport
            info.flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            info.protocol = "UDP"
            info.src_port = pkt[UDP].sport
            info.dst_port = pkt[UDP].dport
        elif ICMP in pkt:
            info.protocol = "ICMP"
        else:
            info.protocol = f"IP({pkt[IP].proto})"

        return info

    def iter_packets(self, batch_size: int = 10000) -> Iterator[PacketInfo]:
        count = 0
        batch: List[PacketInfo] = []
        with PcapReader(self.file_path) as reader:
            for raw_pkt in reader:
                info = self._parse_packet(raw_pkt)
                if info is not None:
                    count += 1
                    yield info

    def parse(self) -> List[PacketInfo]:
        self.packets = []
        for pkt in self.iter_packets():
            self.packets.append(pkt)
        return self.packets

    def get_packets(self) -> List[PacketInfo]:
        return self.packets

    def estimate_count(self) -> int:
        count = 0
        with PcapReader(self.file_path) as reader:
            for _ in reader:
                count += 1
        return count
