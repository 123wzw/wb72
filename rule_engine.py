from dataclasses import dataclass
from typing import List, Dict, Set, Tuple, Deque
from collections import defaultdict, deque
from packet_parser import PacketInfo
from datetime import datetime


@dataclass
class Alert:
    id: int = 0
    alert_type: str = ""
    severity: str = "medium"
    source_ip: str = ""
    target_ip: str = ""
    source_port: int = 0
    target_port: int = 0
    timestamp: float = 0.0
    description: str = ""
    packet_count: int = 0
    country: str = ""
    city: str = ""
    latitude: float = 0.0
    longitude: float = 0.0

    @property
    def datetime_str(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S")


class _TimeWindow:
    def __init__(self, window_size: float):
        self.window_size = window_size
        self._items: Deque[Tuple[float, object]] = deque()
        self._count = 0

    def add(self, timestamp: float, data: object = None) -> int:
        self._items.append((timestamp, data))
        self._count += 1
        self._cleanup(timestamp)
        return self._count

    def _cleanup(self, current_ts: float):
        cutoff = current_ts - self.window_size
        while self._items and self._items[0][0] < cutoff:
            self._items.popleft()
            self._count -= 1

    def count(self, current_ts: float = None) -> int:
        if current_ts is not None:
            self._cleanup(current_ts)
        return self._count

    def items(self, current_ts: float = None) -> List[Tuple[float, object]]:
        if current_ts is not None:
            self._cleanup(current_ts)
        return list(self._items)

    def clear(self):
        self._items.clear()
        self._count = 0


class RuleEngine:
    def __init__(self):
        self.alerts: List[Alert] = []
        self.port_scan_threshold = 20
        self.ddos_threshold = 100
        self.ddos_time_window = 10.0
        self.syn_flood_threshold = 100
        self.icmp_flood_threshold = 50

        self._port_scan_ports: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
        self._port_scan_times: Dict[Tuple[str, str], float] = {}
        self._port_scan_reported: Set[Tuple[str, str]] = set()

        self._ddos_windows: Dict[str, _TimeWindow] = defaultdict(
            lambda: _TimeWindow(self.ddos_time_window)
        )
        self._ddos_sources: Dict[str, Set[str]] = defaultdict(set)
        self._ddos_reported: Set[str] = set()

        self._syn_flood_windows: Dict[Tuple[str, str], _TimeWindow] = defaultdict(
            lambda: _TimeWindow(10.0)
        )
        self._syn_flood_reported: Set[Tuple[str, str]] = set()

        self._icmp_flood_windows: Dict[Tuple[str, str], _TimeWindow] = defaultdict(
            lambda: _TimeWindow(10.0)
        )
        self._icmp_flood_reported: Set[Tuple[str, str]] = set()

        self._last_cleanup_ts: float = 0.0

    def feed_packet(self, pkt: PacketInfo):
        self._detect_port_scan_stream(pkt)
        self._detect_ddos_stream(pkt)
        self._detect_syn_flood_stream(pkt)
        self._detect_icmp_flood_stream(pkt)

        if pkt.timestamp - self._last_cleanup_ts > 60:
            self._global_cleanup(pkt.timestamp)
            self._last_cleanup_ts = pkt.timestamp

    def feed_packets(self, packets):
        for pkt in packets:
            self.feed_packet(pkt)

    def _global_cleanup(self, current_ts: float):
        for key in list(self._ddos_windows.keys()):
            if self._ddos_windows[key].count(current_ts) == 0:
                del self._ddos_windows[key]
                self._ddos_sources.pop(key, None)
        for key in list(self._syn_flood_windows.keys()):
            if self._syn_flood_windows[key].count(current_ts) == 0:
                del self._syn_flood_windows[key]
        for key in list(self._icmp_flood_windows.keys()):
            if self._icmp_flood_windows[key].count(current_ts) == 0:
                del self._icmp_flood_windows[key]

    def finalize(self) -> List[Alert]:
        self._scan_port_scan_final()
        self._assign_ids()
        return self.alerts

    def _assign_ids(self):
        for idx, alert in enumerate(self.alerts, start=1):
            alert.id = idx

    def _detect_port_scan_stream(self, pkt: PacketInfo):
        if pkt.dst_port is not None and pkt.protocol in ("TCP", "UDP"):
            key = (pkt.src_ip, pkt.dst_ip)
            if key in self._port_scan_reported:
                return
            self._port_scan_ports[key].add(pkt.dst_port)
            if key not in self._port_scan_times:
                self._port_scan_times[key] = pkt.timestamp
            if len(self._port_scan_ports[key]) >= self.port_scan_threshold:
                ports = self._port_scan_ports[key]
                alert = Alert(
                    alert_type="PORT_SCAN",
                    severity="high",
                    source_ip=pkt.src_ip,
                    target_ip=pkt.dst_ip,
                    timestamp=self._port_scan_times[key],
                    description=f"Port scan detected: {pkt.src_ip} scanned {len(ports)} ports on {pkt.dst_ip}",
                    packet_count=len(ports),
                )
                self.alerts.append(alert)
                self._port_scan_reported.add(key)

    def _scan_port_scan_final(self):
        for (src_ip, dst_ip), ports in self._port_scan_ports.items():
            key = (src_ip, dst_ip)
            if key in self._port_scan_reported:
                continue
            if len(ports) >= self.port_scan_threshold:
                alert = Alert(
                    alert_type="PORT_SCAN",
                    severity="high",
                    source_ip=src_ip,
                    target_ip=dst_ip,
                    timestamp=self._port_scan_times.get(key, 0.0),
                    description=f"Port scan detected: {src_ip} scanned {len(ports)} ports on {dst_ip}",
                    packet_count=len(ports),
                )
                self.alerts.append(alert)
                self._port_scan_reported.add(key)

    def _detect_ddos_stream(self, pkt: PacketInfo):
        dst_ip = pkt.dst_ip
        if dst_ip in self._ddos_reported:
            return

        window = self._ddos_windows[dst_ip]
        window.add(pkt.timestamp, pkt.src_ip)
        self._ddos_sources[dst_ip].add(pkt.src_ip)

        current_count = window.count(pkt.timestamp)
        if current_count >= self.ddos_threshold and len(self._ddos_sources[dst_ip]) >= 10:
            items = window.items(pkt.timestamp)
            src_list = list(set(item[1] for item in items))
            alert = Alert(
                alert_type="DDoS",
                severity="critical",
                source_ip=",".join(src_list[:10]),
                target_ip=dst_ip,
                timestamp=items[0][0] if items else pkt.timestamp - self.ddos_time_window,
                description=f"DDoS attack detected: {current_count} packets from {len(src_list)} sources to {dst_ip} in {self.ddos_time_window}s",
                packet_count=current_count,
            )
            self.alerts.append(alert)
            self._ddos_reported.add(dst_ip)
            del self._ddos_windows[dst_ip]
            del self._ddos_sources[dst_ip]

    def _detect_syn_flood_stream(self, pkt: PacketInfo):
        if pkt.protocol != "TCP" or not pkt.flags or "S" not in pkt.flags or "A" in pkt.flags:
            return

        key = (pkt.src_ip, pkt.dst_ip)
        if key in self._syn_flood_reported:
            return

        window = self._syn_flood_windows[key]
        count = window.add(pkt.timestamp)

        if count >= self.syn_flood_threshold:
            items = window.items(pkt.timestamp)
            alert = Alert(
                alert_type="SYN_FLOOD",
                severity="critical",
                source_ip=pkt.src_ip,
                target_ip=pkt.dst_ip,
                timestamp=items[0][0] if items else pkt.timestamp,
                description=f"SYN flood detected: {count} SYN packets from {pkt.src_ip} to {pkt.dst_ip}",
                packet_count=count,
            )
            self.alerts.append(alert)
            self._syn_flood_reported.add(key)
            del self._syn_flood_windows[key]

    def _detect_icmp_flood_stream(self, pkt: PacketInfo):
        if pkt.protocol != "ICMP":
            return

        key = (pkt.src_ip, pkt.dst_ip)
        if key in self._icmp_flood_reported:
            return

        window = self._icmp_flood_windows[key]
        count = window.add(pkt.timestamp)

        if count >= self.icmp_flood_threshold:
            items = window.items(pkt.timestamp)
            alert = Alert(
                alert_type="ICMP_FLOOD",
                severity="high",
                source_ip=pkt.src_ip,
                target_ip=pkt.dst_ip,
                timestamp=items[0][0] if items else pkt.timestamp,
                description=f"ICMP flood detected: {count} ICMP packets from {pkt.src_ip} to {pkt.dst_ip}",
                packet_count=count,
            )
            self.alerts.append(alert)
            self._icmp_flood_reported.add(key)
            del self._icmp_flood_windows[key]

    def analyze(self, packets: List[PacketInfo]) -> List[Alert]:
        self.alerts = []
        self.feed_packets(packets)
        self.finalize()
        return self.alerts

    def get_alerts(self) -> List[Alert]:
        return self.alerts
