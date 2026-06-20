from scapy.all import *
import random
import time


def generate_test_pcap(output_path: str = "test_traffic.pcap"):
    packets = []
    base_time = time.time() - 3600

    print("正在生成端口扫描流量...")
    victim_ip = "192.168.1.100"
    attacker_ip = "203.0.113.45"
    for port in range(1, 51):
        pkt = Ether() / IP(src=attacker_ip, dst=victim_ip) / TCP(sport=RandShort(), dport=port, flags="S")
        pkt.time = base_time + random.uniform(0, 5)
        packets.append(pkt)

    print("正在生成 SYN Flood 攻击流量...")
    syn_attacker = "198.51.100.23"
    for i in range(150):
        pkt = Ether() / IP(src=syn_attacker, dst=victim_ip) / TCP(sport=RandShort(), dport=80, flags="S")
        pkt.time = base_time + 60 + random.uniform(0, 2)
        packets.append(pkt)

    print("正在生成 ICMP Flood 攻击流量...")
    icmp_attacker = "192.0.2.89"
    for i in range(80):
        pkt = Ether() / IP(src=icmp_attacker, dst=victim_ip) / ICMP()
        pkt.time = base_time + 120 + random.uniform(0, 3)
        packets.append(pkt)

    print("正在生成 DDoS 攻击流量 (多源)...")
    ddos_sources = [f"172.16.{random.randint(0, 255)}.{random.randint(1, 254)}" for _ in range(20)]
    for i in range(200):
        src = random.choice(ddos_sources)
        pkt = Ether() / IP(src=src, dst=victim_ip) / UDP(sport=RandShort(), dport=53)
        pkt.time = base_time + 180 + random.uniform(0, 5)
        packets.append(pkt)

    print("正在生成正常流量...")
    normal_ips = ["10.0.0.10", "10.0.0.20", "10.0.0.30"]
    for i in range(30):
        src = random.choice(normal_ips)
        dst = "192.168.1.50"
        pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=RandShort(), dport=443, flags="S")
        pkt.time = base_time + 240 + random.uniform(0, 30)
        packets.append(pkt)

    packets.sort(key=lambda p: float(p.time))
    wrpcap(output_path, packets)
    print(f"✓ 已生成测试 pcap 文件: {output_path} (共 {len(packets)} 个数据包)")


if __name__ == "__main__":
    generate_test_pcap()
