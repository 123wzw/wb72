import sys
import os
from scapy.all import *
import random
import time
import gc


def generate_large_pcap(output_path: str, num_packets: int = 200000):
    print(f"正在生成测试 pcap 文件，包含 {num_packets:,d} 个数据包...")
    packets = []
    base_time = time.time() - 7200
    victim = "192.168.1.100"
    attackers = [f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(100)]

    count = 0
    batch_size = 10000
    with PcapWriter(output_path, linktype=1) as writer:
        for i in range(num_packets):
            src = random.choice(attackers)
            pkt_size = random.choice([60, 128, 256, 512, 1024])
            if random.random() < 0.7:
                pkt = Ether() / IP(src=src, dst=victim) / TCP(sport=random.randint(1024, 65535), dport=random.randint(1, 1024), flags="S")
            elif random.random() < 0.5:
                pkt = Ether() / IP(src=src, dst=victim) / UDP(sport=random.randint(1024, 65535), dport=random.randint(1, 1024))
            else:
                pkt = Ether() / IP(src=src, dst=victim) / ICMP()
            pkt.time = base_time + random.uniform(0, 3600)
            writer.write(pkt)
            count += 1
            if count % batch_size == 0:
                print(f"  已生成 {count:,d} / {num_packets:,d} 个数据包")

    file_size = os.path.getsize(output_path)
    print(f"✓ 生成完成: {output_path}")
    print(f"  文件大小: {file_size/1024/1024:.2f} MB")
    print(f"  数据包数量: {count:,d}")
    return output_path


if __name__ == "__main__":
    if len(sys.argv) > 1:
        num = int(sys.argv[1])
    else:
        num = 200000
    generate_large_pcap("large_test.pcap", num)
