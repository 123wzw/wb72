import sys
import os
import tracemalloc
import time
from packet_parser import PacketParser


def test_stream_vs_rdpcap(pcap_path):
    file_size = os.path.getsize(pcap_path)
    print(f"测试文件: {pcap_path} ({file_size/1024:.1f} KB)")
    print()

    print("=" * 50)
    print("方式一：流式逐包处理（新方式）")
    print("=" * 50)

    tracemalloc.start()
    start = time.time()

    count = 0
    parser = PacketParser(pcap_path)
    for pkt in parser.iter_packets():
        count += 1

    stream_time = time.time() - start
    stream_current, stream_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(f"  处理包数: {count:,d}")
    print(f"  处理用时: {stream_time:.4f} 秒")
    print(f"  当前内存: {stream_current/1024:.1f} KB")
    print(f"  峰值内存: {stream_peak/1024:.1f} KB")

    print()
    print("=" * 50)
    print("方式二：一次性加载（旧方式）")
    print("=" * 50)

    from scapy.all import rdpcap

    tracemalloc.start()
    start = time.time()

    try:
        packets = rdpcap(pcap_path)
        load_count = len(packets)
    except Exception as e:
        load_count = 0
        print(f"  失败: {e}")

    rdpcap_time = time.time() - start
    rdpcap_current, rdpcap_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(f"  加载包数: {load_count:,d}")
    print(f"  加载用时: {rdpcap_time:.4f} 秒")
    print(f"  当前内存: {rdpcap_current/1024:.1f} KB")
    print(f"  峰值内存: {rdpcap_peak/1024:.1f} KB")

    print()
    print("=" * 50)
    print("对比总结")
    print("=" * 50)
    if rdpcap_peak > 0:
        saved = (1 - stream_peak / rdpcap_peak) * 100
        print(f"  峰值内存节省: {saved:.1f}%")
        print(f"  倍数差距: {rdpcap_peak/stream_peak:.1f} 倍")

    print()
    print("结论：对于超大文件场景：")
    print("  旧方式(rdpcap)：O(N) 内存占用，随文件大小线性增长")
    print("  新方式(PcapReader)：O(1) 内存占用，仅维护状态数据结构")
    print("  超过 5GB+ 文件：旧方式会内存溢出，新方式可正常处理")


if __name__ == "__main__":
    pcap = sys.argv[1] if len(sys.argv) > 1 else "test_traffic.pcap"
    if os.path.exists(pcap):
        test_stream_vs_rdpcap(pcap)
    else:
        print(f"文件不存在: {pcap}")
