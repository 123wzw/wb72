import sys
import os
import time
import gc
import tracemalloc


def get_memory_mb():
    import resource
    if sys.platform == "win32":
        try:
            import psutil
            process = psutil.Process(os.getpid())
            return process.memory_info().rss / 1024 / 1024
        except ImportError:
            return 0
    else:
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def test_old_method(pcap_path):
    print("=" * 60)
    print("测试旧方法：一次性加载 (rdpcap)")
    print("=" * 60)

    try:
        import psutil
    except ImportError:
        print("  警告: psutil 未安装，内存统计可能不准确")

    tracemalloc.start()
    start_time = time.time()
    start_mem = get_memory_mb()

    from scapy.all import rdpcap
    try:
        packets = rdpcap(pcap_path)
    except MemoryError:
        print(f"  ✗ 内存溢出！无法一次性加载文件")
        print(f"  峰值内存: {get_memory_mb() - start_mem:.2f} MB")
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print(f"  tracemalloc 峰值: {peak / 1024 / 1024:.2f} MB")
        return None, None

    load_time = time.time()
    load_mem = get_memory_mb()
    load_mem_delta = load_mem - start_mem
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(f"  加载包数: {len(packets):,d}")
    print(f"  加载用时: {load_time - start_time:.2f} 秒")
    print(f"  内存增量: {load_mem_delta:.2f} MB (RSS)")
    print(f"  tracemalloc 峰值: {peak / 1024 / 1024:.2f} MB")

    del packets
    gc.collect()
    return load_time - start_time, load_mem_delta


def test_stream_method(pcap_path):
    print()
    print("=" * 60)
    print("测试新方法：流式逐包处理 (PcapReader)")
    print("=" * 60)

    tracemalloc.start()
    start_time = time.time()
    start_mem = get_memory_mb()

    from packet_parser import PacketParser
    from rule_engine import RuleEngine

    parser = PacketParser(pcap_path)
    engine = RuleEngine()

    packet_count = 0
    report_interval = 50000
    for pkt in parser.iter_packets():
        engine.feed_packet(pkt)
        packet_count += 1

    alerts = engine.finalize()

    end_time = time.time()
    end_mem = get_memory_mb()
    mem_delta = end_mem - start_mem
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    print(f"  处理包数: {packet_count:,d}")
    print(f"  检测告警: {len(alerts)} 条")
    print(f"  处理用时: {end_time - start_time:.2f} 秒")
    print(f"  内存增量: {mem_delta:.2f} MB (RSS)")
    print(f"  tracemalloc 峰值: {peak / 1024 / 1024:.2f} MB")

    return end_time - start_time, mem_delta


if __name__ == "__main__":
    pcap_file = sys.argv[1] if len(sys.argv) > 1 else "large_test.pcap"

    if not os.path.exists(pcap_file):
        print(f"✗ 文件不存在: {pcap_file}")
        print("请先运行: python generate_large_pcap.py 500000")
        sys.exit(1)

    file_size = os.path.getsize(pcap_file)
    print(f"测试文件: {pcap_file}")
    print(f"文件大小: {file_size/1024/1024:.2f} MB")
    print()

    stream_time, stream_mem = test_stream_method(pcap_file)
    old_time, old_mem = test_old_method(pcap_file)

    print()
    print("=" * 60)
    print("对比结果")
    print("=" * 60)
    if old_time and old_mem:
        print(f"  处理速度: 流式 {stream_time:.2f}s vs 一次性 {old_time:.2f}s")
        print(f"  内存使用: 流式 {stream_mem:.2f}MB vs 一次性 {old_mem:.2f}MB")
        if old_mem > 0:
            print(f"  内存节省: {(1 - stream_mem/old_mem) * 100:.1f}%")
    else:
        print(f"  流式处理成功完成，一次性加载方式内存溢出")
        print(f"  流式处理内存: {stream_mem:.2f} MB")
