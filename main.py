import argparse
import json
import os
import sys
import time
from dataclasses import asdict
from packet_parser import PacketParser
from rule_engine import RuleEngine
from database import Database
from geo_locator import GeoLocator
from web_server import create_app


def print_banner():
    banner = """
    ╔══════════════════════════════════════════════════════════════╗
    ║       网络流量攻击分析工具 (Network Traffic Analyzer        ║
    ║     检测端口扫描、DDoS、SYN Flood、ICMP Flood 等攻击         ║
    ╚══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def print_progress(current: int, start_time: float, final: bool = False):
    elapsed = time.time() - start_time
    rate = current / elapsed if elapsed > 0 else 0
    bar_width = 40
    status = "完成" if final else "处理中"
    sys.stdout.write(
        f"\r  进度: {current:,d} 包 | 速度: {rate:,.0f} 包/秒 | 用时: {elapsed:.1f}秒"
    )
    sys.stdout.flush()
    if final:
        sys.stdout.write("\n")


def print_alert_summary(alerts):
    if not alerts:
        print("\n✓ 未检测到任何攻击告警\n")
        return

    print(f"\n⚠ 检测到 {len(alerts)} 个攻击告警：\n")
    print("-" * 80)
    print(f"{'ID':<4} {'类型':<12} {'级别':<8} {'源IP':<18} {'目标IP':<18} {'描述'}")
    print("-" * 80)

    for alert in alerts:
        loc_str = f"{alert.country or ''} {alert.city or ''}".strip()
        print(f"{alert.id:<4} {alert.alert_type:<12} {alert.severity:<8} {alert.source_ip:<18} {alert.target_ip or '-':<18} {alert.description}")

    print("-" * 80)
    print()


def analyze_pcap_stream(file_path: str, db_path: str, no_geo: bool = False, clear_db: bool = False, output_json: str = ""):
    if not os.path.exists(file_path):
        print(f"✗ 文件不存在: {file_path}")
        return

    ext = os.path.splitext(file_path)[1].lower()
    if ext not in (".pcap", ".pcapng"):
        print(f"✗ 不支持的文件格式: {ext}")
        return

    file_size = os.path.getsize(file_path)
    print(f"正在流式解析文件: {file_path} ({file_size / 1024 / 1024 / 1024:.2f} GB)")
    print("内存模式: 流式逐包处理，无需加载全部数据到内存")

    parser = PacketParser(file_path)
    engine = RuleEngine()

    packet_count = 0
    start_time = time.time()
    last_report_time = start_time
    report_interval = 2.0

    print()
    print("开始流式分析中...")
    for pkt in parser.iter_packets():
        engine.feed_packet(pkt)
        packet_count += 1
        current_time = time.time()
        if current_time - last_report_time >= report_interval:
            print_progress(packet_count, start_time)
            last_report_time = current_time

    print_progress(packet_count, start_time, final=True)
    print(f"✓ 已流式处理 {packet_count:,d} 个数据包")

    print("正在完成剩余检测逻辑...")
    alerts = engine.finalize()

    if alerts and not no_geo:
        print("正在查询 IP 地理位置信息...")
        geo = GeoLocator()
        total_ips = len(set(a.source_ip.split(",")[0].strip() for a in alerts if a.source_ip))
        print(f"  需要查询 {total_ips} 个不同攻击源IP，约需 {total_ips * 1.2:.0f} 秒")
        geo.enrich_alerts(alerts)

    db = Database(db_path)

    if clear_db:
        db.clear_alerts()

    if alerts:
        db.insert_alerts(alerts)
        print(f"✓ 已将 {len(alerts)} 条告警存入数据库: {db_path}")

    if output_json:
        export_json(alerts, output_json)

    print_alert_summary(alerts)


def analyze_pcap(file_path: str, db_path: str, no_geo: bool = False, clear_db: bool = False, output_json: str = ""):
    analyze_pcap_stream(file_path, db_path, no_geo, clear_db, output_json)


def export_json(alerts, output_path: str):
    from datetime import datetime

    export_data = {
        "metadata": {
            "tool": "Network Traffic Analyzer",
            "export_time": datetime.now().isoformat(),
            "total_alerts": len(alerts),
        },
        "alerts": [asdict(a) for a in alerts],
        "summary": {
            "by_type": {},
            "by_severity": {},
            "attack_graph": {
                "nodes": [],
                "edges": [],
            },
        },
    }

    for alert in alerts:
        t = alert.alert_type
        s = alert.severity
        export_data["summary"]["by_type"][t] = export_data["summary"]["by_type"].get(t, 0) + 1
        export_data["summary"]["by_severity"][s] = export_data["summary"]["by_severity"].get(s, 0) + 1

    nodes_set = {}
    edges_list = []
    edge_keys = set()
    type_colors = {
        "PORT_SCAN": "#f97316",
        "DDoS": "#ef4444",
        "SYN_FLOOD": "#ec4899",
        "ICMP_FLOOD": "#a855f7",
    }

    for alert in alerts:
        source_ips = [ip.strip() for ip in alert.source_ip.split(",") if ip.strip()]
        target_ip = alert.target_ip or ""

        for src_ip in source_ips:
            if src_ip not in nodes_set:
                nodes_set[src_ip] = {
                    "id": src_ip,
                    "label": src_ip,
                    "type": "attacker",
                    "country": alert.country,
                    "city": alert.city,
                    "latitude": alert.latitude,
                    "longitude": alert.longitude,
                }

        if target_ip and target_ip not in nodes_set:
            nodes_set[target_ip] = {
                "id": target_ip,
                "label": target_ip,
                "type": "target",
                "country": "",
                "city": "",
                "latitude": 0,
                "longitude": 0,
            }

        for src_ip in source_ips:
            if not target_ip:
                continue
            edge_key = (src_ip, target_ip, alert.alert_type)
            if edge_key in edge_keys:
                continue
            edge_keys.add(edge_key)
            edges_list.append({
                "source": src_ip,
                "target": target_ip,
                "attack_type": alert.alert_type,
                "severity": alert.severity,
                "color": type_colors.get(alert.alert_type, "#3b82f6"),
                "description": alert.description,
                "packet_count": alert.packet_count,
            })

    export_data["summary"]["attack_graph"]["nodes"] = list(nodes_set.values())
    export_data["summary"]["attack_graph"]["edges"] = edges_list

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(export_data, f, ensure_ascii=False, indent=2)
        print(f"✓ 已导出 JSON 文件: {output_path}")
    except Exception as e:
        print(f"✗ 导出 JSON 失败: {e}")


def run_web_server(db_path: str, host: str = "127.0.0.1", port: int = 5000):
    print(f"\n🌐 启动 Web 服务: http://{host}:{port}")
    print("按 Ctrl+C 停止服务\n")
    app = create_app(db_path)
    app.run(host=host, port=port, debug=False)


def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="网络流量攻击分析工具")
    parser.add_argument(
        "-f", "--file",
        help="待分析的 .pcap 或 .pcapng 文件路径"
    )
    parser.add_argument(
        "-d", "--db",
        default="alerts.db",
        help="SQLite 数据库文件路径 (默认: alerts.db)"
    )
    parser.add_argument(
        "--no-geo",
        action="store_true",
        help="跳过 IP 地理位置查询"
    )
    parser.add_argument(
        "--clear-db",
        action="store_true",
        help="分析前清空数据库"
    )
    parser.add_argument(
        "--web-only",
        action="store_true",
        help="仅启动 Web 服务，不进行文件分析"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Web 服务监听地址 (默认: 127.0.0.1)"
    )
    parser.add_argument(
        "-p", "--port",
        type=int,
        default=5000,
        help="Web 服务端口 (默认: 5000)"
    )
    parser.add_argument(
        "--no-web",
        action="store_true",
        help="仅分析文件，不启动 Web 服务"
    )
    parser.add_argument(
        "-o", "--output-json",
        default="",
        help="将分析结果导出为 JSON 文件路径"
    )

    args = parser.parse_args()

    if not args.web_only and not args.file:
        parser.print_help()
        print("\n错误: 请指定要分析的 pcap 文件或使用 --web-only 启动 Web 服务")
        sys.exit(1)

    if not args.web_only and args.file:
        analyze_pcap(args.file, args.db, args.no_geo, args.clear_db, args.output_json)

    if not args.no_web:
        run_web_server(args.db, args.host, args.port)


if __name__ == "__main__":
    main()
