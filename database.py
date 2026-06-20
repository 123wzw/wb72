import sqlite3
import os
from typing import List, Optional
from rule_engine import Alert
from datetime import datetime


class Database:
    def __init__(self, db_path: str = "alerts.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                target_ip TEXT,
                source_port INTEGER,
                target_port INTEGER,
                timestamp REAL NOT NULL,
                description TEXT,
                packet_count INTEGER,
                country TEXT,
                city TEXT,
                latitude REAL,
                longitude REAL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type)
        """)

        conn.commit()
        conn.close()

    def insert_alert(self, alert: Alert) -> int:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO alerts (
                alert_type, severity, source_ip, target_ip, source_port,
                target_port, timestamp, description, packet_count,
                country, city, latitude, longitude
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.alert_type,
            alert.severity,
            alert.source_ip,
            alert.target_ip,
            alert.source_port,
            alert.target_port,
            alert.timestamp,
            alert.description,
            alert.packet_count,
            alert.country,
            alert.city,
            alert.latitude,
            alert.longitude,
        ))

        alert_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return alert_id

    def insert_alerts(self, alerts: List[Alert]) -> List[int]:
        return [self.insert_alert(alert) for alert in alerts]

    def get_all_alerts(self) -> List[dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
        rows = cursor.fetchall()
        conn.close()

        return [dict(row) for row in rows]

    def get_alerts_by_type(self, alert_type: str) -> List[dict]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM alerts WHERE alert_type = ? ORDER BY timestamp DESC", (alert_type,))
        rows = cursor.fetchall()
        conn.close()

        return [dict(row) for row in rows]

    def get_alert_statistics(self) -> dict:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM alerts")
        total = cursor.fetchone()[0]

        cursor.execute("""
            SELECT alert_type, COUNT(*) FROM alerts GROUP BY alert_type
        """)
        by_type = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute("""
            SELECT severity, COUNT(*) FROM alerts GROUP BY severity
        """)
        by_severity = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute("""
            SELECT source_ip, country, city, latitude, longitude, COUNT(*) as cnt
            FROM alerts
            WHERE source_ip != '' AND latitude != 0 AND longitude != 0
            GROUP BY source_ip
            ORDER BY cnt DESC
        """)
        by_location = []
        for row in cursor.fetchall():
            by_location.append({
                "source_ip": row[0],
                "country": row[1],
                "city": row[2],
                "latitude": row[3],
                "longitude": row[4],
                "count": row[5],
            })

        cursor.execute("""
            SELECT strftime('%Y-%m-%d %H:%M:00', datetime(timestamp, 'unixepoch')) as time_bucket,
                   alert_type,
                   COUNT(*)
            FROM alerts
            GROUP BY time_bucket, alert_type
            ORDER BY time_bucket
        """)
        timeline = []
        for row in cursor.fetchall():
            timeline.append({
                "time": row[0],
                "alert_type": row[1],
                "count": row[2],
            })

        conn.close()

        return {
            "total": total,
            "by_type": by_type,
            "by_severity": by_severity,
            "by_location": by_location,
            "timeline": timeline,
        }

    def get_attack_graph(self) -> dict:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM alerts ORDER BY timestamp")
        rows = cursor.fetchall()
        conn.close()

        nodes_set = {}
        edges_list = []
        edge_keys = set()

        type_colors = {
            "PORT_SCAN": "#f97316",
            "DDoS": "#ef4444",
            "SYN_FLOOD": "#ec4899",
            "ICMP_FLOOD": "#a855f7",
        }

        for row in rows:
            alert = dict(row)
            alert_type = alert["alert_type"]
            source_ips = [ip.strip() for ip in alert["source_ip"].split(",") if ip.strip()]
            target_ip = alert.get("target_ip") or ""

            for src_ip in source_ips:
                if src_ip not in nodes_set:
                    nodes_set[src_ip] = {
                        "id": src_ip,
                        "label": src_ip,
                        "type": "attacker",
                        "country": alert.get("country", ""),
                        "city": alert.get("city", ""),
                        "latitude": alert.get("latitude", 0),
                        "longitude": alert.get("longitude", 0),
                        "severity": alert.get("severity", "medium"),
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
                    "severity": "",
                }

            for src_ip in source_ips:
                if not target_ip:
                    continue
                edge_key = (src_ip, target_ip, alert_type)
                if edge_key in edge_keys:
                    continue
                edge_keys.add(edge_key)
                edges_list.append({
                    "source": src_ip,
                    "target": target_ip,
                    "attack_type": alert_type,
                    "severity": alert.get("severity", "medium"),
                    "color": type_colors.get(alert_type, "#3b82f6"),
                    "description": alert.get("description", ""),
                    "packet_count": alert.get("packet_count", 0),
                })

        nodes = list(nodes_set.values())
        return {"nodes": nodes, "edges": edges_list}

    def clear_alerts(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM alerts")
        conn.commit()
        conn.close()
