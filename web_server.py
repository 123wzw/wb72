from flask import Flask, render_template, jsonify
from database import Database
import os


def create_app(db_path: str = "alerts.db") -> Flask:
    template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
    app = Flask(__name__, template_folder=template_dir)

    db = Database(db_path)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/alerts")
    def get_alerts():
        alerts = db.get_all_alerts()
        return jsonify(alerts)

    @app.route("/api/alerts/<alert_type>")
    def get_alerts_by_type(alert_type: str):
        alerts = db.get_alerts_by_type(alert_type)
        return jsonify(alerts)

    @app.route("/api/statistics")
    def get_statistics():
        stats = db.get_alert_statistics()
        return jsonify(stats)

    @app.route("/api/attack-graph")
    def get_attack_graph():
        graph = db.get_attack_graph()
        return jsonify(graph)

    return app
