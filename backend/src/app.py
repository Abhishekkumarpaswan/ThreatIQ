"""
Flask API for the cyber threat intelligence backend.
"""

from __future__ import annotations

import os
import logging
import threading
import time
from copy import deepcopy
from itertools import cycle
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, jsonify, request
from flask_cors import CORS

from .detection import ThreatDetector
from .kg import KnowledgeGraph
from .loader import DataLoader
from .ml_model import ThreatPredictor

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

data_loader = DataLoader()
predictor = ThreatPredictor()
detector = ThreatDetector()
knowledge_graph = KnowledgeGraph()
_stream_thread_started = False
_stream_lock = threading.Lock()


def _json_payload() -> Dict[str, Any]:
    return request.get_json(silent=True) or {}


def _stream_enabled() -> bool:
    return os.getenv("ENABLE_EVENT_STREAM", "true").strip().lower() in {"1", "true", "yes", "on"}


def _stream_interval_seconds() -> float:
    try:
        return max(0.5, float(os.getenv("EVENT_STREAM_INTERVAL_SECONDS", "2")))
    except ValueError:
        return 2.0


def _build_stream_event(event: Dict[str, Any]) -> Dict[str, Any]:
    streamed_event = deepcopy(event)
    streamed_event["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return streamed_event


def _event_stream_worker() -> None:
    try:
        events = data_loader.load_sample_events()
        if not events:
            logger.warning("Event stream did not start because no seed events were found")
            return

        interval = _stream_interval_seconds()
        logger.info("Starting background event stream with %s seed events every %.1f seconds", len(events), interval)

        for seed_event in cycle(events):
            try:
                _analyze_event(_build_stream_event(seed_event))
            except Exception:
                logger.exception("Background event stream failed to analyze an event")
            time.sleep(interval)
    except Exception:
        logger.exception("Background event stream failed to start")


def _ensure_event_stream_started() -> None:
    global _stream_thread_started
    if _stream_thread_started or not _stream_enabled():
        return

    with _stream_lock:
        if _stream_thread_started:
            return
        thread = threading.Thread(target=_event_stream_worker, name="event-stream", daemon=True)
        thread.start()
        _stream_thread_started = True


def _analyze_event(event: Dict[str, Any]) -> Dict[str, Any]:
    normalized = data_loader.validate_event(event)
    ml_score = predictor.predict(normalized)
    analysis = detector.analyze_event(normalized, ml_score=ml_score)
    analysis["ml_threat_score"] = round(float(ml_score), 4)
    record = knowledge_graph.store_analysis(normalized, analysis)

    return {
        "event_id": record["event_id"],
        "threat_type": analysis["threat_type"],
        "risk_level": analysis["risk_level"],
        "confidence": analysis["confidence"],
        "ml_threat_score": analysis["ml_threat_score"],
        "reasoning": analysis["reasoning"],
        "recommendations": analysis["recommendations"],
    }


@app.get("/api/health")
def health() -> Any:
    _ensure_event_stream_started()
    sample_events = 0
    sample_path = Path(data_loader.sample_data_path)
    if sample_path.exists():
        try:
            sample_events = len(data_loader.load_sample_events())
        except Exception:
            sample_events = 0

    return jsonify(
        {
            "status": "ok",
            "service": "cyber-threat-intelligence-api",
            "storage_backend": knowledge_graph.backend,
            "models_loaded": predictor.is_fitted,
            "sample_events": sample_events,
            "event_stream_enabled": _stream_enabled(),
            "event_stream_interval_seconds": _stream_interval_seconds(),
        }
    )


@app.post("/api/analyze-event")
@app.post("/api/analyze")
def analyze_event() -> Any:
    try:
        result = _analyze_event(_json_payload())
        return jsonify(result)
    except Exception as exc:
        logger.exception("Event analysis failed")
        return jsonify({"error": str(exc)}), 400


@app.get("/api/recent-alerts")
def recent_alerts() -> Any:
    _ensure_event_stream_started()
    limit = request.args.get("limit", default=50, type=int)
    return jsonify({"alerts": knowledge_graph.get_recent_alerts(limit=limit)})


@app.post("/api/predict-attacks")
def predict_attacks() -> Any:
    payload = _json_payload()
    user = payload.get("user")
    if not user:
        return jsonify({"error": "Field 'user' is required"}), 400

    time_window_hours = int(payload.get("time_window_hours", 6) or 6)
    user_events = knowledge_graph.get_user_events(user, time_window_hours=time_window_hours)

    if not user_events:
        try:
            user_events = [
                data_loader.validate_event(event)
                for event in data_loader.load_sample_events()
                if event.get("user") == user
            ]
        except Exception:
            user_events = []

    predictions = predictor.predict_attacks(user_events)
    prediction_labels = [item["attack_type"] for item in predictions]

    return jsonify(
        {
            "user": user,
            "time_window_hours": time_window_hours,
            "predicted_attacks": prediction_labels,
            "predictions": predictions,
            "event_count": len(user_events),
        }
    )


@app.get("/api/knowledge-graph/threat-intelligence")
@app.get("/api/threat-intelligence")
def threat_intelligence() -> Any:
    return jsonify(knowledge_graph.get_threat_intelligence())


@app.get("/api/user-profile/<string:user>")
@app.get("/api/user-profile")
def user_profile(user: str | None = None) -> Any:
    target_user = user or request.args.get("user")
    if not target_user:
        return jsonify({"error": "User is required"}), 400
    return jsonify(knowledge_graph.get_user_profile(target_user))


@app.post("/api/detect-anomalies")
def detect_anomalies() -> Any:
    payload = _json_payload()
    events: List[Dict[str, Any]] = payload.get("events", [])
    valid_events = data_loader.validate_events(events)

    enriched_events = []
    for event in valid_events:
        event["ml_threat_score"] = predictor.predict(event)
        enriched_events.append(event)

    return jsonify(detector.detect_anomalies(enriched_events))


@app.post("/api/bulk-load")
def bulk_load() -> Any:
    payload = _json_payload()
    events = payload.get("events")
    source = payload.get("source")

    try:
        if source:
            events = data_loader.load_events(source)
        elif isinstance(events, list):
            events = data_loader.validate_events(events)
        else:
            return jsonify({"error": "Provide either 'events' or 'source'"}), 400

        results = [_analyze_event(event) for event in events]
        return jsonify({"loaded": len(results), "results": results})
    except Exception as exc:
        logger.exception("Bulk load failed")
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    _ensure_event_stream_started()
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
