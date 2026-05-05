"""
Data loading utilities for security event ingestion.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List

logger = logging.getLogger(__name__)


class DataLoader:
    """Load, normalize, and validate security events from JSON or CSV files."""

    DEFAULT_EVENT = {
        "user": "unknown",
        "ip": "0.0.0.0",
        "action": "unknown",
        "failed_attempts": 0,
        "geographical_anomaly": False,
        "new_device": False,
        "malware_detected": False,
        "data_transferred_mb": 0.0,
        "is_new_user": False,
        "user_history_violations": 0,
        "hour": 12,
        "connection_attempts": 1,
        "timestamp": None,
    }

    def __init__(self, sample_data_path: str | None = None):
        default_path = Path(__file__).resolve().parent.parent / "data" / "sample_events.json"
        self.sample_data_path = Path(sample_data_path) if sample_data_path else default_path

    def load_events(self, source: str | Path) -> List[Dict[str, Any]]:
        """Load events from a JSON, JSONL, or CSV file."""
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Event source not found: {path}")

        suffix = path.suffix.lower()
        if suffix == ".json":
            return self._load_json(path)
        if suffix == ".jsonl":
            return self._load_jsonl(path)
        if suffix == ".csv":
            return self._load_csv(path)

        raise ValueError(f"Unsupported file format: {path.suffix}")

    def load_sample_events(self) -> List[Dict[str, Any]]:
        """Load bundled sample events."""
        return self.load_events(self.sample_data_path)

    def normalize_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize a partially populated event into the expected backend shape."""
        normalized = dict(self.DEFAULT_EVENT)
        normalized.update(event or {})

        normalized["failed_attempts"] = int(normalized.get("failed_attempts", 0) or 0)
        normalized["data_transferred_mb"] = float(normalized.get("data_transferred_mb", 0.0) or 0.0)
        normalized["user_history_violations"] = int(
            normalized.get("user_history_violations", 0) or 0
        )
        normalized["hour"] = int(normalized.get("hour", 12) or 12)
        normalized["connection_attempts"] = int(normalized.get("connection_attempts", 1) or 1)

        for key in ("geographical_anomaly", "new_device", "malware_detected", "is_new_user"):
            normalized[key] = self._to_bool(normalized.get(key, False))

        if not normalized.get("timestamp"):
            normalized["timestamp"] = None

        normalized["interaction_feature"] = float(
            normalized["failed_attempts"] * normalized["connection_attempts"]
        )
        return normalized

    def validate_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Validate and normalize a single event."""
        normalized = self.normalize_event(event)

        if not normalized["user"]:
            raise ValueError("Event is missing 'user'")
        if not normalized["ip"]:
            raise ValueError("Event is missing 'ip'")
        if normalized["hour"] < 0 or normalized["hour"] > 23:
            raise ValueError("'hour' must be between 0 and 23")
        if normalized["failed_attempts"] < 0:
            raise ValueError("'failed_attempts' cannot be negative")
        if normalized["data_transferred_mb"] < 0:
            raise ValueError("'data_transferred_mb' cannot be negative")

        return normalized

    def validate_events(self, events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Validate multiple events, dropping malformed entries."""
        valid_events: List[Dict[str, Any]] = []
        for index, event in enumerate(events):
            try:
                valid_events.append(self.validate_event(event))
            except Exception as exc:
                logger.warning("Skipping invalid event %s: %s", index, exc)
        return valid_events

    def _load_json(self, path: Path) -> List[Dict[str, Any]]:
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)

        if isinstance(payload, list):
            return self.validate_events(payload)
        if isinstance(payload, dict):
            items = payload.get("events", [])
            if not isinstance(items, list):
                raise ValueError("JSON file must contain a list or an 'events' list")
            return self.validate_events(items)
        raise ValueError("JSON payload must be an object or array")

    def _load_jsonl(self, path: Path) -> List[Dict[str, Any]]:
        events: List[Dict[str, Any]] = []
        with path.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    logger.warning("Skipping invalid JSONL line %s in %s: %s", line_no, path, exc)
        return self.validate_events(events)

    def _load_csv(self, path: Path) -> List[Dict[str, Any]]:
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            return self.validate_events(list(reader))

    @staticmethod
    def _to_bool(value: Any) -> bool:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "y", "on"}
        return False
