"""
Knowledge graph storage with Neo4j and in-memory fallback.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from dotenv import load_dotenv
from neo4j import GraphDatabase

logger = logging.getLogger(__name__)


class KnowledgeGraph:
    """Persist and query threat intelligence using Neo4j when available."""

    def __init__(self) -> None:
        load_dotenv(Path(__file__).resolve().parent.parent / ".env")
        self.driver = None
        self.memory_events: List[Dict[str, Any]] = []
        self.backend = "memory"
        self._connect()

    def close(self) -> None:
        if self.driver is not None:
            self.driver.close()

    def store_analysis(self, event: Dict[str, Any], analysis: Dict[str, Any]) -> Dict[str, Any]:
        record = {
            "event_id": event.get("event_id") or str(uuid4()),
            "timestamp": event.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            "user": event.get("user", "unknown"),
            "ip": event.get("ip", "0.0.0.0"),
            "action": event.get("action", "unknown"),
            "threat_type": analysis.get("threat_type", "Unknown"),
            "risk_level": analysis.get("risk_level", "Low"),
            "confidence": float(analysis.get("confidence", 0.0) or 0.0),
            "ml_threat_score": float(analysis.get("ml_threat_score", 0.0) or 0.0),
            "reasoning": analysis.get("reasoning", []),
            "recommendations": analysis.get("recommendations", []),
        }

        self.memory_events.append(record)
        if len(self.memory_events) > 1000:
            self.memory_events = self.memory_events[-1000:]

        if self.driver is not None:
            try:
                with self.driver.session() as session:
                    session.run(
                        """
                        MERGE (u:User {name: $user})
                        MERGE (ip:IP {address: $ip})
                        MERGE (evt:Event {id: $event_id})
                        SET evt.timestamp = $timestamp,
                            evt.action = $action,
                            evt.threat_type = $threat_type,
                            evt.risk_level = $risk_level,
                            evt.confidence = $confidence,
                            evt.ml_threat_score = $ml_threat_score
                        MERGE (a:Attack {type: $threat_type})
                        MERGE (u)-[:ACCESSED_FROM]->(ip)
                        MERGE (u)-[:PERFORMED]->(evt)
                        MERGE (ip)-[:INVOLVED_IN]->(evt)
                        MERGE (evt)-[:DETECTED_AS]->(a)
                        """,
                        **record,
                    )
            except Exception as exc:
                logger.warning("Neo4j insert failed, continuing with memory store: %s", exc)

        return record

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))

        if self.driver is not None:
            try:
                with self.driver.session() as session:
                    result = session.run(
                        """
                        MATCH (u:User)-[:PERFORMED]->(evt:Event)-[:DETECTED_AS]->(a:Attack)
                        OPTIONAL MATCH (u)-[:ACCESSED_FROM]->(ip:IP)
                        RETURN evt.id AS event_id,
                               evt.timestamp AS timestamp,
                               u.name AS user,
                               ip.address AS ip,
                               evt.action AS action,
                               a.type AS threat_type,
                               evt.risk_level AS risk_level,
                               evt.confidence AS confidence,
                               evt.ml_threat_score AS ml_threat_score
                        ORDER BY evt.timestamp DESC
                        LIMIT $limit
                        """,
                        limit=limit,
                    )
                    return [dict(record) for record in result]
            except Exception as exc:
                logger.warning("Neo4j query failed, using memory alerts: %s", exc)

        return list(reversed(self.memory_events[-limit:]))

    def get_threat_intelligence(self) -> Dict[str, Any]:
        alerts = self.get_recent_alerts(limit=500)
        counts: Dict[str, int] = {}
        for alert in alerts:
            threat_type = alert.get("threat_type", "Unknown")
            counts[threat_type] = counts.get(threat_type, 0) + 1

        threats = [
            {"threat_type": threat_type, "count": count}
            for threat_type, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        ]
        return {
            "backend": self.backend,
            "threats": threats,
            "total_threats": len(threats),
            "total_events": len(alerts),
        }

    def get_user_profile(self, user: str) -> Dict[str, Any]:
        alerts = [event for event in self.get_recent_alerts(limit=1000) if event.get("user") == user]
        unique_ips = sorted({event.get("ip") for event in alerts if event.get("ip")})
        total_attacks = sum(1 for event in alerts if event.get("risk_level") in {"High", "Critical"})
        max_confidence = max((float(event.get("confidence", 0.0) or 0.0) for event in alerts), default=0.0)

        return {
            "user": user,
            "total_events": len(alerts),
            "unique_ips": len(unique_ips),
            "ips": unique_ips,
            "total_attacks": total_attacks,
            "risk_profile": self._risk_profile(max_confidence),
        }

    def get_user_events(self, user: str, time_window_hours: int = 6) -> List[Dict[str, Any]]:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, int(time_window_hours)))
        events = []
        for event in self.get_recent_alerts(limit=1000):
            if event.get("user") != user:
                continue
            timestamp = self._parse_timestamp(event.get("timestamp"))
            if timestamp is None or timestamp >= cutoff:
                events.append(event)
        return events

    def _connect(self) -> None:
        uri = os.getenv("NEO4J_URI", "neo4j://127.0.0.1:7687")
        user = os.getenv("NEO4J_USER", "neo4j")
        password = os.getenv("NEO4J_PASSWORD", "password")

        candidate_uris = [uri]
        if uri.startswith("neo4j://"):
            candidate_uris.append(uri.replace("neo4j://", "bolt://", 1))

        last_error = None
        for candidate_uri in candidate_uris:
            try:
                driver = GraphDatabase.driver(candidate_uri, auth=(user, password))
                with driver.session() as session:
                    session.run("RETURN 1").consume()
                self.driver = driver
                self.backend = "neo4j"
                if candidate_uri != uri:
                    logger.info("Neo4j connected using fallback URI: %s", candidate_uri)
                return
            except Exception as exc:
                last_error = exc
        
        self.driver = None
        self.backend = "memory"
        logger.warning("Neo4j unavailable, using in-memory graph: %s", last_error)

    @staticmethod
    def _risk_profile(max_confidence: float) -> str:
        if max_confidence >= 0.85:
            return "high"
        if max_confidence >= 0.6:
            return "medium"
        return "low"

    @staticmethod
    def _parse_timestamp(value: Optional[str]) -> Optional[datetime]:
        if not value:
            return None
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except Exception:
            return None
