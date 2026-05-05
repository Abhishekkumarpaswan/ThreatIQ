"""
Neuro-symbolic threat detection rules.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass(frozen=True)
class DetectionOutcome:
    threat_type: str
    risk_level: str
    confidence: float
    rule_score: float
    reasoning: List[str]
    recommendations: List[str]


class ThreatDetector:
    """Rule engine that blends symbolic detections with ML threat scores."""

    def __init__(self) -> None:
        self.thresholds = {
            "brute_force": 5,
            "critical_brute_force": 10,
            "suspicious_hour_start": 0,
            "suspicious_hour_end": 5,
            "high_data_transfer_mb": 1000,
        }

    def analyze_event(self, event: Dict[str, Any], ml_score: float = 0.5) -> Dict[str, Any]:
        matched_rules = self._evaluate_rules(event)
        rule_score = min(1.0, sum(rule["weight"] for rule in matched_rules))
        confidence = min(
            1.0,
            (0.7 * rule_score) + (0.3 * ml_score) + (0.1 if matched_rules else 0.0),
        )
        threat_type = self._select_threat_type(matched_rules, confidence)
        risk_level = self._risk_level(confidence)
        recommendations = self._recommendations(threat_type, risk_level)

        outcome = DetectionOutcome(
            threat_type=threat_type,
            risk_level=risk_level,
            confidence=confidence,
            rule_score=rule_score,
            reasoning=[rule["reason"] for rule in matched_rules] or ["No symbolic rules matched."],
            recommendations=recommendations,
        )
        return {
            "threat_type": outcome.threat_type,
            "risk_level": outcome.risk_level,
            "confidence": round(outcome.confidence, 4),
            "rule_score": round(outcome.rule_score, 4),
            "reasoning": outcome.reasoning,
            "recommendations": outcome.recommendations,
        }

    def detect_anomalies(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        anomalies = []
        for event in events:
            ml_score = float(event.get("ml_threat_score", 0.5))
            analysis = self.analyze_event(event, ml_score=ml_score)
            if analysis["confidence"] >= 0.65:
                anomalies.append(
                    {
                        "user": event.get("user", "unknown"),
                        "ip": event.get("ip", "0.0.0.0"),
                        "threat_type": analysis["threat_type"],
                        "risk_level": analysis["risk_level"],
                        "confidence": analysis["confidence"],
                    }
                )

        return {
            "total_events": len(events),
            "anomaly_count": len(anomalies),
            "anomalies": anomalies,
        }

    def _evaluate_rules(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        rules: List[Dict[str, Any]] = []
        failed_attempts = int(event.get("failed_attempts", 0) or 0)
        data_transferred_mb = float(event.get("data_transferred_mb", 0.0) or 0.0)
        geo_anomaly = bool(event.get("geographical_anomaly", False))
        new_device = bool(event.get("new_device", False))
        malware_detected = bool(event.get("malware_detected", False))
        hour = int(event.get("hour", 12) or 12)
        action = str(event.get("action", "")).lower()
        history_violations = int(event.get("user_history_violations", 0) or 0)

        if failed_attempts >= self.thresholds["critical_brute_force"]:
            rules.append(
                {
                    "type": "Brute Force Attack",
                    "weight": 0.45,
                    "reason": f"Detected {failed_attempts} failed authentication attempts.",
                }
            )
        elif failed_attempts >= self.thresholds["brute_force"]:
            rules.append(
                {
                    "type": "Brute Force Attack",
                    "weight": 0.3,
                    "reason": f"Repeated login failures exceeded threshold ({failed_attempts}).",
                }
            )

        if geo_anomaly and new_device:
            rules.append(
                {
                    "type": "Impossible Travel",
                    "weight": 0.3,
                    "reason": "Login originated from a geographic anomaly on a new device.",
                }
            )

        if hour >= 22 or hour <= self.thresholds["suspicious_hour_end"]:
            rules.append(
                {
                    "type": "Suspicious Time Activity",
                    "weight": 0.15,
                    "reason": f"Activity occurred during an unusual hour ({hour}:00).",
                }
            )

        if action == "privilege_escalation" or history_violations >= 3:
            rules.append(
                {
                    "type": "Privilege Escalation",
                    "weight": 0.35,
                    "reason": "Privilege escalation indicators or repeated policy violations found.",
                }
            )

        if action == "data_exfiltration" or data_transferred_mb >= self.thresholds["high_data_transfer_mb"]:
            rules.append(
                {
                    "type": "Data Exfiltration",
                    "weight": 0.45,
                    "reason": f"High outbound data volume detected ({data_transferred_mb:.1f} MB).",
                }
            )

        if malware_detected:
            rules.append(
                {
                    "type": "Malware Detection",
                    "weight": 0.4,
                    "reason": "Malware or malicious execution indicators were present.",
                }
            )

        return rules

    @staticmethod
    def _select_threat_type(rules: List[Dict[str, Any]], confidence: float) -> str:
        if not rules:
            return "Suspicious Activity" if confidence >= 0.55 else "No Threat Detected"
        return max(rules, key=lambda item: item["weight"])["type"]

    @staticmethod
    def _risk_level(confidence: float) -> str:
        if confidence >= 0.85:
            return "Critical"
        if confidence >= 0.7:
            return "High"
        if confidence >= 0.5:
            return "Medium"
        return "Low"

    @staticmethod
    def _recommendations(threat_type: str, risk_level: str) -> List[str]:
        recommendations = []
        if risk_level in {"Critical", "High"}:
            recommendations.append("Escalate to security operations for immediate review.")
            recommendations.append("Preserve relevant authentication, endpoint, and network logs.")

        if threat_type == "Brute Force Attack":
            recommendations.append("Temporarily lock the account and enforce MFA.")
        elif threat_type == "Impossible Travel":
            recommendations.append("Challenge the session and verify device trust.")
        elif threat_type == "Privilege Escalation":
            recommendations.append("Review recent role changes and privileged commands.")
        elif threat_type == "Data Exfiltration":
            recommendations.append("Inspect outbound transfers and isolate affected endpoints.")
        elif threat_type == "Malware Detection":
            recommendations.append("Run endpoint containment and malware triage procedures.")
        elif risk_level == "Low":
            recommendations.append("Continue monitoring for pattern escalation.")

        return recommendations
