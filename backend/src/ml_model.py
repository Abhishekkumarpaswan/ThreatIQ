"""
Machine Learning Threat Prediction Engine
Ensemble model combining Random Forest and Gradient Boosting
"""

import numpy as np
import pickle
import os
import logging
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.utils.validation import check_is_fitted

logger = logging.getLogger(__name__)


class ThreatPredictor:
    """ML-based threat prediction using ensemble methods"""
    
    def __init__(self):
        """Initialize threat predictor with ensemble models"""
        self.rf_model = None
        self.gb_model = None
        self.scaler = StandardScaler()
        self.is_fitted = False
        self.models_dir = Path(__file__).resolve().parent.parent / 'models'
        
        # Create models directory if it doesn't exist
        os.makedirs(self.models_dir, exist_ok=True)
        
        # Try to load pre-trained models
        self._load_models()
    
    def _initialize_models(self):
        """Initialize Random Forest and Gradient Boosting classifiers"""
        self.rf_model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            random_state=42,
            n_jobs=-1
        )
        
        self.gb_model = GradientBoostingClassifier(
            n_estimators=100,
            learning_rate=0.1,
            max_depth=5,
            random_state=42
        )
    
    def extract_features(self, event: dict) -> np.ndarray:
        """
        Extract 10-dimensional feature vector from security event
        
        Features:
        0: failed_attempts
        1: data_transferred_mb
        2: geographical_anomaly
        3: new_device
        4: is_new_user
        5: user_history_violations
        6: hour
        7: malware_detected
        8: interaction_feature
        9: connection_attempts
        """
        features = [
            float(event.get('failed_attempts', 0)),
            float(event.get('data_transferred_mb', 0)),
            float(event.get('geographical_anomaly', 0)),
            float(event.get('new_device', 0)),
            float(event.get('is_new_user', 0)),
            float(event.get('user_history_violations', 0)),
            float(event.get('hour', 12)),
            float(event.get('malware_detected', 0)),
            float(event.get('interaction_feature', 0)),
            float(event.get('connection_attempts', 0))
        ]
        
        return np.array(features, dtype=np.float32).reshape(1, -1)
    
    def train(self, X_train: np.ndarray, y_train: np.ndarray) -> bool:
        """
        Train ML models on security event data
        
        Args:
            X_train: Feature matrix (N, 10)
            y_train: Labels (N,) - 0=normal, 1=threat
            
        Returns:
            True if training successful, False otherwise
        """
        try:
            # Validate input
            if len(X_train) < 2:
                logger.error("Training requires at least 2 samples")
                return False
            
            if X_train.shape[1] != 10:
                logger.error(f"Expected 10 features, got {X_train.shape[1]}")
                return False
            
            # Initialize models
            self._initialize_models()
            
            # Fit scaler
            X_scaled = self.scaler.fit_transform(X_train)
            
            # Train models
            self.rf_model.fit(X_scaled, y_train)
            self.gb_model.fit(X_scaled, y_train)
            
            self.is_fitted = True
            
            # Save models
            self._save_models()
            
            logger.info(f"✓ Models trained on {len(X_train)} samples")
            return True
            
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            return False
    
    def predict(self, features: np.ndarray) -> float:
        """
        Predict threat score for a security event
        
        Args:
            features: Feature vector (1, 10) or feature dict
            
        Returns:
            Threat score (0.0-1.0)
        """
        try:
            # Check if models are fitted
            try:
                check_is_fitted(self.rf_model)
                check_is_fitted(self.gb_model)
            except Exception:
                logger.warning("Models not trained yet, returning neutral score")
                return 0.5
            
            # Handle dict input
            if isinstance(features, dict):
                features = self.extract_features(features)
            
            # Ensure correct shape
            if features.shape[0] == 10:
                features = features.reshape(1, -1)
            
            # Scale features
            try:
                features_scaled = self.scaler.transform(features)
            except:
                features_scaled = self.scaler.fit_transform(features)
            
            # Get predictions from both models
            rf_pred = self.rf_model.predict_proba(features_scaled)[0][1]
            gb_pred = self.gb_model.predict_proba(features_scaled)[0][1]
            
            # Average predictions
            ml_score = (rf_pred + gb_pred) / 2.0
            
            # Apply heuristics
            final_score = self._apply_heuristics(features[0], ml_score)
            
            # Clamp to 0-1 range
            return float(np.clip(final_score, 0.0, 1.0))
            
        except Exception as e:
            logger.error(f"Prediction failed: {e}")
            return 0.5
    
    def _apply_heuristics(self, features: np.ndarray, ml_score: float) -> float:
        """
        Apply heuristic rules to blend with ML score
        
        Weighting: 40% ML + 60% rules
        """
        rule_score = 0.0
        
        # Rule 1: Failed attempts (threshold: >10)
        if features[0] > 10:
            rule_score += 0.15
        
        # Rule 2: Geographical anomaly
        if features[2] > 0.5:
            rule_score += 0.20
        
        # Rule 3: New user + failed attempts
        if features[4] > 0.5 and features[0] > 5:
            rule_score += 0.10
        
        # Rule 4: Malware detected
        if features[7] > 0.5:
            rule_score += 0.25
        
        # Rule 5: Suspicious time (night hours: 22-5)
        hour = int(features[6])
        if hour >= 22 or hour <= 5:
            if features[1] > 20:  # Large data transfer
                rule_score += 0.10
        
        # Rule 6: Privilege escalation indicators
        if features[5] > 3:
            rule_score += 0.15
        
        # Blend scores: 40% ML, 60% rules
        final_score = (0.4 * ml_score) + (0.6 * rule_score)
        
        return final_score
    
    def predict_attacks(self, user_events: list) -> list:
        """
        Predict potential attack patterns from user event history
        
        Args:
            user_events: List of user security events
            
        Returns:
            List of predicted attacks with confidence scores
        """
        predicted_attacks = []
        
        if len(user_events) == 0:
            return predicted_attacks
        
        # Analyze event sequence
        threat_scores = []
        for event in user_events:
            score = self.predict(event)
            threat_scores.append(score)
        
        # Detect patterns
        high_threat_events = [e for s, e in zip(threat_scores, user_events) if s > 0.7]
        
        if len(high_threat_events) >= 3:
            predicted_attacks.append({
                'attack_type': 'brute_force_attempt',
                'confidence': min(0.95, len(high_threat_events) * 0.15),
                'events': len(high_threat_events)
            })
        
        # Check for data exfiltration
        data_transfers = [e.get('data_transferred_mb', 0) for e in user_events]
        if sum(data_transfers) > 100:
            predicted_attacks.append({
                'attack_type': 'data_exfiltration',
                'confidence': 0.8,
                'total_mb': sum(data_transfers)
            })
        
        return predicted_attacks
    
    def _save_models(self):
        """Save trained models to disk"""
        try:
            with open(self.models_dir / 'rf_model.pkl', 'wb') as f:
                pickle.dump(self.rf_model, f)
            
            with open(self.models_dir / 'gb_model.pkl', 'wb') as f:
                pickle.dump(self.gb_model, f)
            
            with open(self.models_dir / 'scaler.pkl', 'wb') as f:
                pickle.dump(self.scaler, f)
            
            logger.info("✓ Models saved to %s", self.models_dir)
        except Exception as e:
            logger.warning(f"Failed to save models: {e}")

    def save_models(self):
        """Public wrapper for model persistence."""
        self._save_models()
    
    def _load_models(self):
        """Load pre-trained models from disk"""
        try:
            rf_path = self.models_dir / 'rf_model.pkl'
            gb_path = self.models_dir / 'gb_model.pkl'
            scaler_path = self.models_dir / 'scaler.pkl'
            
            if rf_path.exists():
                with open(rf_path, 'rb') as f:
                    self.rf_model = pickle.load(f)
                
                with open(gb_path, 'rb') as f:
                    self.gb_model = pickle.load(f)
                
                with open(scaler_path, 'rb') as f:
                    self.scaler = pickle.load(f)
                
                self.is_fitted = True
                logger.info("✓ Pre-trained models loaded")
        except Exception as e:
            logger.debug(f"No pre-trained models found: {e}")

    def load_models(self):
        """Public wrapper for loading persisted models."""
        self._load_models()
        return self.is_fitted
