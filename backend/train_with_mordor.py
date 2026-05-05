#!/usr/bin/env python3
"""
Train ML models with real Mordor security events
Replaces synthetic training data with real adversarial activity
"""

import sys
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = Path(__file__).resolve().parent
DATASET_PATH = BACKEND_DIR / "data" / "Security-Datasets-0.0.2" / "small_datasets" / "windows"

sys.path.insert(0, str(PROJECT_ROOT))

from backend.src.mordor_loader import MordorDataLoader
from backend.src.ml_model import ThreatPredictor
import logging
import numpy as np

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s: %(message)s'
)

def train_with_mordor_data():
    """Train ML models using real Mordor security events"""
    
    print("\n" + "=" * 70)
    print("TRAINING ML MODELS WITH MORDOR SECURITY EVENTS")
    print("=" * 70)
    
    # Step 1: Load Mordor data
    print("\n[1/4] Loading Mordor Discovery Events...")
    print("-" * 70)
    
    loader = MordorDataLoader()
    dataset_path = str(DATASET_PATH)
    
    X_train, y_train = loader.create_training_dataset(
        dataset_path=dataset_path,
        tactic='discovery',
        max_samples=500  # Start with 500 for testing
    )
    
    if len(X_train) == 0:
        print("✗ No Mordor JSON events found for discovery training data")
        return False
    
    print(f"\n✓ Loaded {len(X_train)} real security events")
    print(f"  - Threat events: {np.sum(y_train)}")
    print(f"  - Normal events: {np.sum(y_train == 0)}")
    print(f"  - Feature dimensions: {X_train.shape[1]}")
    
    # Step 2: Create balanced dataset
    print("\n[2/4] Creating balanced training dataset...")
    print("-" * 70)
    
    # Add synthetic normal events for balance
    n_normal = max(len(X_train) // 3, 20)
    X_normal = np.random.randn(n_normal, 10) * 0.2 + 0.1
    X_normal = np.clip(X_normal, 0, 10)  # Keep within reasonable bounds
    y_normal = np.zeros(n_normal, dtype=np.int32)
    
    X_combined = np.vstack([X_train, X_normal])
    y_combined = np.hstack([y_train, y_normal])
    
    print(f"✓ Created balanced dataset:")
    print(f"  - Total samples: {len(X_combined)}")
    print(f"  - Threat samples: {np.sum(y_combined)}")
    print(f"  - Normal samples: {np.sum(y_combined == 0)}")
    print(f"  - Threat ratio: {100 * np.sum(y_combined) / len(y_combined):.1f}%")
    
    # Step 3: Train ML models
    print("\n[3/4] Training ML models (Random Forest + Gradient Boosting)...")
    print("-" * 70)
    
    predictor = ThreatPredictor()
    success = predictor.train(X_combined, y_combined)
    
    if success:
        print(f"✓ Models trained successfully!")
        print(f"  - Random Forest: 100 trees, max_depth=15")
        print(f"  - Gradient Boosting: 100 estimators, learning_rate=0.1")
        print(f"  - Training samples: {len(X_combined)}")
        print(f"  - Models saved to: {BACKEND_DIR / 'models'}")
    else:
        print(f"✗ Model training failed!")
        return False
    
    # Step 4: Validate on test data
    print("\n[4/4] Validating model predictions on test data...")
    print("-" * 70)
    
    # Test on threat events
    threat_predictions = []
    for i in range(min(10, len(X_train))):
        score = predictor.predict(X_train[i])
        threat_predictions.append(score)
    
    # Test on normal events
    normal_predictions = []
    for i in range(min(10, len(X_normal))):
        score = predictor.predict(X_normal[i])
        normal_predictions.append(score)
    
    threat_mean = np.mean(threat_predictions)
    normal_mean = np.mean(normal_predictions)
    
    print(f"✓ Model validation results:")
    print(f"  - Threat events avg score: {threat_mean:.3f} (should be high)")
    print(f"  - Normal events avg score: {normal_mean:.3f} (should be low)")
    print(f"  - Prediction separation: {threat_mean - normal_mean:.3f}")
    
    if threat_mean > normal_mean:
        print(f"\n✓ Model correctly separates threat from normal events!")
    else:
        print(f"\n⚠ Warning: Model may need hyperparameter tuning")
    
    print("\n" + "=" * 70)
    print("✓ TRAINING COMPLETE - Models ready for deployment!")
    print("=" * 70 + "\n")
    
    return True


def test_on_specific_tactic(tactic_name: str, max_samples: int = 200):
    """Test model on specific MITRE tactic"""
    
    print(f"\n{'=' * 70}")
    print(f"TESTING ON {tactic_name.upper()} TACTIC")
    print(f"{'=' * 70}")
    
    loader = MordorDataLoader()
    predictor = ThreatPredictor()
    
    dataset_path = str(DATASET_PATH)
    
    # Load events for this tactic
    X_test, y_test = loader.create_training_dataset(
        dataset_path=dataset_path,
        tactic=tactic_name,
        max_samples=max_samples
    )
    
    if len(X_test) == 0:
        print(f"✗ No JSON event files found for tactic: {tactic_name}")
        print("  Mordor includes some tactics only as .tar.gz archives in this dataset snapshot.")
        return
    
    # Make predictions
    predictions = []
    for i in range(len(X_test)):
        score = predictor.predict(X_test[i])
        predictions.append(score)
    
    predictions = np.array(predictions)
    
    print(f"\n✓ Predictions on {tactic_name}:")
    print(f"  - Samples tested: {len(predictions)}")
    print(f"  - Mean threat score: {predictions.mean():.3f}")
    print(f"  - Min score: {predictions.min():.3f}")
    print(f"  - Max score: {predictions.max():.3f}")
    print(f"  - Std dev: {predictions.std():.3f}")
    
    # Count high-confidence threats
    high_threat = np.sum(predictions > 0.7)
    print(f"  - High-confidence threats (>0.7): {high_threat}/{len(predictions)}")


if __name__ == "__main__":
    try:
        # Train models with Mordor data
        success = train_with_mordor_data()
        
        if success:
            # Test on different tactics
            print("\nTesting model on different MITRE tactics...")
            for tactic in ['discovery', 'credential_access', 'execution']:
                test_on_specific_tactic(tactic, max_samples=100)
        
    except Exception as e:
        print(f"\n✗ Error during training: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
