# 🛡️ Cyber Threat Intelligence Platform (MVP)

Neuro-Symbolic AI-powered threat detection and prediction system using a knowledge base-first approach. Combines symbolic reasoning (rule-based logic) with neural networks (ML models) for superior threat detection.

## Features

### 🎯 Core Capabilities

- **Neuro-Symbolic Threat Detection**: Hybrid approach combining rule-based logic with ML predictions
- **Real-Time Event Analysis**: Analyze security events instantly
- **Attack Prediction**: ML-based forecasting of likely future attacks
- **Knowledge Graph Integration**: Neo4j for threat pattern discovery and correlation
- **User Behavior Baseline**: Detect anomalies vs. normal activity patterns
- **Risk Scoring**: Multi-factor threat assessment

### 🔍 Threat Detection

- **Brute Force Attacks**: Failed login attempt detection
- **Impossible Travel**: Geographic anomaly detection
- **Data Exfiltration**: Unusual data transfer monitoring
- **Privilege Escalation**: Unauthorized permission elevation
- **Malware Detection**: Known signature detection
- **Account Compromise**: Multi-factor behavioral analysis

### 📊 Analytics & Intelligence

- Threat intelligence aggregation
- User security profiles
- Attack pattern analysis
- Risk trending
- Behavioral anomaly detection

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Frontend (Vue/React)                  │
│    Dashboard | Analysis | Predictions | Intelligence   │
└─────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────┐
│               Flask REST API (Python)                   │
│   /api/analyze-event | /api/predict-attacks | /api/... │
└─────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────┐
│          Neuro-Symbolic AI Core                         │
│  ┌──────────────────┐  ┌──────────────────┐            │
│  │ Symbolic Reasoning│  │ ML Model Ensemble│            │
│  │  (Rule Engine)   │  │ (RF + Gradient   │            │
│  │                  │  │  Boosting)       │            │
│  └──────────────────┘  └──────────────────┘            │
└─────────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────────┐
│         Knowledge Graph & Data Layer                    │
│  ┌──────────────────┐  ┌──────────────────┐            │
│  │  Neo4j KG        │  │  Event Storage   │            │
│  │ (Threats, Users, │  │  (MongoDB/      │            │
│  │  IPs, Patterns)  │  │   PostgreSQL)    │            │
│  └──────────────────┘  └──────────────────┘            │
└─────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Prerequisites

- Python 3.8+
- Node.js 14+ (optional, for React frontend)
- Neo4j 4.0+ (for knowledge graph)
- Docker (optional, for containerization)

### Installation

#### 1. Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set environment variables
export NEO4J_URI=bolt://localhost:7687
export NEO4J_USER=neo4j
export NEO4J_PASSWORD=password

# Run Flask app
cd ..
python -m backend.src.app
```

Backend will run on `http://localhost:5000`

#### 2. Frontend Setup (Vanilla JS - No build needed)

```bash
cd frontend

# Start simple HTTP server
python -m http.server 8000
# Or use Node:
npx http-server -p 8000
```

Frontend will run on `http://localhost:8000`

#### 3. Neo4j Setup (Optional but Recommended)

```bash
# Using Docker
docker run \
  --name neo4j \
  -p 7687:7687 \
  -p 7474:7474 \
  -e NEO4J_AUTH=neo4j/password \
  neo4j:latest

# Access Neo4j Browser at http://localhost:7474
```

---

## API Endpoints

### Analysis

```bash
# Analyze a security event
POST /api/analyze-event
Content-Type: application/json

{
  "user": "john_doe",
  "ip": "192.168.1.100",
  "action": "login_attempt",
  "failed_attempts": 5,
  "geographical_anomaly": false,
  "new_device": false,
  "malware_detected": false,
  "data_transferred_mb": 100,
  "is_new_user": false,
  "user_history_violations": 0,
  "hour": 14,
  "connection_attempts": 1,
  "timestamp": "2026-04-11T14:30:00Z"
}

Response:
{
  "event_id": "uuid",
  "threat_type": "Brute Force Attack",
  "risk_level": "High",
  "confidence": 0.85,
  "ml_threat_score": 0.72,
  "reasoning": [...],
  "recommendations": [...]
}
```

### Predictions

```bash
# Predict attacks for a user
POST /api/predict-attacks
Content-Type: application/json

{
  "user": "john_doe",
  "time_window_hours": 6
}

Response:
{
  "user": "john_doe",
  "predicted_attacks": [
    {
      "attack_type": "Brute Force Attack",
      "probability": 0.85,
      "timeframe": "Next 6-12 hours",
      "severity": "High"
    }
  ]
}
```

### Intelligence

```bash
# Get threat intelligence
GET /api/knowledge-graph/threat-intelligence

Response:
{
  "threats": [
    {
      "threat_type": "Brute Force Attack",
      "count": 15
    }
  ],
  "total_threats": 5
}
```

### User Profile

```bash
# Get user security profile
GET /api/user-profile/{username}

Response:
{
  "user": "john_doe",
  "total_events": 245,
  "unique_ips": 3,
  "total_attacks": 2,
  "risk_profile": "medium"
}
```

---

## System Components

### 1. **Neuro-Symbolic AI** (`backend/src/detection.py`)

**Symbolic Reasoning Module**:

- Rule-based threat detection
- 6 core threat rules:
  - Brute force (5+ failed attempts)
  - Impossible travel (geo anomaly + 2 hour gap)
  - Suspicious time (4-5 AM logins)
  - Privilege escalation
  - Data exfiltration (>1000MB)
  - Malware signature detection

**Features**:

- Weighted signal combination (60% rules, 40% context)
- Contextual risk analysis
- Human-readable reasoning
- Threat type classification
- Response recommendations

### 2. **ML Model** (`backend/src/ml_model.py`)

**Algorithm**: Ensemble learning

- **Random Forest**: 100 trees, max depth 15
- **Gradient Boosting**: 100 estimators, learning rate 0.1

**Features** (10-dimensional):

1. Failed attempts
2. Data transferred (MB)
3. Geographical anomaly
4. New device
5. New user
6. History violations
7. Hour of day
8. Malware detected
9. Interaction feature
10. Connection attempts

**Output**: Threat score (0.0-1.0)

### 3. **Knowledge Graph** (`backend/src/kg.py`)

**Nodes**:

- Users
- IP Addresses
- Events
- Attacks

**Relationships**:

- USER → ACCESSED_FROM → IP
- USER → PERFORMED → EVENT
- IP → INVOLVED_IN → EVENT
- EVENT → DETECTED_AS → ATTACK

**Queries**:

- User activity timeline
- Geographic patterns
- Attack correlations
- Threat pattern aggregation

### 4. **Data Management** (`backend/src/loader.py`)

**Supported Formats**: CSV, JSON

**Features**:

- Batch event loading
- Event validation
- Sample data generation
- Format auto-detection

---

## Configuration

### Environment Variables

```bash
# Neo4j Connection
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=password

# Flask
FLASK_ENV=development
FLASK_DEBUG=True

# ML Models
MODEL_PATH=./models
```

### Threshold Configuration

Edit in `detection.py`:

```python
self.thresholds = {
    "normal_login_failures": 3,
    "suspicious_login_failures": 5,
    "critical_login_failures": 10,
    "normal_data_transfer_mb": 500,
    "suspicious_data_transfer_mb": 1000,
}
```

---

## Training & Optimization

### Training ML Models

```python
from backend.src.ml_model import ThreatPredictor
import numpy as np

# Load training data
X_train = np.array([...])  # Features
y_train = np.array([...])  # Labels (0 or 1)

predictor = ThreatPredictor()
predictor.train(X_train, y_train)
predictor.save_models()
```

### Evaluating Performance

```python
from sklearn.metrics import accuracy_score, precision_score, confusion_matrix

predictions = predictor.predict(test_data)
print(f"Accuracy: {accuracy_score(y_test, predictions)}")
print(f"Precision: {precision_score(y_test, predictions)}")
print(f"Confusion Matrix:\n{confusion_matrix(y_test, predictions)}")
```

---

## Data Collection Priority

### Immediate (Week 1)

1. ✅ User login events (auth logs)
2. ✅ Failed login attempts
3. ✅ IP addresses
4. ✅ User devices

### Short-term (Week 2-3)

5. Data access logs
6. Geographic data (IP geolocation)
7. User profiles (roles, departments)
8. File transfer volumes

### Medium-term (Month 2)

9. Behavioral baselines (30+ days clean activity)
10. Threat intelligence feeds
11. Historical incident data
12. Device profiles

### Long-term (Month 3+)

13. Network anomalies
14. Malware detection data
15. Advanced behavioral patterns
16. Industry threat intelligence

**See `DATA_COLLECTION_GUIDE.md` for comprehensive data requirements**

---

## Testing

### Manual Testing

```bash
# Test health check
curl http://localhost:5000/api/health

# Test event analysis
curl -X POST http://localhost:5000/api/analyze-event \
  -H "Content-Type: application/json" \
  -d '{
    "user": "test_user",
    "ip": "192.168.1.100",
    "action": "login_attempt",
    "failed_attempts": 8,
    "geographical_anomaly": true,
    "data_transferred_mb": 0,
    "new_device": false,
    "malware_detected": false,
    "is_new_user": false,
    "user_history_violations": 0,
    "hour": 3,
    "connection_attempts": 1,
    "timestamp": "2026-04-11T03:00:00Z"
  }'
```

### Using Sample Data

```python
from backend.src.loader import DataLoader

# Generate sample data
sample_events = DataLoader.generate_sample_data()
print(sample_events)
```

---

## Performance Metrics

### Expected Performance (with validated data)

- **Detection Accuracy**: 95-99%
- **False Positive Rate**: 2-5%
- **Response Time**: <200ms per event
- **Model Training Time**: 5-15 minutes
- **Throughput**: 1000+ events/second

### Optimization Tips

1. Increase ensemble size for better accuracy
2. Reduce false positives with threshold tuning
3. Use GPU acceleration for large datasets
4. Implement caching for repeat users
5. Batch process events for throughput

---

## Scaling to Production

### Multi-instance Deployment

```yaml
# Docker Compose example
services:
  backend:
    image: threat-intel:latest
    ports:
      - "5000:5000"
    environment:
      - NEO4J_URI=bolt://neo4j:7687

  neo4j:
    image: neo4j:latest
    ports:
      - "7687:7687"

  frontend:
    image: threat-intel-frontend:latest
    ports:
      - "8000:8000"
```

### Database Optimization

- Index critical fields (user, ip, timestamp)
- Use graph indexes for Neo4j queries
- Implement data archiving for old events
- Use connection pooling

### Monitoring

- Add prometheus metrics
- Set up ELK stack for logs
- Alert on degraded performance
- Track model accuracy over time

---

## Limitations & Future Work

### Current Limitations

- Rules are hardcoded (should be configurable in DB)
- Single Neo4j instance (no clustering)
- Basic ML models (can use deep learning)
- No real-time streaming (batch processing)
- Limited threat types (6 core + generic)

### Roadmap

- [ ] Transfer learning from pre-trained models
- [ ] Real-time stream processing (Kafka)
- [ ] Advanced anomaly detection (Isolation Forest, LOF)
- [ ] Graph neural networks for pattern detection
- [ ] Federated learning across organizations
- [ ] Explainable AI (SHAP, LIME)
- [ ] Automated incident response
- [ ] Mobile app for alerts

---

## Troubleshooting

### Neo4j Connection Failed

```bash
# Check if Neo4j is running
curl http://localhost:7474

# Verify credentials
NEO4J_USER=neo4j NEO4J_PASSWORD=password
```

### CORS Issues

Add to `app.py`:

```python
from flask_cors import CORS
CORS(app, resources={r"/api/*": {"origins": "*"}})
```

### Model Not Found

```python
# Download or train models first
from backend.src.ml_model import ThreatPredictor
predictor = ThreatPredictor()
predictor.load_models()  # Will use initialized models if missing
```

---

## Contributing

1. Fork the repository
2. Create feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit changes (`git commit -m 'Add AmazingFeature'`)
4. Push to branch (`git push origin feature/AmazingFeature`)
5. Open Pull Request

---

## License

MIT License - See LICENSE file

---

## Support & Documentation

- **Data Collection**: See `DATA_COLLECTION_GUIDE.md`
- **API Reference**: See `backend/src/app.py`
- **ML Documentation**: See `backend/src/ml_model.py`
- **Knowledge Graph**: See `backend/src/kg.py`
- **Frontend Guide**: See `frontend/script.js`

---

## Contact

For questions or issues:

1. Check the documentation
2. Review the code comments
3. Open an issue on GitHub
4. Contact the security team

---

**Last Updated**: April 11, 2026  
**Version**: 1.0.0 - MVP Release
