#!/usr/bin/env python3
"""
Backend - Flask API for Cyber Threat Intelligence Platform

# Core Application Structure

## Main Files (Root)

- src/app.py Flask REST API server
- src/detection.py Neuro-Symbolic AI threat detection
- src/ml_model.py ML model training & prediction
- src/kg.py Neo4j Knowledge Graph integration
- requirements.txt Python dependencies
- .env.example Configuration template
- .env Environment config (git-ignored)

## Subdirectories

- tests/ Testing & diagnostic utilities
- utils/ Helper utilities (injector, loaders)
- data/ Test datasets & sample events
- models/ Trained ML model files (PKL)
- venv/ Python virtual environment

---

## Quick Start

### 1. Setup Environment

```bash
cp .env.example .env
# Edit .env with your Neo4j credentials
```

### 2. Run API Server

```bash
python -m backend.src.app
```

- Starts on http://localhost:5000
- Endpoints: /api/health, /api/analyze-event, etc.

### 3. Test Neo4j Connection

```bash
python tests/test_neo4j.py
```

### 4. Inject Test Events

```bash
python utils/injector.py
# Or with options:
python utils/injector.py --limit 10 --delay 2.0
```

---

## File Organization

```
backend/
├── 📁 src/
│   ├── 📄 app.py               Main Flask application
│   ├── 📄 detection.py         Threat detection logic
│   ├── 📄 ml_model.py          ML models
│   ├── 📄 kg.py                Neo4j integration
│   ├── 📄 loader.py            Data loading utilities
│   └── 📄 mordor_loader.py     Mordor dataset loader
├── 📄 requirements.txt         Dependencies
├── 📄 .env                     Config (git-ignored)
├── 📄 .env.example             Config template
│
├── 📁 tests/                   Testing utilities
│   ├── test_neo4j.py          Neo4j connection & seed
│   ├── verify_neo4j.py        Advanced verification
│   ├── debug_neo4j.py         Diagnostics
│   ├── __init__.py
│   └── README.md
│
├── 📁 utils/                   Helper utilities
│   ├── injector.py            Event stream simulator
│   ├── loader.py              Data loader
│   ├── __init__.py
│   └── README.md
│
├── 📁 data/                    Test data
│   ├── sample_events.json     Sample events
│   └── README.md
│
├── 📁 models/                  Trained models (large files)
│   ├── gb_model.pkl
│   ├── rf_model.pkl
│   └── scaler.pkl
│
├── 📁 venv/                    Python environment
└── 📁 __pycache__/            Cached files (ignored)
```

---

## Running the System

### Full Stack (4 Terminals)

**Terminal 1: Backend API**

```bash
python -m backend.src.app
```

**Terminal 2: Frontend** (from frontend/ dir)

```bash
npm run dev
```

**Terminal 3: Event Stream**

```bash
python utils/injector.py --limit 20
```

**Terminal 4: Monitor Neo4j** (optional)

```bash
python tests/test_neo4j.py
```

---

## API Endpoints

| Endpoint                                   | Method | Purpose                  |
| ------------------------------------------ | ------ | ------------------------ |
| `/api/health`                              | GET    | Health check             |
| `/api/analyze-event`                       | POST   | Analyze security event   |
| `/api/recent-alerts`                       | GET    | Get recent alerts        |
| `/api/predict-attacks`                     | POST   | Predict attacks for user |
| `/api/knowledge-graph/threat-intelligence` | GET    | Get threat patterns      |
| `/api/user-profile/<user>`                 | GET    | Get user profile         |

---

## Configuration

Edit `.env` to customize:

```bash
NEO4J_URI=neo4j://127.0.0.1:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=your_password
FLASK_ENV=development
FLASK_DEBUG=True
```

---

## Troubleshooting

### API won't start on port 5000

```bash
lsof -i :5000  # Find process
kill -9 <PID>   # Kill it
```

### Data not showing in Neo4j

```bash
# Test connection
python tests/test_neo4j.py
# Should show: ✅ Connection successful!
```

### Events failing to inject

```bash
# Check API is running
curl http://localhost:5000/api/health
# Check data file exists
ls data/sample_events.json
```

---

## Dependencies

See `requirements.txt` for all packages. Key ones:

- Flask 3.1.3
- Neo4j 5.17.0
- scikit-learn 1.8.0
- pandas 3.0.2
- numpy 2.4.4
- requests 2.31.0

---

## Next Steps

1. **Setup**: Follow "Quick Start" above
2. **Run**: `python -m backend.src.app`
3. **Test**: `python tests/test_neo4j.py`
4. **Inject**: `python utils/injector.py --limit 10`
5. **Visualize**: Open http://localhost:5173 (frontend)
6. **Explore**: Neo4j Desktop for graph visualization

Good luck! 🚀
