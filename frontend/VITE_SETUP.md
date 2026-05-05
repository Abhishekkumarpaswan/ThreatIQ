# Vite Frontend for Cyber Threat Intelligence Platform

## Setup

### 1. Install Dependencies

```bash
cd frontend
npm install
```

### 2. Start Development Server

```bash
npm run dev
```

This will:

- Start Vite dev server on `http://localhost:5173`
- Open in browser automatically
- Setup proxy to backend API at `http://localhost:5000`
- Enable hot module replacement (HMR)

### 3. Build for Production

```bash
npm run build
```

This creates an optimized build in `frontend/dist/`

### 4. Preview Production Build

```bash
npm run preview
```

---

## Architecture

```
frontend/
├── src/
│   ├── main.js              # Entry point
│   ├── services/
│   │   └── api.js          # API client (axios)
│   ├── components/
│   │   └── ui.js           # UI components
│   └── styles/
│       └── main.css        # Styles
├── index.html              # HTML template
├── package.json            # Dependencies
└── vite.config.js          # Vite configuration
```

---

## Features

✅ **Modern ES6+ Modules**
✅ **Axios HTTP Client** (proper error handling)
✅ **Vite Dev Server with HMR** (fast compilation)
✅ **Automatic API Proxy** (no CORS issues)
✅ **Responsive Design**
✅ **Real-time Alert Updates**
✅ **Dashboard with Metrics**
✅ **Event Analysis Form**
✅ **Attack Predictions**
✅ **Threat Intelligence**
✅ **User Profiles**

---

## API Integration

The frontend connects to your Flask backend via the Vite proxy:

```
Frontend (port 5173) → Vite Proxy → Backend API (port 5000)
```

All `/api/*` requests are automatically forwarded to `http://localhost:5000/api/*`

### Supported Endpoints:

- `POST /api/analyze-event` - Analyze security event
- `POST /api/predict-attacks` - Predict attacks for user
- `GET /api/knowledge-graph/threat-intelligence` - Get threat patterns
- `GET /api/user-profile/<user>` - Get user profile
- `GET /api/health` - Health check

---

## Troubleshooting

### "Cannot find module 'axios'"

```bash
npm install axios
```

### Backend returning 403/404?

- Verify Flask backend is running on port 5000
- Check `vite.config.js` proxy target
- Run: `curl http://localhost:5000/api/health`

### Hot reload not working?

- Restart dev server: `npm run dev`
- Check network tab for WebSocket (HMR)

### Port 5173 already in use?

```bash
npm run dev -- --port 5174
```

---

## Live Demo Setup

1. **Terminal 1** - Start Backend:

   ```bash
   cd backend && python app.py
   ```

2. **Terminal 2** - Start Frontend:

   ```bash
   cd frontend && npm run dev
   ```

3. **Terminal 3** - Inject Events:

   ```bash
   cd backend && python injector.py
   ```

4. **Browser** - Open `http://localhost:5173`
   - See events flowing in real-time
   - Click alerts for reasoning
   - Use forms to analyze custom events

Done! 🎉
