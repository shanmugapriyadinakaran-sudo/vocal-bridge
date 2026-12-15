# VocalBridge — Adaptive Gesture-to-Voice AI Assistant

Privacy-first assistive communication software and vocal prosthesis for hearing individuals with speech impairments, engineered for low-resource Windows laptops (AMD Ryzen 3 3250U, 2C/4T, 5.92 GB RAM).

## Current Status: Phase 0 (Hardware Spike)

- Location: `phase0-spike/`
- Stack: Vite + TypeScript + `@mediapipe/tasks-vision` (Web Worker + local WASM/Lite `.task` models, zero raw video egress)

### Run Phase 0 Locally (Windows PowerShell)

```powershell
cd phase0-spike
npm install
npm run dev
```

Open `http://127.0.0.1:5173` in Chrome or Edge.
