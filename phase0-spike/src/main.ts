import { SyntheticFeed } from './syntheticFeed';
import type {
  DelegateChoice,
  FrameTelemetry,
  LatencyStats,
  ModeBenchmarkSummary,
  SpikeMode,
  WorkerOutboundMessage,
} from './types';

interface MemoryPerf extends Performance {
  memory?: {
    usedJSHeapSize: number;
    totalJSHeapSize: number;
  };
}

const sourceSelect = document.getElementById('sourceSelect') as HTMLSelectElement;
const modeSelect = document.getElementById('modeSelect') as HTMLSelectElement;
const delegateSelect = document.getElementById('delegateSelect') as HTMLSelectElement;
const startBtn = document.getElementById('startBtn') as HTMLButtonElement;
const stopBtn = document.getElementById('stopBtn') as HTMLButtonElement;
const autoBenchBtn = document.getElementById('autoBenchBtn') as HTMLButtonElement;

const webcamVideo = document.getElementById('webcamVideo') as HTMLVideoElement;
const sourceCanvas = document.getElementById('sourceCanvas') as HTMLCanvasElement;
const overlayCanvas = document.getElementById('overlayCanvas') as HTMLCanvasElement;
const overlayCtx = overlayCanvas.getContext('2d')!;
const statusLine = document.getElementById('statusLine')!;
const reportJson = document.getElementById('reportJson')!;

const mMode = document.getElementById('mMode')!;
const mDelegate = document.getElementById('mDelegate')!;
const mFps = document.getElementById('mFps')!;
const mPose = document.getElementById('mPose')!;
const mFace = document.getElementById('mFace')!;
const mHand = document.getElementById('mHand')!;
const mTotal = document.getElementById('mTotal')!;
const mWatchdog = document.getElementById('mWatchdog')!;
const mHeap = document.getElementById('mHeap')!;
const mMotion = document.getElementById('mMotion')!;

const syntheticFeed = new SyntheticFeed(sourceCanvas);

let worker: Worker | null = null;
let running = false;
let inFlight = false;
let rafId = 0;
let mediaStream: MediaStream | null = null;

let runStartMs = 0;
let lastDispatchMs = 0;
let targetFps = 10;
let currentMode: SpikeMode = 'pose-10';
let requestedDelegate: DelegateChoice = 'GPU';
let activeDelegate: DelegateChoice = 'GPU';
let webglRenderer = 'unknown';
let watchdogDrops = 0;
let warmupFramesRemaining = 0;

let poseSamples: number[] = [];
let faceSamples: number[] = [];
let handSamples: number[] = [];
let totalSamples: number[] = [];
let frameTimestamps: number[] = [];

declare global {
  interface Window {
    __SPIKE_REPORT__?: {
      status: 'idle' | 'running' | 'complete' | 'error';
      results: ModeBenchmarkSummary[];
      error?: string;
    };
  }
}

window.__SPIKE_REPORT__ = { status: 'idle', results: [] };

function computeStats(samples: number[]): LatencyStats {
  if (samples.length === 0) {
    return { count: 0, minMs: 0, meanMs: 0, p50Ms: 0, p95Ms: 0, maxMs: 0 };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const p = (q: number) => sorted[Math.min(sorted.length - 1, Math.floor(q * (sorted.length - 1)))];
  return {
    count: sorted.length,
    minMs: Number(sorted[0].toFixed(2)),
    meanMs: Number((sum / sorted.length).toFixed(2)),
    p50Ms: Number(p(0.5).toFixed(2)),
    p95Ms: Number(p(0.95).toFixed(2)),
    maxMs: Number(sorted[sorted.length - 1].toFixed(2)),
  };
}

function fmtStats(s: LatencyStats): string {
  if (s.count === 0) return '— (0)';
  return `${s.meanMs} / ${s.p95Ms} / ${s.maxMs} ms (n=${s.count})`;
}

function resetMetrics(): void {
  poseSamples = [];
  faceSamples = [];
  handSamples = [];
  totalSamples = [];
  frameTimestamps = [];
  watchdogDrops = 0;
  runStartMs = performance.now();
  lastDispatchMs = 0;
  inFlight = false;
}

function getHeapMB(): { used: number | null; total: number | null } {
  const mem = (performance as MemoryPerf).memory;
  if (!mem) return { used: null, total: null };
  return {
    used: Number((mem.usedJSHeapSize / (1024 * 1024)).toFixed(1)),
    total: Number((mem.totalJSHeapSize / (1024 * 1024)).toFixed(1)),
  };
}

function drawLandmarks(t: FrameTelemetry): void {
  overlayCtx.clearRect(0, 0, overlayCanvas.width, overlayCanvas.height);

  overlayCtx.fillStyle = '#38bdf8';
  for (const pt of t.posePoints) {
    overlayCtx.beginPath();
    overlayCtx.arc(pt.x * 640, pt.y * 480, 3.5, 0, Math.PI * 2);
    overlayCtx.fill();
  }

  overlayCtx.fillStyle = '#fbbf24';
  for (const hand of t.handPoints) {
    for (const pt of hand) {
      overlayCtx.beginPath();
      overlayCtx.arc(pt.x * 640, pt.y * 480, 3, 0, Math.PI * 2);
      overlayCtx.fill();
    }
  }

  overlayCtx.fillStyle = 'rgba(52, 211, 153, 0.7)';
  for (let i = 0; i < t.facePoints.length; i += 8) {
    const pt = t.facePoints[i];
    overlayCtx.fillRect(pt.x * 640 - 1, pt.y * 480 - 1, 2, 2);
  }
}

function updateTelemetryUi(t: FrameTelemetry): void {
  if (warmupFramesRemaining > 0) {
    warmupFramesRemaining -= 1;
    if (warmupFramesRemaining === 0) {
      resetMetrics();
      statusLine.textContent = `Warmup complete (${t.mode}, ${t.activeDelegate}) — measuring...`;
    }
    drawLandmarks(t);
    return;
  }

  if (t.poseMs !== null) poseSamples.push(t.poseMs);
  if (t.faceMs !== null) faceSamples.push(t.faceMs);
  if (t.handMs !== null) handSamples.push(t.handMs);
  totalSamples.push(t.totalMs);
  frameTimestamps.push(performance.now());
  if (t.watchdogTriggered) watchdogDrops += 1;

  targetFps = t.targetFps;
  activeDelegate = t.activeDelegate;

  const recent = frameTimestamps.filter((ts) => ts >= performance.now() - 2000);
  const actualFps =
    recent.length >= 2
      ? ((recent.length - 1) * 1000) / Math.max(1, recent[recent.length - 1] - recent[0])
      : 0;

  const heap = getHeapMB();
  mMode.textContent = t.mode;
  mDelegate.textContent = t.activeDelegate;
  mFps.textContent = `${t.targetFps} / ${actualFps.toFixed(1)} FPS`;
  mPose.textContent = fmtStats(computeStats(poseSamples));
  mFace.textContent = fmtStats(computeStats(faceSamples));
  mHand.textContent = fmtStats(computeStats(handSamples));
  mTotal.textContent = fmtStats(computeStats(totalSamples));
  mWatchdog.textContent = `${watchdogDrops}`;
  mHeap.textContent = heap.used !== null ? `${heap.used} / ${heap.total} MB` : 'n/a';
  mMotion.textContent = `${t.kineticEnergy.toFixed(4)} (${t.isBurst ? 'BURST' : 'IDLE'})`;

  drawLandmarks(t);
}

function buildSummary(): ModeBenchmarkSummary {
  const durationMs = Math.max(1, performance.now() - runStartMs);
  const heap = getHeapMB();
  return {
    mode: currentMode,
    requestedDelegate,
    activeDelegate,
    webglRenderer,
    durationMs: Number(durationMs.toFixed(0)),
    framesProcessed: totalSamples.length,
    actualFps: Number(((totalSamples.length * 1000) / durationMs).toFixed(2)),
    targetFpsLast: targetFps,
    watchdogDrops,
    poseStats: computeStats(poseSamples),
    faceStats: computeStats(faceSamples),
    handStats: computeStats(handSamples),
    totalStats: computeStats(totalSamples),
    jsHeapUsedMB: heap.used,
    jsHeapTotalMB: heap.total,
  };
}

async function setupSource(kind: 'synthetic' | 'webcam'): Promise<void> {
  if (mediaStream) {
    mediaStream.getTracks().forEach((tr) => tr.stop());
    mediaStream = null;
  }
  if (kind === 'webcam') {
    sourceCanvas.style.display = 'none';
    webcamVideo.style.display = 'block';
    mediaStream = await navigator.mediaDevices.getUserMedia({
      video: { width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 30 } },
      audio: false,
    });
    webcamVideo.srcObject = mediaStream;
    await webcamVideo.play();
  } else {
    webcamVideo.style.display = 'none';
    sourceCanvas.style.display = 'block';
    syntheticFeed.reset();
    syntheticFeed.drawFrame(performance.now());
  }
}

function ensureWorker(): Worker {
  if (!worker) {
    worker = new Worker(new URL('./vision.worker.ts', import.meta.url), {
      type: 'module',
    });
  }
  return worker;
}

function initWorker(mode: SpikeMode, delegate: DelegateChoice): Promise<void> {
  const w = ensureWorker();
  return new Promise((resolve, reject) => {
    const onMessage = (ev: MessageEvent<WorkerOutboundMessage>) => {
      const msg = ev.data;
      if (msg.type === 'ready') {
        activeDelegate = msg.activeDelegate;
        webglRenderer = msg.webglRenderer;
        statusLine.textContent = `Worker ready (${msg.mode}, ${msg.activeDelegate}, ${msg.webglRenderer}) in ${msg.initMs.toFixed(0)} ms.`;
        w.removeEventListener('message', onMessage);
        resolve();
      } else if (msg.type === 'error') {
        w.removeEventListener('message', onMessage);
        reject(new Error(msg.message));
      }
    };
    w.addEventListener('message', onMessage);
    w.postMessage({ type: 'init', mode, delegate });
  });
}

async function startRun(
  mode: SpikeMode,
  delegate: DelegateChoice,
  warmupFrames = 0
): Promise<void> {
  stopRun();
  currentMode = mode;
  requestedDelegate = delegate;
  targetFps = mode === 'pose-24' ? 24 : 10;

  statusLine.textContent = `Initializing ${mode} (${delegate})...`;
  await setupSource(sourceSelect.value as 'synthetic' | 'webcam');
  await initWorker(mode, delegate);

  resetMetrics();
  warmupFramesRemaining = warmupFrames;
  running = true;
  startBtn.disabled = true;
  stopBtn.disabled = false;

  const w = ensureWorker();
  w.onmessage = (ev: MessageEvent<WorkerOutboundMessage>) => {
    const msg = ev.data;
    if (msg.type === 'telemetry') {
      inFlight = false;
      updateTelemetryUi(msg);
    } else if (msg.type === 'error') {
      inFlight = false;
      statusLine.textContent = `Worker error: ${msg.message}`;
    }
  };

  const loop = async (now: number) => {
    if (!running) return;
    rafId = requestAnimationFrame(loop);

    if (sourceSelect.value === 'synthetic') {
      syntheticFeed.drawFrame(now);
    }

    const minIntervalMs = 1000 / targetFps;
    if (inFlight || now - lastDispatchMs < minIntervalMs) {
      return;
    }

    const src: HTMLCanvasElement | HTMLVideoElement =
      sourceSelect.value === 'webcam' ? webcamVideo : sourceCanvas;
    if (sourceSelect.value === 'webcam' && webcamVideo.readyState < 2) {
      return;
    }

    inFlight = true;
    lastDispatchMs = now;
    try {
      const bitmap = await createImageBitmap(src);
      w.postMessage({ type: 'frame', bitmap, timestampMs: now }, [bitmap]);
    } catch {
      inFlight = false;
    }
  };

  rafId = requestAnimationFrame(loop);
}

function stopRun(): void {
  running = false;
  if (rafId) {
    cancelAnimationFrame(rafId);
    rafId = 0;
  }
  if (mediaStream) {
    mediaStream.getTracks().forEach((tr) => tr.stop());
    mediaStream = null;
  }
  startBtn.disabled = false;
  stopBtn.disabled = true;
}

async function runBenchmarkSuite(): Promise<void> {
  const modes: SpikeMode[] = ['pose-10', 'pose-24', 'staggered'];
  const delegate = delegateSelect.value as DelegateChoice;
  const results: ModeBenchmarkSummary[] = [];

  autoBenchBtn.disabled = true;
  window.__SPIKE_REPORT__ = { status: 'running', results: [] };

  try {
    for (const mode of modes) {
      modeSelect.value = mode;
      await startRun(mode, delegate, 3);
      // Wait for 3-frame shader/WASM warmup (up to 22s for cold D3D11 shader compile) before timed window
      const warmDeadline = performance.now() + 22000;
      while (warmupFramesRemaining > 0 && performance.now() < warmDeadline) {
        await new Promise((r) => setTimeout(r, 150));
      }
      await new Promise((r) => setTimeout(r, 7000));
      stopRun();
      const summary = buildSummary();
      results.push(summary);
      reportJson.textContent = JSON.stringify(results, null, 2);
      window.__SPIKE_REPORT__ = { status: 'running', results };
    }
    window.__SPIKE_REPORT__ = { status: 'complete', results };
    statusLine.textContent = '3-phase benchmark suite complete.';
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    window.__SPIKE_REPORT__ = { status: 'error', results, error: message };
    statusLine.textContent = `Suite failed: ${message}`;
  } finally {
    autoBenchBtn.disabled = false;
  }
}

startBtn.addEventListener('click', () => {
  void startRun(
    modeSelect.value as SpikeMode,
    delegateSelect.value as DelegateChoice
  );
});

stopBtn.addEventListener('click', () => {
  stopRun();
  const summary = buildSummary();
  reportJson.textContent = JSON.stringify([summary], null, 2);
});

autoBenchBtn.addEventListener('click', () => {
  void runBenchmarkSuite();
});

const params = new URLSearchParams(window.location.search);
if (params.get('autobench') === '1') {
  if (params.get('delegate') === 'CPU') {
    delegateSelect.value = 'CPU';
  }
  if (params.get('source') === 'webcam') {
    sourceSelect.value = 'webcam';
  }
  void runBenchmarkSuite();
}
