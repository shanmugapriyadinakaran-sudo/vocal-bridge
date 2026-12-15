/// <reference lib="webworker" />
import {
  FaceLandmarker,
  FilesetResolver,
  HandLandmarker,
  PoseLandmarker,
  type NormalizedLandmark,
} from '@mediapipe/tasks-vision';
import type {
  DelegateChoice,
  NormalizedPoint,
  SpikeMode,
  WorkerInboundMessage,
  WorkerOutboundMessage,
} from './types';

let poseLandmarker: PoseLandmarker | null = null;
let faceLandmarker: FaceLandmarker | null = null;
let handLandmarker: HandLandmarker | null = null;

let currentMode: SpikeMode = 'pose-10';
let activeDelegate: DelegateChoice = 'GPU';

let tickIndex = 0;
let lastTimestampMs = 0;
let prevUpperBody: NormalizedPoint[] | null = null;
let lastPoseLandmarks: NormalizedLandmark[] = [];

// OffscreenCanvas for cropping upper-body ROI before HandLandmarker inference
let cropCanvas: OffscreenCanvas | null = null;
let cropCtx: OffscreenCanvasRenderingContext2D | null = null;

// Watchdog state: drop to 8 FPS if rolling inference exceeds 45 ms
let consecutiveSlowFrames = 0;
let watchdogActiveUntilMs = 0;

const KINETIC_BURST_THRESHOLD = 0.018;
const WATCHDOG_LIMIT_MS = 45;

let cachedModuleFactory: unknown = null;

async function restoreModuleFactory(): Promise<void> {
  const g = globalThis as Record<string, unknown>;
  if (!cachedModuleFactory) {
    const modUrl = new URL('/wasm/vision_wasm_module_internal.js', self.location.origin).href;
    const mod = (await import(/* @vite-ignore */ modUrl)) as { default?: unknown };
    cachedModuleFactory = mod.default ?? g.ModuleFactory ?? null;
  }
  if (!g.ModuleFactory && cachedModuleFactory) {
    g.ModuleFactory = cachedModuleFactory;
  }
}

function post(msg: WorkerOutboundMessage): void {
  self.postMessage(msg);
}

function disposeModels(): void {
  poseLandmarker?.close();
  faceLandmarker?.close();
  handLandmarker?.close();
  poseLandmarker = null;
  faceLandmarker = null;
  handLandmarker = null;
  prevUpperBody = null;
  lastPoseLandmarks = [];
  tickIndex = 0;
  lastTimestampMs = 0;
  consecutiveSlowFrames = 0;
  watchdogActiveUntilMs = 0;
}

async function createLandmarkersWithFallback(
  mode: SpikeMode,
  requestedDelegate: DelegateChoice
): Promise<DelegateChoice> {
  const vision = await FilesetResolver.forVisionTasks('/wasm', true);

  const buildAll = async (delegate: DelegateChoice): Promise<void> => {
    await restoreModuleFactory();
    poseLandmarker = await PoseLandmarker.createFromOptions(vision, {
      baseOptions: {
        modelAssetPath: '/models/pose_landmarker_lite.task',
        delegate,
      },
      runningMode: 'VIDEO',
      numPoses: 1,
      minPoseDetectionConfidence: 0.5,
      minPosePresenceConfidence: 0.5,
      minTrackingConfidence: 0.5,
    });

    if (mode === 'staggered') {
      await restoreModuleFactory();
      faceLandmarker = await FaceLandmarker.createFromOptions(vision, {
        baseOptions: {
          modelAssetPath: '/models/face_landmarker.task',
          delegate,
        },
        runningMode: 'VIDEO',
        numFaces: 1,
        outputFaceBlendshapes: false,
        outputFacialTransformationMatrixes: false,
        minFaceDetectionConfidence: 0.5,
        minFacePresenceConfidence: 0.5,
        minTrackingConfidence: 0.5,
      });

      await restoreModuleFactory();
      handLandmarker = await HandLandmarker.createFromOptions(vision, {
        baseOptions: {
          modelAssetPath: '/models/hand_landmarker.task',
          delegate,
        },
        runningMode: 'VIDEO',
        numHands: 2,
        minHandDetectionConfidence: 0.5,
        minHandPresenceConfidence: 0.5,
        minTrackingConfidence: 0.5,
      });
    }
  };

  try {
    await buildAll(requestedDelegate);
    return requestedDelegate;
  } catch (err) {
    if (requestedDelegate === 'GPU') {
      disposeModels();
      await buildAll('CPU');
      return 'CPU';
    }
    throw err;
  }
}

function computeUpperBodyKineticEnergy(landmarks: NormalizedLandmark[]): number {
  // Indices: 0 nose, 11/12 shoulders, 13/14 elbows, 15/16 wrists
  const indices = [0, 11, 12, 13, 14, 15, 16];
  const current: NormalizedPoint[] = [];
  for (const idx of indices) {
    const lm = landmarks[idx];
    if (!lm) {
      return 0;
    }
    current.push({ x: lm.x, y: lm.y });
  }

  if (!prevUpperBody) {
    prevUpperBody = current;
    return 0;
  }

  // Normalize displacement by shoulder width (11 <-> 12) for distance invariance
  const sw = Math.hypot(
    landmarks[11].x - landmarks[12].x,
    landmarks[11].y - landmarks[12].y
  );
  const scale = Math.max(sw, 0.08);

  let energy = 0;
  for (let i = 0; i < current.length; i++) {
    const dx = (current[i].x - prevUpperBody[i].x) / scale;
    const dy = (current[i].y - prevUpperBody[i].y) / scale;
    energy += Math.hypot(dx, dy);
  }
  prevUpperBody = current;
  return energy / current.length;
}

function getUpperBodyCropRect(
  frameWidth: number,
  frameHeight: number,
  pose: NormalizedLandmark[]
): { sx: number; sy: number; sw: number; sh: number } {
  if (pose.length < 17) {
    return { sx: 0, sy: 0, sw: frameWidth, sh: frameHeight };
  }
  const tracked = [0, 11, 12, 13, 14, 15, 16];
  let minX = 1;
  let maxX = 0;
  let minY = 1;
  let maxY = 0;
  for (const idx of tracked) {
    const p = pose[idx];
    minX = Math.min(minX, p.x);
    maxX = Math.max(maxX, p.x);
    minY = Math.min(minY, p.y);
    maxY = Math.max(maxY, p.y);
  }
  const padX = 0.16;
  const padY = 0.20;
  const sx = Math.max(0, Math.floor((minX - padX) * frameWidth));
  const sy = Math.max(0, Math.floor((minY - padY) * frameHeight));
  const ex = Math.min(frameWidth, Math.ceil((maxX + padX) * frameWidth));
  const ey = Math.min(frameHeight, Math.ceil((maxY + padY) * frameHeight));
  const sw = Math.max(96, ex - sx);
  const sh = Math.max(96, ey - sy);
  return { sx, sy, sw, sh };
}

function ensureCropCanvas(w: number, h: number): OffscreenCanvasRenderingContext2D {
  if (!cropCanvas || cropCanvas.width !== w || cropCanvas.height !== h) {
    cropCanvas = new OffscreenCanvas(w, h);
    cropCtx = cropCanvas.getContext('2d', { alpha: false });
  }
  if (!cropCtx) {
    throw new Error('Failed to create OffscreenCanvas 2D context');
  }
  return cropCtx;
}

function probeWebGLRenderer(): string {
  try {
    const canvas = new OffscreenCanvas(16, 16);
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (!gl) return 'none';
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    if (ext) {
      return String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
    }
    return String(gl.getParameter(gl.RENDERER));
  } catch {
    return 'unavailable';
  }
}

self.onmessage = async (event: MessageEvent<WorkerInboundMessage>) => {
  const msg = event.data;
  try {
    if (msg.type === 'init') {
      const t0 = performance.now();
      disposeModels();
      currentMode = msg.mode;
      activeDelegate = await createLandmarkersWithFallback(msg.mode, msg.delegate);
      post({
        type: 'ready',
        mode: currentMode,
        activeDelegate,
        webglRenderer: probeWebGLRenderer(),
        initMs: performance.now() - t0,
      });
      return;
    }

    if (msg.type === 'dispose') {
      disposeModels();
      return;
    }

    if (msg.type === 'frame') {
      const { bitmap, timestampMs } = msg;
      try {
        if (!poseLandmarker) {
          return;
        }
        const monotonicTs =
          timestampMs <= lastTimestampMs ? lastTimestampMs + 1 : Math.floor(timestampMs);
        lastTimestampMs = monotonicTs;
        tickIndex += 1;

        const frameStart = performance.now();
        let poseMs: number | null = null;
        let faceMs: number | null = null;
        let handMs: number | null = null;

        // 1. Pose Landmarker always runs to provide shoulder reference & motion gate
        const p0 = performance.now();
        const poseRes = poseLandmarker.detectForVideo(bitmap, monotonicTs);
        poseMs = performance.now() - p0;

        const primaryPose = poseRes.landmarks[0] ?? [];
        if (primaryPose.length > 0) {
          lastPoseLandmarks = primaryPose;
        }

        const kineticEnergy =
          primaryPose.length > 0 ? computeUpperBodyKineticEnergy(primaryPose) : 0;
        // In staggered benchmark mode, also simulate alternating idle / burst
        // starting early (tickIndex >= 2) so HandLandmarker warms up its shaders too.
        const simulatedBurst = tickIndex === 2 || (tickIndex % 30) >= 12;
        const isBurst = kineticEnergy >= KINETIC_BURST_THRESHOLD || (currentMode === 'staggered' && simulatedBurst);

        let facePoints: NormalizedPoint[] = [];
        let faceCount = 0;
        let handPoints: NormalizedPoint[][] = [];
        let handCount = 0;

        // 2. Staggered scheduling for Face and Hand
        if (currentMode === 'staggered') {
          // Hand runs only during motion bursts on odd ticks, cropped to upper-body ROI
          const shouldRunHand =
            handLandmarker !== null && isBurst && tickIndex % 2 === 1;
          // Face runs at staggered 5-8 FPS (never on the same frame as Hand)
          const faceInterval = isBurst ? 4 : 2;
          const shouldRunFace =
            faceLandmarker !== null && !shouldRunHand && tickIndex % faceInterval === 0;

          if (shouldRunHand && handLandmarker) {
            const roi = getUpperBodyCropRect(
              bitmap.width,
              bitmap.height,
              lastPoseLandmarks
            );
            const ctx = ensureCropCanvas(roi.sw, roi.sh);
            ctx.drawImage(
              bitmap,
              roi.sx,
              roi.sy,
              roi.sw,
              roi.sh,
              0,
              0,
              roi.sw,
              roi.sh
            );
            const h0 = performance.now();
            const handRes = handLandmarker.detectForVideo(cropCanvas!, monotonicTs);
            handMs = performance.now() - h0;
            handCount = handRes.landmarks.length;
            handPoints = handRes.landmarks.map((hand) =>
              hand.map((lm) => ({
                x: (roi.sx + lm.x * roi.sw) / bitmap.width,
                y: (roi.sy + lm.y * roi.sh) / bitmap.height,
              }))
            );
          } else if (shouldRunFace && faceLandmarker) {
            const f0 = performance.now();
            const faceRes = faceLandmarker.detectForVideo(bitmap, monotonicTs);
            faceMs = performance.now() - f0;
            faceCount = faceRes.faceLandmarks.length;
            const firstFace = faceRes.faceLandmarks[0] ?? [];
            facePoints = firstFace.map((lm) => ({ x: lm.x, y: lm.y }));
          }
        }

        const totalMs = performance.now() - frameStart;

        // Watchdog: record >45 ms overruns; in pose-24 benchmark keep target=24 to measure raw ceiling
        if (totalMs > WATCHDOG_LIMIT_MS) {
          consecutiveSlowFrames += 1;
          if (consecutiveSlowFrames >= 2) {
            watchdogActiveUntilMs = timestampMs + 2000;
          }
        } else {
          consecutiveSlowFrames = 0;
        }
        const watchdogTriggered = totalMs > WATCHDOG_LIMIT_MS;

        let targetFps = 10;
        if (currentMode === 'pose-24') {
          targetFps = 24;
        } else if (currentMode === 'staggered') {
          targetFps = timestampMs < watchdogActiveUntilMs ? 8 : (isBurst ? 24 : 10);
        }

        post({
          type: 'telemetry',
          timestampMs,
          mode: currentMode,
          activeDelegate,
          poseMs,
          faceMs,
          handMs,
          totalMs,
          kineticEnergy,
          isBurst,
          targetFps,
          watchdogTriggered,
          poseCount: poseRes.landmarks.length,
          faceCount,
          handCount,
          posePoints: primaryPose.map((lm) => ({ x: lm.x, y: lm.y })),
          handPoints,
          facePoints,
        });
      } finally {
        bitmap.close();
      }
    }
  } catch (err) {
    post({
      type: 'error',
      message: err instanceof Error ? err.message : String(err),
    });
  }
};
