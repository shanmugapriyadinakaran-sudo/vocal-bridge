export type SpikeMode = 'pose-10' | 'pose-24' | 'staggered';
export type DelegateChoice = 'GPU' | 'CPU';

export interface WorkerInitMessage {
  type: 'init';
  mode: SpikeMode;
  delegate: DelegateChoice;
}

export interface WorkerFrameMessage {
  type: 'frame';
  bitmap: ImageBitmap;
  timestampMs: number;
}

export interface WorkerDisposeMessage {
  type: 'dispose';
}

export type WorkerInboundMessage =
  | WorkerInitMessage
  | WorkerFrameMessage
  | WorkerDisposeMessage;

export interface NormalizedPoint {
  x: number;
  y: number;
}

export interface FrameTelemetry {
  type: 'telemetry';
  timestampMs: number;
  mode: SpikeMode;
  activeDelegate: DelegateChoice;
  poseMs: number | null;
  faceMs: number | null;
  handMs: number | null;
  totalMs: number;
  kineticEnergy: number;
  isBurst: boolean;
  targetFps: number;
  watchdogTriggered: boolean;
  poseCount: number;
  faceCount: number;
  handCount: number;
  posePoints: NormalizedPoint[];
  handPoints: NormalizedPoint[][];
  facePoints: NormalizedPoint[];
}

export interface WorkerReadyMessage {
  type: 'ready';
  mode: SpikeMode;
  activeDelegate: DelegateChoice;
  webglRenderer: string;
  initMs: number;
}

export interface WorkerErrorMessage {
  type: 'error';
  message: string;
}

export type WorkerOutboundMessage =
  | WorkerReadyMessage
  | FrameTelemetry
  | WorkerErrorMessage;

export interface LatencyStats {
  count: number;
  minMs: number;
  meanMs: number;
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
}

export interface ModeBenchmarkSummary {
  mode: SpikeMode;
  requestedDelegate: DelegateChoice;
  activeDelegate: DelegateChoice;
  webglRenderer: string;
  durationMs: number;
  framesProcessed: number;
  actualFps: number;
  targetFpsLast: number;
  watchdogDrops: number;
  poseStats: LatencyStats;
  faceStats: LatencyStats;
  handStats: LatencyStats;
  totalStats: LatencyStats;
  jsHeapUsedMB: number | null;
  jsHeapTotalMB: number | null;
}
