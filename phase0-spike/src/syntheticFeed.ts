/**
 * Synthetic 640x480 human upper-body motion generator for deterministic
 * benchmarking when no physical webcam is attached or during automated suites.
 * Produces alternating idle phases (low kinetic energy) and active waving bursts.
 */
export class SyntheticFeed {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private startMs = 0;

  constructor(canvas: HTMLCanvasElement) {
    this.canvas = canvas;
    const ctx = canvas.getContext('2d', { alpha: false });
    if (!ctx) {
      throw new Error('Failed to acquire 2D context for synthetic feed');
    }
    this.ctx = ctx;
  }

  reset(): void {
    this.startMs = performance.now();
  }

  drawFrame(nowMs: number): void {
    if (this.startMs === 0) {
      this.startMs = nowMs;
    }
    const elapsedSec = (nowMs - this.startMs) / 1000;
    const ctx = this.ctx;
    const w = this.canvas.width;
    const h = this.canvas.height;

    // Neutral bedroom/living-room backdrop
    ctx.fillStyle = '#1e2430';
    ctx.fillRect(0, 0, w, h);

    // Subtle background depth texture
    ctx.fillStyle = '#283040';
    ctx.fillRect(40, 40, w - 80, h - 80);

    // Motion burst schedule: 2.0s idle, 2.5s active waving, repeating
    const cycle = elapsedSec % 4.5;
    const isBurst = cycle >= 2.0;
    const wave = isBurst ? Math.sin((cycle - 2.0) * 6.5) * 48 : Math.sin(elapsedSec * 1.1) * 3;
    const headTilt = isBurst ? Math.sin((cycle - 2.0) * 3.0) * 10 : 0;

    const cx = w * 0.5 + headTilt * 0.4;
    const shoulderY = 275;

    // Torso
    ctx.fillStyle = '#3b82f6';
    ctx.beginPath();
    ctx.roundRect(cx - 88, shoulderY, 176, 195, 28);
    ctx.fill();

    // Neck
    ctx.fillStyle = '#e5b899';
    ctx.fillRect(cx - 18, shoulderY - 38, 36, 46);

    // Head
    const headX = cx + headTilt;
    const headY = 178;
    ctx.fillStyle = '#ecc2a4';
    ctx.beginPath();
    ctx.ellipse(headX, headY, 44, 56, 0, 0, Math.PI * 2);
    ctx.fill();

    // Eyes & mouth
    ctx.fillStyle = '#1f2937';
    ctx.beginPath();
    ctx.arc(headX - 15, headY - 8, 4.5, 0, Math.PI * 2);
    ctx.arc(headX + 15, headY - 8, 4.5, 0, Math.PI * 2);
    ctx.fill();

    ctx.strokeStyle = '#7c2d12';
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.arc(headX, headY + 18, 12, 0.15, Math.PI - 0.15);
    ctx.stroke();

    // Left arm (stationary)
    ctx.strokeStyle = '#3b82f6';
    ctx.lineWidth = 28;
    ctx.lineCap = 'round';
    ctx.beginPath();
    ctx.moveTo(cx - 78, shoulderY + 18);
    ctx.lineTo(cx - 115, shoulderY + 115);
    ctx.lineTo(cx - 102, shoulderY + 175);
    ctx.stroke();

    // Right arm + hand (active gesture burst)
    const elbowX = cx + 108;
    const elbowY = shoulderY + 75;
    const handX = cx + 135 + wave;
    const handY = shoulderY - 35 - Math.abs(wave) * 0.4;

    ctx.beginPath();
    ctx.moveTo(cx + 78, shoulderY + 18);
    ctx.lineTo(elbowX, elbowY);
    ctx.lineTo(handX, handY);
    ctx.stroke();

    // Open hand + simplified fingers
    ctx.fillStyle = '#ecc2a4';
    ctx.beginPath();
    ctx.arc(handX, handY, 17, 0, Math.PI * 2);
    ctx.fill();

    ctx.strokeStyle = '#ecc2a4';
    ctx.lineWidth = 5;
    for (let i = -2; i <= 2; i++) {
      ctx.beginPath();
      ctx.moveTo(handX + i * 5, handY - 12);
      ctx.lineTo(handX + i * 8, handY - 32);
      ctx.stroke();
    }
  }
}
