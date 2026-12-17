// Sparkline draws a small SVG polyline; no chart library needed for M1.
// F14c: it spans its card — width 100% against a fixed coordinate system
// (viewBox, preserveAspectRatio none so it stretches) — and takes its
// stroke from --info, which retires the last non-tokenised colour in the
// tree.
const W = 240;

export function Sparkline({ points, height = 40 }: { points: number[]; height?: number }) {
  if (points.length < 2)
    return (
      <svg width="100%" height={height} viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" role="img" aria-label="not enough data yet" />
    );
  const max = Math.max(...points, 1);
  const step = W / (points.length - 1);
  const path = points.map((p, i) => `${i * step},${height - (p / max) * (height - 2) - 1}`).join(" ");
  return (
    <svg width="100%" height={height} viewBox={`0 0 ${W} ${height}`} preserveAspectRatio="none" role="img" aria-label="throughput history">
      <polyline points={path} fill="none" stroke="var(--info)" strokeWidth="2" />
    </svg>
  );
}
