/**
 * Linear-interpolated percentile on a pre-sorted ascending array of numbers.
 */
export function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const clamped = Math.min(100, Math.max(0, p));
  const rank = (clamped / 100) * (sorted.length - 1);
  const low = Math.floor(rank);
  const high = Math.ceil(rank);
  const weight = rank - low;
  return sorted[low] + (sorted[high] - sorted[low]) * weight;
}

/**
 * Computes an Apdex score against a target satisfied latency threshold T (ms).
 */
export function apdex(latenciesMs: number[], statusCodes: number[], thresholdMs = 300): number {
  if (latenciesMs.length === 0) return 0;
  const toleratingCeiling = thresholdMs * 4;
  let satisfied = 0;
  let tolerating = 0;

  for (let i = 0; i < latenciesMs.length; i += 1) {
    const status = statusCodes[i] ?? 200;
    if (status >= 400) continue;
    const ms = latenciesMs[i];
    if (ms <= thresholdMs) satisfied += 1;
    else if (ms <= toleratingCeiling) tolerating += 1;
  }

  return Math.round(((satisfied + tolerating * 0.5) / latenciesMs.length) * 100) / 100;
}
