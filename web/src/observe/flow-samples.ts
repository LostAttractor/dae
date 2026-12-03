import { compareObserveTimes } from "./observe-time.ts";
import type { FlowRecord } from "./types.ts";

export type CounterSample = [at: string, upload: number, download: number];
// All time buckets and the two most recent samples can fit in this budget.
const MAX_SAMPLES = 65;
const minute = 60_000;

export function readSamples(value: unknown, flow: FlowRecord): CounterSample[] | undefined {
  if (!Array.isArray(value) || !value.length || value.length > MAX_SAMPLES) return;
  let at = flow.started_at, up = 0, down = 0;
  for (const sample of value) {
    if (!Array.isArray(sample) || sample.length !== 3) return;
    const [stamp, u, d] = sample;
    if (typeof stamp !== "string" || !Number.isFinite(Date.parse(stamp)) || compareObserveTimes(stamp, at) < 0 ||
        !Number.isSafeInteger(u) || u < up || !Number.isSafeInteger(d) || d < down) return;
    at = stamp; up = u; down = d;
  }
  if (compareObserveTimes(at, flow.updated_at) > 0 || up > flow.upload_bytes || down > flow.download_bytes) return;
  return value as CounterSample[];
}

// The flow itself is the final counter sample. Keep earlier observations at successively
// coarser resolutions for the 1m, 15m, 1h and 24h views. Never move a sample in time.
export function rememberCounters(samples: CounterSample[], prev: FlowRecord, next: FlowRecord): CounterSample[] {
  if (prev.flow_id !== next.flow_id || compareObserveTimes(prev.started_at, next.started_at) !== 0 ||
      prev.upload_bytes > next.upload_bytes || prev.download_bytes > next.download_bytes) return [];
  if (compareObserveTimes(prev.updated_at, next.updated_at) >= 0) return samples;
  const last = samples.at(-1), before = samples.at(-2);
  if (last && before && last[1] === prev.upload_bytes && last[2] === prev.download_bytes &&
      before[1] === last[1] && before[2] === last[2]) samples.pop();
  samples.push([prev.updated_at, prev.upload_bytes, prev.download_bytes]);
  if (samples.length <= MAX_SAMPLES) return samples;
  const latest = Date.parse(next.updated_at);
  let previousBucket = "", kept = 0;
  for (let i = 0; i < samples.length; i++) {
    const sample = samples[i]!, at = Date.parse(sample[0]), age = latest - at;
    const width = age < minute ? 5_000 : age < 15 * minute ? minute : age < 60 * minute ? 5 * minute :
      age < 24 * 60 * minute ? 60 * minute : Infinity;
    const bucket = width + "/" + Math.floor(at / width);
    if (bucket !== previousBucket || i >= samples.length - 2) samples[kept++] = sample;
    previousBucket = bucket;
  }
  samples.length = kept;
  if (samples.length > MAX_SAMPLES) samples.splice(0, samples.length - MAX_SAMPLES);
  return samples;
}

// Counters are monotonic. The first sample on/after the start and the last on/before
// the end prove a lower bound. Neighbouring samples bound the unresolved edge bytes.
export function flowWindowBytes(flow: FlowRecord, samples: readonly CounterSample[] | undefined, from?: string, to?: string) {
  const coversStart = !from || compareObserveTimes(flow.started_at, from) >= 0;
  const coversEnd = !to || compareObserveTimes(flow.updated_at, to) <= 0;
  if (coversStart && coversEnd) return { upload: flow.upload_bytes, download: flow.download_bytes, incomplete: false };
  const first: CounterSample = [flow.started_at, 0, 0], last: CounterSample = [flow.updated_at, flow.upload_bytes, flow.download_bytes];
  let startLow = first, startHigh = coversStart ? first : last;
  let endLow = coversEnd ? last : first, endHigh = last;
  for (const point of [first, ...(samples ?? []), last]) {
    if (!coversStart) {
      const compared = compareObserveTimes(point[0], from!);
      if (compared <= 0) startLow = point;
      if (compared >= 0 && startHigh === last) startHigh = point;
    }
    if (!coversEnd) {
      const compared = compareObserveTimes(point[0], to!);
      if (compared <= 0) endLow = point;
      if (compared >= 0 && endHigh === last) endHigh = point;
    }
  }
  const upload = Math.max(0, endLow[1] - startHigh[1]), download = Math.max(0, endLow[2] - startHigh[2]);
  return { upload, download, incomplete: endHigh[1] - startLow[1] > upload || endHigh[2] - startLow[2] > download };
}
