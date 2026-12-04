import snapshotJson from '@data/saas-index-2026-12-03.json';
import changesJson from '@data/changes.json';
import { normalizeDataset, normalizePulseChanges } from './api';
import type { PulseChangesData, SaasIndexData } from './types';

let cached: SaasIndexData | null = null;
let cachedPulse: PulseChangesData | null = null;

export function loadBundledIndex(): SaasIndexData {
  if (!cached) {
    cached = normalizeDataset(snapshotJson);
  }
  return cached;
}

export function loadBundledPulse(): PulseChangesData | null {
  if (!cachedPulse) {
    cachedPulse = normalizePulseChanges(changesJson);
  }
  return cachedPulse;
}
