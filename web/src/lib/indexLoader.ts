import snapshotJson from '@data/saas-index-2026-12-03.json';
import { normalizeDataset } from './api';
import type { SaasIndexData } from './types';

let cached: SaasIndexData | null = null;

export function loadBundledIndex(): SaasIndexData {
  if (!cached) {
    cached = normalizeDataset(snapshotJson);
  }
  return cached;
}
