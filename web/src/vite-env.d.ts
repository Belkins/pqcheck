/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly PUBLIC_PROBE_API_URL?: string;
  readonly VITE_PROBE_API_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
