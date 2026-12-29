export interface AnalyzerLimits {
  max_entries: number;
  max_entry_uncompressed_bytes: number;
  max_total_uncompressed_bytes: number;
  max_central_directory_bytes: number;
  max_manifest_bytes: number;
  max_name_bytes: number;
  max_recursion: number;
}

export const DEFAULT_LIMITS: AnalyzerLimits = {
  max_entries: 200_000,
  max_entry_uncompressed_bytes: 512 * 1024 * 1024,
  max_total_uncompressed_bytes: 2 * 1024 * 1024 * 1024,
  max_central_directory_bytes: 64 * 1024 * 1024,
  max_manifest_bytes: 8 * 1024 * 1024,
  max_name_bytes: 4096,
  max_recursion: 0,
};

export const PAGE_16KB = 16384;
export const DEX_INDEX_WARN = 65532;
export const DEX_INDEX_CEILING = 65535;
export const SYMTAB_RESIDUAL_MAX = 16;
