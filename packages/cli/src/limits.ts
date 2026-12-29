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
export const DEX_INDEX_WARN = 60000;
/** Maximum legal count for 16-bit DEX ids (indices 0..65535). */
export const DEX_INDEX_CEILING = 65536;
export const SYMTAB_RESIDUAL_MAX = 16;
export const MAX_DEX_STRING_SCAN = 2_000_000;
export const MAX_DEX_STRING_BYTES = 1024 * 1024;
export const MAX_ASSET_ENTROPY_BYTES = 32 * 1024 * 1024;
export const HIGH_ENTROPY_ASSET_MIN_BYTES = 1024;
export const HIGH_ENTROPY_ASSET_THRESHOLD = 7.5;
export const ELF_EXEC_ENTROPY_THRESHOLD = 7.4;
export const ELF_EXEC_ENTROPY_MIN_BYTES = 4096;
export const ELF_SECTION_ENTROPY_THRESHOLD = 7.5;
export const ELF_NOTE_ENTROPY_THRESHOLD = 7.5;
export const ELF_NOTE_ENTROPY_MIN_BYTES = 4096;
export const TINY_NATIVE_STUB_BYTES = 4096;
