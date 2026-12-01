typedef struct {
  EFI_STATUS (EFIAPI *GetMemorySize)(IN UINT64 *Size);
} SAMPLE_MEMORY_PPI;
