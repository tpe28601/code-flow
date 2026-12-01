#ifndef __CPU_H__
#define __CPU_H__
typedef struct _EFI_CPU_ARCH_PROTOCOL EFI_CPU_ARCH_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_CPU_FLUSH_DATA_CACHE)(IN EFI_CPU_ARCH_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_CPU_INIT)(IN EFI_CPU_ARCH_PROTOCOL *This, IN UINTN InitType);
struct _EFI_CPU_ARCH_PROTOCOL {
  EFI_CPU_FLUSH_DATA_CACHE    FlushDataCache;
  EFI_CPU_INIT                Initialize;
  UINT32                      NumberOfTimers;
};
extern EFI_GUID gEfiCpuArchProtocolGuid;
#endif
