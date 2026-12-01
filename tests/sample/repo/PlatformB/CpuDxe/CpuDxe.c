#include <Protocol/Cpu.h>

EFI_HANDLE  mCpuHandle = NULL;

EFI_STATUS
EFIAPI
CpuFlushCpuDataCache (
  IN EFI_CPU_ARCH_PROTOCOL  *This
  )
{
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
InitializeCpu (
  IN EFI_CPU_ARCH_PROTOCOL  *This,
  IN UINTN                  InitType
  )
{
  DEBUG ((DEBUG_INFO, "PLATFORM B copy InitializeCpu type %d\n", InitType));
  return SampleLibHelper (InitType);
}

EFI_CPU_ARCH_PROTOCOL  gCpu = {
  CpuFlushCpuDataCache,
  InitializeCpu,
  1
};

VOID
EFIAPI
OnReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  DEBUG ((DEBUG_INFO, "CpuDxe ReadyToBoot callback\n"));
}

EFI_STATUS
EFIAPI
InitializeCpuDxe (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_EVENT   Event;

  if (PcdGet32 (PcdSampleCpuMode) == 2) {
    return EFI_UNSUPPORTED;
  }
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &mCpuHandle,
                  &gEfiCpuArchProtocolGuid,
                  &gCpu,
                  NULL
                  );
  Status = EfiCreateEventReadyToBootEx (TPL_CALLBACK, OnReadyToBoot, NULL, &Event);
  return Status;
}
