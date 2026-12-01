#include <Protocol/Cpu.h>
#include <Protocol/SampleIo.h>
#include <Protocol/DriverBinding.h>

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
  DEBUG ((DEBUG_INFO, "CPU arch InitializeCpu type %d\n", InitType));
  return SampleLibHelper (InitType);
}

EFI_CPU_ARCH_PROTOCOL  gCpu = {
  CpuFlushCpuDataCache,
  InitializeCpu,
  1
};

EFI_STATUS EFIAPI SampleMemRead (IN SAMPLE_IO_PROTOCOL *This, IN UINTN Offset) { return EFI_SUCCESS; }
EFI_STATUS EFIAPI SampleMemWrite (IN SAMPLE_IO_PROTOCOL *This, IN UINTN Offset) { return EFI_SUCCESS; }
EFI_STATUS EFIAPI SamplePciRead (IN SAMPLE_IO_PROTOCOL *This, IN UINTN Offset) { return EFI_SUCCESS; }
EFI_STATUS EFIAPI SamplePciWrite (IN SAMPLE_IO_PROTOCOL *This, IN UINTN Offset) { return EFI_SUCCESS; }

SAMPLE_IO_PROTOCOL  mSampleIo = {
  { SampleMemRead, SampleMemWrite },
  { SamplePciRead, SamplePciWrite },
  1
};

EFI_STATUS EFIAPI CpuBindingSupported (IN EFI_DRIVER_BINDING_PROTOCOL *This, IN EFI_HANDLE Controller) { return EFI_SUCCESS; }
EFI_STATUS EFIAPI CpuBindingStart (IN EFI_DRIVER_BINDING_PROTOCOL *This, IN EFI_HANDLE Controller) { return EFI_SUCCESS; }
EFI_STATUS EFIAPI CpuBindingStop (IN EFI_DRIVER_BINDING_PROTOCOL *This, IN EFI_HANDLE Controller) { return EFI_SUCCESS; }

EFI_DRIVER_BINDING_PROTOCOL  gCpuDriverBinding = {
  CpuBindingSupported,
  CpuBindingStart,
  CpuBindingStop,
  0x10,
  NULL,
  NULL
};

SAMPLE_MAP  mSampleMap[] = {
  { SAMPLE_PID_CERT, L"BootCert", OnSampleHandler },
  { 0x00000B72,      L"Other",     NULL }
};

EFI_STATUS EFIAPI OnSampleHandler (IN VOID *Context) { return EFI_SUCCESS; }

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
  Status = gBS->InstallProtocolInterface (&mCpuHandle, &gSampleIoProtocolGuid, EFI_NATIVE_INTERFACE, &mSampleIo);
  Status = RegisterSampleHandler (&gSampleIoProtocolGuid, OnSampleHandler);
  Status = EfiLibInstallDriverBindingComponentName2 (ImageHandle, SystemTable, &gCpuDriverBinding, ImageHandle, NULL, NULL);
  return Status;
}
