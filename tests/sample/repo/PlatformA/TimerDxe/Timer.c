EFI_CPU_ARCH_PROTOCOL  *mCpu;
SAMPLE_IO_PROTOCOL     *mSampleIo;

EFI_STATUS EFIAPI TimerDriverRegisterHandler (IN EFI_TIMER_ARCH_PROTOCOL *This, IN VOID *Handler)
{
  return EFI_SUCCESS;
}

EFI_STATUS EFIAPI TimerDriverSetTimerPeriod (IN EFI_TIMER_ARCH_PROTOCOL *This, IN UINT64 Period)
{
  return EFI_SUCCESS;
}

EFI_TIMER_ARCH_PROTOCOL  mTimer = {
  TimerDriverRegisterHandler,
  TimerDriverSetTimerPeriod
};

EFI_STATUS
EFIAPI
TimerDriverInitialize (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  Handle = NULL;

  Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&mCpu);
  ASSERT_EFI_ERROR (Status);
  Status = mCpu->Initialize (mCpu, 0);
  Status = gBS->LocateProtocol (&gSampleIoProtocolGuid, NULL, (VOID **)&mSampleIo);
  Status = mSampleIo->Pci.Read (mSampleIo, 0);
  Status = mPrivate->Device->Mem.Write (mPrivate->Device, 0);
  Status = gBS->InstallProtocolInterface (&Handle, &gEfiTimerArchProtocolGuid, EFI_NATIVE_INTERFACE, &mTimer);
  return Status;
}

VOID
EFIAPI
TimerLateCallback (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  SAMPLE_IO_PROTOCOL  *Io;

  gBS->LocateProtocol (&gSampleIoProtocolGuid, NULL, (VOID **)&Io);
}

VOID TimerPingB (UINTN Count);

VOID
TimerPingA (
  UINTN  Count
  )
{
  if (Count > 0) {
    TimerPingB (Count - 1);
  }
}

VOID
TimerPingB (
  UINTN  Count
  )
{
  TimerPingA (Count);
}
