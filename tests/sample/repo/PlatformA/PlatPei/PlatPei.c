EFI_STATUS EFIAPI PlatGetMemorySize (IN UINT64 *Size) { *Size = 0x1000; return EFI_SUCCESS; }

SAMPLE_MEMORY_PPI  mMemoryPpi = { PlatGetMemorySize };

EFI_PEI_PPI_DESCRIPTOR  mPpiList[] = {
  { (EFI_PEI_PPI_DESCRIPTOR_PPI | EFI_PEI_PPI_DESCRIPTOR_TERMINATE_LIST), &gSampleMemoryPpiGuid, &mMemoryPpi }
};

EFI_STATUS
EFIAPI
PlatEndOfPeiCallback (
  IN EFI_PEI_SERVICES           **PeiServices,
  IN EFI_PEI_NOTIFY_DESCRIPTOR  *NotifyDescriptor,
  IN VOID                       *Ppi
  )
{
  DEBUG ((DEBUG_INFO, "PlatPei end of PEI\n"));
  return EFI_SUCCESS;
}

EFI_PEI_NOTIFY_DESCRIPTOR  mNotifyList[] = {
  { (EFI_PEI_PPI_DESCRIPTOR_NOTIFY_CALLBACK | EFI_PEI_PPI_DESCRIPTOR_TERMINATE_LIST), &gSampleEndOfPeiPpiGuid, PlatEndOfPeiCallback }
};

EFI_STATUS
EFIAPI
PlatPeiEntry (
  IN EFI_PEI_FILE_HANDLE     FileHandle,
  IN CONST EFI_PEI_SERVICES  **PeiServices
  )
{
  EFI_STATUS  Status;
  Status = PeiServicesInstallPpi (mPpiList);
  Status = PeiServicesNotifyPpi (mNotifyList);
  return Status;
}
