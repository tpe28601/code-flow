#ifndef __SAMPLE_IO_H__
#define __SAMPLE_IO_H__
typedef struct _SAMPLE_IO_PROTOCOL SAMPLE_IO_PROTOCOL;
typedef EFI_STATUS (EFIAPI *SAMPLE_IO_ACCESS_FN)(IN SAMPLE_IO_PROTOCOL *This, IN UINTN Offset);
typedef struct {
  SAMPLE_IO_ACCESS_FN    Read;
  SAMPLE_IO_ACCESS_FN    Write;
} SAMPLE_IO_ACCESS;
struct _SAMPLE_IO_PROTOCOL {
  SAMPLE_IO_ACCESS    Mem;
  SAMPLE_IO_ACCESS    Pci;
  UINT32              Revision;
};
extern EFI_GUID gSampleIoProtocolGuid;

#define SAMPLE_PID_CERT  0x0A51   // property id of the boot CA certificate
typedef struct {
  UINT16    Pid;
  UINT8     Default;
} SAMPLE_DEFAULT;
SAMPLE_DEFAULT  mSampleDefaults[] = {
  { 0x0B72, 1 },
  { 0x0100, 0 }
};
// Values that do not fit a signed 64-bit integer must not break indexing.
#define SAMPLE_ALL_ONES  0xFFFFFFFFFFFFFFFFULL
#define SAMPLE_TOO_WIDE  0x1FFFFFFFFFFFFFFFF
SAMPLE_DEFAULT  mSampleMasks[] = {
  { 0x0C10, 0xFFFFFFFFFFFFFFFFULL },
  { 0x0C11, 0x8000000000000000ULL }
};
#endif
