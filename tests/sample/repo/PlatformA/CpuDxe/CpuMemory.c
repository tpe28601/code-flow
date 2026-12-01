/** Two unrelated interfaces that both have an Allocate member. **/
#include "CpuConfig.h"
typedef VOID * (EFIAPI *SAMPLE_ALLOCATE)(UINTN Size);

typedef struct _SAMPLE_MEMORY_MANAGER {
  SAMPLE_ALLOCATE    Allocate;
} SAMPLE_MEMORY_MANAGER;

typedef struct _SAMPLE_BUFFER_MANAGER {
  SAMPLE_ALLOCATE    Allocate;
} SAMPLE_BUFFER_MANAGER;

SAMPLE_BUFFER_MANAGER  mBufferManager;

VOID *
EFIAPI
BufferManagerAllocate (
  IN UINTN  Size
  )
{
  return NULL;
}

VOID
SetupBufferManager (
  VOID
  )
{
  mBufferManager.Allocate = BufferManagerAllocate;
}

VOID
UseMemoryManager (
  IN SAMPLE_MEMORY_MANAGER  *Manager
  )
{
  Manager->Allocate (16);   // a different interface: must not link to BufferManagerAllocate
}

VOID
UseBufferManager (
  IN SAMPLE_BUFFER_MANAGER  *Manager
  )
{
  Manager->Allocate (16);
}

VOID
IdleCpu (
  VOID
  )
{
  CpuSleep ();              // implemented in BaseLib X64/CpuSleep.nasm
}

VOID FeatureTableOnly (VOID) { }
VOID AbiTestOnly (VOID) { }
VOID DefaultTimeOnly (VOID) { }
VOID LevelTwo (VOID) { }

VOID
ConfigPaths (
  VOID
  )
{
#ifdef SAMPLE_FEATURE_TABLE
  FeatureTableOnly ();
#endif
#if SAMPLE_ABI_TEST == 1
  AbiTestOnly ();
#endif
#if defined (SAMPLE_LEVEL) && !defined (SAMPLE_TIME_ALT)
  DefaultTimeOnly ();
#endif
#if SAMPLE_LEVEL >= 2
  LevelTwo ();
#endif
}
