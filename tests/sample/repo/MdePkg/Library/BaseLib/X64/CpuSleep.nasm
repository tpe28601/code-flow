;------------------------------------------------------------------------------
; Sample NASM routine (exported with ASM_PFX like EDK2 BaseLib).
;------------------------------------------------------------------------------
    DEFAULT REL
    SECTION .text

global ASM_PFX(CpuSleep)
ASM_PFX(CpuSleep):
    hlt
    ret
