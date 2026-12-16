; Exercise real COM balancing without the game or a Java heap.
option casemap:none
EXTERN CoInitializeEx:PROC
EXTERN CoUninitialize:PROC
EXTERN GetCurrentThreadId:PROC
EXTERN ExitProcess:PROC
JCU_OWNER_TEST EQU 1
.data
stage DWORD 1
OWNER MACRO prefix
 ALIGN 8
 prefix&_head QWORD 0
 prefix&_live DWORD 0
ENDM
OWNER jwl
OWNER jwc
OWNER jqx
OWNER jwn
OWNER jwg
include jna_com_apartment.asm.inc
include jna_com_uninitialize.asm.inc

EXPECT MACRO status
 inc stage
 call jcu_balance
 cmp eax,status
 jne failed
ENDM
HOLD MACRO prefix
 mov prefix&_head,8
 EXPECT 20
 mov prefix&_head,0
 mov prefix&_live,1
 EXPECT 20
 mov prefix&_live,0
ENDM
.code
check_uninitialize PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jco_active,1
 EXPECT 20
 xor ecx,ecx
 call jco_initialize
 or eax,edx
 jnz failed
 xor ecx,ecx
 call jco_initialize
 cmp eax,1
 jne failed
 test edx,edx
 jnz failed
 mov jwn_live,1
 EXPECT 0
 mov jwn_live,0
 cmp jco_outstanding,1
 jne failed
 inc jco_owner
 EXPECT 20
 dec jco_owner
 mov jco_active,0
 EXPECT 20
 mov jco_active,1
 mov jco_closed,1
 EXPECT 20
 mov jco_closed,0
 HOLD jwl
 HOLD jwc
 HOLD jqx
 HOLD jwn
 HOLD jwg
 cmp jcu_live,10
 jne failed
 cmp jco_outstanding,1
 jne failed
 EXPECT 0
 EXPECT 20
 cmp jco_outstanding,0
 jne failed
 cmp jco_closed,0
 jne failed
 xor ecx,ecx
 call jco_initialize
 or eax,edx
 jnz failed
 mov jco_active,0
 inc stage
 call boom_jna_com_drain
 test eax,eax
 jnz failed
 call boom_jna_com_drain
 test eax,eax
 jnz failed
 cmp jcu_calls,2
 jne failed
 cmp jco_uninitialized,3
 jne failed
 cmp jco_initialized,3
 jne failed
 cmp jco_peak_owned,2
 jne failed
 cmp jco_outstanding,0
 jne failed
 cmp jcu_inactive,3
 jne failed
 cmp jcu_busy,1
 jne failed
 cmp jcu_wrong_thread,1
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_uninitialize ENDP
END
