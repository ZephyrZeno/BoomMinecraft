; Standalone Win64 fixture. Include the two readers produced by
; jna-wbem-bstr.py with the service defined in this same module.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN SysAllocStringLen:PROC
JWR_GET_SLOT EQU 4
JWG_ABI_TEST EQU 1
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
ctx BYTE 32 DUP(0)
args QWORD 0,0,-4,OFFSET payload,1,6
boom_jna_dispatch_module DWORD 2,10004h
 QWORD 1
 BYTE 28 DUP(0)
 DWORD 1
boom_heap_ptr QWORD 0
jsl_lock QWORD 0
jsl_stopping DWORD 0
jco_owner DWORD 0
jco_outstanding DWORD 1
jco_closed DWORD 0
jco_active DWORD 0
jwn_thread DWORD 0
jwn_drain_thread DWORD 0
jwn_live DWORD 1
jwn_published DWORD 1
jwn_stage DWORD 0
jwn_head QWORD 0
stage DWORD 1
sample WORD 65,0,04e2dh
ALIGN 8
 QWORD 0,8,264
payload BYTE 8 DUP(0CCh)
include native_memory_owner64.asm.inc
include jna_wbem_property.asm.inc
include jna_wbem_bstr.asm.inc

.code
; Synthetic nonmoving byte array. Its real metadata checks are in the reader.
boom_heap_contains PROC
 lea rax,payload
 cmp rdx,rax
 sete al
 movzx eax,al
 ret
boom_heap_contains ENDP
include bstr_scalar.inc
include bstr_array.inc

CALL_READER MACRO target, op, status
 mov DWORD PTR [ctx],0
 lea rcx,ctx
 lea rdx,args
 lea r8,boom_jna_dispatch_module
 mov r9d,op
 call target
 cmp DWORD PTR [ctx],status
 jne failed
 cmp jsl_lock,0
 jne failed
 cmp QWORD PTR [boom_main_native_memory_owner+40],0
 jne failed
ENDM
REFUSE MACRO field
 inc field
 CALL_READER boom_jna_scalar_load_service,4,20
 dec field
ENDM
.code
PUBLIC check_bstr
check_bstr PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jwg_thread,eax
 mov jwn_thread,eax
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,40
 call HeapAlloc
 test rax,rax
 jz failed
 mov rbx,rax
 lea rcx,sample
 mov edx,3
 call SysAllocStringLen
 test rax,rax
 jz failed
 mov WORD PTR [rbx+8],8
 mov [rbx+16],rax
 mov jwg_head,rbx
 mov jwg_live,1
 mov jwg_published,1
 mov [args+8],rax
 mov stage,2
 CALL_READER boom_jna_scalar_load_service,4,0
 cmp rax,6
 jne failed
 mov stage,3
 REFUSE jco_owner
 REFUSE jwg_thread
 REFUSE jsl_stopping
 REFUSE jco_closed
 REFUSE jco_active
 REFUSE jwn_drain_thread
 REFUSE jwg_drain_thread
 REFUSE jwg_stage
 mov jco_outstanding,0
 CALL_READER boom_jna_scalar_load_service,4,20
 mov jco_outstanding,1
 mov jwg_published,0
 CALL_READER boom_jna_scalar_load_service,4,20
 mov jwg_published,1
 mov WORD PTR [rbx+8],4008h
 CALL_READER boom_jna_scalar_load_service,4,20
 mov WORD PTR [rbx+8],8
 mov QWORD PTR [args+8],12
 CALL_READER boom_jna_scalar_load_service,4,20
 mov rax,[rbx+16]
 mov [args+8],rax
 mov stage,4
 CALL_READER boom_jna_scalar_load_service,6,20
 inc QWORD PTR [args+16]
 CALL_READER boom_jna_scalar_load_service,4,20
 mov QWORD PTR [args+16],0
 CALL_READER boom_jna_array_transfer_service,8,20
 inc QWORD PTR [args+16]
 CALL_READER boom_jna_array_transfer_service,1,20
 dec QWORD PTR [args+16]
 mov QWORD PTR [args+40],8
 CALL_READER boom_jna_array_transfer_service,1,5
 mov QWORD PTR [args+40],7
 CALL_READER boom_jna_array_transfer_service,1,20
 mov QWORD PTR [args+40],5
 CALL_READER boom_jna_array_transfer_service,1,20
 mov rax,0CCCCCCCCCCCCCCCCh
 cmp QWORD PTR [payload],rax
 jne failed
 mov stage,5
 mov QWORD PTR [args+40],6
 CALL_READER boom_jna_array_transfer_service,1,0
 mov rax,0CC4E2D00000041CCh
 cmp QWORD PTR [payload],rax
 jne failed
 cmp jbs_lengths,1
 jne failed
 cmp jbs_copies,1
 jne failed
 mov stage,6
 mov eax,jwn_thread
 mov jwn_drain_thread,eax
 call boom_jna_wbem_properties_drain
 cmp jwg_cleared,1
 jne failed
 cmp jwg_head,0
 jne failed
 CALL_READER boom_jna_array_transfer_service,1,20
 mov QWORD PTR [args+16],-4
 CALL_READER boom_jna_scalar_load_service,4,20
 mov eax,jbs_rejected
 add eax,2
 cmp eax,jbs_attempts
 jne failed
 ; Ordinary Job128 reads and writes stay on their original paths.
 mov stage,7
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],8
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 lea rax,[rbx+4]
 mov [args+8],rax
 mov DWORD PTR [rbx],42
 CALL_READER boom_jna_scalar_load_service,4,0
 cmp eax,42
 jne failed
 mov [args+8],rbx
 mov QWORD PTR [args+16],0
 CALL_READER boom_jna_array_transfer_service,8,0
 cmp DWORD PTR [rbx],65
 jne failed
 CALL_READER boom_jna_array_transfer_service,1,0
 cmp jbs_lengths,1
 jne failed
 cmp jbs_copies,1
 jne failed
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_bstr ENDP
END
