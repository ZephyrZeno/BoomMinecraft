; Check individual OleAut32 releases against the real allocation and drain paths.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN SysAllocString:PROC
EXTERN SysFreeString:PROC
EXTERN SysStringLen:PROC
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
jsl_lock QWORD 0
held QWORD 3 DUP(0)
stage DWORD 1
JBP_OWNER_TEST EQU 1
include native_memory_owner64.asm.inc
include jna_invoke_pointer.asm.inc
JBV_OWNER_TEST EQU 1
include jna_invoke_void.asm.inc
.code
PUBLIC check_void
check_void PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],16
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 test rbx,rbx
 jz failed
 mov DWORD PTR [rbx],65
 mov stage,2
 mov rcx,rbx
 mov edx,4
 call jbp_copy
 test edx,edx
 jnz failed
 test rax,rax
 jz failed
 mov QWORD PTR [held+0],rax
 mov rcx,rbx
 mov edx,4
 call jbp_copy
 test edx,edx
 jnz failed
 test rax,rax
 jz failed
 mov QWORD PTR [held+8],rax
 mov rcx,rbx
 mov edx,4
 call jbp_copy
 test edx,edx
 jnz failed
 test rax,rax
 jz failed
 mov QWORD PTR [held+16],rax
 mov stage,3
 xor ecx,ecx
 call jbv_free
 test eax,eax
 jnz failed
 mov rcx,rbx
 call jbv_free
 cmp eax,7
 jne failed
 inc jbp_active
 mov rcx,QWORD PTR [held+8]
 call jbv_free
 cmp eax,20
 jne failed
 dec jbp_active
 cmp jbp_live,3
 jne failed
 mov stage,4
 mov rcx,QWORD PTR [held+8]
 call jbv_free
 test eax,eax
 jnz failed
 mov rcx,QWORD PTR [held+8]
 call jbv_free
 cmp eax,7
 jne failed
 mov rcx,QWORD PTR [held+16]
 call jbv_free
 test eax,eax
 jnz failed
 cmp jbp_live,1
 jne failed
 mov rax,jbp_head
 mov rcx,QWORD PTR [held]
 cmp [rax+8],rcx
 jne failed
 cmp QWORD PTR [rax],0
 jne failed
 call SysStringLen
 cmp eax,1
 jne failed
 cmp jbp_freed,2
 jne failed
 mov stage,5
 call boom_jna_bstr_drain
 test eax,eax
 jnz failed
 mov rcx,QWORD PTR [held]
 call jbv_free
 cmp eax,7
 jne failed
 call boom_jna_bstr_drain
 test eax,eax
 jnz failed
 cmp jbp_head,0
 jne failed
 cmp jbp_created,3
 jne failed
 cmp jbp_freed,3
 jne failed
 cmp jbv_calls,3
 jne failed
 cmp jbv_nonnull,2
 jne failed
 cmp jbv_nulls,1
 jne failed
 cmp jbv_unknown_pointer,3
 jne failed
 cmp jbv_busy,1
 jne failed
 cmp jbv_heap_errors,0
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
check_void ENDP
END
