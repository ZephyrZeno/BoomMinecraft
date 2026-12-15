; Exercise the production input lease and BSTR owner with actual OleAut32.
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
held QWORD 0
JBP_OWNER_TEST EQU 1
include native_memory_owner64.asm.inc
include jna_invoke_pointer.asm.inc
.code
PUBLIC check_pointer
check_pointer PROC FRAME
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
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+8],-1
 ; No headroom beyond the claimed extent, no reads after free.
 mov rcx,rbx
 mov edx,16
 call jbp_copy
 cmp edx,7
 jne failed
 cmp jbp_calls,0
 jne failed
 mov rcx,rbx
 mov edx,18
 call jbp_copy
 cmp edx,7
 jne failed
 mov rcx,rbx
 mov edx,3
 call jbp_copy
 cmp edx,7
 jne failed
 xor ecx,ecx
 xor edx,edx
 call jbp_copy
 test edx,edx
 jnz failed
 test rax,rax
 jnz failed
 ; A non-null empty string and a null input are distinct.
 mov WORD PTR [rbx],0
 mov rcx,rbx
 mov edx,2
 call jbp_copy
 test edx,edx
 jnz failed
 test rax,rax
 jz failed
 cmp DWORD PTR [rax-4],0
 jne failed
 ; Non-ASCII, a surrogate pair and an embedded NUL. The tail is ignored.
 mov rax,0DE00D83D4E2D0041h
 mov [rbx],rax
 mov WORD PTR [rbx+8],0
 mov rcx,rbx
 mov edx,16
 call jbp_copy
 test edx,edx
 jnz failed
 test rax,rax
 jz failed
 mov held,rax
 cmp DWORD PTR [rax-4],8
 jne failed
 cmp WORD PTR [rax+8],0
 jne failed
 lea rcx,job
 mov [rcx+8],rbx
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rcx,rbx
 mov edx,2
 call jbp_copy
 cmp edx,7
 jne failed
 mov rcx,held
 mov rax,0DE00D83D4E2D0041h
 cmp [rcx],rax
 jne failed
 mov jbp_active,1
 call boom_jna_bstr_drain
 cmp eax,170
 jne failed
 mov jbp_active,0
 cmp jbp_live,2
 jne failed
 call boom_jna_bstr_drain
 test eax,eax
 jnz failed
 call boom_jna_bstr_drain
 test eax,eax
 jnz failed
 cmp jbp_head,0
 jne failed
 cmp jbp_calls,3
 jne failed
 cmp jbp_units,4
 jne failed
 cmp jbp_nulls,1
 jne failed
 cmp jbp_null_inputs,1
 jne failed
 cmp jbp_created,2
 jne failed
 cmp jbp_freed,2
 jne failed
 cmp jbp_borrowed,3
 jne failed
 cmp jbp_returned,3
 jne failed
 cmp jbp_span_errors,4
 jne failed
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
check_pointer ENDP
END
