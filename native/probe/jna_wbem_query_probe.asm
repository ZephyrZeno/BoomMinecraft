; Isolated ABI and lifetime checks. The fixture vtable never calls WMI.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN SysAllocString:PROC
EXTERN SysStringLen:PROC
EXTERN SysFreeString:PROC
EXTERN ExitProcess:PROC
JQR_QUERY_SLOT EQU 20
JQX_ABI_TEST EQU 1
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
slot QWORD 0
jsl_lock QWORD 0
jsl_stopping DWORD 0
jco_active DWORD 0
jco_owner DWORD 0
jco_closed DWORD 0
jco_outstanding DWORD 1
jco_drain_thread DWORD 0
jwc_live DWORD 1
jwc_thread DWORD 0
jbp_active DWORD 0
jbp_peak DWORD 0
jbp_live DWORD 2
stage DWORD 1
calls DWORD 0
releases DWORD 0
mode DWORD 0
bad DWORD 0
ALIGN 8
enumerator QWORD OFFSET enumerator_table
enumerator_table QWORD 0,0,OFFSET fake_release
source_obj QWORD OFFSET source_obj_table
source_obj_table QWORD 20 DUP(0),OFFSET fake_query
jwc_head QWORD OFFSET source_obj_node
source_obj_node QWORD 0,OFFSET source_obj
jbp_head QWORD OFFSET string_node
string_node QWORD OFFSET query_node,0
query_node QWORD 0,0
wrong WORD 92,92,'X',92,'O','T','H','E','R','X',0
local_name WORD 'W','Q','L',0
include native_memory_owner64.asm.inc
include jna_wbem_query.asm.inc

.code
fake_release PROC
 lea rax,enumerator
 cmp rcx,rax
 jne broken_release
 cmp jco_active,1
 jne broken_release
 cmp jco_closed,1
 jne broken_release
 inc releases
 xor eax,eax
 ret
broken_release:
 inc bad
 xor eax,eax
 ret
fake_release ENDP

fake_query PROC
 inc calls
 lea rax,source_obj
 cmp rcx,rax
 jne broken_call
 cmp rdx,QWORD PTR [string_node+8]
 jne broken_call
 cmp r8,QWORD PTR [query_node+8]
 jne broken_call
 cmp r9d,48
 jne broken_call
 cmp QWORD PTR [rsp+40],0
 jne broken_call
 cmp jsl_lock,0
 jne broken_call
 cmp jco_active,1
 jne broken_call
 cmp jbp_active,1
 jne broken_call
 mov rdx,[rsp+48]
 test rdx,rdx
 jz broken_call
 cmp rdx,slot
 je broken_call
 cmp QWORD PTR [rdx],0
 jne broken_call
 cmp mode,1
 je failure_result
 cmp mode,2
 je no_result
 lea rax,enumerator
 mov [rdx],rax
no_result:
 xor eax,eax
 ret
broken_call:
 inc bad
failure_result:
 mov eax,08004100Eh
 ret
fake_query ENDP

ARGS MACRO
 lea rcx,source_obj
 lea rdx,fake_query
 mov r8,QWORD PTR [string_node+8]
 mov r9,QWORD PTR [query_node+8]
 mov rax,slot
 mov [rsp+32],rax
ENDM
REJECT MACRO
 call jqx_exec
 cmp edx,20
 jne failed
 cmp jco_active,0
 jne failed
 cmp jbp_active,0
 jne failed
ENDM
PUBLIC check_query
check_query PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jwc_thread,eax
 mov jco_drain_thread,eax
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
 mov QWORD PTR [rcx+16],8
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 test rbx,rbx
 jz failed
 mov slot,rbx
 mov QWORD PTR [rbx],-1
 lea rcx,jqx_query
 call SysAllocString
 test rax,rax
 jz failed
 mov QWORD PTR [query_node+8],rax
 lea rcx,wrong
 call SysAllocString
 test rax,rax
 jz failed
 mov QWORD PTR [string_node+8],rax
 mov stage,2
 ARGS
 REJECT
 mov rcx,QWORD PTR [string_node+8]
 call SysFreeString
 lea rcx,local_name
 call SysAllocString
 test rax,rax
 jz failed
 mov QWORD PTR [string_node+8],rax
 ARGS
 inc rdx
 REJECT
 ARGS
 mov rcx,8
 REJECT
 ARGS
 mov r8,8
 REJECT
 ARGS
 mov r9,8
 REJECT
 ARGS
 inc WORD PTR [r9]
 REJECT
 mov r9,QWORD PTR [query_node+8]
 dec WORD PTR [r9]
 ARGS
 add QWORD PTR [rsp+32],8
 REJECT
 cmp jqx_span_errors,1
 jne failed
 ARGS
 inc QWORD PTR [rsp+32]
 REJECT
 inc jco_owner
 ARGS
 REJECT
 dec jco_owner
 inc jsl_stopping
 ARGS
 REJECT
 dec jsl_stopping
 inc jco_active
 ARGS
 call jqx_exec
 cmp edx,20
 jne failed
 dec jco_active
 cmp calls,0
 jne failed
 cmp QWORD PTR [rbx],-1
 jne failed
 mov stage,3
 mov mode,1
 ARGS
 call jqx_exec
 test edx,edx
 jnz failed
 cmp eax,08004100Eh
 jne failed
 cmp QWORD PTR [rbx],0
 jne failed
 mov mode,2
 ARGS
 REJECT
 cmp jqx_failed,2
 jne failed
 mov stage,4
 mov mode,0
 ARGS
 call jqx_exec
 or eax,edx
 jnz failed
 lea rcx,enumerator
 cmp [rbx],rcx
 jne failed
 ARGS
 call jqx_exec
 or eax,edx
 jnz failed
 cmp calls,4
 jne failed
 cmp jqx_created,2
 jne failed
 cmp jqx_published,2
 jne failed
 cmp jqx_live,2
 jne failed
 cmp jqx_peak,2
 jne failed
 cmp jqx_borrowed,4
 jne failed
 cmp jqx_returned,4
 jne failed
 cmp jqx_acquired,7
 jne failed
 cmp jqx_retired,7
 jne failed
 mov stage,5
 mov jco_closed,1
 ARGS
 REJECT
 call boom_jna_enumerators_drain
 call boom_jna_enumerators_drain
 cmp jqx_head,0
 jne failed
 cmp jqx_live,0
 jne failed
 cmp releases,2
 jne failed
 cmp jqx_released,2
 jne failed
 cmp jqx_cleanup_errors,0
 jne failed
 cmp bad,0
 jne failed
 mov rcx,QWORD PTR [query_node+8]
 call SysFreeString
 mov rcx,QWORD PTR [string_node+8]
 call SysFreeString
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_query ENDP
END
