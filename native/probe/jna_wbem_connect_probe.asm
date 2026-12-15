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
JLR_CONNECT_SLOT EQU 3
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
jwl_live DWORD 1
jwl_thread DWORD 0
jbp_active DWORD 0
jbp_peak DWORD 0
jbp_live DWORD 1
stage DWORD 1
calls DWORD 0
releases DWORD 0
mode DWORD 0
bad DWORD 0
ALIGN 8
services QWORD OFFSET services_table
services_table QWORD 0,0,OFFSET fake_release
locator QWORD OFFSET locator_table
locator_table QWORD 0,0,0,OFFSET fake_connect
jwl_head QWORD OFFSET locator_node
locator_node QWORD 0,OFFSET locator
jbp_head QWORD OFFSET string_node
string_node QWORD 0,0
wrong WORD 92,92,'X',92,'O','T','H','E','R','X',0
local_name WORD 'R','O','O','T',92,'C','I','M','V','2',0
include native_memory_owner64.asm.inc
include jna_wbem_connect.asm.inc

.code
fake_release PROC
 lea rax,services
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

fake_connect PROC
 inc calls
 lea rax,locator
 cmp rcx,rax
 jne broken_call
 cmp rdx,QWORD PTR [string_node+8]
 jne broken_call
 or r8,r9
 or r8,[rsp+40]
 or r8,[rsp+48]
 or r8,[rsp+56]
 or r8,[rsp+64]
 jnz broken_call
 cmp jco_active,1
 jne broken_call
 cmp jbp_active,1
 jne broken_call
 mov rdx,[rsp+72]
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
 lea rax,services
 mov [rdx],rax
no_result:
 xor eax,eax
 ret
broken_call:
 inc bad
failure_result:
 mov eax,08004100Eh
 ret
fake_connect ENDP

ARGS MACRO
 lea rcx,locator
 lea rdx,fake_connect
 mov r8,QWORD PTR [string_node+8]
 mov r9,slot
ENDM
REJECT MACRO
 call jwc_connect
 cmp edx,20
 jne failed
 cmp jco_active,0
 jne failed
 cmp jbp_active,0
 jne failed
ENDM
PUBLIC check_connect
check_connect PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jwl_thread,eax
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
 add r9,8
 REJECT
 cmp jwc_span_errors,1
 jne failed
 ARGS
 inc r9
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
 call jwc_connect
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
 call jwc_connect
 test edx,edx
 jnz failed
 cmp eax,08004100Eh
 jne failed
 cmp QWORD PTR [rbx],0
 jne failed
 mov mode,2
 ARGS
 REJECT
 cmp jwc_failed,2
 jne failed
 mov stage,4
 mov mode,0
 ARGS
 call jwc_connect
 or eax,edx
 jnz failed
 lea rcx,services
 cmp [rbx],rcx
 jne failed
 ARGS
 call jwc_connect
 or eax,edx
 jnz failed
 cmp calls,4
 jne failed
 cmp jwc_created,2
 jne failed
 cmp jwc_published,2
 jne failed
 cmp jwc_live,2
 jne failed
 cmp jwc_peak,2
 jne failed
 cmp jwc_borrowed,4
 jne failed
 cmp jwc_returned,4
 jne failed
 cmp jwc_acquired,6
 jne failed
 cmp jwc_retired,6
 jne failed
 mov stage,5
 mov jco_closed,1
 ARGS
 REJECT
 call boom_jna_services_drain
 call boom_jna_services_drain
 cmp jwc_head,0
 jne failed
 cmp jwc_live,0
 jne failed
 cmp releases,2
 jne failed
 cmp jwc_released,2
 jne failed
 cmp jwc_cleanup_errors,0
 jne failed
 cmp bad,0
 jne failed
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
check_connect ENDP
END
