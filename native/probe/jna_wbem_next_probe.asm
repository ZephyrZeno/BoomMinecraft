; Owned-memory fixture for the Win64 Next ABI. No Windows WMI calls.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN ExitProcess:PROC
JER_NEXT_SLOT EQU 4
JWN_ABI_TEST EQU 1
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
array_job BYTE 128 DUP(0)
count_job BYTE 128 DUP(0)
objects QWORD 0
returned QWORD 0
jsl_lock QWORD 0
jsl_stopping DWORD 0
jco_owner DWORD 0
jco_drain_thread DWORD 0
jco_outstanding DWORD 1
jco_closed DWORD 0
jco_active DWORD 0
jqx_thread DWORD 0
jqx_drain_thread DWORD 0
jqx_live DWORD 1
jqx_published DWORD 1
jqx_stage DWORD 0
stage DWORD 1
calls DWORD 0
releases DWORD 0
bad DWORD 0
mode DWORD 0
timeout_ms DWORD -1
ALIGN 8
jqx_head QWORD OFFSET enum_node
enum_node QWORD 0, OFFSET enumerator
enumerator QWORD OFFSET enum_table
enum_table QWORD 4 DUP(0), OFFSET fake_next
row_object QWORD OFFSET row_table
row_table QWORD 0,0,OFFSET fake_release
include native_memory_owner64.asm.inc
include jna_wbem_next.asm.inc
.code
fake_release PROC
 lea rax,row_object
 cmp rcx,rax
 jne broken_release
 cmp jco_closed,1
 jne broken_release
 cmp jco_active,1
 jne broken_release
 inc releases
 xor eax,eax
 ret
broken_release:
 inc bad
 xor eax,eax
 ret
fake_release ENDP

fake_next PROC
 inc calls
 lea rax,enumerator
 cmp rcx,rax
 jne broken_call
 cmp edx,timeout_ms
 jne broken_call
 cmp r8d,1
 jne broken_call
 cmp jco_active,1
 jne broken_call
 cmp jsl_lock,0
 jne broken_call
 cmp QWORD PTR [boom_main_native_memory_owner+40],2
 jne broken_call
 test r9,r9
 jz broken_call
 cmp r9,objects
 je broken_call
 cmp QWORD PTR [r9],0
 jne broken_call
 mov rcx,[rsp+40]
 test rcx,rcx
 jz broken_call
 cmp rcx,returned
 je broken_call
 cmp DWORD PTR [rcx],0
 jne broken_call
 cmp mode,1
 je failed_result
 cmp mode,2
 je end_result
 cmp mode,3
 je timeout_result
 cmp mode,4
 je missing_result
 mov DWORD PTR [rcx],1
 cmp mode,5
 je missing_result
 lea rax,row_object
 mov [r9],rax
missing_result:
 xor eax,eax
 ret
end_result:
 mov eax,1
 ret
timeout_result:
 mov eax,40004h
 ret
broken_call:
 inc bad
failed_result:
 mov eax,080041001h
 ret
fake_next ENDP

CREATE_BUFFER MACRO rec, dest, amount
 lea rcx,rec
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],amount
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rax,QWORD PTR [rec+40]
 test rax,rax
 jz failed
 mov dest,rax
ENDM
ARGS MACRO
 lea rcx,enumerator
 lea rdx,fake_next
 mov r8d,timeout_ms
 mov r9,objects
 mov rax,returned
 mov [rsp+32],rax
ENDM
BALANCED MACRO
 cmp jco_active,0
 jne failed
 cmp jsl_lock,0
 jne failed
 cmp QWORD PTR [boom_main_native_memory_owner+40],0
 jne failed
ENDM
REFUSE MACRO
 call jwn_fetch
 cmp edx,20
 jne failed
 BALANCED
ENDM
RESULT MACRO expect
 ARGS
 call jwn_fetch
 test edx,edx
 jnz failed
 cmp eax,expect
 jne failed
 BALANCED
ENDM
OBSERVE MACRO from, value
 mov rcx,from
 mov rdx,value
 call boom_jna_wbem_readback
 cmp rax,value
 jne failed
ENDM
PUBLIC check_wbem_next
check_wbem_next PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jqx_thread,eax
 mov jco_drain_thread,eax
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 CREATE_BUFFER array_job,objects,16
 CREATE_BUFFER count_job,returned,4
 mov rbx,objects
 mov rsi,returned
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+8],0
 mov DWORD PTR [rsi],42
 mov stage,2
 ARGS
 mov rcx,8
 REFUSE
 ARGS
 inc rdx
 REFUSE
 ARGS
 mov r8d,-2
 REFUSE
 inc jsl_stopping
 ARGS
 REFUSE
 dec jsl_stopping
 inc jqx_thread
 ARGS
 REFUSE
 dec jqx_thread
 inc jco_active
 ARGS
 call jwn_fetch
 cmp edx,20
 jne failed
 dec jco_active
 dec jqx_live
 ARGS
 REFUSE
 inc jqx_live

 mov stage,3
 ARGS
 inc r9
 REFUSE
 ARGS
 add r9,8
 REFUSE
 ARGS
 mov [rsp+32],r9
 REFUSE
 ARGS
 add QWORD PTR [rsp+32],4
 REFUSE
 inc QWORD PTR [rbx+8]
 ARGS
 REFUSE
 dec QWORD PTR [rbx+8]
 cmp jwn_span_errors,4
 jne failed
 cmp calls,0
 jne failed
 mov stage,4
 mov mode,1
 RESULT 080041001h
 cmp QWORD PTR [rbx],-1
 jne failed
 cmp DWORD PTR [rsi],42
 jne failed
 mov mode,2
 RESULT 1
 cmp QWORD PTR [rbx],0
 jne failed
 cmp DWORD PTR [rsi],0
 jne failed
 mov timeout_ms,0
 mov mode,3
 RESULT 40004h
 mov mode,4
 ARGS
 REFUSE
 mov mode,5
 ARGS
 REFUSE
 cmp jwn_inconsistent,2
 jne failed
 cmp jwn_empty,2
 jne failed
 cmp jwn_timeouts,1
 jne failed
 cmp jwn_failed,1
 jne failed
 cmp jwn_live,0
 jne failed
 mov stage,5
 mov mode,0
 mov timeout_ms,350
 RESULT 0
 lea rdi,row_object
 cmp [rbx],rdi
 jne failed
 cmp QWORD PTR [rbx+8],0
 jne failed
 cmp DWORD PTR [rsi],1
 jne failed
 OBSERVE rsi,rdi
 OBSERVE rbx,rsi
 cmp jwn_readbacks,0
 jne failed
 OBSERVE rbx,rdi
 OBSERVE rbx,rdi
 cmp jwn_readbacks,1
 jne failed
 mov timeout_ms,-1
 RESULT 0
 OBSERVE rbx,rdi
 cmp jwn_readbacks,2
 jne failed
 cmp calls,7
 jne failed
 cmp jwn_published,2
 jne failed
 cmp jwn_live,2
 jne failed
 cmp jwn_peak,2
 jne failed
 mov eax,jwn_borrowed
 cmp eax,jwn_returned
 jne failed
 mov eax,jwn_acquired
 cmp eax,jwn_retired
 jne failed
 mov stage,6
 mov jco_closed,1
 ARGS
 REFUSE
 call boom_jna_wbem_rows_drain
 call boom_jna_wbem_rows_drain
 cmp jwn_head,0
 jne failed
 cmp jwn_live,0
 jne failed
 cmp jwn_released,2
 jne failed
 cmp releases,2
 jne failed
 cmp jwn_cleanup_errors,0
 jne failed
 cmp bad,0
 jne failed
 BALANCED
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_wbem_next ENDP
END
