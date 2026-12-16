; ABI and ownership fixture. Never queries WMI or records user data.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN ExitProcess:PROC
EXTERN SysAllocString:PROC
JWR_GET_SLOT EQU 4
JWG_ABI_TEST EQU 1
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
name_job BYTE 128 DUP(0)
value_job BYTE 128 DUP(0)
type_job BYTE 128 DUP(0)
name_ptr QWORD 0
value_ptr QWORD 0
type_ptr QWORD 0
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
stage DWORD 1
calls DWORD 0
bad DWORD 0
fail_call DWORD 0
ALIGN 8
jwn_head QWORD OFFSET row_node
row_node QWORD 0, OFFSET row_object, 0
row_object QWORD OFFSET row_table
row_table QWORD 4 DUP(0), OFFSET fake_get
test_value WORD 65,66,67,0
include native_memory_owner64.asm.inc
include jna_wbem_property.asm.inc
.code

fake_get PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 inc calls
 lea rax,row_object
 cmp rcx,rax
 jne broken
 cmp rdx,name_ptr
 jne broken
 cmp DWORD PTR [rdx],88
 jne broken
 test r8d,r8d
 jnz broken
 cmp jco_active,1
 jne broken
 cmp jsl_lock,0
 jne broken
 cmp QWORD PTR [boom_main_native_memory_owner+40],3
 jne broken
 test r9,r9
 jz broken
 cmp r9,value_ptr
 je broken
 cmp QWORD PTR [r9],0
 jne broken
 mov rcx,[rsp+80]
 test rcx,rcx
 jz broken
 cmp rcx,type_ptr
 je broken
 cmp DWORD PTR [rcx],0
 jne broken
 cmp QWORD PTR [rsp+88],0
 jne broken
 mov DWORD PTR [rcx],8
 cmp fail_call,0
 jne report_failure
 mov [rsp+32],r9
 lea rcx,test_value
 call SysAllocString
 test rax,rax
 jz broken
 mov r9,[rsp+32]
 mov QWORD PTR [r9+8],rax
 mov WORD PTR [r9],8
 xor eax,eax
 jmp return_get
broken:
 inc bad
report_failure:
 mov eax,080041001h
return_get:
 add rsp,40
 ret
fake_get ENDP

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
 lea rcx,row_object
 lea rdx,fake_get
 mov r8,name_ptr
 mov r9d,4
 mov rax,value_ptr
 mov [rsp+32],rax
 mov rax,type_ptr
 mov [rsp+40],rax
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
 call jwg_fetch
 cmp edx,20
 jne failed
 BALANCED
ENDM

PUBLIC check_wbem_property
check_wbem_property PROC FRAME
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
 mov jwn_thread,eax
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 CREATE_BUFFER name_job,name_ptr,4
 CREATE_BUFFER value_job,value_ptr,24
 CREATE_BUFFER type_job,type_ptr,4
 mov rbx,name_ptr
 mov rsi,value_ptr
 mov rdi,type_ptr
 mov DWORD PTR [rbx],88
 mov WORD PTR [rsi],0
 mov DWORD PTR [rdi],-1
 mov stage,2
 ARGS
 mov ecx,8
 REFUSE
 ARGS
 inc rdx
 REFUSE
 mov QWORD PTR [row_node+16],8
 ARGS
 REFUSE
 mov QWORD PTR [row_node+16],0
 inc jwn_thread
 ARGS
 REFUSE
 dec jwn_thread
 inc jsl_stopping
 ARGS
 REFUSE
 dec jsl_stopping
 mov stage,3
 ARGS
 mov r9d,6
 REFUSE
 ARGS
 mov QWORD PTR [rsp+32],8
 REFUSE
 ARGS
 mov [rsp+40],rsi
 REFUSE
 ARGS
 mov [rsp+40],rbx
 REFUSE
 mov DWORD PTR [rbx],0
 ARGS
 REFUSE
 mov DWORD PTR [rbx],00010058h
 ARGS
 REFUSE
 mov DWORD PTR [rbx],88
 mov WORD PTR [rsi],8
 ARGS
 REFUSE
 mov WORD PTR [rsi],0
 cmp calls,0
 jne failed
 mov stage,4
 inc fail_call
 ARGS
 call jwg_fetch
 test edx,edx
 jnz failed
 cmp eax,080041001h
 jne failed
 BALANCED
 cmp DWORD PTR [rdi],-1
 jne failed
 cmp WORD PTR [rsi],0
 jne failed
 dec fail_call
 mov stage,5
 ARGS
 call jwg_fetch
 test edx,edx
 jnz failed
 test eax,eax
 jnz failed
 BALANCED
 cmp DWORD PTR [rdi],8
 jne failed
 cmp WORD PTR [rsi],8
 jne failed
 mov rax,[rsi+8]
 test rax,rax
 jz failed
 cmp DWORD PTR [rax],00420041h
 jne failed
 cmp DWORD PTR [rax+4],67
 jne failed
 ARGS
 REFUSE
 mov stage,6
 mov jco_closed,1
 ARGS
 REFUSE
 cmp calls,2
 jne failed
 cmp bad,0
 jne failed
 cmp jwg_failed,1
 jne failed
 cmp jwg_created,1
 jne failed
 cmp jwg_published,1
 jne failed
 mov eax,jwg_borrowed
 cmp eax,jwg_returned
 jne failed
 mov eax,jwg_acquired
 cmp eax,jwg_retired
 jne failed
 mov eax,jwn_thread
 mov jwn_drain_thread,eax
 call boom_jna_wbem_properties_drain
 call boom_jna_wbem_properties_drain
 cmp jwg_head,0
 jne failed
 cmp jwg_live,0
 jne failed
 cmp jwg_cleared,1
 jne failed
 cmp jwg_cleanup_errors,0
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
check_wbem_property ENDP
END
