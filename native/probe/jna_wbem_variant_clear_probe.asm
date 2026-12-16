; Real BSTRs and Job128 storage, no WMI query or external data.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN ExitProcess:PROC
EXTERN SysAllocString:PROC
JWG_ABI_TEST EQU 1
JVC_ABI_TEST EQU 1
JWR_GET_SLOT EQU 4
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
name_job BYTE 128 DUP(0)
type_job BYTE 128 DUP(0)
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
ALIGN 8
jwn_head QWORD OFFSET row_node
row_node QWORD 0, OFFSET row_object, 0
row_object QWORD OFFSET row_table
row_table QWORD 4 DUP(0), OFFSET fake_get
sample WORD 65,66,0
include native_memory_owner64.asm.inc
include jvc_property.inc
include jna_wbem_bstr.asm.inc
include jna_wbem_variant_clear.asm.inc
.code

fake_get PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov [rsp+32],r9
 lea rcx,sample
 call SysAllocString
 test rax,rax
 jz failed_alloc
 mov r9,[rsp+32]
 mov [r9+8],rax
 mov WORD PTR [r9],8
 mov rdx,[rsp+80]
 mov DWORD PTR [rdx],8
 xor eax,eax
 jmp done_get
failed_alloc:
 mov eax,08007000Eh
done_get:
 add rsp,40
 ret
fake_get ENDP

GET_RESULT MACRO dest
 lea rcx,row_object
 lea rdx,fake_get
 mov r8,QWORD PTR [name_job+40]
 mov r9d,4
 mov [rsp+32],dest
 mov rax,QWORD PTR [type_job+40]
 mov [rsp+40],rax
 call jwg_fetch
 test edx,edx
 jnz failed
 test eax,eax
 jnz failed
 mov rax,jwg_head
 cmp [rax+40],dest
 jne failed
 mov rcx,QWORD PTR [job+56]
 cmp [rax+48],rcx
 jne failed
ENDM
CLEAR_RESULT MACRO dest,status
 mov rcx,dest
 call jvc_clear
 cmp edx,status
 jne failed
 test eax,eax
 jnz failed
 cmp QWORD PTR [boom_main_native_memory_owner+40],0
 jne failed
 mov eax,jvc_borrowed
 cmp eax,jvc_returned
 jne failed
ENDM
PUBLIC check_clear
check_clear PROC FRAME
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
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],88
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 ; WMI holds three simultaneous leases on different allocations.
 lea rcx,name_job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],4
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rax,QWORD PTR [name_job+40]
 mov DWORD PTR [rax],88
 lea rcx,type_job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],4
 call boom_native_memory_service
 test eax,eax
 jnz failed
 lea rsi,[rbx+8]
 lea rdi,[rbx+32]
 mov stage,2
 GET_RESULT rsi
 GET_RESULT rdi
 cmp jwg_live,2
 jne failed
 mov stage,3
 CLEAR_RESULT rsi,20
 mov jco_active,1
 inc jco_owner
 CLEAR_RESULT rsi,20
 dec jco_owner
 inc jwg_thread
 CLEAR_RESULT rsi,20
 dec jwg_thread
 inc jwn_drain_thread
 CLEAR_RESULT rsi,20
 dec jwn_drain_thread
 inc jwg_stage
 CLEAR_RESULT rsi,20
 dec jwg_stage
 CLEAR_RESULT 0,20
 CLEAR_RESULT 8,20
 mov stage,4
 mov rax,jwg_head
 inc QWORD PTR [rax+48]
 CLEAR_RESULT rdi,20
 mov rax,jwg_head
 dec QWORD PTR [rax+48]
 inc WORD PTR [rsi]
 CLEAR_RESULT rsi,20
 dec WORD PTR [rsi]
 inc QWORD PTR [rsi+8]
 CLEAR_RESULT rsi,20
 dec QWORD PTR [rsi+8]
 inc QWORD PTR [rsi+16]
 CLEAR_RESULT rsi,20
 dec QWORD PTR [rsi+16]
 ; A bit-for-bit copy in a different interval is not the published result.
 movdqu xmm0,XMMWORD PTR [rsi]
 movdqu XMMWORD PTR [rbx+56],xmm0
 mov rax,[rsi+16]
 mov [rbx+72],rax
 lea rax,[rbx+56]
 CLEAR_RESULT rax,20
 cmp jvc_calls,0
 jne failed
 mov stage,5
 CLEAR_RESULT rsi,0
 cmp WORD PTR [rsi],0
 jne failed
 cmp jwg_live,1
 jne failed
 mov rax,jwg_head
 cmp [rax+40],rdi
 jne failed
 cmp QWORD PTR [rax],0
 jne failed
 CLEAR_RESULT rsi,20
 mov jco_active,0
 mov rcx,[rbx+64]
 xor edx,edx
 xor r8d,r8d
 call boom_jna_wbem_bstr
 cmp edx,20
 jne failed
 mov rcx,[rdi+8]
 xor edx,edx
 xor r8d,r8d
 call boom_jna_wbem_bstr
 test edx,edx
 jnz failed
 cmp eax,4
 jne failed
 mov stage,6
 GET_RESULT rsi
 mov jco_active,1
 CLEAR_RESULT rsi,0
 cmp jvc_calls,2
 jne failed
 cmp jvc_cleared,2
 jne failed
 cmp jwg_live,1
 jne failed
 mov eax,jco_owner
 mov jwn_drain_thread,eax
 call boom_jna_wbem_properties_drain
 call boom_jna_wbem_properties_drain
 cmp jwg_cleared,3
 jne failed
 cmp jwg_head,0
 jne failed
 cmp jwg_live,0
 jne failed
 cmp jwg_cleanup_errors,0
 jne failed
 cmp jvc_cleanup_errors,0
 jne failed
 cmp jvc_failed,0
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
check_clear ENDP
END
