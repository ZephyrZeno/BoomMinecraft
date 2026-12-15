; Isolated IUnknown ABI test. Real apartment/locator integration is
; verified separately in the original server entry process.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN ExitProcess:PROC
JRL_RELEASE_SLOT EQU 2
JRL_OWNER_TEST EQU 1
.data
ALIGN 8
jwl_head QWORD 0
jwl_live DWORD 0
jwl_thread DWORD 0
jco_owner DWORD 0
jco_active DWORD 0
jco_closed DWORD 0
jco_outstanding DWORD 1
invoked DWORD 0
bad DWORD 0
stage DWORD 1
ALIGN 8
object_a QWORD OFFSET table_a
object_b QWORD OFFSET table_b
table_a QWORD 0,0,OFFSET release_a,0
table_b QWORD 0,0,OFFSET release_b,0
include jna_locator_release.asm.inc

.code
release_a PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 inc invoked
 lea rax,object_a
 cmp rcx,rax
 jne invalid_a
 cmp jco_active,1
 jne invalid_a
 cmp jwl_live,1
 jne invalid_a
 mov rax,jwl_head
 cmp QWORD PTR [rax],0
 jne invalid_a
 lea rcx,object_b
 lea rdx,release_b
 call jrl_release
 cmp edx,20
 jne invalid_a
 mov eax,080000001h
 jmp exit_a
invalid_a:
 inc bad
 xor eax,eax
exit_a:
 add rsp,40
 ret
release_a ENDP
release_b PROC
 inc invoked
 lea rax,object_b
 cmp rcx,rax
 jne invalid_b
 cmp jwl_live,0
 jne invalid_b
 cmp jwl_head,0
 jne invalid_b
 xor eax,eax
 ret
invalid_b:
 inc bad
 xor eax,eax
 ret
release_b ENDP

PUBLISH MACRO obj
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,16
 call HeapAlloc
 test rax,rax
 jz failed
 mov rdx,jwl_head
 mov [rax],rdx
 lea rcx,obj
 mov [rax+8],rcx
 mov jwl_head,rax
 inc jwl_live
ENDM
REFUSE MACRO obj, target
 lea rcx,obj
 lea rdx,target
 call jrl_release
 cmp edx,20
 jne failed
ENDM
PUBLIC check_release
check_release PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jwl_thread,eax
 PUBLISH object_a
 PUBLISH object_b
 mov stage,2
 lea rcx,release_a
 call boom_jna_locator_release_target
 cmp eax,1
 jne failed
 mov ecx,8
 call boom_jna_locator_release_target
 test eax,eax
 jnz failed
 REFUSE object_a,release_b
 REFUSE object_b,release_a
 inc jco_owner
 REFUSE object_b,release_b
 dec jco_owner
 inc jco_closed
 REFUSE object_a,release_a
 dec jco_closed
 dec jco_outstanding
 REFUSE object_a,release_a
 inc jco_outstanding
 cmp invoked,0
 jne failed
 mov stage,3
 lea rcx,object_a
 lea rdx,release_a
 call jrl_release
 test edx,edx
 jnz failed
 cmp eax,080000001h
 jne failed
 cmp jrl_result,eax
 jne failed
 REFUSE object_a,release_a
 lea rcx,release_a
 call boom_jna_locator_release_target
 test eax,eax
 jnz failed
 mov stage,4
 lea rcx,object_b
 lea rdx,release_b
 call jrl_release
 or eax,edx
 jnz failed
 REFUSE object_b,release_b
 cmp invoked,2
 jne failed
 cmp bad,0
 jne failed
 cmp jrl_released,2
 jne failed
 cmp jrl_wrong_thread,1
 jne failed
 cmp jrl_mismatch,4
 jne failed
 cmp jrl_inactive,3
 jne failed
 cmp jrl_heap_errors,0
 jne failed
 cmp jco_active,0
 jne failed
 cmp jwl_live,0
 jne failed
 cmp jwl_head,0
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_release ENDP
END
