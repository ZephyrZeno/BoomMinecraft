; Dedicated validation process, no CRT. Only local locator activation.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN CreateThread:PROC
EXTERN WaitForSingleObject:PROC
EXTERN GetExitCodeThread:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
EXTERN CoCreateInstance:PROC
EXTERN CoInitializeEx:PROC
EXTERN CoUninitialize:PROC
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
pclass QWORD 0
piid QWORD 0
pout QWORD 0
psecond QWORD 0
stage DWORD 1
include native_memory_owner64.asm.inc
include jna_com_apartment.asm.inc
include jna_wbem_locator.asm.inc

ALLOC_SLOT MACRO slot, n
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],n
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rax,QWORD PTR [job+40]
 test rax,rax
 jz failed
 mov slot,rax
ENDM

OPEN_LOCATOR MACRO slot
 mov rcx,pclass
 mov rdx,piid
 mov r8,slot
 call jwl_create
ENDM

.code
other_thread PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 OPEN_LOCATOR pout
 mov eax,edx
 add rsp,40
 ret
other_thread ENDP

PUBLIC check_locator
check_locator PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,64
 .allocstack 64
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 xor ecx,ecx
 call jco_initialize
 test edx,edx
 jnz failed
 test eax,eax
 js failed
 mov stage,2
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 ALLOC_SLOT pclass,16
 ALLOC_SLOT piid,16
 ALLOC_SLOT pout,8
 ALLOC_SLOT psecond,8
 mov rax,pclass
 movdqu xmm0,XMMWORD PTR [jwl_clsid]
 movdqu XMMWORD PTR [rax],xmm0
 mov rax,piid
 movdqu xmm0,XMMWORD PTR [jwl_iid]
 movdqu XMMWORD PTR [rax],xmm0
 mov rbx,pout
 mov QWORD PTR [rbx],-1

 mov stage,3
 xor ecx,ecx
 xor edx,edx
 lea r8,other_thread
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 call CreateThread
 test rax,rax
 jz failed
 mov [rsp+48],rax
 mov rcx,rax
 mov edx,10000
 call WaitForSingleObject
 test eax,eax
 jnz failed
 mov rcx,[rsp+48]
 lea rdx,[rsp+56]
 call GetExitCodeThread
 test eax,eax
 jz failed
 mov rcx,[rsp+48]
 call CloseHandle
 cmp DWORD PTR [rsp+56],20
 jne failed
 cmp jwl_borrowed,0
 jne failed

 mov stage,4
 mov rax,pclass
 xor BYTE PTR [rax+15],1
 OPEN_LOCATOR pout
 cmp edx,20
 jne failed
 mov rax,pclass
 xor BYTE PTR [rax+15],1
 mov rax,piid
 xor BYTE PTR [rax],1
 OPEN_LOCATOR pout
 cmp edx,20
 jne failed
 mov rax,piid
 xor BYTE PTR [rax],1
 cmp jwl_guid_mismatch,2
 jne failed
 mov rcx,pclass
 mov rdx,piid
 lea r8,[rbx+1]
 call jwl_create
 cmp edx,20
 jne failed
 cmp jwl_span_errors,1
 jne failed
 cmp QWORD PTR [rbx],-1
 jne failed
 cmp jwl_activations,0
 jne failed

 mov stage,5
 OPEN_LOCATOR pout
 or eax,edx
 jnz failed
 mov rax,jwl_head
 test rax,rax
 jz failed
 mov rax,[rax+8]
 test rax,rax
 jz failed
 cmp [rbx],rax
 jne failed
 ; Clearing caller memory cannot erase the owned COM reference.
 mov QWORD PTR [rbx],0
 OPEN_LOCATOR psecond
 or eax,edx
 jnz failed
 mov rax,psecond
 cmp QWORD PTR [rax],0
 je failed
 cmp jwl_live,2
 jne failed
 cmp jwl_published,2
 jne failed
 cmp jwl_peak,2
 jne failed
 cmp jwl_released,0
 jne failed
 cmp jwl_borrowed,11
 jne failed
 mov eax,jwl_returned
 cmp eax,jwl_borrowed
 jne failed

 mov stage,6
 mov jco_closed,1
 mov eax,jco_owner
 mov jco_drain_thread,eax
 call jwl_release_all
 call jwl_release_all
 OPEN_LOCATOR pout
 cmp edx,20
 jne failed
 cmp jwl_released,2
 jne failed
 cmp jwl_cleanup_errors,0
 jne failed
 cmp jwl_head,0
 jne failed
 cmp jwl_live,0
 jne failed
 cmp jwl_activations,2
 jne failed
 call boom_jna_com_drain
 test eax,eax
 jnz failed
 cmp jco_uninitialized,1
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
check_locator ENDP
END
