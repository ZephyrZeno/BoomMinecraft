; Dedicated Win64 process, no CRT. Link kernel32.lib and ole32.lib.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN CreateThread:PROC
EXTERN WaitForSingleObject:PROC
EXTERN GetExitCodeThread:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
EXTERN CoInitializeEx:PROC
EXTERN CoUninitialize:PROC
include jna_com_apartment.asm.inc

.code
worker PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 xor ecx,ecx
 call jco_initialize
 cmp edx,20
 jne worker_bad
 call boom_jna_com_drain
 test eax,eax
 jz worker_bad
 xor eax,eax
 jmp worker_done
worker_bad:
 mov eax,1
worker_done:
 add rsp,40
 ret
worker ENDP

PUBLIC check_com
check_com PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,64
 .allocstack 64
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov ecx,1
 call jco_initialize
 cmp edx,20
 jne failed
 xor ecx,ecx
 call jco_initialize
 or eax,edx
 jnz failed
 xor ecx,ecx
 call jco_initialize
 test edx,edx
 jnz failed
 cmp eax,1
 jne failed
 mov ecx,2
 call jco_initialize
 test edx,edx
 jnz failed
 cmp eax,80010106h
 jne failed
 cmp jco_completed,3
 jne failed
 cmp jco_repeated,1
 jne failed
 cmp jco_failed,1
 jne failed
 xor ecx,ecx
 xor edx,edx
 lea r8,worker
 xor r9d,r9d
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 call CreateThread
 test rax,rax
 jz failed
 mov rbx,rax
 mov rcx,rax
 mov edx,5000
 call WaitForSingleObject
 test eax,eax
 jnz failed
 mov rcx,rbx
 lea rdx,[rsp+48]
 call GetExitCodeThread
 test eax,eax
 jz failed
 mov rcx,rbx
 call CloseHandle
 cmp DWORD PTR [rsp+48],0
 jne failed
 cmp jco_outstanding,2
 jne failed
 cmp jco_uninitialized,0
 jne failed
 cmp jco_closed,0
 jne failed
 call boom_jna_com_drain
 test eax,eax
 jnz failed
 call boom_jna_com_drain
 test eax,eax
 jnz failed
 cmp jco_outstanding,0
 jne failed
 cmp jco_uninitialized,2
 jne failed
 mov eax,jco_owner
 cmp eax,jco_drain_thread
 jne failed
 cmp eax,jco_last_thread
 jne failed
 xor ecx,ecx
 call jco_initialize
 cmp edx,20
 jne failed
 ; A new apartment of the opposite kind must now be possible.
 xor ecx,ecx
 mov edx,2
 call CoInitializeEx
 test eax,eax
 jnz failed
 call CoUninitialize
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
check_com ENDP
END
