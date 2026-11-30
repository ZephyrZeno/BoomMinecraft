; Controlled fatal-process boundary, not Java monitorexit/Throwable handling.
; (heap RCX, Context32 RDX, outReleasedQWORD R8, authorizedStopped1 R9D)
; -> Win32 status0/50/87/170. Context and output remain unchanged on rejection.
; Caller has stopped/joined every VM worker and unwound all Java frames.
; ABI1 Monitor32 only. Two full passes under the registry lock; no allocation.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN WaitOnAddress:PROC
EXTERN WakeByAddressAll:PROC
EXTERN boom_heap_contains:PROC
PUBLIC boom_monitor_abort_error_owned
.code
boom_monitor_abort_error_owned PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 cmp r9d,1
 jne mea_invalid
 test rbx,rbx
 jz mea_invalid
 test rsi,rsi
 jz mea_invalid
 test rdi,rdi
 jz mea_invalid
 test dil,7
 jnz mea_invalid
 ; This output must be native storage, never a Context word or managed root.
 mov rax,rsi
 add rax,32
 jc mea_invalid
 cmp rdi,rax
 jae mea_output_outside_context
 mov rdx,rdi
 add rdx,8
 jc mea_invalid
 cmp rdx,rsi
 ja mea_invalid
mea_output_outside_context:
 mov rax,rdi
 add rax,8
 jc mea_invalid
 cmp DWORD PTR [rbx],048454150h
 jne mea_invalid
 cmp DWORD PTR [rbx+4],1
 jne mea_invalid
 cmp DWORD PTR [rbx+108],1
 jne mea_unsupported
 mov r10,QWORD PTR [rbx+16]
 test r10,r10
 jz mea_invalid
 cmp r10,040000000h
 ja mea_invalid
 lea r11,[rbx+128]
 add r11,r10
 jc mea_invalid
 cmp r11,QWORD PTR [rbx+24]
 jne mea_invalid
 cmp rax,rbx
 jbe mea_output_outside_heap
 cmp rdi,r11
 jb mea_invalid
mea_output_outside_heap:
 ; A live Context is native VM state, not a field inside the managed arena.
 mov rax,rsi
 add rax,32
 cmp rax,rbx
 jbe mea_context_outside_heap
 cmp rsi,r11
 jb mea_invalid
mea_context_outside_heap:
 cmp DWORD PTR [rsi],20
 jne mea_invalid
 cmp DWORD PTR [rsi+12],0
 jne mea_invalid
 cmp QWORD PTR [rsi+16],0
 jne mea_invalid
 call GetCurrentThreadId
 mov r12d,eax
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+36],64
mea_lock:
 xor eax,eax
 mov r10d,1
 lock cmpxchg DWORD PTR [rbx+104],r10d
 je mea_locked
 cmp eax,1
 jne mea_invalid
 lea rcx,[rbx+104]
 lea rdx,[rsp+32]
 mov r8d,4
 mov r9d,1
 call WaitOnAddress
 dec DWORD PTR [rsp+36]
 jnz mea_lock
 mov eax,170
 jmp mea_return
mea_locked:
 xor r13d,r13d
 xor r14d,r14d
 mov DWORD PTR [rsp+40],0
 mov DWORD PTR [rsp+44],1048576
 mov r15,QWORD PTR [rbx+96]
mea_validate:
 test r15,r15
 jz mea_validate_total
 dec DWORD PTR [rsp+44]
 jz mea_invalid_locked
 mov rcx,rbx
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mea_invalid_locked
 cmp QWORD PTR [r15-16],32
 jb mea_invalid_locked
 cmp DWORD PTR [r15-20],2
 jne mea_invalid_locked
 cmp QWORD PTR [r15-8],04D4F4E52h
 jne mea_invalid_locked
 mov rcx,rbx
 mov rdx,QWORD PTR [r15]
 call boom_heap_contains
 test eax,eax
 jz mea_invalid_locked
 cmp DWORD PTR [r15+28],0
 jne mea_unsupported_locked
 mov edx,DWORD PTR [r15+16]
 mov eax,DWORD PTR [r15+20]
 mov ecx,DWORD PTR [r15+24]
 test edx,edx
 jz mea_unowned
 test eax,eax
 jz mea_invalid_locked
 cmp edx,r12d
 jne mea_foreign
 add r14,rax
 jc mea_invalid_locked
 jmp mea_count
mea_foreign:
 mov DWORD PTR [rsp+40],1
 jmp mea_count
mea_unowned:
 test eax,eax
 jnz mea_invalid_locked
 test ecx,ecx
 jz mea_invalid_locked
mea_count:
 test ecx,ecx
 jz mea_count_sum
 mov DWORD PTR [rsp+40],1
mea_count_sum:
 add r13,rax
 jc mea_invalid_locked
 add r13,rcx
 jc mea_invalid_locked
 cmp r13,QWORD PTR [rbx+112]
 ja mea_invalid_locked
 mov r15,QWORD PTR [r15+8]
 jmp mea_validate
mea_validate_total:
 cmp r13,QWORD PTR [rbx+112]
 jne mea_invalid_locked
 cmp DWORD PTR [rsp+40],0
 jne mea_busy_locked
 cmp r13,r14
 jne mea_invalid_locked
 ; The complete list is valid, exclusively current-owned and has no waiters.
 ; No rejection branch or external call follows until every node is retired.
mea_release:
 mov r15,QWORD PTR [rbx+96]
 test r15,r15
 jz mea_released
 mov rax,QWORD PTR [r15+8]
 mov QWORD PTR [rbx+96],rax
 mov DWORD PTR [r15+16],0
 mov DWORD PTR [r15+20],0
 mov QWORD PTR [r15],0
 mov rax,QWORD PTR [rbx+120]
 mov QWORD PTR [r15+8],rax
 mov QWORD PTR [rbx+120],r15
 jmp mea_release
mea_released:
 sub QWORD PTR [rbx+112],r14
 mov QWORD PTR [rdi],r14
 mov DWORD PTR [rsp+48],0
 jmp mea_unlock
mea_invalid_locked:
 mov DWORD PTR [rsp+48],87
 jmp mea_unlock
mea_unsupported_locked:
 mov DWORD PTR [rsp+48],50
 jmp mea_unlock
mea_busy_locked:
 mov DWORD PTR [rsp+48],170
mea_unlock:
 mov DWORD PTR [rbx+104],0
 lea rcx,[rbx+104]
 call WakeByAddressAll
 mov eax,DWORD PTR [rsp+48]
 jmp mea_return
mea_unsupported:
 mov eax,50
 jmp mea_return
mea_invalid:
 mov eax,87
mea_return:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_monitor_abort_error_owned ENDP
END
