; Windows entropy native. Win64(Context32 RCX, argv64* RDX, WSEG64* R8,
; operation0 R9D) -> canonical Java boolean. No allocation or VM safepoint.
; The normal heap lock stays held across CNG so collection cannot reclaim the
; validated, nonmoving byte array. The OS receives only its exact payload.
; WSEG64: magic/version/size/reserved, heap-cell*, tag264/Context32/reserved.
EXTERN BCryptGenRandom:PROC
EXTERN boom_heap_contains:PROC
PUBLIC boom_windows_seed_generate
.code
boom_windows_seed_generate PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 test rbx,rbx
 jz wsg_zero
 cmp DWORD PTR [rbx],0
 jne wsg_zero
 cmp QWORD PTR [rbx+16],0
 jne wsg_zero
 test r9d,r9d
 jnz wsg_bad
 test r12,r12
 jz wsg_bad
 test r13,r13
 jz wsg_bad
 cmp DWORD PTR [r13],047455357h
 jne wsg_bad
 cmp DWORD PTR [r13+4],1
 jne wsg_bad
 cmp DWORD PTR [r13+8],64
 jne wsg_bad
 cmp DWORD PTR [r13+12],0
 jne wsg_bad
 cmp DWORD PTR [r13+24],264
 jne wsg_bad
 cmp DWORD PTR [r13+28],32
 jne wsg_bad
 mov ecx,32
wsg_reserved:
 cmp QWORD PTR [r13+rcx],0
 jne wsg_bad
 add ecx,8
 cmp ecx,64
 jb wsg_reserved
 mov rax,QWORD PTR [r13+16]
 test rax,rax
 jz wsg_bad
 mov rdi,QWORD PTR [rax]
 test rdi,rdi
 jz wsg_bad
 mov rsi,QWORD PTR [r12]
 test rsi,rsi
 jz wsg_null
 cmp DWORD PTR [rdi],048454150h
 jne wsg_bad
 cmp DWORD PTR [rdi+4],1
 jne wsg_bad
 mov rax,QWORD PTR [rdi+16]
 cmp rax,32
 jb wsg_bad
 cmp rax,040000000h
 ja wsg_bad
 test al,15
 jnz wsg_bad
 mov r15,rdi
 add r15,128
 jc wsg_bad
 mov r14,r15
 add r14,rax
 jc wsg_bad
 cmp r14,QWORD PTR [rdi+24]
 jne wsg_bad
 lea rax,[r15+32]
 cmp rsi,rax
 jb wsg_bad
 cmp rsi,r14
 ja wsg_bad
 test sil,15
 jnz wsg_bad
wsg_lock:
 mov eax,1
 xchg DWORD PTR [rdi+8],eax
 test eax,eax
 jz wsg_locked
wsg_spin:
 pause
 cmp DWORD PTR [rdi+8],0
 jne wsg_spin
 jmp wsg_lock
wsg_locked:
 lea r11,[rsi-32]
 ; Match a real arena block start before reading any candidate header.
wsg_walk:
 cmp r15,r11
 je wsg_exact
 ja wsg_locked_bad
 mov rax,r14
 sub rax,r15
 cmp rax,32
 jb wsg_locked_bad
 mov rax,QWORD PTR [r15]
 cmp rax,32
 jb wsg_locked_bad
 test al,15
 jnz wsg_locked_bad
 add r15,rax
 jc wsg_locked_bad
 cmp r15,r14
 ja wsg_locked_bad
 jmp wsg_walk
wsg_exact:
 mov rcx,rdi
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz wsg_locked_bad
 cmp DWORD PTR [rsi-20],0
 jne wsg_locked_bad
 cmp QWORD PTR [rsi-8],264
 jne wsg_locked_bad
 mov r8,QWORD PTR [rsi-16]
 cmp r8,07FFFFFFFh
 ja wsg_locked_bad
 xor ecx,ecx
 mov rdx,rsi
 mov r9d,2 ; BCRYPT_USE_SYSTEM_PREFERRED_RNG; no persistent CSP container.
 call BCryptGenRandom
 ; NT_SUCCESS: signed NTSTATUS >= 0. OS failure is Java false, not a VM trap.
 not eax
 shr eax,31
 mov DWORD PTR [rdi+8],0
 jmp wsg_done
wsg_locked_bad:
 mov DWORD PTR [rdi+8],0
wsg_bad:
 mov DWORD PTR [rbx],7
 jmp wsg_zero
wsg_null:
 mov DWORD PTR [rbx],4
wsg_zero:
 xor eax,eax
wsg_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_windows_seed_generate ENDP
