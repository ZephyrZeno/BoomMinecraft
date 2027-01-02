.data
ALIGN 8
boom_heap_ptr QWORD 0
seed_ctx QWORD 0,0,0,0
seed_args QWORD 0
seed_calls DWORD 0

.code
seed_call PROC
 lea rcx,seed_ctx
 lea rdx,seed_args
 lea r8,boom_windows_seed_pool
 xor r9d,r9d
 jmp boom_windows_seed_generate
seed_call ENDP

IFDEF TEST_SEED_FAILURE
; The failure fixture checks the OS arguments and the lifetime of the payload.
BCryptGenRandom PROC
 test rcx,rcx
 jnz unexpected_call
 cmp rdx,QWORD PTR [seed_args]
 jne unexpected_call
 cmp r8d,35
 jne unexpected_call
 cmp r9d,2
 jne unexpected_call
 mov rax,boom_heap_ptr
 cmp DWORD PTR [rax+8],1
 jne unexpected_call
 inc seed_calls
 mov eax,0C0000001h
 ret
unexpected_call:
 ud2
BCryptGenRandom ENDP
ENDIF

PUBLIC verify_windows_seed
verify_windows_seed PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ecx,65536
 call boom_heap_create
 test rax,rax
 jz seed_failed
 mov rbx,rax
 mov boom_heap_ptr,rax

 ; A null reference traps before Windows sees any buffer.
 call seed_call
 test rax,rax
 jnz seed_failed
 cmp DWORD PTR [seed_ctx],4
 jne seed_failed
 mov DWORD PTR [seed_ctx],0

 ; The first allocation is a different primitive array of the same size.
 mov rcx,rbx
 mov edx,35
 xor r8d,r8d
 mov r9d,265
 call boom_heap_alloc
 test rax,rax
 jz seed_failed
 mov seed_args,rax
 call seed_call
 test rax,rax
 jnz seed_failed
 cmp DWORD PTR [seed_ctx],7
 jne seed_failed
 cmp DWORD PTR [rbx+8],0
 jne seed_failed
 mov DWORD PTR [seed_ctx],0

 mov rcx,rbx
 mov edx,35
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz seed_failed
 mov rsi,rax
 lea rax,[rsi+16]
 mov seed_args,rax
 call seed_call
 test rax,rax
 jnz seed_failed
 cmp DWORD PTR [seed_ctx],7
 jne seed_failed
 cmp DWORD PTR [rbx+8],0
 jne seed_failed
 mov DWORD PTR [seed_ctx],0

 ; Preserve pending exceptions and the bytes beyond the logical payload.
 mov seed_args,rsi
 mov BYTE PTR [rsi+35],05Ah
 mov QWORD PTR [seed_ctx+16],123
 call seed_call
 test rax,rax
 jnz seed_failed
 cmp QWORD PTR [seed_ctx+16],123
 jne seed_failed
 cmp DWORD PTR [seed_ctx],0
 jne seed_failed
 mov QWORD PTR [seed_ctx+16],0
 call seed_call
IFDEF TEST_SEED_FAILURE
 test rax,rax
 jnz seed_failed
 cmp seed_calls,1
 jne seed_failed
ELSE
 cmp rax,1
 jne seed_failed
ENDIF
 cmp QWORD PTR [seed_ctx],0
 jne seed_failed
 cmp QWORD PTR [seed_ctx+16],0
 jne seed_failed
 cmp DWORD PTR [rbx+8],0
 jne seed_failed
 cmp BYTE PTR [rsi+35],05Ah
 jne seed_failed
 cmp QWORD PTR [rsi-16],35
 jne seed_failed
 cmp QWORD PTR [rsi-8],264
 jne seed_failed
 mov rcx,rbx
 call boom_heap_destroy
 test eax,eax
 jz seed_failed
 xor eax,eax
 jmp seed_done
seed_failed:
 mov eax,1
seed_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
verify_windows_seed ENDP
