; Called by the validated direct Function branch of Native.invokeInt.
; RCX Context32, RDX Java Object[], R8 checked Function peer.
PUBLIC boom_jna_wbem_invoke
boom_jna_wbem_invoke PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 lock inc jwc_requests
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz jwc_invalid_args
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jwc_other
 cmp DWORD PTR [rsi-20],9
 jne jwc_other
 cmp QWORD PTR [rsi-16],72
 jne jwc_invalid_args
 ; strUser, strPassword, strLocale, strAuthority and pCtx must be null.
 mov rax,[rsi+16]
 or rax,[rsi+24]
 or rax,[rsi+32]
 or rax,[rsi+48]
 or rax,[rsi+56]
 jnz jwc_other
 mov rcx,[rsi+40]
 lea rdx,JII_INTEGER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwc_invalid_args
 cmp DWORD PTR [rax+JII_I32],0
 jne jwc_other
 mov rcx,[rsi]
 lea rdx,JWC_POINTER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwc_invalid_args
 mov r12,[rax+JWC_PEER]
 mov rcx,[rsi+8]
 lea rdx,JWC_POINTER
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwc_invalid_args
 mov r13,[rax+JWC_PEER]
 mov rcx,[rsi+64]
 lea rdx,JWL_MEMORY
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jwc_invalid_args
 cmp QWORD PTR [rax+JII_BYTES],8
 jne jwc_other
 mov r9,[rax+JII_ADDRESS]
 mov rcx,r12
 mov rdx,rdi
 mov r8,r13
 call jwc_connect
 test edx,edx
 jnz jwc_other
 lock inc jwc_completed
 jmp jwc_return
jwc_invalid_args:
 lock inc jwc_invalid
 mov edx,7
 jmp jwc_error
jwc_other:
 lock inc jwc_unsupported
 mov edx,20
jwc_error:
 cmp DWORD PTR [rbx],0
 jne jwc_zero
 cmp QWORD PTR [rbx+16],0
 jne jwc_zero
 mov [rbx],edx
jwc_zero:
 xor eax,eax
jwc_return:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wbem_invoke ENDP
