; Model two runtime types and three new objects. The first slot holds the
; runtime type, the second the Throwable cause.
.data
ALIGN 8
boom_t1 QWORD 1
boom_t2 QWORD 2
boom_runtime_type_map QWORD 0
boom_heap_ptr QWORD OFFSET arena
boom_class3 DWORD 0434C4153h,2,2
boom_class4 DWORD 0434C4153h,2,2
boom_layout3 QWORD OFFSET boom_t2
boom_layout4 QWORD OFFSET boom_t2
initial_error QWORD OFFSET boom_t2,0
initial_exception QWORD OFFSET boom_t1,0
retained QWORD 0
broken DWORD 0434C4153h,2,3,0,4 DUP(0),16,5 DUP(0)
 QWORD OFFSET retained
ctx QWORD 16,0,OFFSET initial_error,OFFSET boom_client_init_pool
retry_ctx QWORD 0,0,0,OFFSET boom_client_init_pool
arena QWORD 6 DUP(0)
used QWORD 0
.code
boom_heap_contains PROC
 lea rax,arena
 cmp rax,rcx
 sete al
 movzx eax,al
 ret
boom_heap_contains ENDP
boom_runtime_type PROC
 mov rax,QWORD PTR [rcx]
 ret
boom_runtime_type ENDP
boom_type_assignable PROC
 lea rax,boom_t1
 cmp rdx,rax
 je type_ok
 cmp rcx,rdx
 je type_ok
 xor eax,eax
 ret
type_ok:
 mov eax,1
 ret
boom_type_assignable ENDP
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_object_new PROC
 mov rax,QWORD PTR [used]
 cmp rax,48
 jae full
 add QWORD PTR [used],16
 add rax,rcx
 mov r10,QWORD PTR [rdx]
 mov QWORD PTR [rax],r10
 ret
full:
 xor eax,eax
 ret
boom_object_new ENDP

; Only the wrapper constructor and initCause receive an argument.
boom_m5 PROC
 mov rax,QWORD PTR [rdx]
 mov r10,QWORD PTR [rdx+8]
 mov QWORD PTR [rax+8],r10
 ret
boom_m5 ENDP
boom_m6 PROC
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rax+8],rax
 ret
boom_m6 ENDP
boom_m7 PROC
 mov rax,QWORD PTR [rdx]
 cmp QWORD PTR [rax+8],rax
 jne invalid_cause
 jmp boom_m5
invalid_cause:
 xor eax,eax
 ret
boom_m7 ENDP

retry_class PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov DWORD PTR [retry_ctx],0
 mov QWORD PTR [retry_ctx+16],0
 lea rcx,retry_ctx
 lea rdx,broken
 lea r8,boom_client_init_pool
 call QWORD PTR [r8+24]
 mov rax,QWORD PTR [retry_ctx+16]
 add rsp,40
 ret
retry_class ENDP

PUBLIC verify_init_errors
verify_init_errors PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 ; A thrown Error stays identical and does not allocate.
 lea rcx,ctx
 lea rdx,boom_client_init_pool
 call QWORD PTR [rdx+16]
 lea r10,initial_error
 cmp rax,r10
 jne failed
 cmp QWORD PTR [ctx+16],rax
 jne failed
 cmp DWORD PTR [ctx],16
 jne failed
 cmp QWORD PTR [used],0
 jne failed
 ; Another Throwable is wrapped once, then retained by the failed class.
 lea rax,initial_exception
 mov QWORD PTR [ctx+16],rax
 lea rcx,ctx
 lea rdx,boom_client_init_pool
 call QWORD PTR [rdx+16]
 lea r10,arena
 cmp rax,r10
 jne failed
 cmp QWORD PTR [ctx+16],rax
 jne failed
 cmp DWORD PTR [ctx],16
 jne failed
 lea r10,initial_exception
 cmp QWORD PTR [rax+8],r10
 jne failed
 mov QWORD PTR [retained],rax
 ; Later accesses use a distinct context and a fresh error on each access.
 call retry_class
 lea r10,arena+16
 cmp rax,r10
 jne failed
 cmp DWORD PTR [retry_ctx],16
 jne failed
 lea r10,arena
 cmp QWORD PTR [rax+8],r10
 jne failed
 call retry_class
 lea r10,arena+32
 cmp rax,r10
 jne failed
 cmp DWORD PTR [retry_ctx],16
 jne failed
 lea r10,arena
 cmp QWORD PTR [rax+8],r10
 jne failed
 cmp QWORD PTR [retained],r10
 jne failed
 ; VM diagnostics must never turn into Java exceptions.
 mov DWORD PTR [ctx],20
 mov QWORD PTR [ctx+16],0
 lea rcx,ctx
 lea rdx,boom_client_init_pool
 call QWORD PTR [rdx+16]
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [broken+32],20
 mov QWORD PTR [retained],0
 call retry_class
 test rax,rax
 jnz failed
 cmp DWORD PTR [retry_ctx],20
 jne failed
 ; The table must belong to the supplied context.
 mov QWORD PTR [retry_ctx+24],0
 call retry_class
 test rax,rax
 jnz failed
 cmp DWORD PTR [retry_ctx],7
 jne failed
 xor eax,eax
 jmp done
failed:
 mov eax,1
done:
 add rsp,40
 ret
verify_init_errors ENDP
END
