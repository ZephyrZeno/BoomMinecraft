; Exact original Class byte recognition for a future defineClass1 VM commit.
; RCX Context32*, RDX Request32*, R8 immutable Pool128*, R9D operation0.
; Returns the exact Source Row40*, never a Class mirror or loaded-state event.
; Borrowed metadata, request and byte[] must remain stable for this call.
; No allocation, Java callback, collection, class loading or publication.
EXTERN boom_heap_contains:PROC
PUBLIC boom_class_bytes_match
.code

boom_class_bytes_match PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push rbp
 .pushreg rbp
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,72
 .allocstack 72
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 test rbx,rbx
 jz cbm_zero
 cmp DWORD PTR [rbx],0
 jne cbm_zero
 cmp QWORD PTR [rbx+16],0
 jne cbm_zero
 test r9d,r9d
 jnz cbm_bad
 test rdx,rdx
 jz cbm_bad
 test dl,7
 jnz cbm_bad
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rsp+32],rax
 mov eax,DWORD PTR [rdx+8]
 mov DWORD PTR [rsp+40],eax
 mov r14d,DWORD PTR [rdx+12]
 mov eax,DWORD PTR [rdx+16]
 mov DWORD PTR [rsp+44],eax
 cmp DWORD PTR [rdx+20],0
 jne cbm_bad
 cmp QWORD PTR [rdx+24],0
 jne cbm_bad
 test rsi,rsi
 jz cbm_bad
 test sil,7
 jnz cbm_bad
 cmp DWORD PTR [rsi],054594243h
 jne cbm_bad
 cmp DWORD PTR [rsi+4],1
 jne cbm_bad
 cmp DWORD PTR [rsi+8],128
 jne cbm_bad
 mov eax,DWORD PTR [rsi+12]
 dec eax
 cmp eax,0FFFFFh
 ja cbm_bad
 inc eax
 mov DWORD PTR [rsp+52],eax
 mov eax,DWORD PTR [rsi+16]
 dec eax
 cmp eax,0FFFFFh
 ja cbm_bad
 cmp DWORD PTR [rsi+20],3
 jne cbm_bad
 cmp QWORD PTR [rsi+24],0
 je cbm_bad
 mov r10d,32
cbm_pool_pointers:
 mov rax,QWORD PTR [rsi+r10]
 test rax,rax
 jz cbm_bad
 test al,7
 jnz cbm_bad
 add r10d,8
 cmp r10d,56
 jb cbm_pool_pointers
 cmp QWORD PTR [rsi+56],10
 jb cbm_bad
 mov rax,0000000100000000h
 cmp QWORD PTR [rsi+56],rax
 ja cbm_bad
 mov r10d,64
cbm_pool_reserved:
 cmp QWORD PTR [rsi+r10],0
 jne cbm_bad
 add r10d,8
 cmp r10d,128
 jb cbm_pool_reserved
 cmp DWORD PTR [rsp+44],3
 jae cbm_gap
 mov r12,QWORD PTR [rsi+32]
 mov r12,QWORD PTR [r12]
 test r12,r12
 jz cbm_gap
 mov r13,QWORD PTR [rsp+32]
 test r13,r13
 jz cbm_null
 mov rcx,r12
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz cbm_bad
 cmp QWORD PTR [r13-8],264
 jne cbm_bad
 cmp DWORD PTR [r13-20],0
 jne cbm_bad
 mov eax,DWORD PTR [rsp+40]
 test eax,eax
 js cbm_bounds
 test r14d,r14d
 js cbm_bounds
 mov edx,r14d
 add rdx,rax
 cmp rdx,QWORD PTR [r13-16]
 ja cbm_bounds
 add r13,rax
 test r14d,r14d
 jz cbm_gap
 ; FNV64 selects candidates only. Every source byte is compared after it.
 mov r15,0CBF29CE484222325h
 mov r11,000000100000001B3h
 xor ecx,ecx
cbm_hash:
 movzx eax,BYTE PTR [r13+rcx]
 xor r15,rax
 imul r15,r11
 inc ecx
 cmp ecx,r14d
 jb cbm_hash
 ; Source rows are sorted by (loader,u32 length,u64 FNV,CID).
 mov DWORD PTR [rsp+48],0
cbm_search:
 mov ebp,DWORD PTR [rsp+48]
 cmp ebp,DWORD PTR [rsp+52]
 jae cbm_candidate
 mov eax,DWORD PTR [rsp+52]
 sub eax,ebp
 shr eax,1
 add ebp,eax
 imul rdi,rbp,40
 add rdi,QWORD PTR [rsi+40]
 mov eax,DWORD PTR [rsp+44]
 cmp DWORD PTR [rdi+4],eax
 jb cbm_right
 ja cbm_left
 cmp DWORD PTR [rdi+8],r14d
 jb cbm_right
 ja cbm_left
 cmp QWORD PTR [rdi+16],r15
 jb cbm_right
cbm_left:
 mov DWORD PTR [rsp+52],ebp
 jmp cbm_search
cbm_right:
 inc ebp
 mov DWORD PTR [rsp+48],ebp
 jmp cbm_search
cbm_candidate:
 cmp ebp,DWORD PTR [rsi+12]
 jae cbm_gap
 imul rdi,rbp,40
 add rdi,QWORD PTR [rsi+40]
 mov eax,DWORD PTR [rsp+44]
 cmp DWORD PTR [rdi+4],eax
 jne cbm_gap
 cmp DWORD PTR [rdi+8],r14d
 jne cbm_gap
 cmp QWORD PTR [rdi+16],r15
 jne cbm_gap
 cmp DWORD PTR [rdi+12],1
 jne cbm_bad
 cmp QWORD PTR [rdi+32],0
 jne cbm_bad
 mov eax,DWORD PTR [rdi]
 cmp eax,DWORD PTR [rsi+16]
 jae cbm_bad
 mov rax,QWORD PTR [rdi+24]
 mov edx,r14d
 add rdx,rax
 jc cbm_bad
 cmp rdx,QWORD PTR [rsi+56]
 ja cbm_bad
 mov r10,QWORD PTR [rsi+48]
 add r10,rax
 xor ecx,ecx
cbm_compare:
 movzx eax,BYTE PTR [r13+rcx]
 cmp al,BYTE PTR [r10+rcx]
 jne cbm_next
 inc ecx
 cmp ecx,r14d
 jb cbm_compare
 mov rax,rdi
 jmp cbm_done
cbm_next:
 inc ebp
 jmp cbm_candidate
cbm_null:
 mov edx,4
 jmp cbm_error
cbm_bounds:
 mov edx,5
 jmp cbm_error
cbm_gap:
 mov edx,20
 jmp cbm_error
cbm_bad:
 mov edx,7
cbm_error:
 cmp DWORD PTR [rbx],0
 jne cbm_zero
 cmp QWORD PTR [rbx+16],0
 jne cbm_zero
 mov DWORD PTR [rbx],edx
cbm_zero:
 xor eax,eax
cbm_done:
 add rsp,72
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_bytes_match ENDP
