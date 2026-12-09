; SIBN96/1: original Class.getSimpleBinaryName0, not getSimpleName fallback.
; Context32 RCX, argv{canonical Class} RDX, source pool R8, operation0 R9D.
; Row16 state0 unavailable, state1 qualified NULL, state2 UTF16 inner name.
; No queried-Class initialization, outer-Class resolution or interning.
; Fresh String and byte[] use the existing nonmoving, quiescent heap. There
; are no Java callbacks, safepoints or automatic GC retries during allocation.
PUBLIC boom_class_simple_binary_name_service
.code
boom_class_simple_binary_name_service PROC FRAME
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
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz sbn_zero
 cmp DWORD PTR [rbx],0
 jne sbn_zero
 cmp QWORD PTR [rbx+16],0
 jne sbn_zero
 test rsi,rsi
 jz sbn_bad
 test r9d,r9d
 jnz sbn_bad
 test rdi,rdi
 jz sbn_bad
 test dil,7
 jnz sbn_bad
 cmp DWORD PTR [rdi],04E424953h
 jne sbn_bad
 cmp DWORD PTR [rdi+4],1
 jne sbn_bad
 cmp DWORD PTR [rdi+8],96
 jne sbn_bad
 cmp DWORD PTR [rdi+80],16
 jne sbn_bad
 cmp DWORD PTR [rdi+84],0
 jne sbn_bad
 cmp QWORD PTR [rdi+88],0
 jne sbn_bad
 cmp DWORD PTR [rdi+76],1
 ja sbn_bad
 mov eax,DWORD PTR [rdi+12]
 dec eax
 cmp eax,0FFFFFh
 ja sbn_bad
 mov r10,QWORD PTR [rdi+16]
 test r10,r10
 jz sbn_bad
 cmp DWORD PTR [r10],04A434C53h
 jne sbn_bad
 cmp DWORD PTR [r10+4],1
 jne sbn_bad
 mov eax,DWORD PTR [rdi+12]
 cmp eax,DWORD PTR [r10+12]
 jne sbn_bad
 mov r11,QWORD PTR [rdi+24]
 test r11,r11
 jz sbn_bad
 cmp r11,QWORD PTR [r10+48]
 jne sbn_bad
 cmp QWORD PTR [r11],0
 je sbn_unavailable
 cmp QWORD PTR [rdi+32],0
 je sbn_bad
 cmp QWORD PTR [rdi+40],0
 je sbn_bad
 cmp QWORD PTR [rdi+48],07FFFFFFFh
 ja sbn_bad
 mov r12,QWORD PTR [rdi+56]
 test r12,r12
 jz sbn_bad
 cmp DWORD PTR [r12],04F424A43h
 jne sbn_bad
 cmp DWORD PTR [r12+4],2
 jne sbn_bad
 cmp DWORD PTR [r12+16],1
 jne sbn_bad
 mov eax,DWORD PTR [rdi+72]
 cmp QWORD PTR [r12+8],rax
 jne sbn_bad
 cmp DWORD PTR [rdi+64],0
 jne sbn_bad
 mov ecx,DWORD PTR [rdi+68]
 cmp ecx,8
 jb sbn_bad
 cmp ecx,eax
 jae sbn_bad
 mov rcx,rbx
 mov rdx,r10
 mov r8,QWORD PTR [rsi]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne sbn_zero
 cmp QWORD PTR [rbx+16],0
 jne sbn_zero
 cmp eax,DWORD PTR [rdi+12]
 jae sbn_bad
 shl rax,4
 add rax,QWORD PTR [rdi+32]
 mov r10d,DWORD PTR [rax]
 test r10d,r10d
 jz sbn_unqualified
 cmp r10d,1
 je sbn_absent
 cmp r10d,2
 jne sbn_bad
 mov r15d,DWORD PTR [rax+4]
 test r15d,r15d
 jz sbn_bad
 cmp r15d,65535
 ja sbn_bad
 mov rsi,QWORD PTR [rax+8]
 mov r11,rsi
 add r11,r15
 jc sbn_bad
 cmp r11,QWORD PTR [rdi+48]
 ja sbn_bad
 shl rsi,1
 add rsi,QWORD PTR [rdi+40]
 jc sbn_bad
 mov r14d,1
 cmp DWORD PTR [rdi+76],0
 je sbn_allocate
 xor ecx,ecx
sbn_latin_scan:
 cmp ecx,r15d
 jae sbn_latin
 cmp WORD PTR [rsi+rcx*2],255
 ja sbn_allocate
 inc ecx
 jmp sbn_latin_scan
sbn_latin:
 xor r14d,r14d
sbn_allocate:
 mov rcx,QWORD PTR [rdi+24]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r12
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz sbn_zero
 cmp DWORD PTR [rbx],0
 jne sbn_zero
 cmp QWORD PTR [rbx+16],0
 jne sbn_zero
 mov r13,rax
 mov edx,r15d
 mov ecx,r14d
 shl edx,cl
 mov rcx,QWORD PTR [rdi+24]
 mov rcx,QWORD PTR [rcx]
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz sbn_oom
 xor ecx,ecx
sbn_copy:
 cmp ecx,r15d
 jae sbn_publish
 movzx edx,WORD PTR [rsi+rcx*2]
 test r14d,r14d
 jnz sbn_copy_utf16
 mov BYTE PTR [rax+rcx],dl
 jmp sbn_copy_next
sbn_copy_utf16:
 mov WORD PTR [rax+rcx*2],dx
sbn_copy_next:
 inc ecx
 jmp sbn_copy
sbn_publish:
 mov ecx,DWORD PTR [rdi+64]
 mov QWORD PTR [r13+rcx],rax
 mov ecx,DWORD PTR [rdi+68]
 mov BYTE PTR [r13+rcx],r14b
 mov rax,r13
 jmp sbn_done
sbn_absent:
 cmp DWORD PTR [rax+4],0
 jne sbn_bad
 cmp QWORD PTR [rax+8],0
 jne sbn_bad
 jmp sbn_zero
sbn_unqualified:
 cmp DWORD PTR [rax+4],0
 jne sbn_bad
 cmp QWORD PTR [rax+8],0
 jne sbn_bad
 jmp sbn_unavailable
sbn_oom:
 mov DWORD PTR [rbx],3
 jmp sbn_zero
sbn_unavailable:
 mov DWORD PTR [rbx],20
 jmp sbn_zero
sbn_bad:
 mov DWORD PTR [rbx],7
sbn_zero:
 xor eax,eax
sbn_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_simple_binary_name_service ENDP
