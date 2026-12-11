; GSIG96/1: original Class.getGenericSignature0, exact class Signature attribute.
; Context32 RCX, argv{canonical Class} RDX, source pool R8, operation0 R9D.
; Row16 state0 unavailable, state1 qualified NULL, state2 exact UTF16 signature.
; Empty present signatures remain Strings for Java's grammar error handling.
; No queried-Class initialization, signature parsing, resolution or interning.
; Fresh String and byte[] use the existing nonmoving, quiescent heap. There
; are no Java callbacks, safepoints or automatic GC retries during allocation.
PUBLIC boom_class_generic_signature_service
.code
boom_class_generic_signature_service PROC FRAME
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
 jz gsig_zero
 cmp DWORD PTR [rbx],0
 jne gsig_zero
 cmp QWORD PTR [rbx+16],0
 jne gsig_zero
 test rsi,rsi
 jz gsig_bad
 test r9d,r9d
 jnz gsig_bad
 test rdi,rdi
 jz gsig_bad
 test dil,7
 jnz gsig_bad
 cmp DWORD PTR [rdi],047495347h
 jne gsig_bad
 cmp DWORD PTR [rdi+4],1
 jne gsig_bad
 cmp DWORD PTR [rdi+8],96
 jne gsig_bad
 cmp DWORD PTR [rdi+80],16
 jne gsig_bad
 cmp DWORD PTR [rdi+84],0
 jne gsig_bad
 cmp QWORD PTR [rdi+88],0
 jne gsig_bad
 cmp DWORD PTR [rdi+76],1
 ja gsig_bad
 mov eax,DWORD PTR [rdi+12]
 dec eax
 cmp eax,0FFFFFh
 ja gsig_bad
 mov r10,QWORD PTR [rdi+16]
 test r10,r10
 jz gsig_bad
 cmp DWORD PTR [r10],04A434C53h
 jne gsig_bad
 cmp DWORD PTR [r10+4],1
 jne gsig_bad
 mov eax,DWORD PTR [rdi+12]
 cmp eax,DWORD PTR [r10+12]
 jne gsig_bad
 mov r11,QWORD PTR [rdi+24]
 test r11,r11
 jz gsig_bad
 cmp r11,QWORD PTR [r10+48]
 jne gsig_bad
 cmp QWORD PTR [r11],0
 je gsig_unavailable
 cmp QWORD PTR [rdi+32],0
 je gsig_bad
 cmp QWORD PTR [rdi+40],0
 je gsig_bad
 cmp QWORD PTR [rdi+48],07FFFFFFFh
 ja gsig_bad
 mov r12,QWORD PTR [rdi+56]
 test r12,r12
 jz gsig_bad
 cmp DWORD PTR [r12],04F424A43h
 jne gsig_bad
 cmp DWORD PTR [r12+4],2
 jne gsig_bad
 cmp DWORD PTR [r12+16],1
 jne gsig_bad
 mov eax,DWORD PTR [rdi+72]
 cmp QWORD PTR [r12+8],rax
 jne gsig_bad
 cmp DWORD PTR [rdi+64],0
 jne gsig_bad
 mov ecx,DWORD PTR [rdi+68]
 cmp ecx,8
 jb gsig_bad
 cmp ecx,eax
 jae gsig_bad
 mov rcx,rbx
 mov rdx,r10
 mov r8,QWORD PTR [rsi]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne gsig_zero
 cmp QWORD PTR [rbx+16],0
 jne gsig_zero
 cmp eax,DWORD PTR [rdi+12]
 jae gsig_bad
 shl rax,4
 add rax,QWORD PTR [rdi+32]
 mov r10d,DWORD PTR [rax]
 test r10d,r10d
 jz gsig_unqualified
 cmp r10d,1
 je gsig_absent
 cmp r10d,2
 jne gsig_bad
 mov r15d,DWORD PTR [rax+4]
 cmp r15d,65535
 ja gsig_bad
 mov rsi,QWORD PTR [rax+8]
 mov r11,rsi
 add r11,r15
 jc gsig_bad
 cmp r11,QWORD PTR [rdi+48]
 ja gsig_bad
 shl rsi,1
 add rsi,QWORD PTR [rdi+40]
 jc gsig_bad
 mov r14d,1
 cmp DWORD PTR [rdi+76],0
 je gsig_allocate
 xor ecx,ecx
gsig_latin_scan:
 cmp ecx,r15d
 jae gsig_latin
 cmp WORD PTR [rsi+rcx*2],255
 ja gsig_allocate
 inc ecx
 jmp gsig_latin_scan
gsig_latin:
 xor r14d,r14d
gsig_allocate:
 mov rcx,QWORD PTR [rdi+24]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r12
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz gsig_zero
 cmp DWORD PTR [rbx],0
 jne gsig_zero
 cmp QWORD PTR [rbx+16],0
 jne gsig_zero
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
 jz gsig_oom
 xor ecx,ecx
gsig_copy:
 cmp ecx,r15d
 jae gsig_publish
 movzx edx,WORD PTR [rsi+rcx*2]
 test r14d,r14d
 jnz gsig_copy_utf16
 mov BYTE PTR [rax+rcx],dl
 jmp gsig_copy_next
gsig_copy_utf16:
 mov WORD PTR [rax+rcx*2],dx
gsig_copy_next:
 inc ecx
 jmp gsig_copy
gsig_publish:
 mov ecx,DWORD PTR [rdi+64]
 mov QWORD PTR [r13+rcx],rax
 mov ecx,DWORD PTR [rdi+68]
 mov BYTE PTR [r13+rcx],r14b
 mov rax,r13
 jmp gsig_done
gsig_absent:
 cmp DWORD PTR [rax+4],0
 jne gsig_bad
 cmp QWORD PTR [rax+8],0
 jne gsig_bad
 jmp gsig_zero
gsig_unqualified:
 cmp DWORD PTR [rax+4],0
 jne gsig_bad
 cmp QWORD PTR [rax+8],0
 jne gsig_bad
 jmp gsig_unavailable
gsig_oom:
 mov DWORD PTR [rbx],3
 jmp gsig_zero
gsig_unavailable:
 mov DWORD PTR [rbx],20
 jmp gsig_zero
gsig_bad:
 mov DWORD PTR [rbx],7
gsig_zero:
 xor eax,eax
gsig_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_generic_signature_service ENDP
