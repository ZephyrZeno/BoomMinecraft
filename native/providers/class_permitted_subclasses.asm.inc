; Class.getPermittedSubclasses0: raw resolved instance-class list, or NULL.
; CPSC80/1 uses the fixed Class[] directory layout: magic0 ABI4 bytes8 cap12
; rows16 JCLS24 heapcell32 Class[]TYPE40 ids48 count56 rowBytes60 arrayID64.
; Row16 state0 count4 start8: 0unsupported,1absent->NULL,2sealed->freshClass[].
; Non-instance and provably missing source entries are excluded by Source.
; Direct-subtype filtering/security checks remain in original Java->ASM wrappers.
; Context32 RCX,argv{canonicalClass} RDX,pool R8,op0 R9D -> Class[]/null.
; No represented class initialization, host callbacks, automatic GC or cache.
EXTERN boom_java_class_typeid:PROC
EXTERN boom_java_class_load:PROC
EXTERN boom_typed_multi_new:PROC
PUBLIC boom_class_permitted_subclasses_service
.code
boom_class_permitted_subclasses_service PROC FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz cpsc_zero
 cmp DWORD PTR [rbx],0
 jne cpsc_zero
 cmp QWORD PTR [rbx+16],0
 jne cpsc_zero
 test rsi,rsi
 jz cpsc_bad
 test r9d,r9d
 jnz cpsc_bad
 test rdi,rdi
 jz cpsc_bad
 test dil,7
 jnz cpsc_bad
 cmp DWORD PTR [rdi],043535043h
 jne cpsc_bad
 cmp DWORD PTR [rdi+4],1
 jne cpsc_bad
 cmp DWORD PTR [rdi+8],80
 jne cpsc_bad
 cmp DWORD PTR [rdi+60],16
 jne cpsc_bad
 cmp DWORD PTR [rdi+68],0
 jne cpsc_bad
 cmp QWORD PTR [rdi+72],0
 jne cpsc_bad
 cmp QWORD PTR [rdi+16],0
 je cpsc_bad
 cmp QWORD PTR [rdi+48],0
 je cpsc_bad
 mov rdx,QWORD PTR [rdi+24]
 test rdx,rdx
 jz cpsc_bad
 cmp DWORD PTR [rdx],04A434C53h
 jne cpsc_bad
 cmp DWORD PTR [rdx+4],1
 jne cpsc_bad
 mov eax,DWORD PTR [rdi+12]
 test eax,eax
 jz cpsc_bad
 cmp eax,DWORD PTR [rdx+12]
 jne cpsc_bad
 mov rax,QWORD PTR [rdi+32]
 test rax,rax
 jz cpsc_bad
 cmp rax,QWORD PTR [rdx+48]
 jne cpsc_bad
 mov r8,QWORD PTR [rsi]
 mov rcx,rbx
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cpsc_zero
 cmp QWORD PTR [rbx+16],0
 jne cpsc_zero
 cmp eax,DWORD PTR [rdi+12]
 jae cpsc_bad
 shl rax,4
 add rax,QWORD PTR [rdi+16]
 cmp DWORD PTR [rax],1
 je cpsc_absent
 cmp DWORD PTR [rax],0
 je cpsc_unavailable
 cmp DWORD PTR [rax],2
 jne cpsc_bad
 mov r14d,DWORD PTR [rax+4]
 cmp r14d,65535
 ja cpsc_bad
 mov rsi,QWORD PTR [rax+8]
 mov rdx,rsi
 add rdx,r14
 jc cpsc_bad
 mov ecx,DWORD PTR [rdi+56]
 cmp rdx,rcx
 ja cpsc_bad
 shl rsi,2
 add rsi,QWORD PTR [rdi+48]
 jc cpsc_bad
 ; Require the canonical Class[] descriptor and its canonical Class component.
 mov rdx,QWORD PTR [rdi+24]
 mov eax,DWORD PTR [rdi+64]
 cmp eax,DWORD PTR [rdx+12]
 jae cpsc_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cpsc_bad
 cmp rax,QWORD PTR [rdi+40]
 jne cpsc_bad
 cmp DWORD PTR [rax],054595045h
 jne cpsc_bad
 cmp DWORD PTR [rax+4],1
 jne cpsc_bad
 cmp DWORD PTR [rax+8],3
 jne cpsc_bad
 mov r10,QWORD PTR [rax+16]
 mov eax,DWORD PTR [rdx+108]
 cmp eax,DWORD PTR [rdx+12]
 jae cpsc_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 cmp r10,QWORD PTR [rax]
 jne cpsc_bad
 test r10,r10
 jz cpsc_bad
 cmp DWORD PTR [r10+8],1
 jne cpsc_bad
 xor r15d,r15d
cpsc_validate_interfaces:
 cmp r15d,r14d
 jae cpsc_allocate
 mov eax,DWORD PTR [rsi+r15*4]
 cmp eax,DWORD PTR [rdi+12]
 jae cpsc_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cpsc_bad
 cmp DWORD PTR [rax],054595045h
 jne cpsc_bad
 cmp DWORD PTR [rax+4],1
 jne cpsc_bad
 mov ecx,DWORD PTR [rax+8]
 dec ecx
 cmp ecx,1
 ja cpsc_bad
 inc r15d
 jmp cpsc_validate_interfaces
cpsc_allocate:
 mov rax,QWORD PTR [rdi+32]
 mov r12,QWORD PTR [rax]
 mov QWORD PTR [rsp+40],r14
 mov QWORD PTR [rsp+32],rbx
 mov rcx,r12
 lea rdx,[rsp+40]
 mov r8,QWORD PTR [rdi+40]
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne cpsc_zero
 cmp QWORD PTR [rbx+16],0
 jne cpsc_zero
 test rax,rax
 jz cpsc_bad
 mov r13,rax
 xor r15d,r15d
cpsc_fill:
 cmp r15d,r14d
 jae cpsc_success
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+24]
 mov r8d,DWORD PTR [rsi+r15*4]
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne cpsc_zero
 cmp QWORD PTR [rbx+16],0
 jne cpsc_zero
 test rax,rax
 jz cpsc_bad
 mov QWORD PTR [r13+r15*8],rax
 inc r15d
 jmp cpsc_fill
cpsc_success:
 mov rax,r13
 jmp cpsc_done
cpsc_absent:
 cmp DWORD PTR [rax+4],0
 jne cpsc_bad
 cmp QWORD PTR [rax+8],0
 jne cpsc_bad
 jmp cpsc_zero
cpsc_unavailable:
 mov DWORD PTR [rbx],20
 jmp cpsc_zero
cpsc_bad:
 mov DWORD PTR [rbx],7
cpsc_zero:
 xor eax,eax
cpsc_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_permitted_subclasses_service ENDP
