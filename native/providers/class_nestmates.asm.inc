; JNST64/1: Reflection.areNestMates over a complete source-validated nest domain.
; Raw native inputs are nonnull canonical InstanceKlass mirrors (class/interface).
; Public Class.isNestmateOf primitive/array/identity shortcuts remain Java code.
; No target initialization, allocation, Class loading, root or Java callback.
.code
PUBLIC boom_class_are_nestmates_external
PUBLIC boom_class_nestmates_service
boom_class_are_nestmates_external PROC
 lea r8,boom_class_nest_pool
 xor r9d,r9d
 jmp boom_class_nestmates_service
boom_class_are_nestmates_external ENDP

; Context32 RCX, argv{Class left,Class right} RDX, exact JNST64 R8, operation0.
boom_class_nestmates_service PROC FRAME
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
 jz jnst_zero
 cmp DWORD PTR [rbx],0
 jne jnst_zero
 cmp QWORD PTR [rbx+16],0
 jne jnst_zero
 test rsi,rsi
 jz jnst_bad
 test r9d,r9d
 jnz jnst_bad
 lea rax,boom_class_nest_pool
 cmp rdi,rax
 jne jnst_bad
 cmp DWORD PTR [rdi],054534E4Ah
 jne jnst_bad
 cmp DWORD PTR [rdi+4],1
 jne jnst_bad
 cmp DWORD PTR [rdi+8],64
 jne jnst_bad
 cmp DWORD PTR [rdi+12],64
 jne jnst_bad
 cmp QWORD PTR [rdi+56],0
 jne jnst_bad
 lea r13,boom_mhn_method_pool
 cmp QWORD PTR [rdi+16],r13
 jne jnst_bad
 cmp DWORD PTR [r13],04D48524Dh
 jne jnst_bad
 cmp DWORD PTR [r13+4],1
 jne jnst_bad
 cmp DWORD PTR [r13+8],512
 jne jnst_bad
 cmp QWORD PTR [r13+72],0
 je jnst_bad
 lea r12,boom_java_class_pool
 cmp QWORD PTR [rdi+24],r12
 jne jnst_bad
 cmp QWORD PTR [r13+32],r12
 jne jnst_bad
 cmp DWORD PTR [r12],04A434C53h
 jne jnst_bad
 cmp DWORD PTR [r12+4],1
 jne jnst_bad
 mov eax,DWORD PTR [r12+12]
 test eax,eax
 jz jnst_bad
 cmp eax,100000h
 ja jnst_bad
 cmp eax,DWORD PTR [r13+208]
 jne jnst_bad
 cmp DWORD PTR [r13+12],eax
 ja jnst_bad
 cmp QWORD PTR [r12+24],0
 je jnst_bad
 lea r10,boom_runtime_type_map
 cmp QWORD PTR [rdi+32],r10
 jne jnst_bad
 cmp QWORD PTR [r13+24],r10
 jne jnst_bad
 cmp QWORD PTR [r12+40],r10
 jne jnst_bad
 cmp DWORD PTR [r10],052545950h
 jne jnst_bad
 cmp DWORD PTR [r10+4],2
 jne jnst_bad
 cmp eax,DWORD PTR [r10+12]
 jne jnst_bad
 lea r11,boom_heap_ptr
 cmp QWORD PTR [rdi+40],r11
 jne jnst_bad
 cmp QWORD PTR [r13+16],r11
 jne jnst_bad
 cmp QWORD PTR [r12+48],r11
 jne jnst_bad
 mov rax,QWORD PTR [r11]
 test rax,rax
 jz jnst_unsupported
 cmp DWORD PTR [rax],048454150h
 jne jnst_bad
 cmp DWORD PTR [rax+4],1
 jne jnst_bad
 lea r11,boom_mhn_method_owner_pool
 cmp QWORD PTR [r13+56],r11
 jne jnst_bad
 cmp DWORD PTR [r11],04D485250h
 jne jnst_bad
 cmp DWORD PTR [r11+4],1
 jne jnst_bad
 cmp DWORD PTR [r11+8],128
 jne jnst_bad
 mov rax,QWORD PTR [rdi+48]
 test rax,rax
 jz jnst_bad
 cmp rax,QWORD PTR [r11+48]
 jne jnst_bad
 mov rax,QWORD PTR [rdi+40]
 cmp rax,QWORD PTR [r11+16]
 jne jnst_bad
 cmp QWORD PTR [r11+80],r12
 jne jnst_bad
 cmp QWORD PTR [r11+88],r10
 jne jnst_bad
 mov eax,DWORD PTR [r13+208]
 cmp eax,DWORD PTR [r11+112]
 jne jnst_bad
 ; Resolve the current nest first, then the target nest, as in the original
 ; InstanceKlass path. Complete immutable source metadata needs no callbacks.
 mov rcx,rbx
 mov rdx,r12
 mov r8,QWORD PTR [rsi]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne jnst_zero
 cmp eax,-1
 je jnst_bad
 mov r15d,eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsi]
 call jnst_class_source_ok
 test eax,eax
 jz jnst_unsupported
 mov r8d,r15d
 call jnst_host
 cmp eax,2
 je jnst_unsupported
 test eax,eax
 jz jnst_bad
 mov r14d,edx
 mov rcx,rbx
 mov rdx,r12
 mov r8,QWORD PTR [rsi+8]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne jnst_zero
 cmp eax,-1
 je jnst_bad
 mov r15d,eax
 mov r8d,eax
 mov rdx,QWORD PTR [rsi+8]
 call jnst_class_source_ok
 test eax,eax
 jz jnst_unsupported
 mov r8d,r15d
 call jnst_host
 cmp eax,2
 je jnst_unsupported
 test eax,eax
 jz jnst_bad
 xor eax,eax
 cmp r14d,edx
 sete al
 jmp jnst_done
jnst_bad:
 mov DWORD PTR [rbx],7
 jmp jnst_zero
jnst_unsupported:
 mov DWORD PTR [rbx],20
jnst_zero:
 xor eax,eax
jnst_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_nestmates_service ENDP

; R8D canonical represented TypeID, R12 JCLS, R13 MHRM.
; EAX 1 complete/0 malformed/2 unsupported; EDX exact effective nest host ID.
; Only volatile registers change. No access-domain alias or name-based guess.
jnst_host PROC PRIVATE
 cmp r8d,DWORD PTR [r13+208]
 jae jnst_host_bad
 imul rax,r8,48
 add rax,QWORD PTR [r12+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz jnst_host_bad
 cmp DWORD PTR [rax],054595045h
 jne jnst_host_bad
 cmp DWORD PTR [rax+4],1
 jne jnst_host_bad
 mov ecx,DWORD PTR [rax+8]
 cmp ecx,1
 je jnst_host_member
 cmp ecx,2
 jne jnst_host_unsupported
jnst_host_member:
 mov r10,r8
 shl r10,6
 add r10,QWORD PTR [r13+72]
 cmp DWORD PTR [r10+44],1
 jne jnst_host_unsupported
 cmp DWORD PTR [r10+20],1
 jne jnst_host_unsupported
 mov edx,DWORD PTR [r10+16]
 cmp edx,DWORD PTR [r13+208]
 jae jnst_host_bad
 mov r11,rdx
 shl r11,6
 add r11,QWORD PTR [r13+72]
 cmp DWORD PTR [r11+44],1
 jne jnst_host_unsupported
 cmp DWORD PTR [r11+20],1
 jne jnst_host_unsupported
 cmp DWORD PTR [r11+16],edx
 jne jnst_host_bad
 mov ecx,DWORD PTR [r10+8]
 cmp ecx,DWORD PTR [r11+8]
 jne jnst_host_bad
 mov ecx,DWORD PTR [r10+12]
 cmp ecx,DWORD PTR [r11+12]
 jne jnst_host_bad
 ; A host itself must also be an InstanceKlass, including interfaces.
 imul rax,rdx,48
 add rax,QWORD PTR [r12+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz jnst_host_bad
 cmp DWORD PTR [rax],054595045h
 jne jnst_host_bad
 cmp DWORD PTR [rax+4],1
 jne jnst_host_bad
 mov ecx,DWORD PTR [rax+8]
 cmp ecx,1
 je jnst_host_yes
 cmp ecx,2
 jne jnst_host_bad
jnst_host_yes:
 mov eax,1
 ret
jnst_host_unsupported:
 mov eax,2
 ret
jnst_host_bad:
 xor eax,eax
 ret
jnst_host ENDP
