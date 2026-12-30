; Java 21 signature-polymorphic VarHandle calls.
; A site has (argc, guard UID, name length, reserved), then guard, cache
; and UTF-16 name pointers, then nominal type IDs (result, parameters).
; The JDK creates the AccessDescriptor and resolves the actual MemberName.
; Only publish a descriptor after checking both against the compiled site.
.code
vh_execute PROC PRIVATE FRAME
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
 ; Shadow space, 256 argument words (receiver, parameters, appendix),
 ; then the caller's PC and method. All Java arguments occupy one word.
 sub rsp,2096
 .allocstack 2096
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz vh_stop
 cmp DWORD PTR [rbx],0
 jne vh_stop
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+2080],rax
 test rsi,rsi
 jz vh_bad
 mov r12d,DWORD PTR [rdi]
 cmp r12d,254
 ja vh_bad
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz vh_null
 lea r8,boom_t@HANDLE@
 mov r9d,1
 call ph_typed
 test rax,rax
 jz vh_bad
 mov r14,QWORD PTR [rdi+24]
 mov r13,QWORD PTR [r14]
 test r13,r13
 jnz vh_call

 ; Materialize the exact symbolic signature, including arrays and primitive
 ; mirrors. The guard's erased type alone would lose exact-mode checks.
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rdi+40]
 call boom_java_class_load
 test rax,rax
 jz vh_bad
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rdi+44]
 mov r8d,r12d
 call boom_client_ctor_types
 test rax,rax
 jz vh_bad
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@TYPE@
 cmp DWORD PTR [rbx],0
 jne vh_stop
 test rax,rax
 jz vh_bad
 mov r15,rax
 mov QWORD PTR [rsp+40],rax

 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 mov r8,QWORD PTR [rdi+32]
 mov r9d,DWORD PTR [rdi+8]
 call boom_java_property_copy
 test rax,rax
 jz vh_bad
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 mov edx,1
 lea r8,boom_t@OBJECTS@
 call boom_client_ctor_vector
 test rax,rax
 jz vh_bad
 mov QWORD PTR [rsp+48],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@LINKER@
 cmp DWORD PTR [rbx],0
 jne vh_stop
 mov rdx,rax
 mov r8d,@MEMBER@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz vh_bad
 cmp QWORD PTR [rax+@RESOLUTION@],0
 jne vh_missing
 mov edx,DWORD PTR [rax+@FLAGS@]
 and edx,0F0F0008h
 cmp edx,06010008h
 jne vh_missing
 mov r8,QWORD PTR [rax+@METHOD@]
 test r8,r8
 jz vh_missing
 lea rcx,boom_client_handle_roots
 mov edx,DWORD PTR [rdi+4]
 cmp QWORD PTR [rcx+rdx*8],r8
 jne vh_missing
 mov r8,QWORD PTR [rax+@OWNER@]
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne vh_stop
 cmp eax,@GUARDS@
 jne vh_missing

 mov rax,QWORD PTR [rsp+48]
 mov rdx,QWORD PTR [rax]
 mov r8d,@APPENDIX@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz vh_bad
 cmp QWORD PTR [rax+@EXACT@],r15
 jne vh_missing
 ; Same per-image lifetime as the canonical resolved method roots. A
 ; racing first linkage may only observe a fully initialized descriptor.
 mov r13,rax
 xor eax,eax
 lock cmpxchg QWORD PTR [r14],r13
 cmovnz r13,rax

vh_call:
 mov ecx,r12d
vh_copy:
 mov rdx,QWORD PTR [rsi+rcx*8]
 mov QWORD PTR [rsp+rcx*8+32],rdx
 sub ecx,1
 jnc vh_copy
 mov QWORD PTR [rsp+r12*8+40],r13
 mov rax,QWORD PTR [rsp+2080]
 mov QWORD PTR [rbx+4],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rdi+16]
 cmp DWORD PTR [rbx],0
 jne vh_stop
 mov rcx,QWORD PTR [rsp+2080]
 mov QWORD PTR [rbx+4],rcx
 jmp vh_done
vh_missing:
 mov eax,20
 jmp vh_error
vh_null:
 mov eax,4
 jmp vh_error
vh_bad:
 mov eax,7
vh_error:
 cmp DWORD PTR [rbx],0
 jne vh_stop
 mov DWORD PTR [rbx],eax
vh_stop:
 xor eax,eax
vh_done:
 add rsp,2096
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
vh_execute ENDP
