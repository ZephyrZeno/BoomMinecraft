; Class.getDeclaredMethods0(boolean) on the client heap.
; Each page starts with class byte offsets and one terminal offset.
; Rows have a 32-byte header followed by the payload in client_methods.rs.
; Keep only immutable descriptors here. Every query builds its own arrays
; and invokes the original java.lang.reflect.Method constructor.
.code
boom_m@METHOD_NATIVE@ PROC
 jmp boom_m@METHOD_NATIVE@_native
boom_m@METHOD_NATIVE@ ENDP
boom_m@METHOD_NATIVE@_native PROC FRAME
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
 sub rsp,144
 .allocstack 144
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz cm_zero
 cmp DWORD PTR [rbx],0
 jne cm_zero
 cmp QWORD PTR [rbx+16],0
 jne cm_zero
 test rdx,rdx
 jz cm_bad
 mov r8,QWORD PTR [rdx]
 mov QWORD PTR [rsp+40],r8
 mov eax,DWORD PTR [rdx+8]
 and eax,1
 mov DWORD PTR [rsp+128],eax
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cm_zero
 cmp eax,@CAPACITY@
 jae cm_bad
 xor r13d,r13d
 ; Primitives and arrays have an empty declared Method[].
 cmp eax,@CLASSES@
 jae cm_allocate
 mov ecx,eax
 shr ecx,@PAGE_SHIFT@
 and eax,@PAGE_MASK@
 lea rdx,boom_client_method_pages
 mov rdx,QWORD PTR [rdx+rcx*8]
 mov esi,DWORD PTR [rdx+rax*4]
 mov edi,DWORD PTR [rdx+rax*4+4]
 add rsi,rdx
 add rdi,rdx
 mov r10,rsi
cm_count:
 cmp r10,rdi
 je cm_allocate
 ja cm_bad
 mov eax,DWORD PTR [r10]
 cmp eax,32
 jb cm_bad
 test eax,3
 jnz cm_bad
 cmp DWORD PTR [rsp+128],0
 je cm_include
 test WORD PTR [r10+4],1
 jz cm_advance
cm_include:
 cmp DWORD PTR [r10+12],@CAPACITY@
 jae cm_unavailable
 inc r13d
cm_advance:
 add r10,rax
 jmp cm_count
cm_allocate:
 mov rcx,rbx
 mov edx,r13d
 lea r8,boom_t@METHOD_ARRAY@
 call boom_client_ctor_vector
 test rax,rax
 jz cm_failed
 mov r12,rax
 test r13d,r13d
 jz cm_ready
 lea rcx,boom_class@METHOD@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cm_failed
 xor r13d,r13d
cm_next:
 cmp rsi,rdi
 jae cm_ready
 cmp DWORD PTR [rsp+128],0
 je cm_create
 test WORD PTR [rsi+4],1
 jz cm_skip
cm_create:
 ; Parameter and exception mirrors are looked up without initializing
 ; their represented classes. The return type can be void.class.
 lea r14,[rsi+32]
 mov rcx,rbx
 mov rdx,r14
 movzx r8d,WORD PTR [rsi+8]
 call boom_client_ctor_types
 test rax,rax
 jz cm_failed
 mov QWORD PTR [rsp+56],rax
 movzx eax,WORD PTR [rsi+8]
 lea r14,[r14+rax*4]
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rsi+12]
 call boom_java_class_load
 test rax,rax
 jz cm_failed
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 mov rdx,r14
 movzx r8d,WORD PTR [rsi+10]
 call boom_client_ctor_types
 test rax,rax
 jz cm_failed
 mov QWORD PTR [rsp+72],rax
 movzx eax,WORD PTR [rsi+10]
 lea r14,[r14+rax*4]
 movzx eax,WORD PTR [rsi+4]
 mov QWORD PTR [rsp+80],rax
 movzx eax,WORD PTR [rsi+6]
 mov QWORD PTR [rsp+88],rax
 ; Class method searches use interned names.
 movzx r15d,WORD PTR [rsi+16]
 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 mov r8,r14
 mov r9d,r15d
 call boom_java_property_copy
 test rax,rax
 jz cm_failed
 mov QWORD PTR [rsp+48],rax
 lea r14,[r14+r15*2]
 mov rcx,rbx
 lea rdx,[rsp+48]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 test rax,rax
 jz cm_failed
 mov QWORD PTR [rsp+48],rax
 xor eax,eax
 movzx r15d,WORD PTR [rsi+18]
 test r15d,r15d
 jz cm_signature
 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 mov r8,r14
 mov r9d,r15d
 call boom_java_property_copy
 test rax,rax
 jz cm_failed
 lea r14,[r14+r15*2]
cm_signature:
 mov QWORD PTR [rsp+96],rax
 ; Visible annotations, parameter annotations, AnnotationDefault.
 xor r15d,r15d
cm_attribute:
 mov rcx,rbx
 mov rdx,r14
 mov r8d,DWORD PTR [rsi+r15*4+20]
 call boom_client_ctor_bytes
 cmp DWORD PTR [rbx],0
 jne cm_zero
 cmp QWORD PTR [rbx+16],0
 jne cm_zero
 mov QWORD PTR [rsp+r15*8+104],rax
 mov eax,DWORD PTR [rsi+r15*4+20]
 add r14,rax
 inc r15d
 cmp r15d,3
 jb cm_attribute
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@METHOD@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz cm_failed
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@METHOD_INIT@
 cmp DWORD PTR [rbx],0
 jne cm_zero
 cmp QWORD PTR [rbx+16],0
 jne cm_zero
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [r12+r13*8],rax
 inc r13d
cm_skip:
 mov eax,DWORD PTR [rsi]
 add rsi,rax
 jmp cm_next
cm_ready:
 mov rax,r12
 jmp cm_done
cm_unavailable:
 mov DWORD PTR [rbx],20
 jmp cm_zero
cm_failed:
 cmp DWORD PTR [rbx],0
 jne cm_zero
 cmp QWORD PTR [rbx+16],0
 jne cm_zero
cm_bad:
 mov DWORD PTR [rbx],7
cm_zero:
 xor eax,eax
cm_done:
 add rsp,144
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_m@METHOD_NATIVE@_native ENDP
