; Bootstrap Class.getDeclaredConstructors0, managed Context32 and raw slots.
; A class owns the half-open interval ranges[id]..ranges[id+1].
; Row32: declared slot, modifiers, parameter count, exception count,
; byte offset into the shared payload, signature length in UTF-16 units,
; annotation byte count, parameter annotation byte count.
; Payload: type IDs (first parameters, then exceptions), UTF-16 signature,
; both classfile attributes, then padding to the next dword.
; Only the immutable tables are shared. Returned objects belong to this heap.
.code
; (context, count, array type) -> newly allocated typed array
boom_client_ctor_vector PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov eax,edx
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,[rsp+40]
 mov r9d,1
 call boom_typed_multi_new
 add rsp,56
 ret
boom_client_ctor_vector ENDP

; (context, type IDs, count) -> Class[] without initializing the named classes
boom_client_ctor_types PROC FRAME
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
 mov r12d,r8d
 mov edx,r12d
 lea r8,boom_t@CLASS_ARRAY@
 call boom_client_ctor_vector
 test rax,rax
 jz ct_end
 mov rdi,rax
 xor r13d,r13d
ct_next:
 cmp r13d,r12d
 jae ct_ready
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rsi+r13*4]
 call boom_java_class_load
 test rax,rax
 jz ct_end
 mov QWORD PTR [rdi+r13*8],rax
 inc r13d
 jmp ct_next
ct_ready:
 mov rax,rdi
ct_end:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_ctor_types ENDP

; (context, bytes, length) -> byte[], NULL for an absent attribute
boom_client_ctor_bytes PROC FRAME
 push rdi
 .pushreg rdi
 push rsi
 .pushreg rsi
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 xor eax,eax
 test r8d,r8d
 jz cb_end
 mov ebx,r8d
 mov rsi,rdx
 mov r9,rcx
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov edx,ebx
 mov r8d,8
 call boom_array_new
 test rax,rax
 jz cb_end
 mov rdi,rax
 mov ecx,ebx
 rep movsb
cb_end:
 add rsp,32
 pop rbx
 pop rsi
 pop rdi
 ret
boom_client_ctor_bytes ENDP

boom_m@NATIVE@ PROC
 jmp boom_m@NATIVE@_native
boom_m@NATIVE@ ENDP
boom_m@NATIVE@_native PROC FRAME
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
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz ctr_zero
 cmp DWORD PTR [rbx],0
 jne ctr_zero
 cmp QWORD PTR [rbx+16],0
 jne ctr_zero
 test rdx,rdx
 jz ctr_bad
 mov r8,QWORD PTR [rdx]
 mov QWORD PTR [rsp+40],r8
 mov eax,DWORD PTR [rdx+8]
 and eax,1
 mov DWORD PTR [rsp+104],eax
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne ctr_zero
 cmp eax,@CAPACITY@
 jae ctr_bad
 xor r13d,r13d
 lea rsi,boom_client_ctor_rows
 mov rdi,rsi
 ; Arrays and primitive types have no constructors.
 cmp eax,@CLASSES@
 jae ctr_allocate
 lea rdx,boom_client_ctor_ranges
 mov ecx,DWORD PTR [rdx+rax*4]
 mov edx,DWORD PTR [rdx+rax*4+4]
 cmp edx,@ROWS@
 ja ctr_bad
 cmp ecx,edx
 ja ctr_bad
 shl rcx,5
 shl rdx,5
 add rsi,rcx
 add rdi,rdx
 mov r10,rsi
ctr_count:
 cmp r10,rdi
 jae ctr_allocate
 cmp DWORD PTR [rsp+104],0
 je ctr_include
 test DWORD PTR [r10+4],1
 jz ctr_advance
ctr_include:
 cmp DWORD PTR [r10+16],-1
 je ctr_unresolved
 inc r13d
ctr_advance:
 add r10,32
 jmp ctr_count
ctr_allocate:
 mov rcx,rbx
 mov edx,r13d
 lea r8,boom_t@CTOR_ARRAY@
 call boom_client_ctor_vector
 test rax,rax
 jz ctr_failed
 mov r12,rax
 test r13d,r13d
 jz ctr_ready
 lea rcx,boom_class@CONSTRUCTOR@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ctr_failed
 xor r13d,r13d
ctr_next:
 cmp rsi,rdi
 jae ctr_ready
 cmp DWORD PTR [rsp+104],0
 je ctr_create
 test DWORD PTR [rsi+4],1
 jz ctr_skip
ctr_create:
 lea r14,boom_client_ctor_data
 mov eax,DWORD PTR [rsi+16]
 add r14,rax
 mov rcx,rbx
 mov rdx,r14
 mov r8d,DWORD PTR [rsi+8]
 call boom_client_ctor_types
 test rax,rax
 jz ctr_failed
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [rsi+8]
 lea r14,[r14+rax*4]
 mov rcx,rbx
 mov rdx,r14
 mov r8d,DWORD PTR [rsi+12]
 call boom_client_ctor_types
 test rax,rax
 jz ctr_failed
 mov QWORD PTR [rsp+56],rax
 mov eax,DWORD PTR [rsi+12]
 lea r14,[r14+rax*4]
 mov eax,DWORD PTR [rsi+4]
 mov QWORD PTR [rsp+64],rax
 mov eax,DWORD PTR [rsi]
 mov QWORD PTR [rsp+72],rax
 xor eax,eax
 mov r15d,DWORD PTR [rsi+20]
 test r15d,r15d
 jz ctr_signature
 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 mov r8,r14
 mov r9d,r15d
 call boom_java_property_copy
 test rax,rax
 jz ctr_failed
 lea r14,[r14+r15*2]
ctr_signature:
 mov QWORD PTR [rsp+80],rax
 mov rcx,rbx
 mov rdx,r14
 mov r8d,DWORD PTR [rsi+24]
 call boom_client_ctor_bytes
 cmp DWORD PTR [rbx],0
 jne ctr_zero
 mov QWORD PTR [rsp+88],rax
 mov eax,DWORD PTR [rsi+24]
 mov rcx,rbx
 lea rdx,[r14+rax]
 mov r8d,DWORD PTR [rsi+28]
 call boom_client_ctor_bytes
 cmp DWORD PTR [rbx],0
 jne ctr_zero
 mov QWORD PTR [rsp+96],rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@CONSTRUCTOR@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz ctr_failed
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@INIT@
 cmp DWORD PTR [rbx],0
 jne ctr_zero
 cmp QWORD PTR [rbx+16],0
 jne ctr_zero
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [r12+r13*8],rax
 inc r13d
ctr_skip:
 add rsi,32
 jmp ctr_next
ctr_ready:
 mov rax,r12
 jmp ctr_done
ctr_unresolved:
 mov DWORD PTR [rbx],20
 jmp ctr_zero
ctr_failed:
 cmp DWORD PTR [rbx],0
 jne ctr_zero
 cmp QWORD PTR [rbx+16],0
 jne ctr_zero
ctr_bad:
 mov DWORD PTR [rbx],7
ctr_zero:
 xor eax,eax
ctr_done:
 add rsp,112
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_m@NATIVE@_native ENDP
