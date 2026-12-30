; Both java.base constructor accessors enter here only after the original
; caller checks. Resolve (Class, declared slot) in immutable compiler tables.
; Never take a code address from a Java object.
; Target pages contain 4096 rows, each with entry, class state, object layout.
.code
boom_client_invoke_constructor PROC FRAME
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
 sub rsp,2176
 .allocstack 2176
 .endprolog
 mov rbx,rcx
 stmxcsr DWORD PTR [rsp+72]
 mov DWORD PTR [rsp+76],01F80h
 test rbx,rbx
 jz ci_zero
 cmp DWORD PTR [rbx],0
 jne ci_zero
 cmp QWORD PTR [rbx+16],0
 jne ci_zero
 test rdx,rdx
 jz ci_bad
 mov rsi,QWORD PTR [rdx]
 mov r12,QWORD PTR [rdx+8]
 test rsi,rsi
 jz ci_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz ci_bad
 mov rcx,rsi
 lea rdx,boom_layout@CONSTRUCTOR@
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz ci_failed
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8,QWORD PTR [rsi+@CLAZZ_OFFSET@]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne ci_zero
 cmp eax,@CLASSES@
 jae ci_bad
 lea r10,boom_client_reflection_flags
 test DWORD PTR [r10+rax*4],0400h
 jnz ci_abstract
 lea r10,boom_client_ctor_ranges
 mov ecx,DWORD PTR [r10+rax*4]
 mov r8d,DWORD PTR [r10+rax*4+4]
 cmp r8d,@ROWS@
 ja ci_bad
 mov edx,DWORD PTR [rsi+@SLOT_OFFSET@]
ci_find:
 cmp ecx,r8d
 jae ci_bad
 mov edi,ecx
 shl rdi,5
 lea r10,boom_client_ctor_rows
 add rdi,r10
 cmp DWORD PTR [rdi],edx
 je ci_found
 inc ecx
 jmp ci_find
ci_found:
 mov eax,ecx
 shr eax,12
 lea r10,boom_client_ctor_pages
 mov r13,QWORD PTR [r10+rax*8]
 and ecx,4095
 imul ecx,ecx,24
 add r13,rcx
 cmp QWORD PTR [r13],0
 je ci_unbound
 cmp DWORD PTR [rdi+16],-1
 je ci_unbound
 mov rcx,QWORD PTR [r13+8]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ci_failed
 xor eax,eax
 test r12,r12
 jz ci_arity
 mov rcx,r12
 lea rdx,boom_runtime_type_map
 lea r8,boom_t@OBJECT_ARRAY@
 mov r9,rbx
 call boom_runtime_instanceof
 cmp DWORD PTR [rbx],0
 jne ci_zero
 test eax,eax
 jz ci_argument
 mov rcx,r12
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_typed_array_length
 cmp DWORD PTR [rbx],0
 jne ci_zero
ci_arity:
 cmp eax,DWORD PTR [rdi+8]
 jne ci_argument
 cmp eax,254
 ja ci_bad
 mov eax,DWORD PTR [rdi+16]
 lea rsi,boom_client_ctor_data
 add rsi,rax
 xor r15d,r15d
 ldmxcsr DWORD PTR [rsp+76]
ci_args:
 cmp r15d,DWORD PTR [rdi+8]
 jae ci_allocate
 mov eax,DWORD PTR [rsi+r15*4]
 cmp eax,@CAPACITY@
 jae ci_bad
 imul rax,rax,48
 lea r14,boom_java_class_pool
 add rax,QWORD PTR [r14+24]
 mov r14,QWORD PTR [rax]
 test r14,r14
 jz ci_unbound
 mov rdx,QWORD PTR [r12+r15*8]
 mov QWORD PTR [rsp+48],rdx
 test rdx,rdx
 jnz ci_non_null
 cmp DWORD PTR [r14+8],0
 je ci_argument
 xor eax,eax
 jmp ci_store
ci_non_null:
 mov rcx,rdx
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne ci_zero
 test rax,rax
 jz ci_bad
 cmp DWORD PTR [r14+8],0
 je ci_unbox
 mov rcx,rax
 mov rdx,r14
 call boom_type_assignable
 test eax,eax
 jz ci_argument
 mov rax,QWORD PTR [rsp+48]
 jmp ci_store

; Wrapper table follows Z B C S I J F D. Allow Java widening only.
ci_unbox:
 lea r10,boom_client_ctor_boxes
 xor ecx,ecx
ci_find_box:
 cmp QWORD PTR [r10],rax
 je ci_box
 add r10,16
 inc ecx
 cmp ecx,8
 jb ci_find_box
 jmp ci_argument
ci_box:
 mov edx,DWORD PTR [r10+8]
 add rdx,QWORD PTR [rsp+48]
 mov r11d,DWORD PTR [r14+12]
 cmp r11d,7
 ja ci_bad
 test ecx,ecx
 jz ci_boolean
 cmp ecx,1
 je ci_byte
 cmp ecx,2
 je ci_char
 cmp ecx,3
 je ci_short
 cmp ecx,4
 je ci_dword
 cmp ecx,6
 je ci_dword
 mov rax,QWORD PTR [rdx]
 jmp ci_convert
ci_boolean:
 test r11d,r11d
 jnz ci_argument
 movzx eax,BYTE PTR [rdx]
 and eax,1
 jmp ci_store
ci_byte:
 movsx eax,BYTE PTR [rdx]
 jmp ci_convert
ci_char:
 movzx eax,WORD PTR [rdx]
 jmp ci_convert
ci_short:
 movsx eax,WORD PTR [rdx]
 jmp ci_convert
ci_dword:
 mov eax,DWORD PTR [rdx]
ci_convert:
 cmp r11d,ecx
 je ci_store
 jb ci_argument
 cmp r11d,3
 jb ci_argument
 jne ci_wider
 cmp ecx,1
 jne ci_argument
 jmp ci_store
ci_wider:
 cmp r11d,4
 je ci_store
 cmp r11d,5
 jne ci_floating
 movsxd rax,eax
 jmp ci_store
ci_floating:
 cmp r11d,6
 jne ci_double
 cmp ecx,5
 je ci_long_float
 cvtsi2ss xmm0,eax
 jmp ci_float_bits
ci_long_float:
 cvtsi2ss xmm0,rax
ci_float_bits:
 movd eax,xmm0
 jmp ci_store
ci_double:
 cmp ecx,6
 je ci_float_double
 cmp ecx,5
 je ci_long_double
 cvtsi2sd xmm0,eax
 jmp ci_double_bits
ci_long_double:
 cvtsi2sd xmm0,rax
 jmp ci_double_bits
ci_float_double:
 movd xmm0,eax
 cvtss2sd xmm0,xmm0
ci_double_bits:
 movq rax,xmm0
ci_store:
 mov QWORD PTR [rsp+r15*8+120],rax
 inc r15d
 jmp ci_args
ci_allocate:
 ldmxcsr DWORD PTR [rsp+72]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,QWORD PTR [r13+16]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz ci_failed
 mov QWORD PTR [rsp+112],rax
 mov QWORD PTR [rsp+80],rax
 mov rcx,rbx
 lea rdx,[rsp+112]
 call QWORD PTR [r13]
 cmp DWORD PTR [rbx],16
 je ci_threw
 cmp DWORD PTR [rbx],0
 jne ci_zero
 cmp QWORD PTR [rbx+16],0
 jne ci_zero
 mov rax,QWORD PTR [rsp+80]
 jmp ci_end
ci_threw:
 ; Wrap only a Java exception from the constructor body. Failures of
 ; class initialization or argument conversion belong to the caller.
 mov rax,QWORD PTR [rbx+16]
 test rax,rax
 jz ci_zero
 mov QWORD PTR [rsp+104],rax
 mov DWORD PTR [rbx],0
 mov QWORD PTR [rbx+16],0
 lea rcx,boom_class@WRAPPER@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ci_failed
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@WRAPPER@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz ci_failed
 mov QWORD PTR [rsp+96],rax
 mov rcx,rbx
 lea rdx,[rsp+96]
 call boom_m@WRAP_INIT@
 cmp DWORD PTR [rbx],0
 jne ci_zero
 cmp QWORD PTR [rbx+16],0
 jne ci_zero
 mov rax,QWORD PTR [rsp+96]
 mov QWORD PTR [rbx+16],rax
 mov DWORD PTR [rbx],16
 jmp ci_zero
ci_argument:
 mov DWORD PTR [rbx],18
 jmp ci_zero
ci_unbound:
 mov DWORD PTR [rbx],20
 jmp ci_zero
ci_abstract:
 mov DWORD PTR [rbx],24
 jmp ci_zero
ci_null:
 mov DWORD PTR [rbx],4
 jmp ci_zero
ci_failed:
 cmp DWORD PTR [rbx],0
 jne ci_zero
 cmp QWORD PTR [rbx+16],0
 jne ci_zero
ci_bad:
 mov DWORD PTR [rbx],7
ci_zero:
 xor eax,eax
ci_end:
 ldmxcsr DWORD PTR [rsp+72]
 add rsp,2176
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_invoke_constructor ENDP
