; Class.getDeclaredFields0 and Unsafe's three Field overloads.
; UFMP128/3 is the sole owner of classfile slots, names, types and cookies.
; The attribute index contains (trustedFinal << 31) | byteOffset. Each
; payload is signatureUnits, annotationBytes, UTF-16 data and raw bytes.
.code
boom_client_reflected_fields PROC FRAME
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
 jz cf_zero
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp QWORD PTR [rbx+16],0
 jne cf_zero
 test rdx,rdx
 jz cf_bad
 lea rdi,boom_java_unsafe_field_pool
 cmp r8,rdi
 jne cf_bad
 cmp DWORD PTR [rdi],055464D50h
 jne cf_bad
 cmp DWORD PTR [rdi+4],@FIELD_ABI@
 jne cf_bad
 cmp DWORD PTR [rdi+8],@CAPACITY@
 jne cf_bad
 cmp DWORD PTR [rdi+12],@FIELD_COUNT@
 jne cf_bad
 lea rax,boom_java_class_pool
 cmp QWORD PTR [rdi+24],rax
 jne cf_bad
 mov DWORD PTR [rsp+116],r9d
 test r9d,r9d
 jnz cf_unsafe

 ; rsp+32..96 is a complete argv for the original Field constructor.
 mov r8,QWORD PTR [rdx]
 test r8,r8
 jz cf_null
 mov QWORD PTR [rsp+40],r8
 mov eax,DWORD PTR [rdx+8]
 and eax,1
 mov DWORD PTR [rsp+108],eax
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp eax,@CAPACITY@
 jae cf_bad
 mov DWORD PTR [rsp+104],eax
 xor esi,esi
 xor r13d,r13d
 xor r14d,r14d
 cmp eax,@CLASSES@
 jae cf_allocate
 mov r10,QWORD PTR [rdi+72]
 test r10,r10
 jz cf_bad
 mov esi,DWORD PTR [r10+rax*8+4]
 cmp esi,65535
 ja cf_bad
 ; Filter before resolving the selected field types. An unavailable
 ; private type does not prevent a public-only query from succeeding.
cf_count:
 cmp r13d,esi
 jae cf_allocate
 mov rcx,rdi
 mov edx,DWORD PTR [rsp+104]
 mov r8d,r13d
 call boom_java_unsafe_field_record
 test rax,rax
 jz cf_bad
 cmp DWORD PTR [rsp+108],0
 je cf_take
 test DWORD PTR [rax+8],1
 jz cf_advance
cf_take:
 cmp DWORD PTR [rax+52],0
 je cf_unavailable
 inc r14d
cf_advance:
 inc r13d
 jmp cf_count
cf_allocate:
 mov DWORD PTR [rsp+112],r14d
 mov rcx,rbx
 mov edx,r14d
 lea r8,boom_t@FIELD_ARRAY@
 call boom_client_ctor_vector
 test rax,rax
 jz cf_failed
 mov r12,rax
 xor r13d,r13d
 xor r14d,r14d
 cmp DWORD PTR [rsp+112],0
 je cf_ready
 lea rcx,boom_class@FIELD@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cf_failed
cf_next:
 cmp r13d,esi
 jae cf_ready
 mov rcx,rdi
 mov edx,DWORD PTR [rsp+104]
 mov r8d,r13d
 call boom_java_unsafe_field_record
 test rax,rax
 jz cf_bad
 mov r15,rax
 mov eax,DWORD PTR [r15+8]
 and eax,050DFh
 mov QWORD PTR [rsp+64],rax
 cmp DWORD PTR [rsp+108],0
 je cf_create
 test eax,1
 jz cf_skip
cf_create:
 cmp r14d,DWORD PTR [rsp+112]
 jae cf_bad
 mov QWORD PTR [rsp+80],r13
 ; Obtain the mirror without initializing the field type.
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [r15+52]
 sub r8d,1
 jc cf_unavailable
 call boom_java_class_load
 test rax,rax
 jz cf_failed
 mov QWORD PTR [rsp+56],rax
 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 mov eax,DWORD PTR [r15+16]
 mov r8,QWORD PTR [rdi+64]
 lea r8,[r8+rax*2]
 mov r9d,DWORD PTR [r15+20]
 call boom_java_property_copy
 test rax,rax
 jz cf_failed
 mov QWORD PTR [rsp+48],rax
 mov rcx,rbx
 lea rdx,[rsp+48]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 test rax,rax
 jz cf_failed
 mov QWORD PTR [rsp+48],rax
 mov eax,DWORD PTR [r15+48]
 lea r10,boom_client_field_attributes
 mov eax,DWORD PTR [r10+rax*4]
 mov ecx,eax
 shr ecx,31
 mov QWORD PTR [rsp+72],rcx
 and eax,07FFFFFFFh
 test eax,3
 jnz cf_bad
 lea r10,[rax+8]
 cmp r10,@FIELD_BYTES@
 ja cf_bad
 lea r15,boom_client_field_payload
 add r15,rax
 mov r9d,DWORD PTR [r15]
 cmp r9d,65535
 ja cf_bad
 lea r10,[r10+r9*2]
 mov ecx,DWORD PTR [r15+4]
 add r10,rcx
 cmp r10,@FIELD_BYTES@
 ja cf_bad
 xor eax,eax
 test r9d,r9d
 jz cf_signature
 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 lea r8,[r15+8]
 call boom_java_property_copy
 test rax,rax
 jz cf_failed
cf_signature:
 mov QWORD PTR [rsp+88],rax
 mov rcx,rbx
 mov eax,DWORD PTR [r15]
 lea rdx,[r15+rax*2+8]
 mov r8d,DWORD PTR [r15+4]
 call boom_client_ctor_bytes
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp QWORD PTR [rbx+16],0
 jne cf_zero
 mov QWORD PTR [rsp+96],rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@FIELD@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz cf_failed
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@FIELD_INIT@
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp QWORD PTR [rbx+16],0
 jne cf_zero
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [r12+r14*8],rax
 inc r14d
cf_skip:
 inc r13d
 jmp cf_next
cf_ready:
 cmp r14d,DWORD PTR [rsp+112]
 jne cf_bad
 mov rax,r12
 jmp cf_done

cf_unsafe:
 cmp r9d,3
 ja cf_bad
 mov rsi,QWORD PTR [rdx]
 mov r12,QWORD PTR [rdx+8]
 test rsi,rsi
 jz cf_null
 test r12,r12
 jz cf_null
 mov r10,QWORD PTR [rdi+48]
 test r10,r10
 jz cf_bad
 cmp DWORD PTR [r10+8],2
 jne cf_unavailable
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz cf_bad
 mov rcx,rsi
 lea rdx,boom_layout@FIELD_UNSAFE@
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz cf_failed
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz cf_bad
 mov rcx,r12
 lea rdx,boom_layout@FIELD@
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz cf_failed
 ; Accept both roots and copies. The declaring mirror, classfile slot,
 ; modifiers and field type must select the same original declaration.
 mov r13,QWORD PTR [r12+@FIELD_OWNER@]
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8,r13
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp eax,@CLASSES@
 jae cf_bad
 mov rcx,rdi
 mov edx,eax
 mov r8d,DWORD PTR [r12+@FIELD_SLOT@]
 call boom_java_unsafe_field_record
 test rax,rax
 jz cf_bad
 mov r15,rax
 mov eax,DWORD PTR [r15+8]
 and eax,050DFh
 cmp eax,DWORD PTR [r12+@FIELD_MODS@]
 jne cf_bad
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8,QWORD PTR [r12+@FIELD_TYPE@]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp eax,@CAPACITY@
 jae cf_bad
 inc eax
 cmp DWORD PTR [r15+52],eax
 jne cf_bad
 mov eax,DWORD PTR [rsp+116]
 test DWORD PTR [r15+8],8
 jz cf_instance
 cmp eax,1
 je cf_domain
 cmp eax,3
 je cf_static_base
 jmp cf_cookie
cf_instance:
 cmp eax,1
 jne cf_domain
cf_cookie:
 mov eax,DWORD PTR [r15+48]
 inc eax
 shl eax,8
 or eax,80h
 or rax,QWORD PTR [rdi+112]
 jmp cf_done
cf_static_base:
 mov rax,r13
 jmp cf_done
cf_domain:
 ; Preserve the offending Java call location across the exception ctor.
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+120],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+128],eax
 lea rcx,boom_class@FIELD_ERROR@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz cf_failed
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@FIELD_ERROR@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz cf_failed
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@FIELD_ERROR_INIT@
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp QWORD PTR [rbx+16],0
 jne cf_zero
 mov rax,QWORD PTR [rsp+120]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+128]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+32]
 lea r8,boom_runtime_type_map
 lea r9,boom_t@FIELD_THROWABLE@
 call boom_exception_set32
 jmp cf_zero
cf_unavailable:
 mov DWORD PTR [rbx],20
 jmp cf_zero
cf_null:
 mov DWORD PTR [rbx],4
 jmp cf_zero
cf_failed:
 cmp DWORD PTR [rbx],0
 jne cf_zero
 cmp QWORD PTR [rbx+16],0
 jne cf_zero
cf_bad:
 mov DWORD PTR [rbx],7
cf_zero:
 xor eax,eax
cf_done:
 add rsp,144
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_reflected_fields ENDP
