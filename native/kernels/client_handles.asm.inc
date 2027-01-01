; MethodHandleNatives resolution, reflection, VM info and field storage queries.
; The immutable owner and selector tables describe this linked image only.
; One strong reference per resolved declaration. No VM pointer or slot is
; injected into a Java object. GC follows the client's quiescent heap model.
.data?
ALIGN 8
PUBLIC boom_client_handle_roots
boom_client_handle_roots QWORD @METHODS@ DUP(?)

.code
boom_client_resolve_method PROC
 xor r9d,r9d
 jmp mh_service
boom_client_resolve_method ENDP
boom_client_member_info PROC
 mov r9d,1
 jmp mh_service
boom_client_member_info ENDP
boom_client_member_init PROC
 mov r9d,5
 jmp mh_service
boom_client_member_init ENDP

; RBX is the current context. Validate heap membership, the normal runtime
; row (including array shape), and exact nominal ID before accessing data.
mh_check PROC PRIVATE FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rdx
 mov DWORD PTR [rsp+40],r8d
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz mh_check_bad
 mov rcx,QWORD PTR [rsp+32]
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mh_check_exit
 mov ecx,DWORD PTR [rsp+40]
 cmp ecx,-1
 je mh_reflection_carrier
 cmp ecx,DWORD PTR [rax+16]
 je mh_check_exact
 jmp mh_check_bad
mh_reflection_carrier:
 ; Only init accepts multiple exact carrier types. Return the checked
 ; nominal class in ECX before reading any layout-dependent field.
 mov ecx,DWORD PTR [rax+16]
 cmp ecx,@REFLECT_METHOD@
 je mh_check_exact
 cmp ecx,@REFLECT_CTOR@
 je mh_check_exact
 cmp ecx,@REFLECT_FIELD@
 je mh_check_exact
 mov DWORD PTR [rbx],20
 xor eax,eax
 jmp mh_check_exit
mh_check_exact:
 mov rax,QWORD PTR [rsp+32]
 jmp mh_check_exit
mh_check_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
mh_check_exit:
 add rsp,56
 ret
mh_check ENDP

; RCX is a validated Method row, RDX points to the lookup key at rsp+64.
; Parameters and return type use actual Class mirror identities. Names use
; UTF-16 even when the compact Java String is stored as Latin-1.
mh_match PROC PRIVATE
 mov r8d,DWORD PTR [rdx]
 cmp DWORD PTR [rcx+12],r8d
 jne mh_different
 mov r8d,DWORD PTR [rdx+4]
 cmp WORD PTR [rcx+8],r8w
 jne mh_different
 mov r9d,DWORD PTR [rdx+16]
 cmp WORD PTR [rcx+16],r9w
 jne mh_different
 xor eax,eax
mh_compare_args:
 cmp eax,r8d
 jae mh_compare_name
 mov r10d,DWORD PTR [rdx+rax*4+96]
 cmp DWORD PTR [rcx+rax*4+32],r10d
 jne mh_different
 inc eax
 jmp mh_compare_args
mh_compare_name:
 movzx eax,WORD PTR [rcx+10]
 add eax,r8d
 lea r10,[rcx+rax*4+32]
 mov r11,QWORD PTR [rdx+8]
 xor eax,eax
 cmp DWORD PTR [rdx+20],0
 jne mh_wide
mh_narrow:
 cmp eax,r9d
 jae mh_equal
 movzx ecx,BYTE PTR [r11+rax]
 cmp WORD PTR [r10+rax*2],cx
 jne mh_different
 inc eax
 jmp mh_narrow
mh_wide:
 cmp eax,r9d
 jae mh_equal
 mov cx,WORD PTR [r11+rax*2]
 cmp WORD PTR [r10+rax*2],cx
 jne mh_different
 inc eax
 jmp mh_wide
mh_equal:
 mov eax,1
 ret
mh_different:
 xor eax,eax
 ret
mh_match ENDP

; ECX caller loader, EDX declaring loader, R8 key (one field type or
; result, count and parameter IDs). Each mask bit means the named type
; resolves to this exact nominal ID from that built-in loader.
mh_loader_match PROC PRIVATE
 cmp ecx,@LOADER_COUNT@
 jae ml_reject
 cmp edx,@LOADER_COUNT@
 jae ml_reject
 xor r10d,r10d
 bts r10d,ecx
 bts r10d,edx
 lea r11,mh_loader_masks
 mov r9d,DWORD PTR [r8+4]
 cmp r9d,255
 ja ml_reject
 mov eax,DWORD PTR [r8]
 xor ecx,ecx
ml_type:
 cmp eax,@CAPACITY@
 jae ml_reject
 movzx edx,BYTE PTR [r11+rax]
 and edx,r10d
 cmp edx,r10d
 jne ml_reject
 cmp ecx,r9d
 je ml_accept
 mov eax,DWORD PTR [r8+rcx*4+96]
 inc ecx
 jmp ml_type
ml_reject:
 xor eax,eax
 ret
ml_accept:
 mov eax,1
 ret
mh_loader_match ENDP

; RCX Context32, RDX argv. Register publication has released its lock.
; Locals 48 operation, 52 flags, 56 symbolic owner, 60 caller, 64 key,
; 96 row end, 104 method ID, 108 canonical flags, 112 selector,
; 120 declaring Class, 128 token cell, 136 saved PC/method, 144 lookup
; uncertainty, 148 depth, 152 reflected slot, 156 reflected modifiers,
; 160..1179 up to 255 parameter type IDs.
mh_service PROC PRIVATE FRAME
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
 sub rsp,1184
 .allocstack 1184
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov DWORD PTR [rsp+48],r9d
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+136],rax
 test rsi,rsi
 jz mh_bad
 mov rdi,QWORD PTR [rsi]
 test rdi,rdi
 jz mh_null
 mov rdx,rdi
 mov r8d,@MEMBER@
 call mh_check
 test rax,rax
 jz mh_stop
 cmp DWORD PTR [rsp+48],5
 je mh_reflected
 mov eax,DWORD PTR [rdi+@FLAGS@]
 mov DWORD PTR [rsp+52],eax
 and eax,0F0F0000h
 test eax,040000h
 jz mh_is_method
 mov ecx,eax
 and ecx,0F0000h
 cmp ecx,040000h
 jne mh_unsupported
 shr eax,24
 dec eax
 cmp eax,3
 ja mh_unsupported
 cmp QWORD PTR [rdi+@TOKEN@],0
 jne mh_unsupported
 jmp mh_normal
mh_is_method:
 cmp DWORD PTR [rsp+48],1
 ja mh_unsupported
 ; A fresh constructor must use REF_newInvokeSpecial. The JDK also
 ; queries the REF_invokeSpecial view of the same resolved token.
 cmp eax,08020000h
 je mh_normal
 cmp eax,07020000h
 je mh_resolved_special
 cmp eax,05010000h
 je mh_normal
 cmp eax,06010000h
 je mh_normal
 cmp eax,09010000h
 je mh_normal
 ; A direct reference produced by a prior virtual resolution may be
 ; canonical REF_invokeSpecial. A fresh findSpecial needs distinct rules.
 cmp eax,07010000h
 jne mh_unsupported
mh_resolved_special:
 cmp QWORD PTR [rdi+@TOKEN@],0
 je mh_unsupported
mh_normal:
 mov r8,QWORD PTR [rdi+@CLASS@]
 test r8,r8
 jz mh_nothing
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mh_stop
 cmp eax,@CLASSES@
 jae mh_unsupported
 test DWORD PTR [rsp+52],040000h
 jnz mh_class_key
 cmp eax,@VAR_HANDLE@
 je mh_unsupported
mh_class_key:
 mov DWORD PTR [rsp+56],eax
 mov DWORD PTR [rsp+60],-1
 cmp DWORD PTR [rsp+48],0
 jne mh_signature
 mov r8,QWORD PTR [rsi+8]
 test r8,r8
 jz mh_signature
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mh_stop
 cmp eax,@CLASSES@
 jae mh_unsupported
 mov DWORD PTR [rsp+60],eax
mh_signature:
 mov rdx,QWORD PTR [rdi+@SIGNATURE@]
 test rdx,rdx
 jz mh_nothing
 test DWORD PTR [rsp+52],040000h
 jz mh_method_type
 ; A field's type is a Class, not a MethodType.
 mov r8,rdx
mh_field_type:
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mh_stop
 cmp eax,@CAPACITY@
 jae mh_bad
 mov DWORD PTR [rsp+64],eax
 mov DWORD PTR [rsp+68],0
 jmp mh_name
mh_reflected:
 ; The reflected MemberName constructors supply a fresh receiver. Their
 ; Java bodies set name and type after init returns. Never publish on failure.
 mov rax,QWORD PTR [rdi+@CLASS@]
 or rax,QWORD PTR [rdi+@TOKEN@]
 or rax,QWORD PTR [rdi+@NAME@]
 or rax,QWORD PTR [rdi+@SIGNATURE@]
 jnz mh_unsupported
 cmp DWORD PTR [rdi+@FLAGS@],0
 jne mh_unsupported
 mov rdx,QWORD PTR [rsi+8]
 test rdx,rdx
 jz mh_null
 mov r8d,-1
 call mh_check
 test rax,rax
 jz mh_stop
 mov r13,rax
 mov DWORD PTR [rsp+52],0
 cmp ecx,@REFLECT_FIELD@
 je mh_reflected_field
 cmp ecx,@REFLECT_CTOR@
 je mh_reflected_ctor
 mov r8,QWORD PTR [r13+@REFLECT_CLASS@]
 jmp mh_reflected_owner
mh_reflected_field:
 ; Keep the validated Field in R13 until its exact UFMP row is known.
 mov DWORD PTR [rsp+52],040000h
 mov r8,QWORD PTR [r13+@FIELD_OWNER@]
 test r8,r8
 jz mh_bad
 mov QWORD PTR [rsp+120],r8
 jmp mh_reflected_owner
mh_reflected_ctor:
 mov DWORD PTR [rsp+52],07020000h
 mov r8,QWORD PTR [r13+@CTOR_CLASS@]
mh_reflected_owner:
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mh_stop
 cmp eax,@CLASSES@
 jae mh_unsupported
 mov DWORD PTR [rsp+56],eax
 mov DWORD PTR [rsp+60],-1
 test DWORD PTR [rsp+52],040000h
 jz mh_reflected_executable
 mov r8,QWORD PTR [r13+@FIELD_TYPE@]
 test r8,r8
 jz mh_bad
 jmp mh_field_type
mh_reflected_executable:
 test DWORD PTR [rsp+52],020000h
 jz mh_reflected_method
 mov eax,DWORD PTR [r13+@CTOR_SLOT@]
 mov DWORD PTR [rsp+152],eax
 mov eax,DWORD PTR [r13+@CTOR_MODS@]
 mov DWORD PTR [rsp+156],eax
 mov DWORD PTR [rsp+64],@VOID@
 mov rdx,QWORD PTR [r13+@CTOR_PARAMS@]
 mov QWORD PTR [rsp+88],rdx
 jmp mh_parameter_array
mh_reflected_method:
 mov eax,DWORD PTR [r13+@REFLECT_SLOT@]
 mov DWORD PTR [rsp+152],eax
 mov eax,DWORD PTR [r13+@REFLECT_MODS@]
 mov DWORD PTR [rsp+156],eax
 mov r8,QWORD PTR [r13+@REFLECT_RETURN@]
 mov rdx,QWORD PTR [r13+@REFLECT_PARAMS@]
 jmp mh_parameter_types
mh_method_type:
 mov r8d,@TYPE@
 call mh_check
 test rax,rax
 jz mh_stop
 mov r8,QWORD PTR [rax+@RETURN@]
 mov rdx,QWORD PTR [rax+@PARAMS@]
mh_parameter_types:
 mov QWORD PTR [rsp+88],rdx
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mh_stop
 cmp eax,@CAPACITY@
 jae mh_bad
 mov DWORD PTR [rsp+64],eax
mh_parameter_array:
 mov rdx,QWORD PTR [rsp+88]
 mov r8d,@CLASS_ARRAY@
 call mh_check
 test rax,rax
 jz mh_stop
 mov eax,DWORD PTR [rax-20]
 cmp eax,255
 ja mh_unsupported
 mov DWORD PTR [rsp+68],eax
 xor r15d,r15d
mh_arguments:
 cmp r15d,DWORD PTR [rsp+68]
 jae mh_name
 mov rax,QWORD PTR [rsp+88]
 mov r8,QWORD PTR [rax+r15*8]
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mh_stop
 cmp eax,@CAPACITY@
 jae mh_bad
 mov DWORD PTR [rsp+r15*4+160],eax
 inc r15d
 jmp mh_arguments
mh_name:
 mov rdx,QWORD PTR [rdi+@NAME@]
 cmp DWORD PTR [rsp+48],5
 jne mh_check_name
 test DWORD PTR [rsp+52],020000h
 jnz mh_owner_key
 test DWORD PTR [rsp+52],040000h
 jz mh_reflected_method_name
 mov rdx,QWORD PTR [r13+@FIELD_NAME@]
 test rdx,rdx
 jz mh_bad
 jmp mh_check_name
mh_reflected_method_name:
 mov rdx,QWORD PTR [r13+@REFLECT_NAME@]
mh_check_name:
 test rdx,rdx
 jz mh_nothing
 mov r8d,@STRING@
 call mh_check
 test rax,rax
 jz mh_stop
 movzx ecx,BYTE PTR [rax+@CODER@]
 cmp ecx,1
 ja mh_bad
 mov DWORD PTR [rsp+84],ecx
 mov rdx,QWORD PTR [rax+@VALUE@]
 mov r8d,@BYTE_ARRAY@
 call mh_check
 test rax,rax
 jz mh_stop
 mov QWORD PTR [rsp+72],rax
 mov rdx,QWORD PTR [rax-16]
 mov ecx,DWORD PTR [rsp+84]
 test ecx,edx
 jnz mh_bad
 shr rdx,cl
 cmp rdx,65535
 ja mh_unsupported
 mov DWORD PTR [rsp+80],edx
mh_owner_key:
 mov DWORD PTR [rsp+144],0
 mov DWORD PTR [rsp+148],0
 mov r14d,DWORD PTR [rsp+56]
 cmp DWORD PTR [rsp+48],5
 je mh_owner
 test DWORD PTR [rsp+52],060000h
 jnz mh_owner
 cmp r14d,@HANDLE@
 jne mh_owner
 ; These declarations are package-private in java.base. Calls made by
 ; IMPL_LOOKUP have no symbolic caller. An ordinary caller must have
 ; package access in the same defining loader.
 cmp DWORD PTR [rsp+48],0
 jne mh_intrinsic
 mov eax,DWORD PTR [rsp+60]
 cmp eax,-1
 jne mh_link_caller
 cmp DWORD PTR [rsi+16],-1
 jne mh_denied
 jmp mh_intrinsic
mh_link_caller:
 test DWORD PTR [rsi+16],8
 jz mh_denied
 shl rax,5
 lea rdx,boom_client_handle_classes
 mov ecx,DWORD PTR [rdx+rax+8]
 cmp ecx,DWORD PTR [rdx+@HANDLE@*32+8]
 jne mh_denied
mh_intrinsic:
 xor edx,edx
 cmp DWORD PTR [rsp+48],0
 jne mh_intrinsic_key
 cmp QWORD PTR [rdi+@TOKEN@],0
 sete dl
mh_intrinsic_key:
 lea rcx,[rsp+48]
 call mh_intrinsic_slot
 test rax,rax
 jz mh_unsupported
 mov rcx,rax
 mov r15d,edx
 mov QWORD PTR [rsp+112],-2
 jmp mh_token_cell
mh_owner:
 inc DWORD PTR [rsp+148]
 cmp DWORD PTR [rsp+148],128
 ja mh_unsupported
 cmp r14d,@CLASSES@
 jae mh_bad
 mov eax,r14d
 shl rax,5
 lea r12,boom_client_handle_classes
 add r12,rax
 test DWORD PTR [rsp+52],020000h
 jnz mh_constructor
 test DWORD PTR [rsp+52],040000h
 jnz mh_field_scan
 cmp DWORD PTR [rsp+48],5
 je mh_rows
 mov ecx,DWORD PTR [r12+24]
 or DWORD PTR [rsp+144],ecx
 test DWORD PTR [r12+4],200h
 jz mh_class
 cmp BYTE PTR [rsp+55],5
 je mh_unsupported
 jmp mh_rows
mh_class:
 cmp BYTE PTR [rsp+55],9
 je mh_unsupported
mh_rows:
 mov eax,r14d
 shr eax,@PAGE_SHIFT@
 lea rdx,boom_client_method_pages
 mov rdx,QWORD PTR [rdx+rax*8]
 mov eax,r14d
 and eax,@PAGE_MASK@
 mov r13d,DWORD PTR [rdx+rax*4]
 mov eax,DWORD PTR [rdx+rax*4+4]
 add r13,rdx
 add rax,rdx
 mov QWORD PTR [rsp+96],rax
mh_scan:
 cmp r13,QWORD PTR [rsp+96]
 je mh_parent
 ja mh_bad
 mov eax,DWORD PTR [r13]
 cmp eax,32
 jb mh_bad
 test eax,3
 jnz mh_bad
 add rax,r13
 cmp rax,QWORD PTR [rsp+96]
 ja mh_bad
 ; The classfile slot includes initializers that are absent from these
 ; pages. Skip unrelated rows, even when their types could not be loaded.
 cmp DWORD PTR [rsp+48],5
 jne mh_match_row
 movzx ecx,WORD PTR [r13+6]
 cmp ecx,DWORD PTR [rsp+152]
 jne mh_next_row
 movzx ecx,WORD PTR [r13+4]
 cmp ecx,DWORD PTR [rsp+156]
 jne mh_unsupported
mh_match_row:
 cmp DWORD PTR [r13+12],@CAPACITY@
 jae mh_unsupported
 mov rcx,r13
 lea rdx,[rsp+64]
 call mh_match
 test eax,eax
 jnz mh_found
mh_next_row:
 mov eax,DWORD PTR [r13]
 add r13,rax
 jmp mh_scan
mh_parent:
 cmp DWORD PTR [rsp+48],5
 je mh_unsupported
 ; Static interface methods are never inherited. Once the class chain
 ; (or the named interface itself) is exhausted, neither a missing method
 ; nor an inherited instance method can satisfy speculative REF_invokeStatic.
 ; Non-speculative calls still need the exact Java linkage error.
 test DWORD PTR [r12+4],200h
 jnz mh_interface_tail
 mov r14d,DWORD PTR [r12]
 cmp r14d,-1
 jne mh_owner
 cmp DWORD PTR [rsp+144],0
 je mh_no_method
mh_interface_tail:
 cmp BYTE PTR [rsp+55],6
 jne mh_unsupported
 cmp DWORD PTR [rsp+48],0
 jne mh_unsupported
 cmp DWORD PTR [rsi+24],1
 jne mh_unsupported
mh_no_method:
 mov r15d,2
 jmp mh_lookup_error
mh_constructor:
 ; The reflection group owns these immutable Row32 ranges. Never walk a
 ; parent or a default interface for <init>. The return type must be void.
 test DWORD PTR [r12+4],200h
 jnz mh_no_method
 cmp DWORD PTR [rsp+64],@VOID@
 jne mh_no_method
 cmp DWORD PTR [rsp+68],254
 ja mh_no_method
 ; Constructor has no name field. Its exact classfile slot, modifiers
 ; and parameter mirrors identify the declaration in the same table.
 cmp DWORD PTR [rsp+48],5
 je mh_ctor_range
 cmp DWORD PTR [rsp+80],6
 jne mh_no_method
 mov rdx,QWORD PTR [rsp+72]
 cmp DWORD PTR [rsp+84],0
 jne mh_ctor_wide
 cmp DWORD PTR [rdx],0696E693Ch ; <ini
 jne mh_no_method
 cmp WORD PTR [rdx+4],03E74h ; t>
 jne mh_no_method
 jmp mh_ctor_range
mh_ctor_wide:
 cmp DWORD PTR [rdx],069003Ch
 jne mh_no_method
 cmp DWORD PTR [rdx+4],069006Eh
 jne mh_no_method
 cmp DWORD PTR [rdx+8],03E0074h
 jne mh_no_method
mh_ctor_range:
 lea rdx,boom_client_ctor_ranges
 mov eax,DWORD PTR [rdx+r14*4]
 mov ecx,DWORD PTR [rdx+r14*4+4]
 cmp eax,ecx
 ja mh_bad
 cmp ecx,DWORD PTR [rdx+@CLASSES@*4]
 ja mh_bad
 cmp ecx,@METHODS@
 ja mh_bad
 shl rax,5
 shl rcx,5
 lea rdx,boom_client_ctor_rows
 lea r13,[rdx+rax]
 add rdx,rcx
 mov QWORD PTR [rsp+96],rdx
mh_ctor_row:
 cmp r13,QWORD PTR [rsp+96]
 je mh_ctor_absent
 cmp DWORD PTR [rsp+48],5
 jne mh_ctor_signature
 mov eax,DWORD PTR [rsp+152]
 cmp eax,DWORD PTR [r13]
 jne mh_ctor_next
 mov eax,DWORD PTR [rsp+156]
 cmp eax,DWORD PTR [r13+4]
 jne mh_unsupported
mh_ctor_signature:
 mov eax,DWORD PTR [r13+16]
 cmp eax,-1
 je mh_ctor_unknown
 mov ecx,DWORD PTR [r13+8]
 cmp ecx,DWORD PTR [rsp+68]
 jne mh_ctor_next
 lea rdx,boom_client_ctor_data
 add rdx,rax
 xor eax,eax
mh_ctor_arg:
 cmp eax,ecx
 je mh_ctor_match
 mov r8d,DWORD PTR [rdx+rax*4]
 cmp r8d,DWORD PTR [rsp+rax*4+160]
 jne mh_ctor_next
 inc eax
 jmp mh_ctor_arg
mh_ctor_unknown:
 ; An unavailable parameter is not a zero-argument declaration. Keep
 ; searching, but do not manufacture NoSuchMethodError on an uncertain miss.
 mov DWORD PTR [rsp+144],1
mh_ctor_next:
 add r13,32
 jmp mh_ctor_row
mh_ctor_absent:
 cmp DWORD PTR [rsp+144],0
 jne mh_unsupported
 jmp mh_no_method
mh_ctor_match:
 mov r15d,DWORD PTR [r13+4]
 test r15d,0FFFF0508h
 jnz mh_bad
 cmp DWORD PTR [rsp+48],0
 jne mh_kind
 cmp DWORD PTR [rsp+60],-1
 jne mh_access
 cmp DWORD PTR [rsi+16],-1
 jne mh_denied
 jmp mh_kind

mh_field_scan:
 mov ecx,r14d
 lea rdx,[rsp+64]
 call mh_field_lookup
 cmp rax,-1
 je mh_bad
 cmp rax,1
 je mh_unsupported
 test rax,rax
 jnz mh_field_found
 ; Reflected fields never search a superclass or interface.
 cmp DWORD PTR [rsp+48],5
 je mh_unsupported
 ; Interface fields take precedence over inherited class fields.
 ; Leave an unsearched interface hierarchy unresolved.
 cmp DWORD PTR [r12+24],0
 jne mh_unsupported
 test DWORD PTR [r12+4],200h
 jnz mh_field_missing
 mov r14d,DWORD PTR [r12]
 cmp r14d,-1
 jne mh_owner
mh_field_missing:
 mov r15d,5
 jmp mh_lookup_error
mh_field_found:
 ; Field64 and the attribute index share one global declaration ID.
 movzx r15d,WORD PTR [rax+8]
 and r15d,050DFh
 mov ecx,DWORD PTR [rax+48]
 cmp ecx,@FIELD_COUNT@
 jae mh_bad
 lea rdx,boom_client_field_attributes
 mov edx,DWORD PTR [rdx+rcx*4]
 shr edx,31
 cmp DWORD PTR [rsp+48],5
 jne mh_field_flags
 ; mh_field_lookup has checked the declaring class, name and type.
 ; Match the remaining Field properties before publishing any state.
 mov ecx,DWORD PTR [r13+@FIELD_SLOT@]
 cmp ecx,DWORD PTR [rax+4]
 jne mh_unsupported
 cmp r15d,DWORD PTR [r13+@FIELD_MODS@]
 jne mh_unsupported
 cmp dl,BYTE PTR [r13+@FIELD_TRUSTED@]
 jne mh_unsupported
 ; MemberName(Field, boolean) expects a getter. Java converts a setter.
 mov ecx,01040000h
 test r15d,8
 jz mh_field_getter
 mov ecx,02040000h
mh_field_getter:
 mov DWORD PTR [rsp+52],ecx
mh_field_flags:
 test edx,edx
 jz mh_field_storage
 test r15d,10h
 jz mh_bad
 or r15d,0200000h
mh_field_storage:
 mov r13,rax
 cmp DWORD PTR [rsp+48],0
 jne mh_field_kind
 cmp DWORD PTR [rsp+60],-1
 jne mh_access
 cmp DWORD PTR [rsi+16],-1
 jne mh_denied
 jmp mh_field_kind
mh_found:
 movzx r15d,WORD PTR [r13+4]
 cmp DWORD PTR [rsp+48],5
 jne mh_access
 ; A reflected method has an exact owner and no symbolic caller. Leave
 ; signature-polymorphic native declarations to a separate binding.
 mov eax,r15d
 and eax,180h
 cmp eax,180h
 jne mh_ref_kind
 cmp r14d,@HANDLE@
 je mh_unsupported
 cmp r14d,@VAR_HANDLE@
 je mh_unsupported
mh_ref_kind:
 mov eax,06010000h
 test r15d,8
 jnz mh_ref_flags
 mov eax,05010000h
 test DWORD PTR [r12+4],200h
 jz mh_ref_flags
 mov eax,09010000h
mh_ref_flags:
 mov DWORD PTR [rsp+52],eax
 jmp mh_kind
mh_access:
 ; Private members require the declaring class or its validated nest.
 ; Protected access additionally admits callers in a subclass.
 mov eax,DWORD PTR [rsp+60]
 cmp eax,-1
 je mh_kind
 cmp eax,r14d
 je mh_kind
 mov ecx,eax
 shl rcx,5
 lea rdx,boom_client_handle_classes
 add rcx,rdx
 test r15d,1
 jnz mh_loader
 test r15d,2
 jz mh_package
 mov eax,DWORD PTR [rcx+12]
 cmp eax,-1
 je mh_unsupported
 cmp DWORD PTR [r12+12],-1
 je mh_unsupported
 cmp eax,DWORD PTR [r12+12]
 je mh_loader
 jmp mh_denied
mh_package:
 mov eax,DWORD PTR [rcx+8]
 cmp eax,DWORD PTR [r12+8]
 je mh_loader
 test r15d,4
 jz mh_denied
 mov eax,DWORD PTR [rcx]
 mov r9d,128
mh_protected:
 cmp eax,r14d
 je mh_loader
 cmp eax,-1
 je mh_denied
 cmp eax,@CLASSES@
 jae mh_bad
 dec r9d
 jz mh_unsupported
 shl rax,5
 mov eax,DWORD PTR [rdx+rax]
 jmp mh_protected
mh_loader:
 ; Keep the JDK lookup mode and access checks separate from type identity.
 test DWORD PTR [rsi+16],20h
 jnz mh_kind
 mov ecx,DWORD PTR [rcx+28]
 mov edx,DWORD PTR [r12+28]
 cmp ecx,edx
 je mh_kind
 lea r8,[rsp+64]
 call mh_loader_match
 test eax,eax
 jz mh_unsupported
mh_kind:
 test DWORD PTR [rsp+52],040000h
 jnz mh_field_kind
 movzx ecx,WORD PTR [r13+6]
 test DWORD PTR [rsp+52],020000h
 jz mh_method_slot
 mov ecx,DWORD PTR [r13]
mh_method_slot:
 cmp ecx,DWORD PTR [r12+20]
 jae mh_bad
 mov eax,DWORD PTR [r12+16]
 add eax,ecx
 cmp eax,@METHODS@
 jae mh_bad
 mov DWORD PTR [rsp+104],eax
 lea rdx,boom_client_handle_selectors
 mov edx,DWORD PTR [rdx+rax*4]
 test DWORD PTR [rsp+52],020000h
 jnz mh_constructor_kind
 test edx,edx
 js mh_bad
 mov eax,edx
 and eax,03FFFFFFFh
 mov QWORD PTR [rsp+112],rax
 and r15d,01DFFh
 or r15d,010000h
 test edx,040000000h
 jz mh_static
 or r15d,0100000h
mh_static:
 test r15d,8
 jz mh_instance
 cmp BYTE PTR [rsp+55],6
 jne mh_wrong_kind
 or r15d,06000000h
 jmp mh_direct
mh_instance:
 cmp BYTE PTR [rsp+55],6
 je mh_wrong_kind
 test DWORD PTR [r12+4],200h
 jz mh_virtual
 test r15d,1
 jz mh_unsupported
 or r15d,09000000h
 jmp mh_canonical
mh_virtual:
 test r15d,12h
 jnz mh_special
 test DWORD PTR [r12+4],10h
 jnz mh_special
 cmp BYTE PTR [rsp+55],5
 jne mh_unsupported
 or r15d,05000000h
 jmp mh_canonical
mh_special:
 or r15d,07000000h
 jmp mh_direct
mh_constructor_kind:
 ; A constructor slot cannot be substituted for an ordinary direct target.
 cmp edx,080000000h
 jne mh_bad
 and r15d,01DFFh
 or r15d,07020000h
mh_direct:
 mov QWORD PTR [rsp+112],-2
mh_canonical:
 mov DWORD PTR [rsp+108],r15d
 mov eax,DWORD PTR [rsp+104]
 lea rcx,boom_client_handle_roots
 lea rcx,[rcx+rax*8]
mh_token_cell:
 mov QWORD PTR [rsp+128],rcx
 mov rax,QWORD PTR [rdi+@TOKEN@]
 test rax,rax
 jnz mh_existing
 cmp DWORD PTR [rsp+48],5
 je mh_load_holder
 cmp DWORD PTR [rsp+48],0
 jne mh_unsupported
mh_load_holder:
 ; Loading the holder mirror must not run the target class initializer.
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,r14d
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne mh_stop
 test rax,rax
 jz mh_bad
 mov QWORD PTR [rsp+120],rax
 mov rcx,QWORD PTR [rsp+128]
 mov rax,QWORD PTR [rcx]
 test rax,rax
 jnz mh_publish
 lea rcx,boom_class@RESOLVED@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mh_stop
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@RESOLVED@
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne mh_stop
 test rax,rax
 jz mh_bad
 ; No calls while publishing the new normal heap object. A racing
 ; resolution observes the same canonical token, including overloaded names.
 mov rdx,rax
 mov rcx,QWORD PTR [rsp+128]
 xor eax,eax
 lock cmpxchg QWORD PTR [rcx],rdx
 cmovz rax,rdx
mh_publish:
 mov rdx,QWORD PTR [rsp+120]
 mov QWORD PTR [rdi+@CLASS@],rdx
 mov DWORD PTR [rdi+@FLAGS@],r15d
 mov QWORD PTR [rdi+@TOKEN@],rax
 cmp DWORD PTR [rsp+48],5
 jne mh_result
 xor eax,eax
 jmp mh_success
 ; Factory.resolve owns the Java resolution field and type-alias check.
mh_result:
 mov rax,rdi
 jmp mh_success
mh_field_kind:
 ; Field reference kinds 1/3 are instance and 2/4 are static. Preserve
 ; get versus put while replacing symbolic modifiers with declared ones.
 mov eax,DWORD PTR [rsp+52]
 and eax,0F000000h
 or r15d,eax
 or r15d,040000h
 test r15d,8
 jz mh_field_instance
 test eax,01000000h
 jnz mh_wrong_kind
 cmp QWORD PTR [r13+40],0
 je mh_unsupported
 cmp QWORD PTR [r13+32],0
 jne mh_bad
 jmp mh_field_operation
mh_field_instance:
 test eax,01000000h
 jz mh_wrong_kind
 cmp QWORD PTR [r13+40],0
 jne mh_bad
mh_field_operation:
 cmp DWORD PTR [rsp+48],5
 jne mh_field_named
 ; Reuse the canonical mirror. No method token, allocation or class init.
 mov rax,QWORD PTR [rsp+120]
 mov QWORD PTR [rdi+@CLASS@],rax
 mov DWORD PTR [rdi+@FLAGS@],r15d
 xor eax,eax
 jmp mh_success
mh_field_named:
 cmp DWORD PTR [rsp+48],0
 jne mh_field_query
 ; Loading the mirror must not initialize the field's declaring class.
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,r14d
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne mh_stop
 test rax,rax
 jz mh_bad
 mov QWORD PTR [rdi+@CLASS@],rax
 mov DWORD PTR [rdi+@FLAGS@],r15d
 jmp mh_result
mh_field_query:
 ; Verify every query against the resolved owner, name, type and flags.
 cmp r14d,DWORD PTR [rsp+56]
 jne mh_unsupported
 cmp r15d,DWORD PTR [rsp+52]
 jne mh_unsupported
 mov ecx,DWORD PTR [rsp+48]
 mov eax,DWORD PTR [r13+48]
 inc eax
 cmp eax,0FFFFFFh
 ja mh_bad
 shl eax,8
 or eax,80h
 test r15d,8
 jz mh_field_object
 cmp ecx,2
 je mh_unsupported
 cmp ecx,4
 je mh_field_base
 lea rdx,boom_java_unsafe_field_pool
 or rax,QWORD PTR [rdx+112]
 jmp mh_field_offset
mh_field_base:
 mov rax,QWORD PTR [rdi+@CLASS@]
 jmp mh_success
mh_field_object:
 cmp ecx,2
 ja mh_unsupported
 ; DirectMethodHandle.Accessor stores an int, widened by i2l. Only
 ; offsets representable in that form may reach an instance address map.
 test eax,eax
 js mh_unsupported
 cmp QWORD PTR [r13+32],0
 je mh_unsupported
mh_field_offset:
 cmp ecx,1
 jne mh_success
 mov QWORD PTR [rsp+112],rax
 jmp mh_box_info
mh_existing:
 cmp QWORD PTR [rcx],rax
 jne mh_unsupported
 cmp r14d,DWORD PTR [rsp+56]
 jne mh_unsupported
 mov ecx,DWORD PTR [rsp+52]
 xor ecx,r15d
 and ecx,0F0FFFFFFh
 jnz mh_unsupported
 cmp DWORD PTR [rsp+48],0
 je mh_result
mh_box_info:
 ; Return a fresh Object[] and boxed Long. Field offsets pair with
 ; the declaring mirror and method selectors pair with the MemberName.
 lea rcx,boom_class@LONG@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mh_stop
 mov QWORD PTR [rsp+40],2
 mov QWORD PTR [rsp+32],rbx
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,[rsp+40]
 lea r8,boom_t@OBJECT_ARRAY@
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne mh_stop
 test rax,rax
 jz mh_bad
 mov r14,rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@LONG@
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne mh_stop
 test rax,rax
 jz mh_bad
 mov rdx,QWORD PTR [rsp+112]
 mov QWORD PTR [rax+@LONG_VALUE@],rdx
 mov QWORD PTR [r14],rax
 mov rdx,rdi
 test DWORD PTR [rsp+52],040000h
 jz mh_info_target
 mov rdx,QWORD PTR [rdi+@CLASS@]
mh_info_target:
 mov QWORD PTR [r14+8],rdx
 mov rax,r14
mh_success:
 mov rdx,QWORD PTR [rsp+136]
 mov QWORD PTR [rbx+4],rdx
 jmp mh_exit

mh_denied:
 mov r15d,3
 jmp mh_lookup_error
mh_wrong_kind:
 mov r15d,4
mh_lookup_error:
 cmp DWORD PTR [rsp+48],0
 jne mh_unsupported
 cmp DWORD PTR [rsi+24],1
 jne mh_throw
 ; A speculative lookup may fail with null and no pending exception.
 xor eax,eax
 jmp mh_success
mh_null:
 xor r15d,r15d
 jmp mh_throw
mh_nothing:
 mov r15d,1
mh_throw:
 lea r14,mhn_errors
 imul eax,r15d,24
 add r14,rax
 mov rcx,QWORD PTR [r14]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mh_stop
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,QWORD PTR [r14+8]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne mh_stop
 test rax,rax
 jz mh_bad
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 call QWORD PTR [r14+16]
 cmp DWORD PTR [rbx],0
 jne mh_stop
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+40]
 lea r8,boom_runtime_type_map
 lea r9,boom_t@THROWABLE@
 call boom_exception_set32
 jmp mh_stop
mh_unsupported:
 mov DWORD PTR [rbx],20
 jmp mh_stop
mh_bad:
 mov DWORD PTR [rbx],7
mh_stop:
 xor eax,eax
mh_exit:
 add rsp,1184
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mh_service ENDP
