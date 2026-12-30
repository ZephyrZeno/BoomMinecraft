; Class.getSimpleBinaryName0, getDeclaringClass0, getEnclosingMethod0.
; Each immutable Row20 holds a text offset, declaring and enclosing type
; IDs plus one, then the name and descriptor offsets of an enclosing method.
; A zero attribute is absent. An unresolved owner retains its diagnostic.
.code
nest_text PROC PRIVATE
 lea r8,boom_client_nesting_text
 lea r8,[r8+rdx*4]
 mov r9d,DWORD PTR [r8]
 add r8,4
 lea rdx,boom_java_vm_properties_pool
 jmp boom_java_property_copy
nest_text ENDP

boom_client_nesting PROC FRAME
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
 mov r12d,r9d
 test rbx,rbx
 jz nest_zero
 cmp DWORD PTR [rbx],0
 jne nest_zero
 cmp QWORD PTR [rbx+16],0
 jne nest_zero
 cmp r12d,2
 ja nest_bad
 test rdx,rdx
 jz nest_bad
 mov r8,QWORD PTR [rdx]
 test r8,r8
 jz nest_null
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne nest_zero
 cmp eax,@CAPACITY@
 jae nest_bad
 ; Primitive types and array classes have no nesting attributes.
 cmp eax,@CLASSES@
 jae nest_zero
 lea eax,[rax+rax*4]
 lea rsi,boom_client_nesting_rows
 lea rsi,[rsi+rax*4]
 mov edx,DWORD PTR [rsi+r12*4]
 test edx,edx
 jz nest_zero
 cmp edx,-1
 je nest_unavailable
 mov rcx,rbx
 test r12d,r12d
 jnz nest_owner
 call nest_text
 jmp nest_done
nest_owner:
 lea r8d,[rdx-1]
 cmp r8d,@CLASSES@
 jae nest_bad
 lea rdx,boom_java_class_pool
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne nest_zero
 test rax,rax
 jz nest_bad
 cmp r12d,1
 je nest_done
 mov r13,rax
 ; Every query returns an independent Object[3]. An initializer without
 ; a NameAndType leaves both text elements null.
 mov rcx,rbx
 mov edx,3
 lea r8,boom_t@ARRAY@
 call boom_client_ctor_vector
 cmp DWORD PTR [rbx],0
 jne nest_zero
 test rax,rax
 jz nest_bad
 mov rdi,rax
 mov QWORD PTR [rdi],r13
 mov edx,DWORD PTR [rsi+12]
 test edx,edx
 jz nest_done
 mov rcx,rbx
 call nest_text
 cmp DWORD PTR [rbx],0
 jne nest_zero
 test rax,rax
 jz nest_bad
 mov QWORD PTR [rdi+8],rax
 mov edx,DWORD PTR [rsi+16]
 mov rcx,rbx
 call nest_text
 cmp DWORD PTR [rbx],0
 jne nest_zero
 test rax,rax
 jz nest_bad
 mov QWORD PTR [rdi+16],rax
 mov rax,rdi
 jmp nest_done
nest_unavailable:
 mov eax,20
 jmp nest_error
nest_null:
 mov eax,4
 jmp nest_error
nest_bad:
 mov eax,7
nest_error:
 mov DWORD PTR [rbx],eax
nest_zero:
 xor eax,eax
nest_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_nesting ENDP
