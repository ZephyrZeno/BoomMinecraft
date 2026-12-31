; Class.getSimpleBinaryName0, getDeclaringClass0, getEnclosingMethod0.
; Reflection.areNestMates uses the validated method handle Class32 rows.
; Neither InnerClasses nor EnclosingMethod implies nest membership.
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
 cmp r12d,3
 ja nest_bad
 test rdx,rdx
 jz nest_bad
 cmp r12d,3
 jne nest_first
 lea r13,boom_client_handle_classes
 cmp r8,r13
 jne nest_bad
 mov rdi,QWORD PTR [rdx+8]
nest_first:
 mov r8,QWORD PTR [rdx]
 test r8,r8
 jz nest_null
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne nest_zero
 cmp eax,@CAPACITY@
 jae nest_bad
 cmp r12d,3
 je nest_mates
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
nest_mates:
 ; Reverse lookup rejects non-canonical mirrors even if their pointers match.
 mov esi,eax
 test rdi,rdi
 jz nest_null
 mov r8,rdi
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne nest_zero
 cmp eax,@CAPACITY@
 jae nest_bad
 cmp eax,esi
 je nest_yes
 ; Distinct arrays and primitives have no common nest.
 cmp esi,@CLASSES@
 jae nest_zero
 cmp eax,@CLASSES@
 jae nest_zero
 shl rsi,5
 shl rax,5
 add rsi,r13
 add rax,r13
 mov ecx,DWORD PTR [rsi+12]
 mov edx,DWORD PTR [rax+12]
 cmp ecx,-1
 je nest_unavailable
 cmp edx,-1
 je nest_unavailable
 cmp ecx,@CLASSES@
 jae nest_bad
 cmp edx,@CLASSES@
 jae nest_bad
 cmp ecx,edx
 jne nest_zero
 ; A common nominal host must itself be a host in the same runtime package.
 mov edx,ecx
 shl rdx,5
 add rdx,r13
 cmp ecx,DWORD PTR [rdx+12]
 jne nest_bad
 mov ecx,DWORD PTR [rdx+8]
 cmp ecx,DWORD PTR [rsi+8]
 jne nest_bad
 cmp ecx,DWORD PTR [rax+8]
 jne nest_bad
 mov ecx,DWORD PTR [rdx+28]
 cmp ecx,DWORD PTR [rsi+28]
 jne nest_bad
 cmp ecx,DWORD PTR [rax+28]
 jne nest_bad
nest_yes:
 mov eax,1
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
