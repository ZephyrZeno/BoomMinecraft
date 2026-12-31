; Unsafe.allocateInstance(Class). The client uses the existing Class mirrors,
; initialization map and sorted RTYP2 records. Never call the target <init>.
.const
ALIGN 8
ca_errors LABEL QWORD
 QWORD OFFSET boom_class@INSTANTIATION@,OFFSET boom_layout@INSTANTIATION@,OFFSET boom_m@EMPTY@
 QWORD OFFSET boom_class@INSTANTIATION@,OFFSET boom_layout@INSTANTIATION@,OFFSET boom_m@NAMED@
 QWORD OFFSET boom_class@ILLEGAL@,OFFSET boom_layout@ILLEGAL@,OFFSET boom_m@DENIED@
.code
PUBLIC boom_client_allocate_instance
boom_client_allocate_instance PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rbx,rbx
 jz ca_stop
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 test rsi,rsi
 jz ca_bad
 lea rax,boom_provider_unsafe_class_init_pool
 cmp r8,rax
 jne ca_bad
 cmp r9d,2
 jne ca_bad
 cmp DWORD PTR [r8],05543494Eh
 jne ca_bad
 cmp DWORD PTR [r8+4],1
 jne ca_bad
 cmp DWORD PTR [r8+8],@CAPACITY@
 jne ca_bad
 cmp DWORD PTR [r8+12],0
 jne ca_bad
 lea rax,boom_java_class_pool
 cmp QWORD PTR [r8+16],rax
 jne ca_bad
 cmp DWORD PTR [rax+12],@CAPACITY@
 jne ca_bad
 cmp DWORD PTR [rax+108],@CLASS@
 jne ca_bad
 lea rdx,boom_java_class_initialization_map
 cmp QWORD PTR [r8+24],rdx
 jne ca_bad
 lea rdx,boom_heap_ptr
 cmp QWORD PTR [r8+32],rdx
 jne ca_bad
 cmp QWORD PTR [rax+48],rdx
 jne ca_bad
 mov r12,QWORD PTR [boom_heap_ptr]
 test r12,r12
 jz ca_unbound
 mov rcx,r12
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz ca_null
 call boom_heap_contains
 test eax,eax
 jz ca_bad
 mov rcx,QWORD PTR [rsi]
 mov rdx,QWORD PTR [boom_provider_unsafe_class_init_pool+40]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz ca_stop
 mov r8,QWORD PTR [rsi+8]
 test r8,r8
 jz ca_null
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp eax,@CAPACITY@
 jae ca_bad
 mov edi,eax
 imul rax,rax,48
 add rax,QWORD PTR [boom_java_class_pool+24]
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz ca_bad
 cmp DWORD PTR [r13],054595045h
 jne ca_bad
 cmp DWORD PTR [r13+4],1
 jne ca_bad
 mov eax,DWORD PTR [r13+8]
 test eax,eax
 jz ca_primitive
 cmp eax,3
 ja ca_bad
 cmp eax,2
 jae ca_not_concrete
 lea rdx,boom_client_reflection_flags
 test DWORD PTR [rdx+rdi*4],0600h
 jnz ca_not_concrete
 cmp edi,@CLASS@
 je ca_illegal

 ; Search only the immutable Row40 span. The runtime heap hash is keyed
 ; by physical tag and cannot be indexed with a nominal class ID.
 lea rdx,boom_runtime_type_map
 cmp DWORD PTR [rdx],052545950h
 jne ca_bad
 cmp DWORD PTR [rdx+4],2
 jne ca_bad
 cmp DWORD PTR [rdx+12],@CAPACITY@
 jne ca_bad
 mov r9d,DWORD PTR [rdx+8]
 cmp r9d,@CAPACITY@
 ja ca_bad
 mov r10,QWORD PTR [rdx+16]
 test r10,r10
 jz ca_bad
 xor r8d,r8d
ca_search:
 cmp r8d,r9d
 jae ca_unbound
 lea ecx,[r8+r9]
 shr ecx,1
 imul rax,rcx,40
 add rax,r10
 cmp DWORD PTR [rax+16],edi
 je ca_row
 jb ca_lower
 mov r9d,ecx
 jmp ca_search
ca_lower:
 lea r8d,[rcx+1]
 jmp ca_search
ca_row:
 cmp DWORD PTR [rax+20],0
 jne ca_bad
 cmp DWORD PTR [rax+36],0
 jne ca_bad
 cmp QWORD PTR [rax+8],r13
 jne ca_bad
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz ca_bad
 cmp DWORD PTR [r13],04F424A43h
 jne ca_bad
 mov ecx,DWORD PTR [r13+4]
 dec ecx
 cmp ecx,1
 ja ca_bad
 mov rcx,QWORD PTR [r13+8]
 cmp QWORD PTR [rax+24],rcx
 jne ca_bad
 mov edx,DWORD PTR [r13+16]
 cmp DWORD PTR [rax+32],edx
 jne ca_bad
 mov eax,DWORD PTR [r13+20]
 cmp eax,65536
 ja ca_bad
 cmp edx,eax
 ja ca_bad
 mov r8d,eax
 sub r8d,edx
 lea r8,[r8+rdx*8]
 cmp rcx,r8
 jb ca_bad
 shl rax,3
 cmp rcx,rax
 ja ca_bad
 cmp DWORD PTR [r13+4],1
 jne ca_layout_ready
 cmp rcx,rax
 jne ca_bad
ca_layout_ready:
 ; Check class state before any side effect, including running <clinit>.
 lea rax,boom_java_class_initialization_map
 mov ecx,edi
 shl rcx,4
 cmp QWORD PTR [rax+rcx+8],0
 jne ca_unbound
 mov rcx,QWORD PTR [rax+rcx]
 test rcx,rcx
 jz ca_unbound
 cmp DWORD PTR [rcx],0434C4153h
 jne ca_bad
 cmp DWORD PTR [rcx+4],2
 jne ca_bad
 cmp DWORD PTR [rcx+24],edi
 jne ca_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ca_stop
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 mov rcx,r12
 mov rdx,r13
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 test rax,rax
 jz ca_bad
 mov rcx,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rcx
 jmp ca_done

ca_primitive:
 lea r13,ca_errors
 mov QWORD PTR [rsp+40],0
 jmp ca_exception
ca_not_concrete:
 lea r13,ca_errors+24
 jmp ca_name
ca_illegal:
 lea r13,ca_errors+48
ca_name:
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@GET_NAME@
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 test rax,rax
 jz ca_bad
 mov QWORD PTR [rsp+40],rax
ca_exception:
 mov rcx,QWORD PTR [r13]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ca_stop
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 mov rcx,r12
 mov rdx,QWORD PTR [r13+8]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 test rax,rax
 jz ca_bad
 mov QWORD PTR [rsp+32],rax
 mov rsi,rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [r13+16]
 cmp DWORD PTR [rbx],0
 jne ca_stop
 cmp QWORD PTR [rbx+16],0
 jne ca_stop
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_runtime_type_map
 lea r9,boom_t@THROWABLE@
 call boom_exception_set32
 jmp ca_stop
ca_null:
 mov DWORD PTR [rbx],4
 jmp ca_stop
ca_unbound:
 mov DWORD PTR [rbx],20
 jmp ca_stop
ca_bad:
 mov DWORD PTR [rbx],7
ca_stop:
 xor eax,eax
ca_done:
 add rsp,64
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_allocate_instance ENDP
