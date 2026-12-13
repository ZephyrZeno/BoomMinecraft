; JNA Native.initIDs for the locked Windows x64 ABI.
; RCX Context32, RDX static arguments, R8 dispatch module, R9D operation.
; Module state 5 serializes ID publication against registration and unload.
.code
PUBLIC boom_jna_init_ids_service
boom_jna_init_ids_service PROC FRAME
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
 test rbx,rbx
 jz jid_done
 cmp DWORD PTR [rbx],0
 jne jid_done
 cmp QWORD PTR [rbx+16],0
 jne jid_done
 lea r12,boom_jna_dispatch_module
 cmp r8,r12
 jne jid_bad
 cmp r9d,2
 jne jid_bad
 mov eax,2
 mov edx,5
 lock cmpxchg DWORD PTR [r12],edx
 jne jid_unsupported
 xor edi,edi
 cmp DWORD PTR [r12+4],10004h
 jne jid_failed
 cmp QWORD PTR [r12+8],0
 je jid_failed
 cmp DWORD PTR [r12+44],0
 jne jid_failed
 lea rax,jna_core_classes
 cmp QWORD PTR [r12+16],rax
 jne jid_failed
 lea rax,jna_core_methods
 cmp QWORD PTR [r12+24],rax
 jne jid_failed
 lea rax,jna_core_fields
 cmp QWORD PTR [r12+32],rax
 jne jid_failed
 mov rcx,rbx
 lea rdx,boom_builtin_module_pool
 mov r8d,10002h
 call boom_builtin_module_check
 test eax,eax
 jnz jid_failed
 ; Read the six fields stored by the original Native.<clinit> before this call.
 lea rsi,jna_id_size_fields
 lea r13,jna_abi_sizes
 xor ecx,ecx
jid_sizes:
 mov rax,QWORD PTR [rsi+rcx*8]
 movzx edx,BYTE PTR [r13+rcx]
 cmp DWORD PTR [rax],edx
 jne jid_failed
 inc ecx
 cmp ecx,6
 jb jid_sizes
 ; FindClass and method lookup initialize the owners. Class references use
 ; canonical mirrors through registered roots, including the calling class.
 lea rsi,jna_id_classes
 mov r13d,JID_CLASS_COUNT
jid_class:
 mov rcx,QWORD PTR [rsi+8]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz jid_failed
 cmp DWORD PTR [rbx],0
 jne jid_failed
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rsi]
 call boom_java_class_load
 test rax,rax
 jz jid_failed
 cmp DWORD PTR [rbx],0
 jne jid_failed
 mov rdx,QWORD PTR [rsi+16]
 cmp QWORD PTR [rdx],rax
 jne jid_failed
 add rsi,24
 dec r13d
 jnz jid_class
 ; A method ID denotes the declaration. Abstract methods have no direct body.
 lea rsi,jna_id_methods
 mov ecx,JID_METHOD_COUNT
jid_method:
 test DWORD PTR [rsi+8],400h
 jnz jid_abstract
 cmp QWORD PTR [rsi+16],0
 je jid_failed
 jmp jid_method_next
jid_abstract:
 cmp QWORD PTR [rsi+16],0
 jne jid_failed
jid_method_next:
 add rsi,24
 dec ecx
 jnz jid_method
 lea rsi,jna_id_fields
 mov ecx,JID_FIELD_COUNT
jid_field:
 mov rax,QWORD PTR [rsi+16]
 cmp DWORD PTR [rax],04F424A43h
 jne jid_failed
 cmp DWORD PTR [rax+4],2
 jne jid_failed
 mov edx,DWORD PTR [rsi+4]
 mov r8d,DWORD PTR [rsi+8]
 add rdx,r8
 cmp rdx,QWORD PTR [rax+8]
 ja jid_failed
 add rsi,24
 dec ecx
 jnz jid_field
 ; These original static fields belong to FFITypes, which has no initializer.
 lea rsi,jna_id_pointer_fields
 xor ecx,ecx
jid_empty:
 mov rax,QWORD PTR [rsi+rcx]
 cmp QWORD PTR [rax],0
 jne jid_failed
 add ecx,16
 cmp ecx,JID_POINTER_COUNT*16
 jb jid_empty
jid_pointer:
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,JID_POINTER_LAYOUT
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz jid_failed
 mov QWORD PTR [rsp+32],rax
 mov r13,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+40],r13
 mov QWORD PTR [rsp+48],0
 mov rcx,rbx
 lea rdx,[rsp+32]
 call JID_POINTER_CTOR
 cmp DWORD PTR [rbx],0
 jne jid_failed
 cmp QWORD PTR [rbx+16],0
 jne jid_failed
 mov rax,QWORD PTR [rsp+32]
 cmp QWORD PTR [rax+JID_PEER_OFFSET],r13
 jne jid_failed
 mov rdx,QWORD PTR [rsi]
 mov QWORD PTR [rdx],rax
 add rsi,16
 inc edi
 cmp edi,JID_POINTER_COUNT
 jb jid_pointer
 mov DWORD PTR [r12+44],1
 mov eax,2
 xchg DWORD PTR [r12],eax
 jmp jid_done
jid_failed:
 ; Only undo assignments performed by this invocation. Never consume the
 ; original exception or mask a diagnostic from a nested Java initializer.
 lea rsi,jna_id_pointer_fields
 test edi,edi
 jz jid_release
jid_rollback:
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [rax],0
 add rsi,16
 dec edi
 jnz jid_rollback
jid_release:
 mov eax,2
 xchg DWORD PTR [r12],eax
jid_unsupported:
 cmp DWORD PTR [rbx],0
 jne jid_done
 cmp QWORD PTR [rbx+16],0
 jne jid_done
 mov DWORD PTR [rbx],20
 jmp jid_done
jid_bad:
 mov DWORD PTR [rbx],7
jid_done:
 xor eax,eax
 add rsp,64
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_init_ids_service ENDP
