; JNA dispatch ABI queries. The data table belongs to one verified jar member.
.const
jna_size_message WORD 73,110,118,97,108,105,100,32,115,105,122,101,111,102,32,116,121,112,101,32
.code
; Throw the original IllegalArgumentException for unknown sizeof selectors.
; RCX Context32, EDX signed Java int. All arithmetic is widened before negation.
jna_invalid_size PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 movsxd rax,edx
 lea rdi,[rsp+80]
 lea rsi,jna_size_message
 mov ecx,20
 rep movsw
 test rax,rax
 jns jni_magnitude
 mov WORD PTR [rdi],45
 add rdi,2
 neg rax
jni_magnitude:
 lea rsi,[rsp+152]
 mov r8d,10
jni_digits:
 xor edx,edx
 div r8
 add edx,48
 sub rsi,2
 mov WORD PTR [rsi],dx
 test rax,rax
 jnz jni_digits
 lea rcx,[rsp+152]
 sub rcx,rsi
 shr rcx,1
 rep movsw
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 lea r8,[rsp+80]
 sub rdi,r8
 shr rdi,1
 mov r9d,edi
 call boom_java_property_copy
 test rax,rax
 jz jni_return
 mov QWORD PTR [rsp+40],rax
 lea rcx,JNA_IAE_CLASS
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz jni_return
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,JNA_IAE_LAYOUT
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz jni_return
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call JNA_IAE_CTOR
 cmp DWORD PTR [rbx],0
 jne jni_return
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+32]
 lea r8,boom_runtime_type_map
 lea r9,NLL_THROWABLE_TYPE
 call boom_exception_set32
jni_return:
 xor eax,eax
 add rsp,160
 pop rdi
 pop rsi
 pop rbx
 ret
jna_invalid_size ENDP

; Context32, argv, module, operation 0 getNativeVersion, 1 sizeof.
PUBLIC boom_jna_abi_service
boom_jna_abi_service PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 test rcx,rcx
 jz jna_abi_zero
 cmp DWORD PTR [rcx],0
 jne jna_abi_zero
 lea rax,boom_jna_dispatch_module
 cmp rax,r8
 jne jna_abi_bad
 cmp DWORD PTR [rax],2
 jne jna_abi_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jna_abi_unavailable
 test r9d,r9d
 jz jna_abi_version
 cmp r9d,1
 jne jna_abi_bad
 test rdx,rdx
 jz jna_abi_bad
 mov edx,DWORD PTR [rdx]
 cmp edx,6
 jae jna_abi_invalid
 lea rax,jna_abi_sizes
 movzx eax,BYTE PTR [rax+rdx]
 jmp jna_abi_done
jna_abi_invalid:
 call jna_invalid_size
 jmp jna_abi_zero
jna_abi_version:
 lea rdx,boom_java_platform_properties_pool
 lea r8,jna_abi_version_text
 mov r9d,JNA_VERSION_UNITS
 call boom_java_property_copy
 jmp jna_abi_done
jna_abi_unavailable:
 mov DWORD PTR [rcx],20
 jmp jna_abi_zero
jna_abi_bad:
 mov DWORD PTR [rcx],7
jna_abi_zero:
 xor eax,eax
jna_abi_done:
 add rsp,40
 ret
boom_jna_abi_service ENDP
