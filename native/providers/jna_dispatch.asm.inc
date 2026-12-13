; Source-bound x64 dispatch module. The original NativeLibraries adapters still
; own the caller frame. A Java handle is an opaque module address, never a DLL.
.const
jna_encoding_key WORD 102,105,108,101,46,101,110,99,111,100,105,110,103
.data
ALIGN 8
PUBLIC boom_jna_dispatch_module
; State 0 cold, 1 loading, 2 live, 3 unloading, 4 failed pin release, 5 binding IDs.
; JNI version, read-only file pin, core tables, encoding units, initIDs readiness.
; All Class references go through the existing class roots and TYPE cells.
boom_jna_dispatch_module DWORD 0,0
 QWORD 0,0,0,0
 DWORD 0,0
.code

; Mirror references, primitive TYPE fields, methods, fields and file.encoding
; are acquired before the module can become visible to source Java.
jna_on_load PROC PRIVATE FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 lea rdx,boom_builtin_module_pool
 mov r8d,10002h
 call boom_builtin_module_check
 test eax,eax
 jnz jnl_fail
 lea rsi,jna_core_classes
 mov edi,JNA_CLASS_COUNT
jnl_class:
 mov rcx,QWORD PTR [rsi+8]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz jnl_fail
 cmp DWORD PTR [rbx],0
 jne jnl_fail
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rsi]
 call boom_java_class_load
 test rax,rax
 jz jnl_fail
 mov rdx,QWORD PTR [rsi+16]
 cmp QWORD PTR [rdx],rax
 jne jnl_fail
 mov rcx,QWORD PTR [rsi+24]
 test rcx,rcx
 jz jnl_next
 mov r12,QWORD PTR [rcx]
 test r12,r12
 jz jnl_fail
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rsi+4]
 call boom_java_class_load
 cmp rax,r12
 jne jnl_fail
jnl_next:
 add rsi,32
 dec edi
 jnz jnl_class
 ; Callback classObject is the same canonical java.lang.Object root.
 lea rax,jna_core_classes
 mov rdx,QWORD PTR [rax+16]
 cmp QWORD PTR [rdx],0
 je jnl_fail
 lea rsi,jna_core_methods
 mov edi,JNA_METHOD_COUNT
jnl_method:
 cmp QWORD PTR [rsi+8],0
 je jnl_fail
 add rsi,16
 dec edi
 jnz jnl_method
 lea rsi,jna_core_fields
 mov edi,JNA_FIELD_COUNT
jnl_field:
 mov rdx,QWORD PTR [rsi+16]
 cmp DWORD PTR [rdx],04F424A43h
 jne jnl_fail
 cmp DWORD PTR [rdx+4],2
 jne jnl_fail
 mov eax,DWORD PTR [rsi+4]
 mov ecx,DWORD PTR [rsi+8]
 add rax,rcx
 cmp rax,QWORD PTR [rdx+8]
 ja jnl_fail
 add rsi,24
 dec edi
 jnz jnl_field
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 lea r8,jna_encoding_key
 mov r9d,13
 call boom_java_property_copy
 test rax,rax
 jz jnl_fail
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call JNA_GET_PROPERTY
 cmp DWORD PTR [rbx],0
 jne jnl_fail
 test rax,rax
 jz jnl_no_encoding
 mov rcx,rbx
 mov rdx,rax
 call jna_text
 test rax,rax
 jz jnl_fail
 mov rsi,rax
 mov ecx,edx
 lea rdi,jna_file_encoding
 rep movsw
 mov WORD PTR [rdi],0
 mov DWORD PTR [boom_jna_dispatch_module+40],edx
 jmp jnl_publish
jnl_no_encoding:
 mov DWORD PTR [boom_jna_dispatch_module+40],-1
jnl_publish:
 lea rax,jna_core_classes
 mov QWORD PTR [boom_jna_dispatch_module+16],rax
 lea rax,jna_core_methods
 mov QWORD PTR [boom_jna_dispatch_module+24],rax
 lea rax,jna_core_fields
 mov QWORD PTR [boom_jna_dispatch_module+32],rax
 mov eax,10004h
 jmp jnl_return
jnl_fail:
 xor eax,eax
jnl_return:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jna_on_load ENDP

; Exclusive transition from loading/unloading back to cold. A failed close
; retains the pin and blocks re-publication.
jna_unpin PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rcx,QWORD PTR [boom_jna_dispatch_module+8]
 test rcx,rcx
 jz jnu_clear
 call CloseHandle
 test eax,eax
 jz jnu_failed
jnu_clear:
 xor eax,eax
 mov DWORD PTR [boom_jna_dispatch_module+4],eax
 mov QWORD PTR [boom_jna_dispatch_module+8],rax
 mov QWORD PTR [boom_jna_dispatch_module+16],rax
 mov QWORD PTR [boom_jna_dispatch_module+24],rax
 mov QWORD PTR [boom_jna_dispatch_module+32],rax
 mov DWORD PTR [boom_jna_dispatch_module+40],eax
 mov DWORD PTR [boom_jna_dispatch_module+44],eax
 mov WORD PTR [jna_library_path],ax
 mov WORD PTR [jna_file_encoding],ax
 xchg DWORD PTR [boom_jna_dispatch_module],eax
 mov eax,1
 jmp jnu_return
jnu_failed:
 mov DWORD PTR [boom_jna_dispatch_module],4
 xor eax,eax
jnu_return:
 add rsp,40
 ret
jna_unpin ENDP

; RCX Context32, RDX argv, R8 original native library pool, R9D operation.
PUBLIC boom_jna_library_service
boom_jna_library_service PROC FRAME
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
 mov r12,r8
 mov r13d,r9d
 test rbx,rbx
 jz jnr_zero
 cmp DWORD PTR [rbx],0
 jne jnr_zero
 test rsi,rsi
 jz jnr_bad
 lea rax,boom_native_library_pool
 cmp r12,rax
 jne jnr_bad
 cmp r13d,2
 je jnr_unload
 cmp r13d,1
 jne jnr_bad
 cmp QWORD PTR [rsi+16],0
 jne jnr_original
 cmp QWORD PTR [rsi+24],1
 ja jnr_bad
 mov rdi,QWORD PTR [rsi]
 test rdi,rdi
 jz jnr_bad
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz jnr_bad
 mov rcx,rdi
 lea rdx,NLL_IMPL_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz jnr_zero
 mov rax,QWORD PTR [rdi+JNA_FROM_CLASS]
 test rax,rax
 jz jnr_original
 cmp rax,QWORD PTR [boom_java_class_roots+JNA_CALLER_ROOT]
 jne jnr_original
 mov rax,QWORD PTR [rsi+8]
 cmp rax,QWORD PTR [rdi+JNA_IMPL_NAME]
 jne jnr_unsupported
 cmp BYTE PTR [rdi+JNA_BUILTIN],0
 jne jnr_unsupported
 cmp QWORD PTR [rdi+NLL_HANDLE_OFFSET],0
 jne jnr_unsupported
 cmp DWORD PTR [rdi+NLL_VERSION_OFFSET],0
 jne jnr_unsupported
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [boom_jna_dispatch_module],edx
 jne jnr_unsupported
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+8]
 call jna_text
 test rax,rax
 jz jnr_rollback
 mov rcx,rax
 call jna_path
 test eax,eax
 jz jnr_rollback
 call jna_pin_file
 test eax,eax
 jz jnr_rollback
 mov rcx,rbx
 call jna_on_load
 cmp eax,10004h
 jne jnr_rollback
 cmp DWORD PTR [rbx],0
 jne jnr_rollback
 cmp QWORD PTR [rbx+16],0
 jne jnr_rollback
 cmp QWORD PTR [rdi+NLL_HANDLE_OFFSET],0
 jne jnr_rollback
 cmp DWORD PTR [rdi+NLL_VERSION_OFFSET],0
 jne jnr_rollback
 mov DWORD PTR [boom_jna_dispatch_module+4],eax
 mov DWORD PTR [rdi+NLL_VERSION_OFFSET],eax
 lea rax,boom_jna_dispatch_module
 mov QWORD PTR [rdi+NLL_HANDLE_OFFSET],rax
 mov eax,2
 xchg DWORD PTR [boom_jna_dispatch_module],eax
 mov eax,1
 jmp jnr_done
jnr_rollback:
 call jna_unpin
 jmp jnr_unsupported
jnr_unload:
 cmp QWORD PTR [rsi+8],0
 jne jnr_original
 lea rax,boom_jna_dispatch_module
 cmp QWORD PTR [rsi+16],rax
 jne jnr_original
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi]
 call jna_text
 test rax,rax
 jz jnr_unsupported
 mov rsi,rax
 mov ecx,edx
 mov eax,2
 mov edx,3
 lock cmpxchg DWORD PTR [boom_jna_dispatch_module],edx
 jne jnr_unsupported
 lea rdi,jna_library_path
 test ecx,ecx
 jz jnr_restore
 repe cmpsw
 jne jnr_restore
 cmp WORD PTR [rdi],0
 jne jnr_restore
 call jna_unpin
 test eax,eax
 jz jnr_unsupported
 jmp jnr_zero
jnr_restore:
 mov DWORD PTR [boom_jna_dispatch_module],2
 jmp jnr_unsupported
jnr_original:
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r12
 mov r9d,r13d
 call boom_native_library_with_jimage_service
 jmp jnr_done
jnr_bad:
 mov DWORD PTR [rbx],7
 jmp jnr_zero
jnr_unsupported:
 cmp DWORD PTR [rbx],0
 jne jnr_zero
 cmp QWORD PTR [rbx+16],0
 jne jnr_zero
 mov DWORD PTR [rbx],20
jnr_zero:
 xor eax,eax
jnr_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_library_service ENDP
