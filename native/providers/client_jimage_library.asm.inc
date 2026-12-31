; Source NativeLibraries service for the compiled-in jimage module.
; One real image pin per initialized module, independent of buffer leases.
.const
ALIGN 8
boom_builtin_module_pool DWORD 043424D56h,1
 QWORD OFFSET boom_heap_ptr,OFFSET boom_provider_thread_registry,OFFSET boom_runtime_type_map
 QWORD OFFSET JLIB_THREAD,OFFSET JLIB_VIRTUAL
lib_error_rows QWORD OFFSET NLL_INTERNAL_CLASS,OFFSET NLL_INTERNAL_LAYOUT,OFFSET NLL_INTERNAL_CTOR
 QWORD OFFSET NLL_UNSAT_CLASS,OFFSET NLL_UNSAT_LAYOUT,OFFSET NLL_UNSAT_CTOR
jlib_name WORD 106,105,109,97,103,101,46,100,108,108
lib_null_filename WORD 78,85,76,76,32,102,105,108,101,110,97,109,101,32,102,111,114,32,110,97,116,105,118,101,32,108,105,98,114,97,114,121
lib_version_prefix WORD 117,110,115,117,112,112,111,114,116,101,100,32,74,78,73,32,118,101,114,115,105,111,110,32,48,120
lib_version_postfix WORD 32,114,101,113,117,105,114,101,100,32,98,121,32
lib_hex_digits WORD 48,49,50,51,52,53,54,55,56,57,65,66,67,68,69,70
NLL_NULL_LENGTH EQU (lib_version_prefix-lib_null_filename)/2
.data
ALIGN 8
boom_native_library_pins QWORD 0
boom_native_library_load_callbacks QWORD 0
boom_jimage_library_module DWORD 0444F4D42h,1,3,0
 QWORD 0
 DWORD 0,0
 QWORD OFFSET jlib_on_load,OFFSET jlib_on_close,0,0
PUBLIC boom_jimage_library_pool
boom_jimage_library_pool DWORD 042494C4Eh,1,1,64
 QWORD OFFSET boom_jimage_library_module,0
.code
lib_throw PROC PRIVATE FRAME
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
 mov r12,rdx
 mov r13d,r8d
 imul r9d,r9d,24
 lea rsi,lib_error_rows
 add rsi,r9
 mov rcx,QWORD PTR [rsi]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne lib_throw_done
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 mov r8,r12
 mov r9d,r13d
 call boom_java_property_copy
 test rax,rax
 jz lib_throw_done
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,QWORD PTR [rsi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz lib_throw_done
 mov rdi,rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+16]
 cmp DWORD PTR [rbx],0
 jne lib_throw_done
 mov rcx,rbx
 mov rdx,rdi
 lea r8,boom_runtime_type_map
 lea r9,NLL_THROWABLE_TYPE
 call boom_exception_set32
lib_throw_done:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
lib_throw ENDP
lib_raise_null_filename PROC PRIVATE
 lea rdx,lib_null_filename
 mov r8d,NLL_NULL_LENGTH
 xor r9d,r9d
 jmp lib_throw
lib_raise_null_filename ENDP
