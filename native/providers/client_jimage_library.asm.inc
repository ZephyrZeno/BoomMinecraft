; NativeLibraries service for the built-in jimage and management modules.
; One real image pin per initialized module, independent of buffer leases.
.const
ALIGN 8
boom_builtin_module_pool DWORD 043424D56h,1
 QWORD OFFSET boom_heap_ptr,OFFSET boom_provider_thread_registry,OFFSET boom_runtime_type_map
 QWORD OFFSET JLIB_THREAD,OFFSET JLIB_VIRTUAL
lib_error_rows QWORD OFFSET NLL_INTERNAL_CLASS,OFFSET NLL_INTERNAL_LAYOUT,OFFSET NLL_INTERNAL_CTOR
 QWORD OFFSET NLL_UNSAT_CLASS,OFFSET NLL_UNSAT_LAYOUT,OFFSET NLL_UNSAT_CTOR
; Basenames and mapped names share the same UTF-16 storage.
jlib_name WORD 106,105,109,97,103,101,46,100,108,108
client_management_name WORD 109,97,110,97,103,101,109,101,110,116,46,100,108,108
client_ext_name WORD 109,97,110,97,103,101,109,101,110,116,95,101,120,116,46,100,108,108
ALIGN 8
client_library_names QWORD OFFSET jlib_name,6
 QWORD OFFSET client_management_name,10
 QWORD OFFSET client_ext_name,14
CLIENT_MODULE_COUNT EQU ($ - client_library_names) / 16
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
PUBLIC boom_management_library_module
PUBLIC boom_management_ext_library_module
boom_management_library_module DWORD 0444F4D42h,1,4,0
 QWORD 0
 DWORD 0,0
 QWORD OFFSET boom_management_on_load,OFFSET mgmt_on_close,OFFSET boom_management_interface,0
boom_management_ext_library_module DWORD 0444F4D42h,1,5,0
 QWORD 0
 DWORD 0,0
 QWORD OFFSET boom_management_ext_on_load,OFFSET mgmt_on_close,OFFSET boom_management_interface,0
.ERRNZ ($ - boom_jimage_library_module) - (64 * CLIENT_MODULE_COUNT)
PUBLIC boom_jimage_library_pool
boom_jimage_library_pool DWORD 042494C4Eh,1,CLIENT_MODULE_COUNT,64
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

; R8D is the suffix size, 0 for load/unload and 4 for findBuiltinLib.
; Check a real compact String and its byte[] before comparing the full name.
; Return the one-based index of the corresponding 64-byte lifecycle row.
lib_source_name PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r12d,r8d
 test rsi,rsi
 jz cln_none
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz cln_bad
 mov rcx,rsi
 lea rdx,NLL_STRING_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz cln_none
 movzx edi,BYTE PTR [rsi+JLIB_STRING_CODER]
 cmp edi,1
 ja cln_bad
 mov rsi,QWORD PTR [rsi+JLIB_STRING_VALUE]
 test rsi,rsi
 jz cln_bad
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz cln_bad
 cmp QWORD PTR [rsi-8],264
 jne cln_bad
 cmp DWORD PTR [rsi-20],0
 jne cln_bad
 mov r11,QWORD PTR [rsi-16]
 test edi,edi
 jz cln_units
 test r11b,1
 jnz cln_bad
 shr r11,1
cln_units:
 lea r10,client_library_names
 mov eax,1
cln_row:
 mov edx,DWORD PTR [r10+8]
 add edx,r12d
 cmp rdx,r11
 jne cln_next
 mov r9,QWORD PTR [r10]
 xor ecx,ecx
cln_char:
 test edi,edi
 jnz cln_wide
 movzx edx,BYTE PTR [rsi+rcx]
 jmp cln_compare
cln_wide:
 movzx edx,WORD PTR [rsi+rcx*2]
cln_compare:
 cmp dx,WORD PTR [r9+rcx*2]
 jne cln_next
 inc ecx
 cmp rcx,r11
 jb cln_char
 jmp cln_exit
cln_next:
 add r10,16
 inc eax
 cmp eax,CLIENT_MODULE_COUNT
 jbe cln_row
 jmp cln_none
cln_bad:
 mov DWORD PTR [rbx],7
cln_none:
 xor eax,eax
cln_exit:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
lib_source_name ENDP

lib_new_module_name PROC PRIVATE
 dec r8d
 shl r8d,4
 lea rdx,client_library_names
 mov r9d,DWORD PTR [rdx+r8+8]
 mov r8,QWORD PTR [rdx+r8]
 lea rdx,boom_java_platform_properties_pool
 jmp boom_java_property_copy
lib_new_module_name ENDP

; Report the basename of the descriptor that actually rejected the ABI.
lib_raise_bad_version PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,168
 .allocstack 168
 .endprolog
 sub r8d,3
 cmp r8d,CLIENT_MODULE_COUNT
 jae clv_invalid
 shl r8d,4
 lea r10,client_library_names
 add r10,r8
 mov r11,rcx
 lea rdi,[rsp+32]
 lea rsi,lib_version_prefix
 mov ecx,26
 rep movsw
 mov ecx,8
 lea rsi,lib_hex_digits
clv_digit:
 rol edx,4
 mov eax,edx
 and eax,15
 mov ax,WORD PTR [rsi+rax*2]
 mov WORD PTR [rdi],ax
 add rdi,2
 dec ecx
 jnz clv_digit
 lea rsi,lib_version_postfix
 mov ecx,13
 rep movsw
 mov rsi,QWORD PTR [r10]
 mov ecx,DWORD PTR [r10+8]
 lea r8d,[rcx+47]
 rep movsw
 mov rcx,r11
 lea rdx,[rsp+32]
 mov r9d,1
 call lib_throw
 jmp clv_done
clv_invalid:
 mov DWORD PTR [rcx],7
clv_done:
 add rsp,168
 pop rdi
 pop rsi
 ret
lib_raise_bad_version ENDP
