; The two object checks accept the fixture's compact String and byte array.
; Library pins and releases use the real Win32 APIs.
.data
ALIGN 8
ctx DWORD 8 DUP(0)
boom_heap_ptr QWORD 0
NLL_STRING_LAYOUT QWORD 0
boom_java_platform_properties_pool QWORD 0
boom_management_interface QWORD 0
boom_provider_jimage_native_map_pool QWORD 8 DUP(0)
client_jimage_job QWORD 8 DUP(0)
client_jimage_owner QWORD 16 DUP(0)
client_jimage_state DWORD 3
expected_close DWORD 5
.code
boom_heap_contains:
boom_object_check:
 mov eax,1
 ret
boom_java_property_copy:
jlib_on_load:
boom_management_on_load:
boom_management_ext_on_load:
 mov DWORD PTR [ctx],7
 xor eax,eax
 ret

mgmt_on_close:
jlib_on_close:
 mov eax,DWORD PTR [rdx+8]
 cmp expected_close,eax
 jne wrong_order
 dec expected_close
boom_jimage_native_map_close:
boom_jimage_owner_release:
boom_jimage_owner_close:
 xor eax,eax
 ret
wrong_order:
 mov eax,1
 ret

verify_client_libraries PROC
 push rsi
 push rdi
 sub rsp,40
@CASES@
 cmp DWORD PTR [ctx],0
 jne failed
 ; A busy callback must keep the table and owner intact.
 mov DWORD PTR [boom_management_ext_library_module+28],3
 xor ecx,ecx
 call boom_client_jimage_close
 cmp eax,2
 jne failed
 cmp client_jimage_state,3
 jne failed
 lea rsi,boom_jimage_library_module
 mov edi,3
pin_next:
 mov ecx,4
 mov rdx,QWORD PTR [rsi+32]
 lea r8,[rsi+16]
 call GetModuleHandleExW
 test eax,eax
 jz failed
 inc boom_native_library_pins
 mov DWORD PTR [rsi+12],2
 mov DWORD PTR [rsi+28],1
 add rsi,64
 dec edi
 jnz pin_next
 xor ecx,ecx
 call boom_client_jimage_close
 test eax,eax
 jnz failed
 cmp boom_native_library_pins,0
 jne failed
 cmp expected_close,2
 jne failed
 cmp client_jimage_state,0
 jne failed
 lea rsi,boom_jimage_library_module
 mov edi,3
check_next:
 cmp DWORD PTR [rsi+12],0
 jne failed
 cmp QWORD PTR [rsi+16],0
 jne failed
 cmp DWORD PTR [rsi+28],0
 jne failed
 add rsi,64
 dec edi
 jnz check_next
 xor ecx,ecx
 call boom_client_jimage_close
 jmp finished
failed:
 mov eax,1
finished:
 add rsp,40
 pop rdi
 pop rsi
 ret
verify_client_libraries ENDP
END
