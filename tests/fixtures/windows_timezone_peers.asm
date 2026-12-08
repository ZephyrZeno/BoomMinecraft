; Controlled test peers only. Never linked into a game image.
.data
ALIGN 8
PUBLIC test_host
PUBLIC test_dynamic_fail
PUBLIC test_geo_fail
PUBLIC test_locale_fail
PUBLIC test_registry_fail
PUBLIC test_active_fail
PUBLIC test_bias
PUBLIC test_disabled
PUBLIC test_enum_count
PUBLIC test_alloc_fail
PUBLIC test_factory_kind
PUBLIC test_factory_pending
PUBLIC test_leave_kind
PUBLIC test_leave_pending
PUBLIC test_enter_kind
PUBLIC test_enter_pending
PUBLIC test_ensure_kind
PUBLIC test_reg_close_fail
PUBLIC test_file_close_fail
PUBLIC test_heap_free_fail
PUBLIC test_factories
PUBLIC test_enters
PUBLIC test_leaves
PUBLIC test_trace_bad
PUBLIC test_input_string
PUBLIC test_input_array
PUBLIC test_result_length
PUBLIC test_result
PUBLIC test_dynamic
PUBLIC test_legacy
PUBLIC test_registry_standard
PUBLIC test_windows_key
PUBLIC test_region
PUBLIC test_tzi
test_host QWORD 0
test_dynamic_fail QWORD 0
test_geo_fail QWORD 0
test_locale_fail QWORD 0
test_registry_fail QWORD 0
test_active_fail QWORD 0
test_bias QWORD 0
test_disabled QWORD 0
test_enum_count QWORD 0
test_alloc_fail QWORD 0
test_factory_kind QWORD 0
test_factory_pending QWORD 0
test_leave_kind QWORD 0
test_leave_pending QWORD 0
test_enter_kind QWORD 0
test_enter_pending QWORD 0
test_ensure_kind QWORD 0
test_reg_close_fail QWORD 0
test_file_close_fail QWORD 0
test_heap_free_fail QWORD 0
test_factories QWORD 0
test_enters QWORD 0
test_leaves QWORD 0
test_trace_bad QWORD 0
test_input_string QWORD 0
test_input_array QWORD 0
test_result_length QWORD 0
test_result WORD 1024 DUP(0)
test_dynamic BYTE 432 DUP(0)
test_legacy BYTE 172 DUP(0)
test_registry_standard WORD 256 DUP(0)
test_windows_key WORD 256 DUP(0)
test_region WORD 4 DUP(0)
test_tzi BYTE 44 DUP(0)
.code
PUBLIC boom_heap_contains
boom_heap_contains PROC
 cmp rdx,QWORD PTR [test_input_string]
 je test_contains_yes
 cmp rdx,QWORD PTR [test_input_array]
 je test_contains_yes
 xor eax,eax
 ret
test_contains_yes:
 mov eax,1
 ret
boom_heap_contains ENDP
PUBLIC boom_object_check
boom_object_check PROC
 cmp rcx,QWORD PTR [test_input_string]
 jne test_object_no
 mov rax,rcx
 ret
test_object_no:
 mov DWORD PTR [r8],7
 xor eax,eax
 ret
boom_object_check ENDP
PUBLIC boom_class_ensure32
boom_class_ensure32 PROC
 mov eax,DWORD PTR [test_ensure_kind]
 test eax,eax
 jz test_ensure_ok
 mov DWORD PTR [rdx],eax
 ret
test_ensure_ok:
 xor eax,eax
 ret
boom_class_ensure32 ENDP
PUBLIC boom_trace_enter
boom_trace_enter PROC
 lock inc QWORD PTR [test_enters]
 mov QWORD PTR [rdx],1
 mov QWORD PTR [rdx+8],0
 mov QWORD PTR [rdx+16],r8
 mov QWORD PTR [rdx+24],0
 mov QWORD PTR [rdx+32],r9
 mov QWORD PTR [rdx+40],rcx
 mov eax,DWORD PTR [test_enter_kind]
 mov r10,QWORD PTR [test_enter_pending]
 test eax,eax
 jnz test_enter_error
 test r10,r10
 jnz test_enter_error
 xor eax,eax
 ret
test_enter_error:
 mov DWORD PTR [r9],eax
 mov DWORD PTR [r9+4],9001
 mov DWORD PTR [r9+8],9002
 mov QWORD PTR [r9+16],r10
 mov QWORD PTR [r9+24],12345678h
 mov eax,1
 ret
boom_trace_enter ENDP
PUBLIC boom_trace_leave
boom_trace_leave PROC
 lock inc QWORD PTR [test_leaves]
 cmp QWORD PTR [rdx+32],r8
 je test_leave_valid
 inc QWORD PTR [test_trace_bad]
test_leave_valid:
 mov eax,DWORD PTR [test_leave_kind]
 mov r10,QWORD PTR [test_leave_pending]
 test eax,eax
 jnz test_leave_error
 test r10,r10
 jnz test_leave_error
 xor eax,eax
 ret
test_leave_error:
 mov DWORD PTR [r8],eax
 mov DWORD PTR [r8+4],7777
 mov DWORD PTR [r8+8],8888
 mov QWORD PTR [r8+16],r10
 mov QWORD PTR [r8+24],87654321h
 mov eax,1
 ret
boom_trace_leave ENDP
PUBLIC boom_java_property_copy
boom_java_property_copy PROC
 push rsi
 push rdi
 lock inc QWORD PTR [test_factories]
 mov eax,DWORD PTR [test_factory_kind]
 mov r10,QWORD PTR [test_factory_pending]
 test eax,eax
 jnz test_factory_error
 test r10,r10
 jnz test_factory_error
 mov QWORD PTR [test_result_length],r9
 mov rsi,r8
 lea rdi,test_result
 mov ecx,r9d
 rep movsw
 mov WORD PTR [rdi],0
 lea rax,test_result
 pop rdi
 pop rsi
 ret
test_factory_error:
 mov DWORD PTR [rcx],eax
 mov DWORD PTR [rcx+4],9001
 mov DWORD PTR [rcx+8],9002
 mov QWORD PTR [rcx+16],r10
 mov QWORD PTR [rcx+24],12345678h
 xor eax,eax
 pop rdi
 pop rsi
 ret
boom_java_property_copy ENDP
PUBLIC boom_java_string_literal
boom_java_string_literal PROC
 xor eax,eax
 ret
boom_java_string_literal ENDP
PUBLIC HeapAlloc
HeapAlloc PROC
 cmp QWORD PTR [test_alloc_fail],0
 jne test_alloc_no
 jmp QWORD PTR [__imp_HeapAlloc]
test_alloc_no:
 xor eax,eax
 ret
HeapAlloc ENDP
PUBLIC HeapFree
HeapFree PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call QWORD PTR [__imp_HeapFree]
 cmp QWORD PTR [test_heap_free_fail],0
 je test_free_done
 xor eax,eax
test_free_done:
 add rsp,40
 ret
HeapFree ENDP
PUBLIC CloseHandle
CloseHandle PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call QWORD PTR [__imp_CloseHandle]
 cmp QWORD PTR [test_file_close_fail],0
 je test_close_done
 xor eax,eax
test_close_done:
 add rsp,40
 ret
CloseHandle ENDP
PUBLIC GetDynamicTimeZoneInformation
GetDynamicTimeZoneInformation PROC
 cmp QWORD PTR [test_host],0
 jne test_dynamic_host
 cmp QWORD PTR [test_dynamic_fail],0
 jne test_dynamic_error
 lea r8,test_dynamic
 xor edx,edx
test_dynamic_copy:
 mov rax,QWORD PTR [r8+rdx]
 mov QWORD PTR [rcx+rdx],rax
 add edx,8
 cmp edx,432
 jb test_dynamic_copy
 xor eax,eax
 ret
test_dynamic_error:
 mov eax,-1
 ret
test_dynamic_host:
 jmp QWORD PTR [__imp_GetDynamicTimeZoneInformation]
GetDynamicTimeZoneInformation ENDP
PUBLIC GetTimeZoneInformation
GetTimeZoneInformation PROC
 cmp QWORD PTR [test_host],0
 jne test_legacy_host
 lea r8,test_legacy
 xor edx,edx
test_legacy_copy:
 mov eax,DWORD PTR [r8+rdx]
 mov DWORD PTR [rcx+rdx],eax
 add edx,4
 cmp edx,172
 jb test_legacy_copy
 xor eax,eax
 ret
test_legacy_host:
 jmp QWORD PTR [__imp_GetTimeZoneInformation]
GetTimeZoneInformation ENDP
PUBLIC GetUserGeoID
GetUserGeoID PROC
 cmp QWORD PTR [test_host],0
 jne test_geoid_host
 mov eax,45
 ret
test_geoid_host:
 jmp QWORD PTR [__imp_GetUserGeoID]
GetUserGeoID ENDP
PUBLIC GetGeoInfoW
GetGeoInfoW PROC
 cmp QWORD PTR [test_host],0
 jne test_geo_host
 cmp QWORD PTR [test_geo_fail],0
 jne test_geo_error
 jmp test_geo_copy
test_geo_host:
 jmp QWORD PTR [__imp_GetGeoInfoW]
test_geo_error:
 xor eax,eax
 ret
GetGeoInfoW ENDP
PUBLIC GetUserDefaultLCID
GetUserDefaultLCID PROC
 cmp QWORD PTR [test_host],0
 jne test_lcid_host
 mov eax,804h
 ret
test_lcid_host:
 jmp QWORD PTR [__imp_GetUserDefaultLCID]
GetUserDefaultLCID ENDP
PUBLIC GetLocaleInfoW
GetLocaleInfoW PROC
 cmp QWORD PTR [test_host],0
 jne test_locale_host
 cmp QWORD PTR [test_locale_fail],0
 jne test_locale_error
 jmp test_geo_copy
test_locale_host:
 jmp QWORD PTR [__imp_GetLocaleInfoW]
test_locale_error:
 xor eax,eax
 ret
GetLocaleInfoW ENDP
test_geo_copy PROC PRIVATE
 mov rax,QWORD PTR [test_region]
 mov QWORD PTR [r8],rax
 mov eax,3
 ret
test_geo_copy ENDP
PUBLIC RegOpenKeyExW
RegOpenKeyExW PROC
 cmp QWORD PTR [test_host],0
 jne test_reg_open_host
 cmp QWORD PTR [test_registry_fail],0
 jne test_reg_open_error
 mov eax,3
 cmp rcx,2
 je test_reg_open_store
 mov eax,2
 cmp WORD PTR [rdx+2],121
 jne test_reg_open_store
 mov eax,1
test_reg_open_store:
 mov r10,QWORD PTR [rsp+40]
 mov QWORD PTR [r10],rax
 xor eax,eax
 ret
test_reg_open_error:
 mov eax,2
 ret
test_reg_open_host:
 jmp QWORD PTR [__imp_RegOpenKeyExW]
RegOpenKeyExW ENDP
PUBLIC RegCloseKey
RegCloseKey PROC
 cmp QWORD PTR [test_host],0
 jne test_reg_close_host
 mov eax,DWORD PTR [test_reg_close_fail]
 ret
test_reg_close_host:
 jmp QWORD PTR [__imp_RegCloseKey]
RegCloseKey ENDP
PUBLIC RegQueryValueExW
RegQueryValueExW PROC
 cmp QWORD PTR [test_host],0
 jne test_reg_query_host
 cmp WORD PTR [rdx],65
 je test_query_active
 cmp WORD PTR [rdx],68
 je test_query_disabled
 cmp WORD PTR [rdx],84
 jne test_query_standard
 cmp WORD PTR [rdx+2],90
 je test_query_tzi
 lea r8,test_windows_key
 jmp test_query_string
test_query_standard:
 lea r8,test_registry_standard
 jmp test_query_string
test_query_tzi:
 lea r8,test_tzi
 mov DWORD PTR [r9],3
 mov r9d,44
 jmp test_query_copy
test_query_active:
 cmp QWORD PTR [test_active_fail],0
 jne test_query_missing
 lea r8,test_bias
 jmp test_query_dword
test_query_disabled:
 lea r8,test_disabled
test_query_dword:
 mov DWORD PTR [r9],4
 mov r9d,4
 jmp test_query_copy
test_query_string:
 mov DWORD PTR [r9],1
 xor eax,eax
test_query_string_length:
 cmp WORD PTR [r8+rax*2],0
 je test_query_string_sized
 inc eax
 cmp eax,255
 jb test_query_string_length
test_query_string_sized:
 lea r9d,[rax*2+2]
test_query_copy:
 mov r10,QWORD PTR [rsp+40]
 mov r11,QWORD PTR [rsp+48]
 cmp DWORD PTR [r11],r9d
 jb test_query_short
 mov DWORD PTR [r11],r9d
 xor ecx,ecx
test_query_copy_loop:
 cmp ecx,r9d
 jae test_query_copied
 mov dl,BYTE PTR [r8+rcx]
 mov BYTE PTR [r10+rcx],dl
 inc ecx
 jmp test_query_copy_loop
test_query_copied:
 xor eax,eax
 ret
test_query_short:
 mov DWORD PTR [r11],r9d
 mov eax,234
 ret
test_query_missing:
 mov eax,2
 ret
test_reg_query_host:
 jmp QWORD PTR [__imp_RegQueryValueExW]
RegQueryValueExW ENDP
PUBLIC RegEnumKeyExW
RegEnumKeyExW PROC
 cmp QWORD PTR [test_host],0
 jne test_enum_host
 cmp edx,DWORD PTR [test_enum_count]
 jae test_enum_end
 mov rax,QWORD PTR [test_windows_key]
 lea r10,test_windows_key
 xor ecx,ecx
test_enum_copy:
 movzx eax,WORD PTR [r10+rcx*2]
 mov WORD PTR [r8+rcx*2],ax
 test eax,eax
 jz test_enum_copied
 inc ecx
 cmp ecx,255
 jb test_enum_copy
test_enum_copied:
 mov DWORD PTR [r9],ecx
 xor eax,eax
 ret
test_enum_end:
 mov eax,259
 ret
test_enum_host:
 jmp QWORD PTR [__imp_RegEnumKeyExW]
RegEnumKeyExW ENDP
