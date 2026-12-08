; Original java.util.TimeZone natives. Every execution path is MASM/Win32.
; WTZP48/1: heap cell16, independent PROP112 String factory24,
; String layout32, original value/coder offsets40/44.
WTZ_BYTES EQU 81920
WTZ_DYNAMIC EQU 65536
WTZ_KEY EQU 66048
WTZ_REGION EQU 66560
WTZ_OUTPUT EQU 66576
WTZ_READ EQU 68624
WTZ_LINE EQU 72720
WTZ_STD EQU 73744
WTZ_ENUM EQU 74256
WTZ_TZI EQU 74768
WTZ_LEGACY EQU 74816
WTZ_REG EQU 74992
WTZ_ROOT EQU 75000
WTZ_SUB EQU 75008
WTZ_VALUE EQU 75016
WTZ_TYPE EQU 75020
WTZ_LENGTH EQU 75024
WTZ_INDEX EQU 75028
WTZ_FILE EQU 75032
WTZ_POS EQU 75040
WTZ_COUNT EQU 75044
WTZ_LINELEN EQU 75048
WTZ_CLEANUP EQU 75052
.const
wtz_current WORD 83,121,115,116,101,109,92,67,117,114,114,101,110,116,67,111
 WORD 110,116,114,111,108,83,101,116,92,67,111,110,116,114,111,108
 WORD 92,84,105,109,101,90,111,110,101,73,110,102,111,114,109,97
 WORD 116,105,111,110,0
wtz_zones WORD 83,79,70,84,87,65,82,69,92,77,105,99,114,111,115,111
 WORD 102,116,92,87,105,110,100,111,119,115,32,78,84,92,67,117
 WORD 114,114,101,110,116,86,101,114,115,105,111,110,92,84,105,109
 WORD 101,32,90,111,110,101,115,0
wtz_key_name WORD 84,105,109,101,90,111,110,101,75,101,121,78,97,109,101,0
wtz_disabled WORD 68,121,110,97,109,105,99,68,97,121,108,105,103,104,116,84,105,109,101,68,105,115,97,98,108,101,100,0
wtz_active WORD 65,99,116,105,118,101,84,105,109,101,66,105,97,115,0
wtz_std_name WORD 83,116,97,110,100,97,114,100,78,97,109,101,0
wtz_std WORD 83,116,100,0
wtz_tzi_name WORD 84,90,73,0
wtz_suffix WORD 92,108,105,98,92,116,122,109,97,112,112,105,110,103,115,0
.data
ALIGN 8
PUBLIC boom_windows_timezone_owned_buffers
PUBLIC boom_windows_timezone_owned_handles
boom_windows_timezone_owned_buffers QWORD 0
boom_windows_timezone_owned_handles QWORD 0
.code
; Signed Windows minutes-west -> UTF16 GMT[+/-hh:mm]. INT_MIN is safe.
PUBLIC boom_windows_timezone_format_bias
boom_windows_timezone_format_bias PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov r8,rdx
 mov WORD PTR [r8],71
 mov WORD PTR [r8+2],77
 mov WORD PTR [r8+4],84
 mov WORD PTR [r8+6],0
 mov eax,3
 test ecx,ecx
 jz wtz_fmt_done
 movsxd rax,ecx
 mov r9d,45
 test rax,rax
 jg wtz_fmt_positive
 neg rax
 mov r9d,43
wtz_fmt_positive:
 mov WORD PTR [r8+6],r9w
 xor edx,edx
 mov r9d,60
 div r9
 mov r10d,edx
 xor r11d,r11d
 mov r9d,10
wtz_fmt_digits:
 xor edx,edx
 div r9
 add dx,48
 mov WORD PTR [rsp+r11*2],dx
 inc r11d
 test rax,rax
 jnz wtz_fmt_digits
 cmp r11d,2
 jae wtz_fmt_reverse
 mov WORD PTR [rsp+r11*2],48
 inc r11d
wtz_fmt_reverse:
 mov ecx,4
wtz_fmt_copy:
 dec r11d
 movzx eax,WORD PTR [rsp+r11*2]
 mov WORD PTR [r8+rcx*2],ax
 inc ecx
 test r11d,r11d
 jnz wtz_fmt_copy
 mov WORD PTR [r8+rcx*2],58
 inc ecx
 mov eax,r10d
 xor edx,edx
 div r9d
 add ax,48
 add dx,48
 mov WORD PTR [r8+rcx*2],ax
 mov WORD PTR [r8+rcx*2+2],dx
 mov WORD PTR [r8+rcx*2+4],0
 lea eax,[rcx+2]
wtz_fmt_done:
 add rsp,40
 ret
boom_windows_timezone_format_bias ENDP

; Work pointer RCX, registry handle RDX. A failed close remains accounted for.
wtz_close_key PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rcx,rdx
 call RegCloseKey
 test eax,eax
 jnz wtz_close_key_bad
 lock dec QWORD PTR [boom_windows_timezone_owned_handles]
 jmp wtz_close_key_done
wtz_close_key_bad:
 mov DWORD PTR [rbx+WTZ_CLEANUP],1
wtz_close_key_done:
 add rsp,32
 pop rbx
 ret
wtz_close_key ENDP

; Work, handle, value-name, byte capacity; destination/type/length in work.
; The destination pointer is the fifth argument and is never a Java oop.
wtz_query PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov DWORD PTR [rbx+WTZ_LENGTH],r9d
 mov DWORD PTR [rbx+WTZ_TYPE],0
 mov rcx,rdx
 mov rdx,r8
 xor r8d,r8d
 lea r9,[rbx+WTZ_TYPE]
 mov rax,QWORD PTR [rsp+96]
 mov QWORD PTR [rsp+32],rax
 lea rax,[rbx+WTZ_LENGTH]
 mov QWORD PTR [rsp+40],rax
 call RegQueryValueExW
 add rsp,48
 pop rbx
 ret
wtz_query ENDP

; Open the current-time-zone registry key read-only.
wtz_open_current PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov QWORD PTR [rbx+WTZ_REG],0
 mov rcx,-2147483646
 lea rdx,wtz_current
 xor r8d,r8d
 mov r9d,20019h
 lea rax,[rbx+WTZ_REG]
 mov QWORD PTR [rsp+32],rax
 call RegOpenKeyExW
 test eax,eax
 jnz wtz_open_current_done
 lock inc QWORD PTR [boom_windows_timezone_owned_handles]
wtz_open_current_done:
 add rsp,48
 pop rbx
 ret
wtz_open_current ENDP

; UTF16 equality for bounded Windows key/standard names.
wtz_equal PROC
 xor r8d,r8d
wtz_equal_loop:
 cmp r8d,256
 jae wtz_equal_no
 movzx eax,WORD PTR [rcx+r8*2]
 cmp ax,WORD PTR [rdx+r8*2]
 jne wtz_equal_no
 inc r8d
 test eax,eax
 jnz wtz_equal_loop
 mov eax,1
 ret
wtz_equal_no:
 xor eax,eax
 ret
wtz_equal ENDP

; Work -> signed active bias. Failed registry access uses TZI.Bias, then zero.
wtz_active_bias PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,56
 .allocstack 56
 .endprolog
 mov rbx,rcx
 xor esi,esi
 call wtz_open_current
 test eax,eax
 jnz wtz_active_fallback
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 lea r8,wtz_active
 mov r9d,4
 lea rax,[rbx+WTZ_VALUE]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
 test eax,eax
 jnz wtz_active_close
 cmp DWORD PTR [rbx+WTZ_LENGTH],4
 jne wtz_active_close
 cmp DWORD PTR [rbx+WTZ_TYPE],4
 jne wtz_active_close
 mov esi,1
wtz_active_close:
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 call wtz_close_key
 test esi,esi
 jz wtz_active_fallback
 mov eax,DWORD PTR [rbx+WTZ_VALUE]
 jmp wtz_active_done
wtz_active_fallback:
 lea rcx,[rbx+WTZ_LEGACY]
 call GetTimeZoneInformation
 cmp eax,-1
 je wtz_active_zero
 mov eax,DWORD PTR [rbx+WTZ_LEGACY]
 jmp wtz_active_done
wtz_active_zero:
 xor eax,eax
wtz_active_done:
 add rsp,56
 pop rsi
 pop rbx
 ret
wtz_active_bias ENDP

; Legacy empty-KeyName path. Match the registry Std plus bias/transition data.
wtz_legacy_key PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,104
 .allocstack 104
 .endprolog
 mov rbx,rcx
 xor r12d,r12d
 lea rcx,[rbx+WTZ_LEGACY]
 call GetTimeZoneInformation
 cmp eax,-1
 je wtz_legacy_done
 lea rsi,[rbx+WTZ_LEGACY+4]
 lea rdi,[rbx+WTZ_KEY]
 mov ecx,32
 rep movsw
 mov WORD PTR [rbx+WTZ_KEY+62],0
 ; Prefer the API standard name; a missing one is read from the current key.
 mov rcx,rbx
 call wtz_open_current
 test eax,eax
 jnz wtz_legacy_enumerate
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 lea r8,wtz_disabled
 mov r9d,4
 lea rax,[rbx+WTZ_VALUE]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
 test eax,eax
 jnz wtz_legacy_standard
 cmp DWORD PTR [rbx+WTZ_VALUE],1
 jne wtz_legacy_standard
 cmp WORD PTR [rbx+WTZ_LEGACY+154],0
 je wtz_legacy_standard
 mov r12d,3
wtz_legacy_standard:
 cmp WORD PTR [rbx+WTZ_KEY],0
 jne wtz_legacy_close_current
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 lea r8,wtz_std_name
 mov r9d,512
 lea rax,[rbx+WTZ_KEY]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
wtz_legacy_close_current:
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 call wtz_close_key
 cmp r12d,3
 je wtz_legacy_format
wtz_legacy_enumerate:
 cmp WORD PTR [rbx+WTZ_KEY],0
 je wtz_legacy_done
 mov WORD PTR [rbx+WTZ_KEY+510],0
 mov rcx,-2147483646
 lea rdx,wtz_zones
 xor r8d,r8d
 mov r9d,20019h
 lea rax,[rbx+WTZ_ROOT]
 mov QWORD PTR [rsp+32],rax
 call RegOpenKeyExW
 test eax,eax
 jnz wtz_legacy_done
 lock inc QWORD PTR [boom_windows_timezone_owned_handles]
 mov DWORD PTR [rbx+WTZ_INDEX],0
wtz_legacy_enum_loop:
 mov rcx,QWORD PTR [rbx+WTZ_ROOT]
 mov edx,DWORD PTR [rbx+WTZ_INDEX]
 lea r8,[rbx+WTZ_ENUM]
 lea r9,[rbx+WTZ_LENGTH]
 mov DWORD PTR [r9],256
 mov QWORD PTR [rsp+32],0
 mov QWORD PTR [rsp+40],0
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 call RegEnumKeyExW
 test eax,eax
 jnz wtz_legacy_close_root
 mov rcx,QWORD PTR [rbx+WTZ_ROOT]
 lea rdx,[rbx+WTZ_ENUM]
 xor r8d,r8d
 mov r9d,20019h
 lea rax,[rbx+WTZ_SUB]
 mov QWORD PTR [rsp+32],rax
 call RegOpenKeyExW
 test eax,eax
 jnz wtz_legacy_close_root
 lock inc QWORD PTR [boom_windows_timezone_owned_handles]
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_SUB]
 lea r8,wtz_std
 mov r9d,512
 lea rax,[rbx+WTZ_STD]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
 test eax,eax
 jnz wtz_legacy_next
 mov WORD PTR [rbx+WTZ_STD+510],0
 lea rcx,[rbx+WTZ_STD]
 lea rdx,[rbx+WTZ_KEY]
 call wtz_equal
 test eax,eax
 jz wtz_legacy_next
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_SUB]
 lea r8,wtz_tzi_name
 mov r9d,44
 lea rax,[rbx+WTZ_TZI]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
 test eax,eax
 jnz wtz_legacy_match
 cmp DWORD PTR [rbx+WTZ_LENGTH],44
 jne wtz_legacy_match
 mov eax,DWORD PTR [rbx+WTZ_TZI]
 cmp eax,DWORD PTR [rbx+WTZ_LEGACY]
 jne wtz_legacy_next
 mov rax,QWORD PTR [rbx+WTZ_TZI+12]
 cmp rax,QWORD PTR [rbx+WTZ_LEGACY+68]
 jne wtz_legacy_next
 mov rax,QWORD PTR [rbx+WTZ_TZI+20]
 cmp rax,QWORD PTR [rbx+WTZ_LEGACY+76]
 jne wtz_legacy_next
 cmp DWORD PTR [rbx+WTZ_LEGACY+168],0
 je wtz_legacy_match
 mov eax,DWORD PTR [rbx+WTZ_TZI+8]
 cmp eax,DWORD PTR [rbx+WTZ_LEGACY+168]
 jne wtz_legacy_next
 mov rax,QWORD PTR [rbx+WTZ_TZI+28]
 cmp rax,QWORD PTR [rbx+WTZ_LEGACY+152]
 jne wtz_legacy_next
 mov rax,QWORD PTR [rbx+WTZ_TZI+36]
 cmp rax,QWORD PTR [rbx+WTZ_LEGACY+160]
 jne wtz_legacy_next
wtz_legacy_match:
 lea rsi,[rbx+WTZ_ENUM]
 lea rdi,[rbx+WTZ_KEY]
 mov ecx,256
 rep movsw
 mov r12d,1
wtz_legacy_next:
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_SUB]
 call wtz_close_key
 test r12d,r12d
 jnz wtz_legacy_close_root
 inc DWORD PTR [rbx+WTZ_INDEX]
 jmp wtz_legacy_enum_loop
wtz_legacy_close_root:
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_ROOT]
 call wtz_close_key
 jmp wtz_legacy_done
wtz_legacy_format:
 mov ecx,DWORD PTR [rbx+WTZ_LEGACY]
 lea rdx,[rbx+WTZ_OUTPUT]
 call boom_windows_timezone_format_bias
wtz_legacy_done:
 mov eax,r12d
 add rsp,104
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
wtz_legacy_key ENDP

; Return 0 unknown, 1 Windows key, 3 fixed GMT name already in OUTPUT.
wtz_system_key PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 lea rcx,[rbx+WTZ_DYNAMIC]
 call GetDynamicTimeZoneInformation
 cmp eax,-1
 je wtz_system_unknown
 cmp WORD PTR [rbx+WTZ_DYNAMIC+172],0
 je wtz_system_empty
 cmp BYTE PTR [rbx+WTZ_DYNAMIC+428],0
 jne wtz_system_fixed
 lea rsi,[rbx+WTZ_DYNAMIC+172]
 lea rdi,[rbx+WTZ_KEY]
 mov ecx,128
 rep movsw
 mov WORD PTR [rbx+WTZ_KEY+254],0
 mov eax,1
 jmp wtz_system_done
wtz_system_fixed:
 mov ecx,DWORD PTR [rbx+WTZ_DYNAMIC]
 lea rdx,[rbx+WTZ_OUTPUT]
 call boom_windows_timezone_format_bias
 mov eax,3
 jmp wtz_system_done
wtz_system_empty:
 cmp WORD PTR [rbx+WTZ_DYNAMIC+4],0
 jne wtz_system_legacy
 mov rcx,rbx
 call wtz_open_current
 test eax,eax
 jnz wtz_system_unknown
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 lea r8,wtz_disabled
 mov r9d,4
 lea rax,[rbx+WTZ_VALUE]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
 test eax,eax
 jnz wtz_system_registry_key
 cmp DWORD PTR [rbx+WTZ_VALUE],1
 jne wtz_system_registry_key
 mov esi,3
 jmp wtz_system_close
wtz_system_registry_key:
 xor esi,esi
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 lea r8,wtz_key_name
 mov r9d,512
 lea rax,[rbx+WTZ_KEY]
 mov QWORD PTR [rsp+32],rax
 call wtz_query
 test eax,eax
 jnz wtz_system_close
 mov WORD PTR [rbx+WTZ_KEY+510],0
 cmp WORD PTR [rbx+WTZ_KEY],0
 je wtz_system_close
 mov esi,1
wtz_system_close:
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+WTZ_REG]
 call wtz_close_key
 cmp esi,3
 je wtz_system_fixed
 mov eax,esi
 jmp wtz_system_done
wtz_system_legacy:
 mov rcx,rbx
 call wtz_legacy_key
 jmp wtz_system_done
wtz_system_unknown:
 xor eax,eax
wtz_system_done:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
wtz_system_key ENDP

wtz_region PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov ecx,16
 call GetUserGeoID
 mov ecx,eax
 mov edx,4
 lea r8,[rbx+WTZ_REGION]
 mov r9d,4
 mov DWORD PTR [rsp+32],0
 call GetGeoInfoW
 test eax,eax
 jnz wtz_region_done
 call GetUserDefaultLCID
 mov DWORD PTR [rsp+40],eax
 mov ecx,eax
 mov edx,5Ah
 lea r8,[rbx+WTZ_REGION]
 mov r9d,4
 call GetLocaleInfoW
 test eax,eax
 jnz wtz_region_done
 mov ecx,DWORD PTR [rsp+40]
 mov edx,68h
 lea r8,[rbx+WTZ_REGION]
 mov r9d,4
 call GetLocaleInfoW
 test eax,eax
 jnz wtz_region_done
 mov WORD PTR [rbx+WTZ_REGION],0
wtz_region_done:
 mov WORD PTR [rbx+WTZ_REGION+6],0
 add rsp,48
 pop rbx
 ret
wtz_region ENDP

; Parse a complete LF-terminated ASCII tzmappings row, preserving file order.
; Return positive Java ID length, 0 no match/comment, -1 malformed row.
PUBLIC boom_windows_timezone_parse_line
boom_windows_timezone_parse_line PROC FRAME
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
 lea rsi,[rbx+WTZ_LINE]
 mov r12d,DWORD PTR [rbx+WTZ_LINELEN]
 test r12d,r12d
 jz wtz_parse_no
 cmp BYTE PTR [rsi],35
 je wtz_parse_no
 cmp BYTE PTR [rsi+r12-1],13
 jne wtz_parse_start
 dec r12d
 jz wtz_parse_no
wtz_parse_start:
 cmp r12d,1022
 ja wtz_parse_bad
 cmp BYTE PTR [rsi+r12-1],58
 jne wtz_parse_bad
 xor edx,edx
 xor ecx,ecx
wtz_parse_fields:
 cmp edx,r12d
 jae wtz_parse_fields_done
 movzx eax,BYTE PTR [rsi+rdx]
 test eax,eax
 jz wtz_parse_bad
 cmp eax,127
 ja wtz_parse_bad
 cmp eax,58
 jne wtz_parse_next
 cmp ecx,4
 jae wtz_parse_bad
 mov DWORD PTR [rsp+rcx*4],edx
 inc ecx
wtz_parse_next:
 inc edx
 jmp wtz_parse_fields
wtz_parse_fields_done:
 cmp ecx,3
 je wtz_parse_three
 cmp ecx,4
 jne wtz_parse_bad
 mov r10d,DWORD PTR [rsp+4]
 mov r11d,DWORD PTR [rsp+8]
 mov edi,DWORD PTR [rsp+12]
 jmp wtz_parse_key
wtz_parse_three:
 mov r10d,DWORD PTR [rsp]
 mov r11d,DWORD PTR [rsp+4]
 mov edi,DWORD PTR [rsp+8]
wtz_parse_key:
 mov edx,DWORD PTR [rsp]
 xor ecx,ecx
wtz_parse_key_loop:
 cmp ecx,edx
 jae wtz_parse_key_end
 movzx eax,BYTE PTR [rsi+rcx]
 cmp ax,WORD PTR [rbx+WTZ_KEY+rcx*2]
 jne wtz_parse_no
 inc ecx
 jmp wtz_parse_key_loop
wtz_parse_key_end:
 cmp WORD PTR [rbx+WTZ_KEY+rcx*2],0
 jne wtz_parse_no
 inc r10d
 mov edx,r11d
 sub edx,r10d
 cmp edx,3
 jne wtz_parse_region
 cmp WORD PTR [rsi+r10],3030h
 jne wtz_parse_region
 cmp BYTE PTR [rsi+r10+2],49
 je wtz_parse_id
wtz_parse_region:
 xor ecx,ecx
wtz_parse_region_loop:
 cmp ecx,edx
 jae wtz_parse_region_end
 movzx eax,BYTE PTR [rsi+r10]
 cmp ax,WORD PTR [rbx+WTZ_REGION+rcx*2]
 jne wtz_parse_no
 inc r10d
 inc ecx
 jmp wtz_parse_region_loop
wtz_parse_region_end:
 cmp WORD PTR [rbx+WTZ_REGION+rcx*2],0
 jne wtz_parse_no
wtz_parse_id:
 inc r11d
 sub edi,r11d
 jz wtz_parse_bad
 cmp edi,1023
 ja wtz_parse_bad
 xor ecx,ecx
wtz_parse_id_loop:
 cmp ecx,edi
 jae wtz_parse_id_end
 movzx eax,BYTE PTR [rsi+r11]
 mov WORD PTR [rbx+WTZ_OUTPUT+rcx*2],ax
 inc r11d
 inc ecx
 jmp wtz_parse_id_loop
wtz_parse_id_end:
 mov WORD PTR [rbx+WTZ_OUTPUT+rcx*2],0
 mov eax,edi
 jmp wtz_parse_done
wtz_parse_no:
 xor eax,eax
 jmp wtz_parse_done
wtz_parse_bad:
 mov eax,-1
wtz_parse_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_windows_timezone_parse_line ENDP

; Path is already UTF16. Stream arbitrary file size with bounded line storage.
wtz_lookup PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 xor edi,edi
 mov edx,80000000h
 mov r8d,7
 xor r9d,r9d
 mov DWORD PTR [rsp+32],3
 mov DWORD PTR [rsp+40],80h
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je wtz_lookup_done
 mov rsi,rax
 lock inc QWORD PTR [boom_windows_timezone_owned_handles]
 mov DWORD PTR [rbx+WTZ_POS],0
 mov DWORD PTR [rbx+WTZ_COUNT],0
 mov DWORD PTR [rbx+WTZ_LINELEN],0
wtz_lookup_byte:
 mov eax,DWORD PTR [rbx+WTZ_POS]
 cmp eax,DWORD PTR [rbx+WTZ_COUNT]
 jb wtz_lookup_available
 mov rcx,rsi
 lea rdx,[rbx+WTZ_READ]
 mov r8d,4096
 lea r9,[rbx+WTZ_COUNT]
 mov QWORD PTR [rsp+32],0
 call ReadFile
 test eax,eax
 jz wtz_lookup_close
 cmp DWORD PTR [rbx+WTZ_COUNT],0
 je wtz_lookup_close
 mov DWORD PTR [rbx+WTZ_POS],0
 xor eax,eax
wtz_lookup_available:
 movzx edx,BYTE PTR [rbx+WTZ_READ+rax]
 inc DWORD PTR [rbx+WTZ_POS]
 cmp edx,10
 je wtz_lookup_line
 mov eax,DWORD PTR [rbx+WTZ_LINELEN]
 cmp eax,1023
 jae wtz_lookup_close
 mov BYTE PTR [rbx+WTZ_LINE+rax],dl
 inc DWORD PTR [rbx+WTZ_LINELEN]
 jmp wtz_lookup_byte
wtz_lookup_line:
 mov rcx,rbx
 call boom_windows_timezone_parse_line
 test eax,eax
 js wtz_lookup_close
 jz wtz_lookup_continue
 mov edi,eax
 jmp wtz_lookup_close
wtz_lookup_continue:
 mov DWORD PTR [rbx+WTZ_LINELEN],0
 jmp wtz_lookup_byte
wtz_lookup_close:
 mov rcx,rsi
 call CloseHandle
 test eax,eax
 jz wtz_lookup_close_bad
 lock dec QWORD PTR [boom_windows_timezone_owned_handles]
 jmp wtz_lookup_done
wtz_lookup_close_bad:
 mov DWORD PTR [rbx+WTZ_CLEANUP],1
wtz_lookup_done:
 mov eax,edi
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
wtz_lookup ENDP

PUBLIC boom_provider_windows_timezone_service
boom_provider_windows_timezone_service PROC FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14d,r9d
 xor esi,esi
 xor edi,edi
 xor r15d,r15d
 test rbx,rbx
 jz wtz_service_done
 cmp DWORD PTR [rbx],0
 jne wtz_service_done
 cmp QWORD PTR [rbx+16],0
 jne wtz_service_done
 cmp r14d,1
 ja wtz_service_bad
 test r13,r13
 jz wtz_service_bad
 cmp DWORD PTR [r13],04D5A5457h
 jne wtz_service_bad
 cmp DWORD PTR [r13+4],1
 jne wtz_service_bad
 cmp DWORD PTR [r13+8],48
 jne wtz_service_bad
 cmp DWORD PTR [r13+12],0
 jne wtz_service_bad
 cmp QWORD PTR [r13+16],0
 je wtz_service_bad
 cmp QWORD PTR [r13+24],0
 je wtz_service_bad
 cmp QWORD PTR [r13+32],0
 je wtz_service_bad
 test r14d,r14d
 jnz wtz_service_allocate
 test r12,r12
 jz wtz_service_bad
 mov rdi,QWORD PTR [r12]
 test rdi,rdi
 jz wtz_service_done
 mov rax,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz wtz_service_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+32]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz wtz_service_done
 mov eax,DWORD PTR [r13+40]
 mov rdi,QWORD PTR [rdi+rax]
 mov rax,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz wtz_service_bad
 cmp QWORD PTR [rdi-8],264
 jne wtz_service_bad
 cmp DWORD PTR [rdi-20],0
 jne wtz_service_bad
 mov rax,QWORD PTR [r12]
 mov ecx,DWORD PTR [r13+44]
 movzx ecx,BYTE PTR [rax+rcx]
 cmp ecx,1
 ja wtz_service_bad
 mov rax,QWORD PTR [rdi-16]
 test ecx,ecx
 jz wtz_service_units
 test al,1
 jnz wtz_service_bad
 shr rax,1
wtz_service_units:
 cmp rax,32751
 ja wtz_service_zero
 mov DWORD PTR [rsp+32],eax
 mov DWORD PTR [rsp+36],ecx
wtz_service_allocate:
 call GetProcessHeap
 mov rsi,rax
 test rsi,rsi
 jz wtz_service_zero
 mov rcx,rsi
 mov edx,8
 mov r8d,WTZ_BYTES
 call HeapAlloc
 mov r12,rax
 test r12,r12
 jz wtz_service_zero
 lock inc QWORD PTR [boom_windows_timezone_owned_buffers]
 test r14d,r14d
 jnz wtz_service_offset
 mov r9d,DWORD PTR [rsp+32]
 xor ecx,ecx
wtz_service_copy_home:
 cmp ecx,r9d
 jae wtz_service_suffix
 cmp DWORD PTR [rsp+36],0
 jne wtz_service_wide
 movzx eax,BYTE PTR [rdi+rcx]
 jmp wtz_service_home_char
wtz_service_wide:
 movzx eax,WORD PTR [rdi+rcx*2]
wtz_service_home_char:
 mov WORD PTR [r12+rcx*2],ax
 inc ecx
 jmp wtz_service_copy_home
wtz_service_suffix:
 lea rdx,wtz_suffix
 xor eax,eax
wtz_service_suffix_loop:
 mov r8w,WORD PTR [rdx+rax*2]
 mov WORD PTR [r12+rcx*2],r8w
 inc eax
 inc ecx
 test r8w,r8w
 jnz wtz_service_suffix_loop
 mov rcx,r12
 call wtz_system_key
 test eax,eax
 jz wtz_service_release
 cmp eax,3
 je wtz_service_output_length
 mov rcx,r12
 call wtz_region
 mov rcx,r12
 call wtz_lookup
 test eax,eax
 jnz wtz_service_factory
wtz_service_offset:
 mov rcx,r12
 call wtz_active_bias
 mov ecx,eax
 lea rdx,[r12+WTZ_OUTPUT]
 call boom_windows_timezone_format_bias
 jmp wtz_service_factory
wtz_service_output_length:
 xor eax,eax
wtz_service_length_loop:
 cmp WORD PTR [r12+WTZ_OUTPUT+rax*2],0
 je wtz_service_factory
 inc eax
 cmp eax,1024
 jb wtz_service_length_loop
 jmp wtz_service_release
wtz_service_factory:
 mov r9d,eax
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+24]
 lea r8,[r12+WTZ_OUTPUT]
 cmp DWORD PTR [r12+WTZ_CLEANUP],0
 jne wtz_service_release
 call boom_java_property_copy
 mov r15,rax
wtz_service_release:
 mov edi,DWORD PTR [r12+WTZ_CLEANUP]
 mov rcx,rsi
 xor edx,edx
 mov r8,r12
 call HeapFree
 test eax,eax
 jz wtz_service_cleanup_bad
 lock dec QWORD PTR [boom_windows_timezone_owned_buffers]
 test edi,edi
 jnz wtz_service_cleanup_bad
 jmp wtz_service_result
wtz_service_cleanup_bad:
 cmp DWORD PTR [rbx],0
 jne wtz_service_zero
 cmp QWORD PTR [rbx+16],0
 jne wtz_service_zero
 mov DWORD PTR [rbx],20
 jmp wtz_service_zero
wtz_service_bad:
 mov DWORD PTR [rbx],7
wtz_service_zero:
 xor r15d,r15d
wtz_service_result:
 cmp DWORD PTR [rbx],0
 jne wtz_service_zero_return
 cmp QWORD PTR [rbx+16],0
 je wtz_service_done
wtz_service_zero_return:
 xor r15d,r15d
wtz_service_done:
 mov rax,r15
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_provider_windows_timezone_service ENDP
