; Win64 JNA read-only CPU, display and performance counter registry calls.
; The module reader prevents unloading while the OS export is checked.
; Registry calls are serialized separately. No key or Java addresses
; leave the owner table or appear in the diagnostic report.
EXTERN RegOpenKeyExW:PROC
EXTERN RegCloseKey:PROC
EXTERN RegQueryInfoKeyW:PROC
EXTERN RegEnumKeyExW:PROC
EXTERN RegQueryValueExW:PROC

JRG_SELECT MACRO
 LOCAL other
 cmp eax,JRG_ADVAPI_INDEX
 jne other
 mov rcx,rbx
 mov rdx,[rdi+JII_NAME]
 call jna_text
 test rax,rax
 jz jii_bad
 mov rcx,rax
 call jrg_lookup
 test eax,eax
 jz jii_unknown
 lock dec jii_requests
 mov rcx,rbx
 mov edx,eax
 mov r8,[rsi+24]
 mov r9,r13
 mov [rsp+32],r14
 call boom_jna_registry
 jmp jii_done
other:
ENDM

.const
jrg_open_name BYTE "RegOpenKeyExW",0
jrg_close_name BYTE "RegCloseKey",0
jrg_query_name BYTE "RegQueryInfoKeyW",0
jrg_enum_name BYTE "RegEnumKeyExW",0
jrg_value_name BYTE "RegQueryValueExW",0
jrg_vendor BYTE "VendorIdentifier",0
jrg_brand BYTE "ProcessorNameString",0
jrg_identifier BYTE "Identifier",0
jrg_mhz BYTE "~MHz",0
jrg_adapter BYTE "HardwareInformation.AdapterString",0
jrg_description BYTE "DriverDesc",0
jrg_provider BYTE "ProviderName",0
jrg_driver BYTE "DriverVersion",0
jrg_video_qword BYTE "HardwareInformation.qwMemorySize",0
jrg_video_dword BYTE "HardwareInformation.MemorySize",0
jrg_disabled BYTE "Disable Performance Counters",0
jrg_perf_os BYTE "system\currentcontrolset\services\perfos\performance",0
jrg_perf_proc BYTE "system\currentcontrolset\services\perfproc\performance",0
jrg_perf_disk BYTE "system\currentcontrolset\services\perfdisk\performance",0
ALIGN 8
jrg_names QWORD OFFSET jrg_open_name,OFFSET jrg_close_name,OFFSET jrg_query_name,OFFSET jrg_enum_name,OFFSET jrg_value_name,0
jrg_values QWORD OFFSET jrg_vendor,OFFSET jrg_brand,OFFSET jrg_identifier,OFFSET jrg_mhz,0
jrg_display_values QWORD OFFSET jrg_adapter,OFFSET jrg_description,OFFSET jrg_provider
 QWORD OFFSET jrg_driver,OFFSET jrg_video_qword,OFFSET jrg_video_dword,0
jrg_counter_paths QWORD OFFSET jrg_perf_os,OFFSET jrg_perf_proc,OFFSET jrg_perf_disk,0
jrg_counter_values QWORD OFFSET jrg_disabled,0
jrg_arity DWORD 5,1,12,8,6
jrg_path BYTE "hardware\description\system\centralprocessor"
JRG_CHARS EQU ($-jrg_path)
jrg_display_path BYTE "system\currentcontrolset\control\class\{4d36e968-e325-11ce-bfc1-08002be10318}",92
JRG_DISPLAY_CHARS EQU ($-jrg_display_path)
JRG_CPU EQU 1
JRG_DISPLAY_ROOT EQU 2
JRG_DISPLAY_DEVICE EQU 3
JRG_COUNTER EQU 4
JRG_CAP EQU 64
.data
ALIGN 8
jrg_lock QWORD 0
jrg_keys QWORD JRG_CAP DUP(0)
; Parallel slots so the Win32 handles and their lifetime remain unchanged.
jrg_kinds QWORD JRG_CAP DUP(0)
JRG_KIND_OFFSET EQU (jrg_kinds-jrg_keys)
PUBLIC boom_jna_registry_report
boom_jna_registry_report DWORD 04745524Ah,2,160,JRG_CAP
jrg_requests DWORD 0
jrg_completed DWORD 0
jrg_invalid DWORD 0
jrg_unsupported DWORD 0
jrg_resolved DWORD 0
jrg_acquired DWORD 0
jrg_retired DWORD 0
jrg_borrowed DWORD 0
jrg_returned DWORD 0
jrg_open_calls DWORD 0
jrg_opened DWORD 0
jrg_open_errors DWORD 0
jrg_close_calls DWORD 0
jrg_closed DWORD 0
jrg_close_errors DWORD 0
jrg_drained DWORD 0
jrg_live DWORD 0
jrg_peak DWORD 0
jrg_drain_errors DWORD 0
jrg_last_status DWORD 0
jrg_bad_spans DWORD 0
jrg_rejected_keys DWORD 0
jrg_queries DWORD 0
jrg_enums DWORD 0
jrg_enum_success DWORD 0
jrg_cleanup_errors DWORD 0
jrg_last_op DWORD 0
jrg_stage DWORD 0
jrg_value_sizes DWORD 0
jrg_value_reads DWORD 0
jrg_size_success DWORD 0
jrg_read_success DWORD 0
jrg_value_more_data DWORD 0
jrg_value_missing DWORD 0
jrg_value_errors DWORD 0
jrg_rejected_names DWORD 0
.code

; RCX UTF-16 string, EDX units. Compare the entire export name.
jrg_lookup PROC PRIVATE
 lea r8,jrg_names
 jmp jrg_match
jrg_lookup ENDP

; Match the complete Java string against a zero-terminated ASCII table.
; Match a complete UTF-16 input against a zero-terminated ASCII table.
; Only the lower-case service paths allow ASCII case folding.
JRG_MATCH_TABLE MACRO fold
 LOCAL jrg_next_name,jrg_compare,jrg_end,jrg_lookup_done,jrg_miss,jrg_other,jrg_equal
 xor eax,eax
jrg_next_name:
 mov r9,[r8+rax*8]
 test r9,r9
 jz jrg_miss
 inc eax
 xor r10d,r10d
jrg_compare:
 movzx r11d,BYTE PTR [r9+r10]
 cmp r10d,edx
 je jrg_end
 test r11d,r11d
 jz jrg_other
 cmp r11w,[rcx+r10*2]
 IF fold
  je jrg_equal
  cmp r11d,97
  jb jrg_other
  cmp r11d,122
  ja jrg_other
  sub r11d,32
  cmp r11w,[rcx+r10*2]
 ENDIF
 jne jrg_other
jrg_equal:
 inc r10d
 jmp jrg_compare
jrg_end:
 test r11d,r11d
 jz jrg_lookup_done
jrg_other:
 jmp jrg_next_name
jrg_miss:
 xor eax,eax
jrg_lookup_done:
ENDM

jrg_match PROC PRIVATE
 JRG_MATCH_TABLE 0
 ret
jrg_match ENDP

; The caller checked the byte length. Exclude the final UTF-16 zero.
jrg_counter_path PROC PRIVATE
 cmp WORD PTR [rcx+rdx-2],0
 jne jrg_counter_reject
 shr edx,1
 dec edx
 lea r8,jrg_counter_paths
 JRG_MATCH_TABLE 1
 test eax,eax
 jz jrg_counter_reject
 mov eax,JRG_COUNTER
 ret
jrg_counter_reject:
 xor eax,eax
 ret
jrg_counter_path ENDP

; R8D selects the value table of the owned key. No values at the display root.
; RDX includes the terminating UTF-16 zero.
jrg_allowed_value PROC PRIVATE
 xor eax,eax
 cmp rdx,4
 jb jrg_bad_name
 cmp rdx,65536
 ja jrg_bad_name
 test edx,1
 jnz jrg_bad_name
 cmp WORD PTR [rcx+rdx-2],0
 jne jrg_bad_name
 shr edx,1
 dec edx
 cmp r8d,JRG_CPU
 je jrg_cpu_table
 cmp r8d,JRG_COUNTER
 je jrg_counter_table
 cmp r8d,JRG_DISPLAY_DEVICE
 jne jrg_bad_name
 lea r8,jrg_display_values
 jmp jrg_match
jrg_counter_table:
 lea r8,jrg_counter_values
 jmp jrg_match
jrg_cpu_table:
 lea r8,jrg_values
 jmp jrg_match
jrg_bad_name:
 ret
jrg_allowed_value ENDP

; Classify the complete leased path before calling RegOpenKeyExW.
; Only ASCII A-Z is case folded. No implicit prefixes or service subkeys.
jrg_allowed PROC PRIVATE
 test rdx,1
 jnz jrg_bad_path
 cmp rdx,2*(JRG_CHARS+1)
 jb jrg_bad_path
 cmp rdx,2*(JRG_DISPLAY_CHARS+1)
 jae jrg_display_width
 movzx eax,WORD PTR [rcx]
 or eax,32
 cmp eax,115
 je jrg_counter_path
 cmp rdx,2*(JRG_CHARS+12)
 ja jrg_bad_path
 lea r8,jrg_path
 mov eax,JRG_CHARS
 jmp jrg_terminator
jrg_display_width:
 cmp rdx,2*(JRG_DISPLAY_CHARS+1)
 je jrg_display_prefix
 cmp rdx,2*(JRG_DISPLAY_CHARS+5)
 jne jrg_bad_path
jrg_display_prefix:
 lea r8,jrg_display_path
 mov eax,JRG_DISPLAY_CHARS
jrg_terminator:
 cmp WORD PTR [rcx+rdx-2],0
 jne jrg_bad_path
 xor r9d,r9d
jrg_prefix:
 movzx r10d,WORD PTR [rcx+r9*2]
 lea r11d,[r10-65]
 cmp r11d,25
 ja jrg_folded
 add r10d,32
jrg_folded:
 movzx r11d,BYTE PTR [r8+r9]
 cmp r10d,r11d
 jne jrg_bad_path
 inc r9d
 cmp r9d,eax
 jb jrg_prefix
 shr edx,1
 dec edx
 cmp eax,JRG_CHARS
 je jrg_cpu_path
 ; The original display reader enumerates the class root and opens 0xxx keys.
 mov eax,JRG_DISPLAY_ROOT
 cmp r9d,edx
 je jrg_path_done
 cmp WORD PTR [rcx+r9*2],48
 jne jrg_bad_path
 mov eax,JRG_DISPLAY_DEVICE
 jmp jrg_digit
jrg_cpu_path:
 mov eax,JRG_CPU
 cmp r9d,edx
 je jrg_path_done
 cmp WORD PTR [rcx+r9*2],92
 jne jrg_bad_path
 inc r9d
 cmp r9d,edx
 je jrg_path_done
jrg_digit:
 movzx r10d,WORD PTR [rcx+r9*2]
 sub r10d,48
 cmp r10d,9
 ja jrg_bad_path
 inc r9d
 cmp r9d,edx
 jb jrg_digit
jrg_path_done:
 ret
jrg_bad_path:
 xor eax,eax
 ret
jrg_allowed ENDP

; Return the address of a matching owned slot, or a free slot for zero.
; Caller holds jrg_lock.
jrg_slot PROC PRIVATE
 lea rax,jrg_keys
 mov edx,JRG_CAP
jrg_find:
 cmp [rax],rcx
 je jrg_found
 add rax,8
 dec edx
 jnz jrg_find
 xor eax,eax
jrg_found:
 ret
jrg_slot ENDP

; Win32 status is returned in EAX. EDX signals an adapter error, never
; a Win32 result. The caller lends us both input and output spans.
jrg_open PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rsi,rdx
 mov edi,r9d
 mov eax,80000002h
 cmp rcx,rax
 je jrg_root
 cdqe
 cmp rcx,rax
 jne jrg_deny
jrg_root:
 mov eax,edi
 and eax,0FFFFFCFFh
 cmp eax,20019h
 jne jrg_deny
 mov eax,edi
 and eax,300h
 cmp eax,300h
 je jrg_deny
 mov rcx,rsi
 mov rdx,r8
 call jrg_allowed
 test eax,eax
 jz jrg_deny
 mov [rsp+48],rax
 xor ecx,ecx
 call jrg_slot
 test rax,rax
 jz jrg_deny
 mov rbx,rax
 lea rax,[rsp+40]
 mov [rsp+32],rax
 mov QWORD PTR [rsp+40],0
 mov ecx,80000002h
 movsxd rcx,ecx
 mov rdx,rsi
 xor r8d,r8d
 mov r9d,edi
 inc jrg_open_calls
 call RegOpenKeyExW
 test eax,eax
 jnz jrg_os_error
 mov rdx,[rsp+40]
 mov [rbx],rdx
 mov rcx,[rsp+48]
 mov [rbx+JRG_KIND_OFFSET],rcx
 mov rcx,[rsp+128]
 mov [rcx],rdx
 inc jrg_opened
 inc jrg_live
 mov edx,jrg_live
 cmp edx,jrg_peak
 jbe jrg_open_return
 mov jrg_peak,edx
 jmp jrg_open_return
jrg_os_error:
 inc jrg_open_errors
jrg_open_return:
 xor edx,edx
 jmp jrg_open_done
jrg_deny:
 inc jrg_rejected_keys
 mov edx,20
 xor eax,eax
jrg_open_done:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
jrg_open ENDP

; RCX points to an occupied slot. A failed OS close keeps its owner.
jrg_close PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rcx,[rcx]
 inc jrg_close_calls
 call RegCloseKey
 test eax,eax
 jnz jrg_close_error
 mov QWORD PTR [rbx],0
 mov QWORD PTR [rbx+JRG_KIND_OFFSET],0
 dec jrg_live
 inc jrg_closed
 jmp jrg_close_done
jrg_close_error:
 inc jrg_close_errors
jrg_close_done:
 add rsp,32
 pop rbx
 ret
jrg_close ENDP

; Called after stopping new library readers, before unloading libraries.
PUBLIC boom_jna_registry_drain
boom_jna_registry_drain PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rcx,jrg_lock
 call AcquireSRWLockExclusive
 lea rsi,jrg_keys
 mov edi,JRG_CAP
 xor ebx,ebx
jrg_drain_loop:
 cmp QWORD PTR [rsi],0
 je jrg_drain_next
 mov rcx,rsi
 call jrg_close
 test eax,eax
 jnz jrg_drain_error
 inc jrg_drained
 jmp jrg_drain_next
jrg_drain_error:
 inc jrg_drain_errors
 mov ebx,eax
jrg_drain_next:
 add rsi,8
 dec edi
 jnz jrg_drain_loop
 lea rcx,jrg_lock
 call ReleaseSRWLockExclusive
 mov eax,ebx
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_registry_drain ENDP

; Hardware key enumeration needs only the number of children and the
; maximum name length. Keep reserved and unused arguments null.
jrg_query PROC PRIVATE FRAME
 sub rsp,104
 .allocstack 104
 .endprolog
 mov [rsp+32],rdx
 mov [rsp+40],r8
 xor edx,edx
 xor r8d,r8d
 xor r9d,r9d
 mov [rsp+48],rdx
 mov [rsp+56],rdx
 mov [rsp+64],rdx
 mov [rsp+72],rdx
 mov [rsp+80],rdx
 mov [rsp+88],rdx
 inc jrg_queries
 call RegQueryInfoKeyW
 add rsp,104
 ret
jrg_query ENDP

; RCX owned key, EDX index, R8 checked char[], R9 leased DWORD.
jrg_enum PROC PRIVATE FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 xor eax,eax
 mov [rsp+32],rax
 mov [rsp+40],rax
 mov [rsp+48],rax
 mov [rsp+56],rax
 inc jrg_enums
 call RegEnumKeyExW
 test eax,eax
 jnz jrg_enum_done
 inc jrg_enum_success
jrg_enum_done:
 add rsp,72
 ret
jrg_enum ENDP

; RCX owned key, RDX checked UTF-16 value, R8 type DWORD, R9 size DWORD.
; The last two arguments are a leased destination (or NULL) and its
; byte capacity. Win32 sees a private copy of the checked byte count.
jrg_value PROC PRIVATE FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov [rsp+48],r9
 mov rax,[rsp+112]
 mov [rsp+32],rax
 test rax,rax
 jz jrg_value_size
 mov eax,[r9]
 cmp rax,[rsp+120]
 ja jrg_value_overflow
 inc jrg_value_reads
 jmp jrg_value_call
jrg_value_size:
 inc jrg_value_sizes
jrg_value_call:
 mov [rsp+56],eax
 lea rax,[rsp+56]
 mov [rsp+40],rax
 mov r9,r8
 xor r8d,r8d
 call RegQueryValueExW
 mov rdx,[rsp+48]
 mov r8d,[rsp+56]
 mov [rdx],r8d
 test eax,eax
 jnz jrg_value_error
 cmp QWORD PTR [rsp+112],0
 je jrg_size_ok
 inc jrg_read_success
 jmp jrg_value_status
jrg_size_ok:
 inc jrg_size_success
 jmp jrg_value_status
jrg_value_error:
 cmp eax,234
 je jrg_more_data
 cmp eax,2
 je jrg_missing
 inc jrg_value_errors
 jmp jrg_value_status
jrg_more_data:
 inc jrg_value_more_data
 jmp jrg_value_status
jrg_missing:
 inc jrg_value_missing
jrg_value_status:
 xor edx,edx
 jmp jrg_value_done
jrg_value_overflow:
 inc jrg_bad_spans
 xor eax,eax
 mov edx,20
jrg_value_done:
 add rsp,72
 ret
jrg_value ENDP

IFNDEF JRG_OWNER_TEST
; Four initialized Job128 records are retained until all output is
; published. A nonzero token must be released even on a bad span.
JRG_BORROW MACRO pos, pointer, bytes, mode
 lea rcx,[rsp+pos]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],pointer
 mov QWORD PTR [rcx+16],bytes
 mov DWORD PTR [rcx+68],mode
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+pos+48],0
 je jrg_span_error
 inc jrg_borrowed
 test eax,eax
 jnz jrg_span_error
 cmp QWORD PTR [rsp+pos+40],pointer
 jne jrg_span_error
 cmp QWORD PTR [rsp+pos+88],bytes
 jne jrg_span_error
 cmp QWORD PTR [rsp+pos+56],0
 je jrg_span_error
ENDM

JRG_RELEASE MACRO pos
 LOCAL released, done
 lea rcx,[rsp+pos]
 cmp QWORD PTR [rcx+48],0
 je done
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jz released
 inc jrg_cleanup_errors
 mov DWORD PTR [rsp+44],20
 jmp done
released:
 inc jrg_returned
done:
ENDM

JRG_ARG MACRO idx, layout
 mov rcx,[rsi+8*idx]
 lea rdx,layout
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jrg_malformed
ENDM

JRG_OUTPUT MACRO idx, target, bytes
 JRG_ARG idx,boom_layout26938
 cmp QWORD PTR [rax+16],bytes
 jne jrg_shape
 mov target,[rax+8]
 test target,target
 jz jrg_malformed
 test target,bytes-1
 jnz jrg_malformed
ENDM

; RCX Context32, EDX operation, R8 Object[]. Hold jrg_lock throughout.
; Win32 receives only owned keys and checked destinations.
jrg_dispatch PROC PRIVATE FRAME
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
 sub rsp,608
 .allocstack 608
 .endprolog
 mov rbx,rcx
 mov r12d,edx
 mov rsi,r8
 lea rdi,[rsp+80]
 mov ecx,64
 xor eax,eax
 rep stosq
 mov [rsp+40],eax
 mov jrg_stage,1
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jrg_malformed
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jrg_malformed
 lea rdx,jrg_arity
 mov eax,[rdx+r12*4-4]
 cmp [rsi-20],eax
 jne jrg_shape
 shl rax,3
 cmp [rsi-16],rax
 jne jrg_malformed
 mov jrg_stage,2
 JRG_ARG 0,boom_layout26965
 mov rcx,[rax]
 test rcx,rcx
 jz jrg_reject_key
 mov [rsp+48],rcx
 cmp r12d,1
 je jrg_do_open
 call jrg_slot
 test rax,rax
 jz jrg_reject_key
 mov rdi,rax
 cmp r12d,2
 je jrg_do_close
 ; Performance keys permit value lookup and close only.
 cmp DWORD PTR [rdi+JRG_KIND_OFFSET],JRG_COUNTER
 jne jrg_metadata
 cmp r12d,5
 jne jrg_reject_key
 jmp jrg_do_value
jrg_metadata:
 cmp r12d,3
 je jrg_do_query
 cmp r12d,4
 je jrg_do_enum
 jmp jrg_do_value

jrg_do_open:
 mov jrg_stage,3
 JRG_ARG 1,boom_layout26963
 mov r13,[rax+16]
 mov r14,[rax+24]
 test r13,r13
 jz jrg_malformed
 test r13b,1
 jnz jrg_malformed
 cmp r14,2
 jb jrg_malformed
 cmp r14,65536
 ja jrg_shape
 mov jrg_stage,4
 JRG_ARG 2,JII_INTEGER
 cmp DWORD PTR [rax+JII_I32],0
 jne jrg_shape
 JRG_ARG 3,JII_INTEGER
 mov eax,[rax+JII_I32]
 mov [rsp+56],eax
 mov jrg_stage,5
 JRG_OUTPUT 4,r15,8
 mov jrg_stage,6
 JRG_BORROW 80,r13,r14,1
 JRG_BORROW 208,r15,8,2
 mov jrg_stage,7
 mov rcx,[rsp+48]
 mov rdx,r13
 mov r8,r14
 mov r9d,[rsp+56]
 mov [rsp+32],r15
 call jrg_open
 jmp jrg_dispatch_return
jrg_do_close:
 mov jrg_stage,8
 mov rcx,rdi
 call jrg_close
 jmp jrg_dispatch_os
jrg_do_query:
 mov jrg_stage,9
 mov rax,[rsi+8]
 or rax,[rsi+16]
 or rax,[rsi+24]
 or rax,[rsi+48]
 or rax,[rsi+56]
 or rax,[rsi+64]
 or rax,[rsi+72]
 or rax,[rsi+80]
 or rax,[rsi+88]
 jnz jrg_shape
 JRG_OUTPUT 4,r13,4
 JRG_OUTPUT 5,r15,4
 cmp r13,r15
 je jrg_malformed
 mov jrg_stage,10
 JRG_BORROW 80,r13,4,2
 JRG_BORROW 208,r15,4,2
 mov rcx,[rdi]
 mov rdx,r13
 mov r8,r15
 call jrg_query
 jmp jrg_dispatch_os
jrg_do_enum:
 mov jrg_stage,11
 mov rax,[rsi+32]
 or rax,[rsi+40]
 or rax,[rsi+48]
 or rax,[rsi+56]
 jnz jrg_shape
 JRG_ARG 1,JII_INTEGER
 mov eax,[rax+JII_I32]
 mov [rsp+60],eax
 JRG_OUTPUT 3,r15,4
 mov r14,[rsi+16]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz jrg_malformed
 cmp QWORD PTR [r14-8],261
 jne jrg_shape
 cmp DWORD PTR [r14-20],0
 jne jrg_malformed
 mov jrg_stage,12
 JRG_BORROW 80,r15,4,2
 mov eax,[r15]
 test eax,eax
 jz jrg_shape
 shl rax,1
 cmp rax,[r14-16]
 ja jrg_span_error
 mov rcx,[rdi]
 mov edx,[rsp+60]
 mov r8,r14
 mov r9,r15
 call jrg_enum
 jmp jrg_dispatch_os
jrg_do_value:
 mov jrg_stage,13
 JRG_ARG 2,JII_INTEGER
 cmp DWORD PTR [rax+JII_I32],0
 jne jrg_shape
 JRG_ARG 1,boom_layout26963
 mov r13,[rax+16]
 mov r14,[rax+24]
 test r13,r13
 jz jrg_malformed
 test r13b,1
 jnz jrg_malformed
 cmp r14,4
 jb jrg_shape
 cmp r14,65536
 ja jrg_shape
 JRG_OUTPUT 3,r15,4
 JRG_OUTPUT 5,r12,4
 cmp r15,r12
 je jrg_malformed
 mov jrg_stage,14
 JRG_BORROW 80,r13,r14,1
 mov rcx,r13
 mov rdx,r14
 mov r8d,[rdi+JRG_KIND_OFFSET]
 call jrg_allowed_value
 test eax,eax
 jz jrg_reject_name
 JRG_BORROW 208,r15,4,2
 JRG_BORROW 336,r12,4,3
 xor r14d,r14d
 cmp QWORD PTR [rsi+32],0
 jne jrg_value_buffer
 xor esi,esi
 jmp jrg_value_ready
jrg_value_buffer:
 mov jrg_stage,15
 JRG_ARG 4,boom_layout26938
 mov r14,[rax+8]
 mov rsi,[rax+16]
 test r14,r14
 jz jrg_malformed
 test rsi,rsi
 jle jrg_shape
 JRG_BORROW 464,r14,rsi,2
jrg_value_ready:
 mov jrg_stage,16
 mov rcx,[rdi]
 mov rdx,r13
 mov r8,r15
 mov r9,r12
 mov [rsp+32],r14
 mov [rsp+40],rsi
 call jrg_value
 jmp jrg_dispatch_return
jrg_reject_name:
 inc jrg_rejected_names
 jmp jrg_shape
jrg_dispatch_os:
 xor edx,edx
 jmp jrg_dispatch_return
jrg_reject_key:
 inc jrg_rejected_keys
 jmp jrg_shape
jrg_span_error:
 inc jrg_bad_spans
jrg_shape:
 mov edx,20
 jmp jrg_dispatch_fail
jrg_malformed:
 mov edx,7
jrg_dispatch_fail:
 xor eax,eax
jrg_dispatch_return:
 mov [rsp+40],eax
 mov [rsp+44],edx
 JRG_RELEASE 464
 JRG_RELEASE 336
 JRG_RELEASE 208
 JRG_RELEASE 80
 mov eax,[rsp+40]
 mov edx,[rsp+44]
 add rsp,608
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jrg_dispatch ENDP

; RCX Context32, EDX operation, R8 Object[], R9 checked library, fifth
; argument Function.peer. Never call through a pointer supplied by Java.
PUBLIC boom_jna_registry
boom_jna_registry PROC FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov r12d,edx
 mov rsi,r8
 mov r13,r9
 xor r14d,r14d
 mov edi,7
 lock inc jrg_requests
 lea eax,[r12-1]
 cmp eax,4
 ja jrg_fault
 lea rcx,[jsl_names+8+48*(JRG_ADVAPI_INDEX-1)]
 call GetModuleHandleW
 test rax,rax
 jz jrg_fault
 cmp rax,r13
 jne jrg_fault
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jrg_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jrg_library:
 cmp [rdx+rcx*8],r13
 je jrg_borrow
 inc ecx
 cmp ecx,64
 jb jrg_library
 jmp jrg_unlock
jrg_stopping:
 mov edi,20
 jmp jrg_unlock
jrg_borrow:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jrg_acquired
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,r13
 lea rdx,jrg_names
 mov rdx,[rdx+r12*8-8]
 call GetProcAddress
 test rax,rax
 jz jrg_retire
 cmp rax,[rsp+144]
 jne jrg_retire
 lea rcx,jrg_lock
 call AcquireSRWLockExclusive
 inc jrg_resolved
 mov jrg_last_op,r12d
 mov rcx,rbx
 mov edx,r12d
 mov r8,rsi
 call jrg_dispatch
 mov r14d,eax
 mov edi,edx
 mov jrg_last_status,eax
 lea rcx,jrg_lock
 call ReleaseSRWLockExclusive
jrg_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jrg_retired
 dec jsl_busy
 dec QWORD PTR [r15]
 jnz jrg_unlock
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jrg_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 test edi,edi
 jnz jrg_fault
 lock inc jrg_completed
 mov eax,r14d
 jmp jrg_done
jrg_fault:
 cmp edi,7
 jne jrg_unknown
 lock inc jrg_invalid
 jmp jrg_context
jrg_unknown:
 lock inc jrg_unsupported
jrg_context:
 cmp DWORD PTR [rbx],0
 jne jrg_zero
 cmp QWORD PTR [rbx+16],0
 jne jrg_zero
 mov DWORD PTR [rbx],edi
jrg_zero:
 xor eax,eax
jrg_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_registry ENDP
ENDIF
