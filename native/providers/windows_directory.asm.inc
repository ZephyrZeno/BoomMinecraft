; Original Windows NIO directory natives. Actual Source-bound FirstFile layout.
; Native buffers are borrowed from the retained Owner; no page-padding scans.
; No collection overlaps native calls under the current explicit/quiescent GC.
EXTERN boom_heap_ptr:QWORD
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC
EXTERN boom_object_new:PROC
EXTERN boom_class_ensure32:PROC
EXTERN boom_exception_set32:PROC
EXTERN boom_runtime_type_map:BYTE
EXTERN boom_java_property_copy:PROC
EXTERN boom_java_platform_properties_pool:BYTE
EXTERN boom_provider_owned_unsafe_pool:BYTE
EXTERN boom_windows_nio_dispatcher_pool:BYTE
EXTERN FindFirstFileW:PROC
EXTERN FindNextFileW:PROC
.code
; Context32+24 is opaque execution metadata, preserved rather than rejected.
wdr_throw_error PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,72
 .allocstack 72
 .endprolog
 mov rbx,rcx
 mov esi,edx
 mov rdi,r8
 cmp DWORD PTR [rbx],0
 jne wdrt_done
 cmp QWORD PTR [rbx+16],0
 jne wdrt_done
 cmp QWORD PTR [rdi],0
 jne wdrt_busy
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+48],rax
 lea rcx,WDR_EXCEPTION_CLASS
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz wdrt_ensure_error
 cmp DWORD PTR [rbx],0
 jne wdrt_done
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,WDR_EXCEPTION_LAYOUT
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz wdrt_done
 mov QWORD PTR [rdi],rax
 mov QWORD PTR [rsp+32],rax
 movsxd rax,esi
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call WDR_EXCEPTION_CTOR
 cmp DWORD PTR [rbx],0
 jne wdrt_clear
 mov rax,QWORD PTR [rsp+48]
 mov QWORD PTR [rbx+4],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi]
 lea r8,boom_runtime_type_map
 lea r9,WDR_THROWABLE_TYPE
 call boom_exception_set32
wdrt_clear:
 mov QWORD PTR [rdi],0
 jmp wdrt_done
wdrt_ensure_error:
 cmp DWORD PTR [rbx],0
 jne wdrt_done
wdrt_busy:
 mov DWORD PTR [rbx],20
wdrt_done:
 mov eax,DWORD PTR [rbx]
 add rsp,72
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
wdr_throw_error ENDP

; Undo a newly opened, unpublished result; no caller owns this handle yet.
wdr_rollback_handle PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 mov rcx,rbx
 call wdr_close_locked
 mov DWORD PTR [rsp+32],eax
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,DWORD PTR [rsp+32]
 add rsp,48
 pop rbx
 ret
wdr_rollback_handle ENDP

; (Context32 RCX, original argv RDX, exact Pool64 R8, operation R9D)
; 0 FindFirstFile0,1 FindFirstFile1,2 FindNextFile0,3 FindClose.
PUBLIC boom_windows_directory_service
boom_windows_directory_service PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,712
 .allocstack 712
 .endprolog
 ; Native find data48..639, root pointer640, saved origin648, firstOOP656,
 ; output pointer664, held-row pointer672, new-handle flag680, nameUnits684.
 mov rbx,rcx
 mov r12,rdx
 mov ebp,r9d
 xor r14d,r14d
 xor esi,esi
 test rbx,rbx
 jz wdrs_done
 cmp DWORD PTR [rbx],0
 jne wdrs_done
 cmp QWORD PTR [rbx+16],0
 jne wdrs_done
 test r12,r12
 jz wdrs_bad
 lea rax,boom_windows_directory_pool
 cmp r8,rax
 jne wdrs_bad
 cmp DWORD PTR [r8],050524457h
 jne wdrs_bad
 cmp DWORD PTR [r8+4],1
 jne wdrs_bad
 cmp DWORD PTR [r8+8],64
 jne wdrs_bad
 cmp ebp,4
 jae wdrs_bad
 lea rax,boom_windows_nio_dispatcher_pool
 cmp DWORD PTR [rax],044494E57h
 jne wdrs_bad
 cmp DWORD PTR [rax+4],1
 jne wdrs_bad
 cmp DWORD PTR [rax+12],1
 jne wdrs_unready
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+648],rax
 mov QWORD PTR [rsp+672],0
 mov DWORD PTR [rsp+680],0
 test ebp,ebp
 jnz wdrs_checked_object
 mov rdx,QWORD PTR [r12+8]
 mov QWORD PTR [rsp+656],rdx
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz wdrs_bad
 mov rcx,QWORD PTR [rsp+656]
 lea rdx,WDR_FIRST_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz wdrs_done
wdrs_checked_object:
 call wdr_claim
 test rax,rax
 jz wdrs_unready
 mov rsi,rax
 mov QWORD PTR [rsp+640],rdx
 mov DWORD PTR [rsi+140],ebp
 mov DWORD PTR [rsi+156],20
 cmp ebp,3
 je wdrs_lookup
 lea rax,boom_provider_owned_unsafe_pool
 cmp DWORD PTR [rax],04E574F55h
 jne wdrs_cleanup
 cmp DWORD PTR [rax+4],1
 jne wdrs_cleanup
 cmp DWORD PTR [rax+16],1
 jne wdrs_cleanup
 cmp DWORD PTR [rax+20],32
 jne wdrs_cleanup
 cmp QWORD PTR [rax+24],0
 jne wdrs_cleanup
 mov r13,QWORD PTR [rax+8]
 test r13,r13
 jz wdrs_cleanup
 cmp ebp,2
 je wdrs_next_span
 mov QWORD PTR [rsi],r13
 mov rax,QWORD PTR [r12]
 test al,1
 jnz wdrs_bad_request
 mov QWORD PTR [rsi+8],rax
 mov QWORD PTR [rsi+16],2
 mov DWORD PTR [rsi+48],1
 cmp ebp,1
 je wdrs_pair
 mov rcx,rsi
 call wdr_acquire
 test eax,eax
 jnz wdrs_acquire_failed
 jmp wdrs_scan_path
wdrs_pair:
 mov QWORD PTR [rsi+64],r13
 mov rax,QWORD PTR [r12+8]
 mov QWORD PTR [rsi+72],rax
 mov QWORD PTR [rsi+80],WDR_DATA_BYTES
 mov DWORD PTR [rsi+112],1
 mov rcx,rsi
 call wdr_pair_acquire
 test eax,eax
 jnz wdrs_acquire_failed
wdrs_scan_path:
 mov rdx,QWORD PTR [rsi+8]
 mov rcx,QWORD PTR [rsi+24]
 shr rcx,1
wdrs_path_zero:
 test rcx,rcx
 jz wdrs_bad_request
 cmp WORD PTR [rdx],0
 je wdrs_first
 add rdx,2
 dec rcx
 jmp wdrs_path_zero
wdrs_first:
 call wdr_reserve_handle
 test rax,rax
 jz wdrs_handle_limit
 mov r15,rax
 mov QWORD PTR [rsi+144],rax
 mov rcx,QWORD PTR [rsi+8]
 lea rdx,[rsp+48]
 test ebp,ebp
 jz wdrs_first_api
 mov rdx,QWORD PTR [rsi+72]
wdrs_first_api:
 call FindFirstFileW
 cmp rax,-1
 je wdrs_first_error
 mov QWORD PTR [r15],rax
 mov QWORD PTR [rsi+176],rax
 call wdr_lock
 mov DWORD PTR [r15+24],2
 inc QWORD PTR [boom_windows_directory_counters+16]
 inc QWORD PTR [boom_windows_directory_counters+40]
 call wdr_unlock
 mov DWORD PTR [rsp+680],1
 mov DWORD PTR [rsi+168],1
 jmp wdrs_after_api
wdrs_first_error:
 call GetLastError
 mov DWORD PTR [rsi+132],eax
 call wdr_lock
 mov DWORD PTR [r15+24],0
 mov DWORD PTR [r15+28],0
 mov QWORD PTR [r15],0
 call wdr_unlock
 mov QWORD PTR [rsi+144],0
 jmp wdrs_cleanup
wdrs_next_span:
 mov QWORD PTR [rsi+64],r13
 mov rax,QWORD PTR [r12+8]
 mov QWORD PTR [rsi+72],rax
 mov QWORD PTR [rsi+80],WDR_DATA_BYTES
 mov DWORD PTR [rsi+112],2
 lea rcx,[rsi+64]
 call wdr_acquire
 test eax,eax
 jnz wdrs_acquire_failed
wdrs_lookup:
 mov rcx,QWORD PTR [r12]
 call wdr_lookup_handle
 test rax,rax
 jz wdrs_invalid_handle
 mov r15,rax
 mov QWORD PTR [rsi+144],rax
 mov QWORD PTR [rsi+184],rdx
 lea rcx,[r15+16]
 call AcquireSRWLockExclusive
 mov QWORD PTR [rsp+672],r15
 mov rax,QWORD PTR [r15+8]
 cmp rax,QWORD PTR [rsi+184]
 jne wdrs_invalid_handle
 mov rax,QWORD PTR [r12]
 cmp QWORD PTR [r15],rax
 jne wdrs_invalid_handle
 cmp DWORD PTR [r15+28],1
 jne wdrs_invalid_handle
 cmp DWORD PTR [r15+24],2
 je wdrs_row_ready
 cmp ebp,3
 jne wdrs_invalid_handle
 cmp DWORD PTR [r15+24],3
 jne wdrs_invalid_handle
wdrs_row_ready:
 cmp ebp,3
 je wdrs_close
 mov rcx,QWORD PTR [r15]
 mov rdx,QWORD PTR [rsi+72]
 call FindNextFileW
 test eax,eax
 jz wdrs_next_error
 ; Preserve the name before releasing the caller's native output loan.
 lea rdi,[rsp+48]
 mov rdx,QWORD PTR [rsi+72]
 mov ecx,WDR_DATA_BYTES/8
wdrs_copy_data:
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rdi],rax
 add rdx,8
 add rdi,8
 dec ecx
 jnz wdrs_copy_data
 mov DWORD PTR [rsi+168],1
 jmp wdrs_after_api
wdrs_next_error:
 call GetLastError
 cmp eax,WDR_NO_MORE_FILES
 je wdrs_eof
 mov DWORD PTR [rsi+132],eax
 jmp wdrs_cleanup
wdrs_eof:
 mov DWORD PTR [rsi+168],2
 jmp wdrs_cleanup
wdrs_close:
 mov rcx,r15
 call wdr_close_locked
 test eax,eax
 jz wdrs_closed
 mov DWORD PTR [rsi+132],eax
 jmp wdrs_cleanup
wdrs_closed:
 mov DWORD PTR [rsi+168],2
 jmp wdrs_cleanup
wdrs_after_api:
 test ebp,ebp
 jz wdrs_name_length
 cmp ebp,2
 jne wdrs_cleanup
wdrs_name_length:
 xor ecx,ecx
wdrs_name_loop:
 cmp ecx,WDR_NAME_UNITS
 jae wdrs_bad_request
 cmp WORD PTR [rsp+48+WDR_NAME_OFFSET+rcx*2],0
 je wdrs_name_ready
 inc ecx
 jmp wdrs_name_loop
wdrs_name_ready:
 mov DWORD PTR [rsp+684],ecx
 jmp wdrs_cleanup
wdrs_acquire_failed:
 cmp eax,3
 jne wdrs_cleanup
wdrs_bad_request:
 mov DWORD PTR [rsi+156],7
 mov DWORD PTR [rsi+168],0
 jmp wdrs_cleanup
wdrs_handle_limit:
 mov DWORD PTR [rsi+132],4
 jmp wdrs_cleanup
wdrs_invalid_handle:
 mov DWORD PTR [rsi+132],6
wdrs_cleanup:
 mov rax,QWORD PTR [rsp+672]
 test rax,rax
 jz wdrs_release_spans
 mov QWORD PTR [rsp+672],0
 lea rcx,[rax+16]
 call ReleaseSRWLockExclusive
wdrs_release_spans:
 mov rcx,rsi
 call wdr_release_spans
 test eax,eax
 jnz wdrs_failure
 cmp DWORD PTR [rsi+132],0
 jne wdrs_throw
 cmp DWORD PTR [rsi+168],0
 je wdrs_failure
 cmp ebp,3
 je wdrs_success
 cmp ebp,1
 je wdrs_return_handle
 cmp DWORD PTR [rsi+168],2
 je wdrs_success
 mov rcx,rbx
 lea rdx,boom_java_platform_properties_pool
 lea r8,[rsp+48+WDR_NAME_OFFSET]
 mov r9d,DWORD PTR [rsp+684]
 call boom_java_property_copy
 test rax,rax
 jz wdrs_string_failed
 mov r14,rax
 cmp ebp,2
 je wdrs_success
 mov rdi,QWORD PTR [rsp+656]
 mov rax,QWORD PTR [rsi+176]
 mov QWORD PTR [rdi+WDR_FIRST_HANDLE],rax
 mov QWORD PTR [rdi+WDR_FIRST_NAME],r14
 mov eax,DWORD PTR [rsp+48+WDR_ATTRIBUTES_OFFSET]
 mov DWORD PTR [rdi+WDR_FIRST_ATTRIBUTES],eax
 xor r14d,r14d
 jmp wdrs_success
wdrs_return_handle:
 mov r14,QWORD PTR [rsi+176]
wdrs_success:
 mov DWORD PTR [rsp+680],0
 mov rax,QWORD PTR [rsp+648]
 mov QWORD PTR [rbx+4],rax
 jmp wdrs_retire
wdrs_string_failed:
 cmp DWORD PTR [rbx],0
 jne wdrs_failure
 mov DWORD PTR [rsi+156],7
wdrs_failure:
 cmp DWORD PTR [rbx],0
 jne wdrs_rollback
 mov eax,DWORD PTR [rsi+156]
 mov DWORD PTR [rbx],eax
 jmp wdrs_rollback
wdrs_throw:
 mov rcx,rbx
 mov edx,DWORD PTR [rsi+132]
 mov r8,QWORD PTR [rsp+640]
 call wdr_throw_error
wdrs_rollback:
 xor r14d,r14d
 cmp DWORD PTR [rsp+680],0
 je wdrs_retire
 mov DWORD PTR [rsp+680],0
 mov rcx,QWORD PTR [rsi+144]
 call wdr_rollback_handle
wdrs_retire:
 mov rcx,rsi
 mov rdx,QWORD PTR [rsp+640]
 call wdr_retire
 test eax,eax
 jz wdrs_done
 cmp DWORD PTR [rbx],0
 jne wdrs_done
wdrs_unready:
 mov DWORD PTR [rbx],20
 xor r14d,r14d
 jmp wdrs_done
wdrs_bad:
 mov DWORD PTR [rbx],7
wdrs_done:
 mov rax,r14
 add rsp,712
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_windows_directory_service ENDP
