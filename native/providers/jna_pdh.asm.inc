; Fixed imports for real-time Win64 PDH queries. Only handles returned by
; this provider may reach PDH. The library reader covers the whole request.
EXTERN PdhOpenQueryW:PROC
EXTERN PdhCloseQuery:PROC
EXTERN PdhAddEnglishCounterW:PROC
EXTERN PdhAddCounterW:PROC
EXTERN PdhRemoveCounter:PROC
EXTERN PdhCollectQueryData:PROC
EXTERN PdhCollectQueryDataWithTime:PROC
EXTERN PdhGetRawCounterValue:PROC
JPD_INDEX EQU 12
JPD_QUERIES EQU 64
JPD_COUNTERS EQU 512
JPD_RAW_SIZE EQU 40

JPD_SELECT MACRO
 LOCAL other
 cmp eax,JPD_INDEX
 jne other
 mov rcx,rbx
 mov rdx,[rdi+JII_NAME]
 call jna_text
 test rax,rax
 jz jii_bad
 mov rcx,rax
 call jpd_lookup
 test eax,eax
 jz jii_unknown
 lock dec jii_requests
 mov rcx,rbx
 mov edx,eax
 mov r8,[rsi+24]
 mov r9,r13
 mov [rsp+32],r14
 call boom_jna_pdh
 jmp jii_done
other:
ENDM

.const
jpd_name1 BYTE "PdhOpenQueryW",0
jpd_name2 BYTE "PdhCloseQuery",0
jpd_name3 BYTE "PdhAddEnglishCounterW",0
jpd_name4 BYTE "PdhAddCounterW",0
jpd_name5 BYTE "PdhRemoveCounter",0
jpd_name6 BYTE "PdhCollectQueryData",0
jpd_name7 BYTE "PdhCollectQueryDataWithTime",0
jpd_name8 BYTE "PdhGetRawCounterValue",0
ALIGN 8
jpd_names LABEL QWORD
 QWORD OFFSET jpd_name1
 QWORD OFFSET jpd_name2
 QWORD OFFSET jpd_name3
 QWORD OFFSET jpd_name4
 QWORD OFFSET jpd_name5
 QWORD OFFSET jpd_name6
 QWORD OFFSET jpd_name7
 QWORD OFFSET jpd_name8
 QWORD 0
jpd_arity DWORD 3,1,4,4,1,1,2,3

.data
ALIGN 8
jpd_lock QWORD 0
jpd_queries_live QWORD JPD_QUERIES DUP(0)
; Each pair holds a native counter and the address of its parent query slot.
jpd_counters_live QWORD (2*JPD_COUNTERS) DUP(0)
PUBLIC boom_jna_pdh_report
boom_jna_pdh_report DWORD 048445042h,1,144,JPD_RAW_SIZE
jpd_requests DWORD 0
jpd_completed DWORD 0
jpd_invalid DWORD 0
jpd_unsupported DWORD 0
jpd_resolved DWORD 0
jpd_acquired DWORD 0
jpd_retired DWORD 0
jpd_borrowed DWORD 0
jpd_returned DWORD 0
jpd_open_calls DWORD 0
jpd_opened DWORD 0
jpd_close_calls DWORD 0
jpd_closed DWORD 0
jpd_drained DWORD 0
jpd_query_live DWORD 0
jpd_add_calls DWORD 0
jpd_added DWORD 0
jpd_remove_calls DWORD 0
jpd_removed DWORD 0
jpd_cascade DWORD 0
jpd_counter_live DWORD 0
jpd_collects DWORD 0
jpd_timed_collects DWORD 0
jpd_reads DWORD 0
jpd_errors DWORD 0
jpd_span_errors DWORD 0
jpd_release_errors DWORD 0
jpd_drain_errors DWORD 0
jpd_rejected_handles DWORD 0
jpd_last_stage DWORD 0
jpd_last_status DWORD 0
jpd_last_op DWORD 0

.code
; Exact UTF-16 export match. An embedded zero cannot shorten the name.
jpd_lookup PROC PRIVATE
 lea r8,jpd_names
 xor eax,eax
jpd_lookup_next:
 mov r9,[r8+rax*8]
 test r9,r9
 jz jpd_lookup_miss
 inc eax
 xor r10d,r10d
jpd_lookup_cmp:
 movzx r11d,BYTE PTR [r9+r10]
 cmp r10d,edx
 je jpd_lookup_end
 test r11d,r11d
 jz jpd_lookup_next
 cmp r11w,[rcx+r10*2]
 jne jpd_lookup_next
 inc r10d
 jmp jpd_lookup_cmp
jpd_lookup_end:
 test r11d,r11d
 jnz jpd_lookup_next
 ret
jpd_lookup_miss:
 xor eax,eax
 ret
jpd_lookup ENDP

; A zero handle requests a free slot. All slot users hold jpd_lock.
jpd_query_slot PROC PRIVATE
 lea rax,jpd_queries_live
 mov edx,JPD_QUERIES
jpd_find_query:
 cmp [rax],rcx
 je jpd_query_end
 add rax,8
 dec edx
 jnz jpd_find_query
 xor eax,eax
jpd_query_end:
 ret
jpd_query_slot ENDP

jpd_counter_slot PROC PRIVATE
 lea rax,jpd_counters_live
 mov edx,JPD_COUNTERS
jpd_find_counter:
 cmp [rax],rcx
 je jpd_counter_end
 add rax,16
 dec edx
 jnz jpd_find_counter
 xor eax,eax
jpd_counter_end:
 ret
jpd_counter_slot ENDP

; PdhCloseQuery retires every remaining counter in this query.
; Retain ownership on failure so a later drain can retry.
jpd_close_slot PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rcx,[rbx]
 inc jpd_close_calls
 call PdhCloseQuery
 test eax,eax
 jnz jpd_close_done
 inc jpd_closed
 dec jpd_query_live
 mov QWORD PTR [rbx],0
 lea rcx,jpd_counters_live
 mov edx,JPD_COUNTERS
jpd_forget:
 cmp [rcx+8],rbx
 jne jpd_forget_next
 mov QWORD PTR [rcx],0
 mov QWORD PTR [rcx+8],0
 dec jpd_counter_live
 inc jpd_cascade
jpd_forget_next:
 add rcx,16
 dec edx
 jnz jpd_forget
jpd_close_done:
 add rsp,32
 pop rbx
 ret
jpd_close_slot ENDP

; New library calls have been stopped and outstanding readers have left.
PUBLIC boom_jna_pdh_drain
boom_jna_pdh_drain PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rcx,jpd_lock
 call AcquireSRWLockExclusive
 xor ebx,ebx
 lea rsi,jpd_queries_live
 mov edi,JPD_QUERIES
jpd_drain_loop:
 cmp QWORD PTR [rsi],0
 je jpd_drain_next
 mov rcx,rsi
 call jpd_close_slot
 test eax,eax
 jnz jpd_drain_failure
 inc jpd_drained
 jmp jpd_drain_next
jpd_drain_failure:
 test ebx,ebx
 cmovz ebx,eax
 inc jpd_drain_errors
jpd_drain_next:
 add rsi,8
 dec edi
 jnz jpd_drain_loop
 lea rcx,jpd_lock
 call ReleaseSRWLockExclusive
 mov eax,ebx
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_pdh_drain ENDP

JPD_BORROW MACRO pos, pointer, bytes, mode
 lea rcx,[rsp+pos]
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],pointer
 mov QWORD PTR [rcx+16],bytes
 mov DWORD PTR [rcx+68],mode
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+pos+48],0
 je jpd_span_error
 inc jpd_borrowed
 test eax,eax
 jnz jpd_span_error
 cmp QWORD PTR [rsp+pos+40],pointer
 jne jpd_span_error
 cmp QWORD PTR [rsp+pos+88],bytes
 jne jpd_span_error
 cmp QWORD PTR [rsp+pos+56],0
 je jpd_span_error
ENDM

JPD_RELEASE MACRO pos
 LOCAL released, done
 lea rcx,[rsp+pos]
 cmp QWORD PTR [rcx+48],0
 je done
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jz released
 inc jpd_release_errors
 mov DWORD PTR [rsp+44],20
 jmp done
released:
 inc jpd_returned
done:
ENDM

JPD_ARG MACRO idx, layout
 mov rcx,[rsi+8*idx]
 lea rdx,layout
 mov r8,rbx
 call jil_object
 test rax,rax
 jz jpd_malformed
ENDM

JPD_OUTPUT MACRO idx, target, bytes
 JPD_ARG idx,boom_layout26938
 cmp QWORD PTR [rax+16],bytes
 jne jpd_shape
 mov target,[rax+8]
 test target,target
 jz jpd_malformed
 test target,bytes-1
 jnz jpd_malformed
ENDM

; RCX Context32, EDX operation, R8 Object[]. The private lock serializes
; handle validation, the native operation and publication of any new slot.
; EAX carries PDH_STATUS. EDX reports only adapter failures.
jpd_dispatch PROC PRIVATE FRAME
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
 sub rsp,352
 .allocstack 352
 .endprolog
 mov rbx,rcx
 mov r12d,edx
 mov rsi,r8
 xor eax,eax
 mov [rsp+40],rax
 mov [rsp+48],rax
 lea rdi,[rsp+96]
 mov ecx,32
 rep stosq
 mov jpd_last_stage,1
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jpd_malformed
 mov rcx,rsi
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_type
 lea rcx,JII_ARGS
 cmp rax,rcx
 jne jpd_malformed
 lea rdx,jpd_arity
 mov eax,[rdx+r12*4-4]
 cmp [rsi-20],eax
 jne jpd_shape
 shl rax,3
 cmp [rsi-16],rax
 jne jpd_malformed
 mov jpd_last_stage,2
 cmp r12d,1
 je jpd_open

 JPD_ARG 0,boom_layout26965
 mov rcx,[rax]
 test rcx,rcx
 jz jpd_bad_handle
 cmp r12d,5
 je jpd_counter
 cmp r12d,8
 je jpd_counter
 call jpd_query_slot
 test rax,rax
 jz jpd_bad_handle
 mov rdi,rax
 cmp r12d,2
 je jpd_close
 cmp r12d,4
 jbe jpd_add
 cmp r12d,6
 je jpd_collect
 jmp jpd_timed

jpd_open:
 ; The live data source is NULL. Log file inputs are not accepted.
 cmp QWORD PTR [rsi],0
 jne jpd_shape
 JPD_ARG 1,JII_LONG
 mov r13,[rax+JII_I64]
 JPD_OUTPUT 2,r15,8
 xor ecx,ecx
 call jpd_query_slot
 test rax,rax
 jz jpd_shape
 mov rdi,rax
 mov jpd_last_stage,3
 JPD_BORROW 96,r15,8,2
 xor ecx,ecx
 mov rdx,r13
 lea r8,[rsp+48]
 inc jpd_open_calls
 call PdhOpenQueryW
 test eax,eax
 jnz jpd_status
 mov rdx,[rsp+48]
 test rdx,rdx
 jz jpd_shape
 mov [rdi],rdx
 mov [r15],rdx
 inc jpd_opened
 inc jpd_query_live
 jmp jpd_status

jpd_close:
 mov rcx,rdi
 call jpd_close_slot
 jmp jpd_status

jpd_add:
 mov jpd_last_stage,4
 JPD_ARG 1,boom_layout26963
 mov r13,[rax+16]
 mov r14,[rax+24]
 test r13,r13
 jz jpd_malformed
 test r13b,1
 jnz jpd_malformed
 test r14b,1
 jnz jpd_shape
 cmp r14,6
 jb jpd_shape
 cmp r14,65536
 ja jpd_shape
 JPD_ARG 2,JII_LONG
 mov rax,[rax+JII_I64]
 mov [rsp+56],rax
 JPD_OUTPUT 3,r15,8
 xor ecx,ecx
 call jpd_counter_slot
 test rax,rax
 jz jpd_shape
 mov [rsp+64],rax
 JPD_BORROW 96,r13,r14,1
 ; A local path begins with exactly one separator and ends in one NUL.
 cmp WORD PTR [r13],92
 jne jpd_shape
 cmp WORD PTR [r13+2],92
 je jpd_shape
 cmp WORD PTR [r13+r14-2],0
 jne jpd_shape
 lea rcx,[r14-2]
jpd_path_loop:
 sub rcx,2
 cmp WORD PTR [r13+rcx],0
 je jpd_shape
 test rcx,rcx
 jnz jpd_path_loop
 JPD_BORROW 224,r15,8,2
 mov rcx,[rdi]
 mov rdx,r13
 mov r8,[rsp+56]
 lea r9,[rsp+48]
 inc jpd_add_calls
 cmp r12d,3
 jne jpd_localized
 call PdhAddEnglishCounterW
 jmp jpd_added_result
jpd_localized:
 call PdhAddCounterW
jpd_added_result:
 test eax,eax
 jnz jpd_status
 mov rcx,[rsp+64]
 mov rdx,[rsp+48]
 test rdx,rdx
 jz jpd_shape
 mov [rcx],rdx
 mov [rcx+8],rdi
 mov [r15],rdx
 inc jpd_added
 inc jpd_counter_live
 jmp jpd_status

jpd_collect:
 mov rcx,[rdi]
 inc jpd_collects
 call PdhCollectQueryData
 jmp jpd_status

jpd_timed:
 mov jpd_last_stage,5
 JPD_OUTPUT 1,r15,8
 JPD_BORROW 96,r15,8,2
 mov rcx,[rdi]
 mov rdx,r15
 inc jpd_timed_collects
 call PdhCollectQueryDataWithTime
 jmp jpd_status

jpd_counter:
 call jpd_counter_slot
 test rax,rax
 jz jpd_bad_handle
 mov rdi,rax
 cmp r12d,8
 je jpd_read
 mov rcx,[rdi]
 inc jpd_remove_calls
 call PdhRemoveCounter
 test eax,eax
 jnz jpd_status
 mov QWORD PTR [rdi],0
 mov QWORD PTR [rdi+8],0
 inc jpd_removed
 dec jpd_counter_live
 jmp jpd_status

jpd_read:
 mov jpd_last_stage,6
 xor r13d,r13d
 cmp QWORD PTR [rsi+8],0
 je jpd_raw_output
 JPD_OUTPUT 1,r13,4
 JPD_BORROW 96,r13,4,2
jpd_raw_output:
 JPD_ARG 2,JII_STRUCTURE
 cmp QWORD PTR [rax+JII_BYTES],JPD_RAW_SIZE
 jne jpd_shape
 mov r15,[rax+JII_ADDRESS]
 test r15,r15
 jz jpd_malformed
 test r15b,7
 jnz jpd_malformed
 JPD_BORROW 224,r15,JPD_RAW_SIZE,2
 mov rcx,[rdi]
 mov rdx,r13
 mov r8,r15
 inc jpd_reads
 call PdhGetRawCounterValue
jpd_status:
 mov jpd_last_stage,7
 mov [rsp+40],eax
 test eax,eax
 jz jpd_release
 inc jpd_errors
 jmp jpd_release
jpd_bad_handle:
 inc jpd_rejected_handles
 jmp jpd_shape
jpd_span_error:
 inc jpd_span_errors
jpd_shape:
 mov DWORD PTR [rsp+44],20
 jmp jpd_release
jpd_malformed:
 mov DWORD PTR [rsp+44],7
jpd_release:
 JPD_RELEASE 224
 JPD_RELEASE 96
 mov eax,[rsp+40]
 mov edx,[rsp+44]
 add rsp,352
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jpd_dispatch ENDP

; RCX Context32, EDX operation, R8 Object[], R9 checked library, fifth
; argument Function.peer. Never call through a pointer supplied by Java.
PUBLIC boom_jna_pdh
boom_jna_pdh PROC FRAME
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
 lock inc jpd_requests
 lea eax,[r12-1]
 cmp eax,7
 ja jpd_fault
 lea rcx,[jsl_names+8+48*(JPD_INDEX-1)]
 call GetModuleHandleW
 test rax,rax
 jz jpd_fault
 cmp rax,r13
 jne jpd_fault
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 cmp jsl_stopping,0
 jne jpd_stopping
 lea rdx,jsl_slots
 xor ecx,ecx
jpd_library:
 cmp [rdx+rcx*8],r13
 je jpd_borrow
 inc ecx
 cmp ecx,64
 jb jpd_library
 jmp jpd_unlock
jpd_stopping:
 mov edi,20
 jmp jpd_unlock
jpd_borrow:
 lea r15,jsym_readers
 lea r15,[r15+rcx*8]
 inc QWORD PTR [r15]
 inc jsl_busy
 inc jpd_acquired
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 mov rcx,r13
 lea rdx,jpd_names
 mov rdx,[rdx+r12*8-8]
 call GetProcAddress
 test rax,rax
 jz jpd_retire
 cmp rax,[rsp+144]
 jne jpd_retire
 lea rcx,jpd_lock
 call AcquireSRWLockExclusive
 inc jpd_resolved
 mov jpd_last_op,r12d
 mov rcx,rbx
 mov edx,r12d
 mov r8,rsi
 call jpd_dispatch
 mov r14d,eax
 mov edi,edx
 mov jpd_last_status,eax
 lea rcx,jpd_lock
 call ReleaseSRWLockExclusive
jpd_retire:
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jpd_retired
 dec jsl_busy
 dec QWORD PTR [r15]
 jnz jpd_unlock
 lea rcx,jsym_idle
 call WakeAllConditionVariable
jpd_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 test edi,edi
 jnz jpd_fault
 lock inc jpd_completed
 mov eax,r14d
 jmp jpd_done
jpd_fault:
 cmp edi,7
 jne jpd_unknown
 lock inc jpd_invalid
 jmp jpd_context
jpd_unknown:
 lock inc jpd_unsupported
jpd_context:
 cmp DWORD PTR [rbx],0
 jne jpd_zero
 cmp QWORD PTR [rbx+16],0
 jne jpd_zero
 mov DWORD PTR [rbx],edi
jpd_zero:
 xor eax,eax
jpd_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_pdh ENDP
