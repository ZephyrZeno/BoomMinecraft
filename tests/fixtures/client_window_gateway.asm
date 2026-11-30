; Controlled typed callbacks, real managed heap and original635 native objects.
; These helpers are NOT original Java callback implementations or delivery glue.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_heap_collect_spans:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_client_window_gateway_roots_begin:PROC
EXTERN boom_client_window_gateway_roots_end:PROC
EXTERN boom_client_window_gateway_pool:BYTE
EXTERN boom_client_window_gateway_owner:BYTE
EXTERN SetEvent:PROC
EXTERN WaitForSingleObject:PROC
.const
ALIGN 8
PUBLIC fixture_callback_iface4,fixture_callback_iface5
fixture_callback_iface4 DWORD 054595045h,1,2,0
 QWORD 0,0
 DWORD 0,0
fixture_callback_iface5 DWORD 054595045h,1,2,0
 QWORD 0,0
 DWORD 0,0
fixture_callback_ancestors QWORD fixture_callback_iface4,fixture_callback_iface5
fixture_callback_type DWORD 054595045h,1,1,0
 QWORD 0,fixture_callback_ancestors
 DWORD 2,0
fixture_child_type DWORD 054595045h,1,1,0
 QWORD 0,0
 DWORD 0,0
fixture_callback_layout DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,3
fixture_child_layout DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
fixture_rows QWORD fixture_callback_layout,fixture_callback_type
 DWORD 100,0
 QWORD 24
 DWORD 1,0
 QWORD fixture_child_layout,fixture_child_type
 DWORD 101,0
 QWORD 8
 DWORD 0,0
.data
ALIGN 8
PUBLIC fixture_heap_cell,fixture_rtyp,fixture_jcls
fixture_heap_cell QWORD 0
fixture_rtyp DWORD 052545950h,2,2,60000
 QWORD fixture_rows,0
 QWORD fixture_index_slots
 DWORD 15,0
fixture_jcls DWORD 04A434C53h,1,0,60000
 QWORD 0,fixture_class_rows,0,fixture_rtyp,fixture_heap_cell
 QWORD 11 DUP(0)
PUBLIC fixture_gc_enabled,fixture_throw_enabled,fixture_gc_calls,fixture_gc_alive,fixture_roots_recursive
fixture_gc_enabled DWORD 0
fixture_throw_enabled DWORD 0
fixture_gc_calls DWORD 0
fixture_gc_alive DWORD 0
fixture_roots_recursive DWORD 0
fixture_real_remove QWORD 0
fixture_fail_remove DWORD 0
PUBLIC fixture_remove_calls
fixture_remove_calls DWORD 0
fixture_real_get_tid QWORD 0
fixture_real_exclusive QWORD 0
; Test-only five Win32 event handles: callback entered / foreign lease held /
; callback returned / foreign at exclusive acquire / both at exclusive acquire.
fixture_finish_events QWORD 0
fixture_finish_callback_gate DWORD 0
fixture_finish_owner_gate DWORD 0
PUBLIC fixture_finish_attempts,fixture_finish_pending_seen,fixture_finish_clean_seen,fixture_finish_error
fixture_finish_attempts DWORD 0
fixture_finish_pending_seen DWORD 0
fixture_finish_clean_seen DWORD 0
fixture_finish_error DWORD 0
PUBLIC fixture_last_window,fixture_last_x,fixture_last_y
fixture_last_window QWORD 0
fixture_last_x QWORD 0
fixture_last_y QWORD 0
.data?
ALIGN 8
PUBLIC fixture_class_rows
fixture_class_rows BYTE 2880000 DUP(?)
fixture_index_slots QWORD 16 DUP(?)
.code
PUBLIC fixture_configure_finish,GetCurrentThreadId,AcquireSRWLockExclusive
fixture_configure_finish PROC
 mov fixture_real_get_tid,rcx
 mov fixture_real_exclusive,rdx
 mov fixture_finish_events,r8
 xor eax,eax
 test r8,r8
 setnz al
 mov fixture_finish_callback_gate,eax
 mov fixture_finish_owner_gate,eax
 mov fixture_finish_attempts,0
 mov fixture_finish_pending_seen,0
 mov fixture_finish_clean_seen,0
 mov fixture_finish_error,0
 ret
fixture_configure_finish ENDP
; These two exact production imports are delegated to their real system APIs.
; Only the configured native contention case pauses before the real calls;
; no guest, production instruction, root or SRW lock state is patched.
GetCurrentThreadId PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 call QWORD PTR fixture_real_get_tid
 mov ebx,eax
 cmp fixture_finish_events,0
 je fixture_tid_done
 cmp fixture_finish_owner_gate,1
 jne fixture_tid_done
 lea r10,boom_client_window_gateway_owner
 cmp [r10+24],ebx
 jne fixture_tid_done
 cmp DWORD PTR [r10+208],1
 jne fixture_tid_done
 mov fixture_finish_owner_gate,0
 mov r10,fixture_finish_events
 mov rcx,[r10+16]
 call SetEvent
 mov r10,fixture_finish_events
 mov rcx,[r10+24]
 mov edx,5000
 call WaitForSingleObject
 test eax,eax
 jz fixture_tid_done
 mov fixture_finish_error,1
fixture_tid_done:
 mov eax,ebx
 add rsp,32
 pop rbx
 ret
GetCurrentThreadId ENDP
AcquireSRWLockExclusive PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 xor esi,esi
 cmp fixture_finish_events,0
 je fixture_exclusive_real
 lea r10,boom_client_window_gateway_owner
 add r10,224
 cmp rbx,r10
 jne fixture_exclusive_real
 cmp DWORD PTR [r10-16],1
 jne fixture_exclusive_real
 cmp fixture_finish_attempts,2
 jae fixture_exclusive_real
 mov eax,1
 lock xadd fixture_finish_attempts,eax
 cmp eax,1
 ja fixture_exclusive_bad
 mov esi,1
 mov r10,fixture_finish_events
 test eax,eax
 jnz fixture_exclusive_both
 ; The owner waits in GetCurrentThreadId until this real foreign roots_end
 ; has released shared ownership and reached its exclusive acquire call.
 mov rcx,[r10+24]
 call SetEvent
 jmp fixture_exclusive_wait
fixture_exclusive_both:
 mov rcx,[r10+32]
 call SetEvent
fixture_exclusive_wait:
 mov r10,fixture_finish_events
 mov rcx,[r10+32]
 mov edx,5000
 call WaitForSingleObject
 test eax,eax
 jz fixture_exclusive_real
fixture_exclusive_bad:
 mov fixture_finish_error,1
fixture_exclusive_real:
 mov rcx,rbx
 call QWORD PTR fixture_real_exclusive
 test esi,esi
 jz fixture_exclusive_done
 ; Observations happen WITH the real exclusive SRW lock held. Exactly one
 ; finisher must see pending1/users1, the second must see pending0/users0.
 cmp DWORD PTR [rbx-16],1
 jne fixture_exclusive_clean
 cmp DWORD PTR [rbx-120],1
 jne fixture_exclusive_bad_state
 inc fixture_finish_pending_seen
 jmp fixture_exclusive_done
fixture_exclusive_clean:
 cmp DWORD PTR [rbx-16],0
 jne fixture_exclusive_bad_state
 cmp DWORD PTR [rbx-120],0
 jne fixture_exclusive_bad_state
 inc fixture_finish_clean_seen
 jmp fixture_exclusive_done
fixture_exclusive_bad_state:
 mov fixture_finish_error,1
fixture_exclusive_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
AcquireSRWLockExclusive ENDP
PUBLIC fixture_configure_remove,RemoveWindowSubclass
fixture_configure_remove PROC
 mov fixture_real_remove,rcx
 mov fixture_fail_remove,edx
 ret
fixture_configure_remove ENDP
; Exact production import is redirected ONLY in this fixture. The real Windows
; function is used except the single configured failure, which retains the hook.
RemoveWindowSubclass PROC
 inc fixture_remove_calls
 cmp fixture_fail_remove,0
 je fixture_remove_real
 dec fixture_fail_remove
 xor eax,eax
 ret
fixture_remove_real:
 jmp QWORD PTR fixture_real_remove
RemoveWindowSubclass ENDP
PUBLIC fixture_new_callback
fixture_new_callback PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rcx,fixture_heap_cell
 lea rdx,fixture_child_layout
 mov r8,rbx
 call boom_object_new
 mov rsi,rax
 test rsi,rsi
 jz fixture_new_done
 mov rcx,fixture_heap_cell
 lea rdx,fixture_callback_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_new_done
 ; Current allocator has explicit/quiescent GC; no Java/GC between allocation
 ; and parent->child publication. Test driver immediately roots via create op.
 mov [rax],rsi
 mov QWORD PTR [rax+8],0
 mov QWORD PTR [rax+16],0
fixture_new_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_new_callback ENDP

PUBLIC fixture_typed_window_callback
fixture_typed_window_callback PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,[rsi]
 cmp fixture_finish_callback_gate,1
 jne fixture_cb_body
 mov fixture_finish_callback_gate,0
 mov r10,fixture_finish_events
 mov rcx,[r10]
 call SetEvent
 mov r10,fixture_finish_events
 mov rcx,[r10+8]
 mov edx,5000
 call WaitForSingleObject
 test eax,eax
 jnz fixture_cb_failure
fixture_cb_body:
 inc QWORD PTR [rdi+8]
 mov rax,[rsi+8]
 mov fixture_last_window,rax
 mov rax,[rsi+16]
 mov fixture_last_x,rax
 mov rax,[rsi+24]
 mov fixture_last_y,rax
 cmp fixture_gc_enabled,0
 je fixture_cb_throw
 lea rcx,boom_client_window_gateway_pool
 lea rdx,[rsp+48]
 call boom_client_window_gateway_roots_begin
 test eax,eax
 jnz fixture_cb_failure
 ; Recursive same-thread begin must return busy without taking another lock.
 lea rcx,boom_client_window_gateway_pool
 lea rdx,[rsp+64]
 call boom_client_window_gateway_roots_begin
 mov fixture_roots_recursive,eax
 cmp eax,170
 jne fixture_cb_failure_lease
 mov rcx,fixture_heap_cell
 lea rdx,[rsp+48]
 mov r8d,1
 call boom_heap_collect_spans
 cmp rax,-1
 je fixture_cb_failure_lease
 inc fixture_gc_calls
 mov rcx,fixture_heap_cell
 mov rdx,rdi
 call boom_heap_contains
 add fixture_gc_alive,eax
 mov rcx,fixture_heap_cell
 mov rdx,[rdi]
 call boom_heap_contains
 add fixture_gc_alive,eax
 lea rcx,boom_client_window_gateway_pool
 call boom_client_window_gateway_roots_end
 test eax,eax
 jnz fixture_cb_failure
fixture_cb_throw:
 cmp fixture_throw_enabled,0
 je fixture_cb_done
 ; Controlled raw Context failure, NOT a typed Java Throwable materialization.
 mov DWORD PTR [rbx],05555h
 jmp fixture_cb_done
fixture_cb_failure_lease:
 lea rcx,boom_client_window_gateway_pool
 call boom_client_window_gateway_roots_end
fixture_cb_failure:
 mov DWORD PTR [rbx],06666h
fixture_cb_done:
 xor eax,eax
 add rsp,96
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_typed_window_callback ENDP
END
