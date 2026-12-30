; Owner-side lifecycle for the no-account client diagnostic. RCX points at
; 16 report DWORDs. Keep the cancellation boundary live until the last join.
.code
boom_client_workers_open PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 lea rcx,boom_provider_reference_pool
 call boom_provider_reference_open
 test eax,eax
 jnz cw_open_failed
 lea rcx,boom_provider_object_wait_pool
 call boom_provider_object_wait_open
 test eax,eax
 jnz cw_undo_refs
 lea rcx,boom_provider_unsafe_park_pool
 call boom_provider_unsafe_park_open
 test eax,eax
 jnz cw_undo_wait
 lea rax,boom_provider_reference_pool
 mov QWORD PTR [boom_provider_threads_control_binding+8],rax
 lea rax,boom_provider_reference_boundary
 mov QWORD PTR [boom_provider_threads_control_binding],rax
 mov DWORD PTR [rbx],1
 xor eax,eax
 jmp cw_open_done
cw_undo_wait:
 mov DWORD PTR [rbx+60],eax
 lea rcx,boom_provider_reference_pool
 call boom_provider_reference_stop
 test eax,eax
 jnz cw_open_failed
 lea rcx,boom_provider_object_wait_pool
 call boom_provider_object_wait_stop
 test eax,eax
 jnz cw_open_failed
 lea rcx,boom_provider_object_wait_pool
 call boom_provider_object_wait_close
 test eax,eax
 jnz cw_open_failed
 jmp cw_undo_stop
cw_undo_refs:
 mov DWORD PTR [rbx+60],eax
 lea rcx,boom_provider_reference_pool
 call boom_provider_reference_stop
 test eax,eax
 jnz cw_open_failed
cw_undo_stop:
 lea rcx,boom_provider_reference_pool
 call boom_provider_reference_close
 test eax,eax
 jnz cw_open_failed
 mov eax,DWORD PTR [rbx+60]
cw_open_failed:
 mov DWORD PTR [rbx+60],eax
 mov DWORD PTR [rbx],3
cw_open_done:
 add rsp,32
 pop rbx
 ret
boom_client_workers_open ENDP

boom_client_workers_close PROC FRAME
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
 lea rsi,boom_provider_threads_pool
 ; Give newly published workers a bounded opportunity to reach their own
 ; wait or termination point, even when the owner stops immediately.
 call GetTickCount64
 lea rdi,[rax+1000]
cw_settle:
 cmp DWORD PTR [rsi+120],0
 jne cw_stop
 mov rax,QWORD PTR [rsi+200]
 add rax,QWORD PTR [boom_provider_reference_pool+32]
 sub rax,QWORD PTR [boom_provider_reference_pool+40]
 add rax,QWORD PTR [boom_unsafe_park_counters+72]
 cmp rax,QWORD PTR [rsi+168]
 jae cw_stop
 call GetTickCount64
 cmp rax,rdi
 jae cw_stop
 mov ecx,1
 call Sleep
 jmp cw_settle
cw_stop:
 lea rcx,boom_provider_reference_pool
 call boom_provider_reference_stop
 test eax,eax
 jnz cw_failure
 lea rcx,boom_provider_object_wait_pool
 call boom_provider_object_wait_stop
 test eax,eax
 jnz cw_failure
 ; The pool tests each handle without blocking under its publication lock.
 call GetTickCount64
 lea rdi,[rax+5000]
cw_join:
 mov rcx,rsi
 call boom_provider_threads_close
 test eax,eax
 jz cw_joined
 cmp eax,170
 jne cw_failure
 call GetTickCount64
 cmp rax,rdi
 jae cw_timeout
 mov ecx,1
 call Sleep
 jmp cw_join
cw_timeout:
 mov eax,258
 jmp cw_failure
cw_joined:
 mov QWORD PTR [boom_provider_threads_control_binding],0
 mov QWORD PTR [boom_provider_threads_control_binding+8],0
 lea rcx,boom_provider_unsafe_park_pool
 call boom_provider_unsafe_park_close
 test eax,eax
 jnz cw_failure
 lea rcx,boom_provider_object_wait_pool
 call boom_provider_object_wait_close
 test eax,eax
 jnz cw_failure
 lea rcx,boom_provider_reference_pool
 call boom_provider_reference_close
 test eax,eax
 jnz cw_failure
 mov eax,DWORD PTR [boom_provider_reference_pool+72]
 or eax,DWORD PTR [boom_provider_object_wait_pool+12]
 jnz cw_failure
 cmp DWORD PTR [rsi+120],0
 jne cw_worker_error
 mov rax,QWORD PTR [rsi+168]
 cmp rax,QWORD PTR [rsi+176]
 jne cw_worker_error
 cmp rax,QWORD PTR [rsi+200]
 jne cw_worker_error
 cmp rax,QWORD PTR [rsi+208]
 jne cw_worker_error
 cmp rax,QWORD PTR [rsi+216]
 jne cw_worker_error
 mov DWORD PTR [rbx],2
 jmp cw_snapshot
cw_worker_error:
 mov eax,13
cw_failure:
 mov DWORD PTR [rbx],3
 mov DWORD PTR [rbx+60],eax
cw_snapshot:
 ; Copy counters and the first failure's scalar fields only. The context
 ; contains heap and VM pointers that must never be copied to the report.
 mov eax,DWORD PTR [rsi+168]
 mov DWORD PTR [rbx+4],eax
 mov eax,DWORD PTR [rsi+176]
 mov DWORD PTR [rbx+8],eax
 mov eax,DWORD PTR [rsi+184]
 mov DWORD PTR [rbx+12],eax
 mov eax,DWORD PTR [rsi+200]
 mov DWORD PTR [rbx+16],eax
 mov eax,DWORD PTR [rsi+208]
 mov DWORD PTR [rbx+20],eax
 mov eax,DWORD PTR [rsi+216]
 mov DWORD PTR [rbx+24],eax
 mov eax,DWORD PTR [boom_provider_reference_pool+32]
 mov DWORD PTR [rbx+28],eax
 mov eax,DWORD PTR [boom_unsafe_park_counters+16]
 mov DWORD PTR [rbx+32],eax
 mov eax,DWORD PTR [boom_provider_object_wait_pool+96]
 mov DWORD PTR [rbx+36],eax
 mov eax,DWORD PTR [boom_provider_reference_pool+48]
 mov DWORD PTR [rbx+40],eax
 mov eax,DWORD PTR [boom_provider_reference_pool+56]
 mov DWORD PTR [rbx+44],eax
 cmp DWORD PTR [rsi+120],2
 jne cw_result
 mov eax,DWORD PTR [boom_provider_threads_failure]
 mov DWORD PTR [rbx+48],eax
 mov eax,DWORD PTR [boom_provider_threads_failure+8]
 mov DWORD PTR [rbx+52],eax
 mov eax,DWORD PTR [boom_provider_threads_failure+4]
 mov DWORD PTR [rbx+56],eax
cw_result:
 mov eax,DWORD PTR [rbx+60]
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_workers_close ENDP
