; Persistent native-only directory ownership. No Java OOPs in handle records.
; Pool64: magic0/ABI4/bytes8/state12, SRW16, handles24, calls32, roots40,
; sequence48, active56, drainer60. State0 admits,1 drains,2 closed.
; Handle32: raw HANDLE0, generation8, SRW16, state24, kind28.
; state0 free,1 reserved,2 open,3 close failed; kind1 directory (2 reserved stream).
; Call192: Span64 path0/output64; state128,OSerror132,OSresult136,op140,
; handleRecord144,firstError152,VMfailure156,sequence160,flags168,
; reserved172,result176,lookupGeneration184. Call state0/1/2=free/active/pending.
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN boom_native_memory_span_acquire:PROC
EXTERN boom_native_memory_span_release:PROC
EXTERN GetTickCount64:PROC
EXTERN Sleep:PROC
EXTERN FindClose:PROC
EXTERN GetLastError:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
.data
ALIGN 8
PUBLIC boom_windows_directory_pool
boom_windows_directory_pool DWORD 050524457h,1,64,0
 QWORD 0,OFFSET boom_windows_directory_handles,OFFSET boom_windows_directory_calls,OFFSET boom_windows_directory_roots,0
 DWORD 0,0
ALIGN 8
PUBLIC boom_windows_directory_handles
boom_windows_directory_handles BYTE 131072 DUP(0)
ALIGN 8
PUBLIC boom_windows_directory_calls
boom_windows_directory_calls BYTE 49152 DUP(0)
ALIGN 8
PUBLIC boom_windows_directory_roots
boom_windows_directory_roots QWORD 256 DUP(0)
; started,completed,opened,closed,closeFailures,liveHandles,pendingCalls,lastStatus.
PUBLIC boom_windows_directory_counters
boom_windows_directory_counters QWORD 8 DUP(0)
.const
wdr_report_name WORD 'b','o','o','m','-','w','i','n','d','o','w','s','-','d','i','r','e','c','t','o','r','y','.','b','i','n',0
.code
wdr_lock PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lea rcx,boom_windows_directory_pool+16
 call AcquireSRWLockExclusive
 add rsp,40
 ret
wdr_lock ENDP
wdr_unlock PROC PRIVATE
 lea rcx,boom_windows_directory_pool+16
 jmp ReleaseSRWLockExclusive
wdr_unlock ENDP

; -> stable call RAX, separate registered temporary root RDX, or both0.
wdr_claim PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 xor esi,esi
 xor edi,edi
 call wdr_lock
 lea rbx,boom_windows_directory_pool
 cmp DWORD PTR [rbx+12],0
 jne wdrc_done
 cmp QWORD PTR [rbx+48],-1
 je wdrc_done
 xor ecx,ecx
wdrc_scan:
 imul rdx,rcx,192
 lea r8,boom_windows_directory_calls
 add r8,rdx
 cmp DWORD PTR [r8+128],0
 jne wdrc_next
 lea r9,boom_windows_directory_roots
 cmp QWORD PTR [r9+rcx*8],0
 jne wdrc_next
 cmp QWORD PTR [r8+32],0
 jne wdrc_next
 cmp QWORD PTR [r8+96],0
 jne wdrc_next
 mov rsi,r8
 lea r9,[r9+rcx*8]
 mov rdi,r8
 mov ecx,24
 xor eax,eax
 rep stosq
 mov rdi,r9
 mov DWORD PTR [rsi+128],1
 inc QWORD PTR [rbx+48]
 mov rax,QWORD PTR [rbx+48]
 mov QWORD PTR [rsi+160],rax
 inc DWORD PTR [rbx+56]
 inc QWORD PTR [boom_windows_directory_counters]
 jmp wdrc_done
wdrc_next:
 inc ecx
 cmp ecx,256
 jb wdrc_scan
wdrc_done:
 call wdr_unlock
 mov rax,rsi
 mov rdx,rdi
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
wdr_claim ENDP

; Retire active call; failed releases keep persistent storage for the drainer.
wdr_retire PROC PRIVATE FRAME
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
 mov rsi,rdx
 mov edi,170
 call wdr_lock
 cmp DWORD PTR [rbx+128],1
 jne wdrr_unlock
 cmp DWORD PTR [boom_windows_directory_pool+56],0
 je wdrr_unlock
 dec DWORD PTR [boom_windows_directory_pool+56]
 inc QWORD PTR [boom_windows_directory_counters+8]
 cmp QWORD PTR [rbx+32],0
 jne wdrr_pending
 cmp QWORD PTR [rbx+96],0
 jne wdrr_pending
 cmp QWORD PTR [rsi],0
 jne wdrr_pending
 mov rdi,rbx
 mov ecx,24
 xor eax,eax
 rep stosq
 xor edi,edi
 jmp wdrr_unlock
wdrr_pending:
 mov DWORD PTR [rbx+128],2
 inc QWORD PTR [boom_windows_directory_counters+48]
wdrr_unlock:
 call wdr_unlock
 mov eax,edi
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
wdr_retire ENDP

wdr_release_spans PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 lea rcx,[rbx+64]
 call boom_native_memory_span_release
 mov esi,eax
 mov rcx,rbx
 call boom_native_memory_span_release
 test esi,esi
 cmovz esi,eax
 mov eax,esi
 add rsp,40
 pop rsi
 pop rbx
 ret
wdr_release_spans ENDP

; Retry only token-free busy acquisition, outside all directory/Owner locks.
wdr_acquire PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 call GetTickCount64
 mov rsi,rax
wdra_again:
 mov rcx,rbx
 call boom_native_memory_span_acquire
 cmp eax,2
 jne wdra_done
 cmp QWORD PTR [rbx+32],0
 jne wdra_done
 call GetTickCount64
 sub rax,rsi
 cmp rax,2000
 jae wdra_busy
 mov ecx,1
 call Sleep
 jmp wdra_again
wdra_busy:
 mov eax,2
wdra_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
wdr_acquire ENDP

; Acquire prepared path/output Span64s in ascending address order.
wdr_ordered_acquire PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 lea rsi,[rbx+64]
 mov rax,QWORD PTR [rbx+8]
 cmp rax,QWORD PTR [rbx+72]
 jbe wdro_path_first
 mov rcx,rsi
 call wdr_acquire
 test eax,eax
 jnz wdro_done
 mov rcx,rbx
 call wdr_acquire
 jmp wdro_done
wdro_path_first:
 mov rcx,rbx
 call wdr_acquire
 test eax,eax
 jnz wdro_done
 mov rcx,rsi
 call wdr_acquire
wdro_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
wdr_ordered_acquire ENDP

; Probe both readonly to reject same-allocation aliases, then acquire final
; read/write permissions in address order. Generation must survive reacquisition.
wdr_pair_acquire PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call wdr_ordered_acquire
 test eax,eax
 jnz wdrp_done
 mov r12,QWORD PTR [rbx+40]
 mov r13,QWORD PTR [rbx+104]
 cmp r12,r13
 je wdrp_alias
 mov rcx,rbx
 call wdr_release_spans
 test eax,eax
 jnz wdrp_done
 mov DWORD PTR [rbx+112],2
 mov rcx,rbx
 call wdr_ordered_acquire
 test eax,eax
 jnz wdrp_done
 cmp QWORD PTR [rbx+40],r12
 jne wdrp_changed
 cmp QWORD PTR [rbx+104],r13
 jne wdrp_changed
 jmp wdrp_done
wdrp_alias:
 mov eax,3
 jmp wdrp_done
wdrp_changed:
 mov eax,5
wdrp_done:
 add rsp,32
 pop r13
 pop r12
 pop rbx
 ret
wdr_pair_acquire ENDP

; Reserve a handle record before OS acquisition. Never reset a live SRW lock.
wdr_reserve_handle PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 xor ebx,ebx
 call wdr_lock
 lea r10,boom_windows_directory_handles
 mov ecx,4096
wdrh_scan:
 cmp DWORD PTR [r10+24],0
 jne wdrh_next
 cmp QWORD PTR [r10+16],0
 jne wdrh_next
 cmp QWORD PTR [r10+8],-1
 je wdrh_next
 inc QWORD PTR [r10+8]
 mov QWORD PTR [r10],0
 mov DWORD PTR [r10+24],1
 mov DWORD PTR [r10+28],1
 mov rbx,r10
 jmp wdrh_done
wdrh_next:
 add r10,32
 dec ecx
 jnz wdrh_scan
wdrh_done:
 call wdr_unlock
 mov rax,rbx
 add rsp,32
 pop rbx
 ret
wdr_reserve_handle ENDP

; Lookup raw handle and capture generation. Caller then locks row and rechecks.
wdr_lookup_handle PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 xor esi,esi
 call wdr_lock
 lea r10,boom_windows_directory_handles
 mov ecx,4096
wdrl_scan:
 cmp DWORD PTR [r10+24],2
 je wdrl_match
 cmp DWORD PTR [r10+24],3
 jne wdrl_next
wdrl_match:
 cmp QWORD PTR [r10],rbx
 jne wdrl_next
 cmp DWORD PTR [r10+28],1
 jne wdrl_next
 mov rsi,r10
 mov rbx,QWORD PTR [r10+8]
 jmp wdrl_done
wdrl_next:
 add r10,32
 dec ecx
 jnz wdrl_scan
 xor ebx,ebx
wdrl_done:
 call wdr_unlock
 mov rax,rsi
 mov rdx,rbx
 add rsp,40
 pop rsi
 pop rbx
 ret
wdr_lookup_handle ENDP

; Close a row whose exclusive lock is held; preserve failed ownership for retry.
wdr_close_locked PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rcx,QWORD PTR [rbx]
 call FindClose
 test eax,eax
 jz wdrlc_failed
 call wdr_lock
 mov QWORD PTR [rbx],0
 mov DWORD PTR [rbx+24],0
 mov DWORD PTR [rbx+28],0
 inc QWORD PTR [boom_windows_directory_counters+24]
 dec QWORD PTR [boom_windows_directory_counters+40]
 call wdr_unlock
 xor esi,esi
 jmp wdrlc_done
wdrlc_failed:
 call GetLastError
 mov esi,eax
 call wdr_lock
 mov DWORD PTR [rbx+24],3
 inc QWORD PTR [boom_windows_directory_counters+32]
 call wdr_unlock
 test esi,esi
 jnz wdrlc_done
 mov esi,31
wdrlc_done:
 mov eax,esi
 add rsp,40
 pop rsi
 pop rbx
 ret
wdr_close_locked ENDP

; Quiescent shutdown. Nonzero return preserves every unresolved loan/handle.
PUBLIC boom_windows_directory_drain
boom_windows_directory_drain PROC FRAME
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
 xor eax,eax
 mov edx,1
 lock cmpxchg DWORD PTR [boom_windows_directory_pool+60],edx
 jne wdrd_busy_early
 xor edi,edi
 call wdr_lock
 cmp DWORD PTR [boom_windows_directory_pool+12],2
 je wdrd_already_closed
 mov DWORD PTR [boom_windows_directory_pool+12],1
 cmp DWORD PTR [boom_windows_directory_pool+56],0
 jne wdrd_active
 call wdr_unlock
 lea rbx,boom_windows_directory_handles
 xor r12d,r12d
wdrd_handles:
 cmp DWORD PTR [rbx+24],0
 je wdrd_handle_next
 cmp DWORD PTR [rbx+24],1
 je wdrd_corrupt_handle
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 mov rcx,rbx
 call wdr_close_locked
 test edi,edi
 cmovz edi,eax
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 jmp wdrd_handle_next
wdrd_corrupt_handle:
 test edi,edi
 jnz wdrd_handle_next
 mov edi,170
wdrd_handle_next:
 add rbx,32
 inc r12d
 cmp r12d,4096
 jb wdrd_handles
 lea rbx,boom_windows_directory_calls
 lea rsi,boom_windows_directory_roots
 xor r12d,r12d
wdrd_calls:
 cmp DWORD PTR [rbx+128],0
 je wdrd_free_call
 cmp DWORD PTR [rbx+128],2
 jne wdrd_corrupt_call
 mov rcx,rbx
 call wdr_release_spans
 test eax,eax
 jnz wdrd_call_failure
 cmp QWORD PTR [rsi],0
 jne wdrd_corrupt_call
 mov rdx,rbx
 mov ecx,24
 xor eax,eax
wdrd_clear:
 mov QWORD PTR [rdx],rax
 add rdx,8
 dec ecx
 jnz wdrd_clear
 dec QWORD PTR [boom_windows_directory_counters+48]
 jmp wdrd_call_next
wdrd_free_call:
 cmp QWORD PTR [rbx+32],0
 jne wdrd_corrupt_call
 cmp QWORD PTR [rbx+96],0
 jne wdrd_corrupt_call
 cmp QWORD PTR [rsi],0
 je wdrd_call_next
wdrd_corrupt_call:
 mov eax,170
wdrd_call_failure:
 test edi,edi
 cmovz edi,eax
wdrd_call_next:
 add rbx,192
 add rsi,8
 inc r12d
 cmp r12d,256
 jb wdrd_calls
 call wdr_lock
 test edi,edi
 jnz wdrd_unlock
 cmp QWORD PTR [boom_windows_directory_counters+40],0
 jne wdrd_incomplete
 cmp QWORD PTR [boom_windows_directory_counters+48],0
 jne wdrd_incomplete
 mov DWORD PTR [boom_windows_directory_pool+12],2
 jmp wdrd_unlock
wdrd_incomplete:
 mov edi,170
 jmp wdrd_unlock
wdrd_active:
 mov edi,170
 jmp wdrd_unlock
wdrd_already_closed:
 xor edi,edi
wdrd_unlock:
 call wdr_unlock
 mov DWORD PTR [boom_windows_directory_pool+60],0
 mov DWORD PTR [boom_windows_directory_counters+56],edi
 mov eax,edi
 jmp wdrd_done
wdrd_busy_early:
 mov eax,170
wdrd_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_windows_directory_drain ENDP

; Source/debug report after a quiescent drain attempt, including pending cleanup.
PUBLIC boom_windows_directory_write_report
boom_windows_directory_write_report PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,216
 .allocstack 216
 .endprolog
 mov ebx,170
 cmp DWORD PTR [boom_windows_directory_pool+12],1
 jb wdrw_done
 cmp DWORD PTR [boom_windows_directory_pool+12],2
 ja wdrw_done
 cmp DWORD PTR [boom_windows_directory_pool+56],0
 jne wdrw_done
 cmp DWORD PTR [boom_windows_directory_pool+60],0
 jne wdrw_done
 lea r10,[rsp+64]
 xor eax,eax
 mov ecx,16
wdrw_zero:
 mov QWORD PTR [r10],rax
 add r10,8
 dec ecx
 jnz wdrw_zero
 mov DWORD PTR [rsp+64],052494457h
 mov DWORD PTR [rsp+68],1
 mov DWORD PTR [rsp+72],128
 mov eax,DWORD PTR [boom_windows_directory_pool+12]
 mov DWORD PTR [rsp+76],eax
 lea r11,boom_windows_directory_counters
 xor ecx,ecx
wdrw_counters:
 mov rax,QWORD PTR [r11+rcx*8]
 mov QWORD PTR [rsp+80+rcx*8],rax
 inc ecx
 cmp ecx,6
 jb wdrw_counters
 mov eax,DWORD PTR [boom_windows_directory_pool+56]
 mov DWORD PTR [rsp+128],eax
 mov eax,DWORD PTR [boom_windows_directory_counters+48]
 mov DWORD PTR [rsp+132],eax
 mov eax,DWORD PTR [boom_windows_directory_counters+56]
 mov DWORD PTR [rsp+136],eax
 lea r10,boom_windows_directory_calls
 lea r11,boom_windows_directory_roots
 mov ecx,256
wdrw_lifetimes:
 cmp QWORD PTR [r11],0
 je wdrw_no_root
 inc QWORD PTR [rsp+144]
wdrw_no_root:
 cmp QWORD PTR [r10+32],0
 je wdrw_no_path
 inc QWORD PTR [rsp+152]
wdrw_no_path:
 cmp QWORD PTR [r10+96],0
 je wdrw_no_output
 inc QWORD PTR [rsp+152]
wdrw_no_output:
 add r11,8
 add r10,192
 dec ecx
 jnz wdrw_lifetimes
 mov DWORD PTR [rsp+168],4096
 mov DWORD PTR [rsp+172],256
 mov QWORD PTR [rsp+176],256
 lea rcx,wdr_report_name
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov QWORD PTR [rsp+32],2
 mov QWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je wdrw_error
 mov rsi,rax
 mov rcx,rsi
 lea rdx,[rsp+64]
 mov r8d,128
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz wdrw_write_error
 mov ebx,31
 cmp DWORD PTR [rsp+56],128
 jne wdrw_close
 xor ebx,ebx
 jmp wdrw_close
wdrw_write_error:
 call GetLastError
 mov ebx,eax
wdrw_close:
 mov rcx,rsi
 call CloseHandle
 test eax,eax
 jnz wdrw_done
 test ebx,ebx
 jnz wdrw_done
wdrw_error:
 call GetLastError
 mov ebx,eax
 test ebx,ebx
 jnz wdrw_done
 mov ebx,31
wdrw_done:
 mov eax,ebx
 add rsp,216
 pop rsi
 pop rbx
 ret
boom_windows_directory_write_report ENDP
