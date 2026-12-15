; COM is thread-affine. This owner covers the original server entry thread.
; Its matching shutdown runs on that thread after Java returns. A worker
; needs its own shutdown hook before it can acquire an apartment.
.data
ALIGN 8
PUBLIC boom_jna_com_report
boom_jna_com_report DWORD 04F434E4Ah,1,96,1
jco_owner DWORD 0
jco_requests DWORD 0
jco_completed DWORD 0
jco_invalid DWORD 0
jco_unsupported DWORD 0
jco_active DWORD 0
jco_peak DWORD 0
jco_initialized DWORD 0
jco_repeated DWORD 0
jco_failed DWORD 0
jco_outstanding DWORD 0
jco_uninitialized DWORD 0
jco_last_thread DWORD 0
jco_last_flags DWORD 0
jco_last_hresult DWORD 0
jco_drain_thread DWORD 0
jco_drain_error DWORD 0
jco_closed DWORD 0
jco_peak_owned DWORD 0
jco_reserved DWORD 0

.code
; ECX is the Java int. Return the HRESULT bits in EAX, adapter status
; in EDX. A failing HRESULT is still a completed Java native call.
jco_initialize PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov ebx,ecx
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jco_refuse
 cmp jco_closed,0
 jne jco_refuse
 cmp jco_outstanding,-1
 je jco_refuse
 test ebx,0FFFFFFF1h
 jnz jco_refuse
 mov jco_last_thread,eax
 mov jco_last_flags,ebx
 xor ecx,ecx
 mov edx,ebx
 call CoInitializeEx
 mov jco_last_hresult,eax
 inc jco_completed
 test eax,eax
 js jco_failure
 inc jco_initialized
 inc jco_outstanding
 mov edx,jco_outstanding
 cmp edx,jco_peak_owned
 jbe jco_recheck
 mov jco_peak_owned,edx
jco_recheck:
 cmp eax,1
 jne jco_result
 inc jco_repeated
 jmp jco_result
jco_failure:
 inc jco_failed
jco_result:
 xor edx,edx
 jmp jco_init_done
jco_refuse:
 mov edx,20
 xor eax,eax
jco_init_done:
 add rsp,32
 pop rbx
 ret
jco_initialize ENDP

; Called with no JNA locks held. CoUninitialize can dispatch messages.
; Close admission before releasing, including on an early report path.
PUBLIC boom_jna_com_drain
boom_jna_com_drain PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jco_wrong_thread
 cmp jco_active,0
 jne jco_busy
 mov jco_closed,1
 mov jco_drain_thread,eax
jco_balance:
 cmp jco_outstanding,0
 je jco_balanced
 dec jco_outstanding
 call CoUninitialize
 inc jco_uninitialized
 jmp jco_balance
jco_balanced:
 xor eax,eax
 jmp jco_drained
jco_wrong_thread:
 mov eax,1444
 jmp jco_drained
jco_busy:
 mov eax,170
jco_drained:
 mov jco_drain_error,eax
 add rsp,40
 ret
boom_jna_com_drain ENDP
