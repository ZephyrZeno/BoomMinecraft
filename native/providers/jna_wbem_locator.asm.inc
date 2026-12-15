; Only the local IWbemLocator activation used by the selected JNA wrapper.
; The two GUIDs below use the in-memory Win64 GUID byte order.
.const
ALIGN 8
jwl_clsid BYTE 011h,0F8h,090h,045h,03Ah,01Dh,0D0h,011h,089h,01Fh,000h,0AAh,000h,04Bh,02Eh,024h
jwl_iid BYTE 087h,0A6h,012h,0DCh,07Fh,073h,0CFh,011h,088h,04Dh,000h,0AAh,000h,04Bh,02Eh,024h
.data
ALIGN 8
PUBLIC boom_jna_wbem_locator_report
boom_jna_wbem_locator_report DWORD 04C574E4Ah,1,96,1
jwl_requests DWORD 0
jwl_completed DWORD 0
jwl_invalid DWORD 0
jwl_unsupported DWORD 0
jwl_activations DWORD 0
jwl_created DWORD 0
jwl_failed DWORD 0
jwl_released DWORD 0
jwl_live DWORD 0
jwl_peak DWORD 0
jwl_thread DWORD 0
jwl_drain_thread DWORD 0
jwl_hresult DWORD 0
jwl_published DWORD 0
jwl_borrowed DWORD 0
jwl_returned DWORD 0
jwl_span_errors DWORD 0
jwl_cleanup_errors DWORD 0
jwl_guid_mismatch DWORD 0
jwl_reserved DWORD 0
; Only addresses returned by COM go into this private list. No addresses
; or application data appear in the report.
jwl_head QWORD 0
.code

jwl_unpin PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jwl_unpin_error
 inc jwl_returned
 jmp jwl_unpin_done
jwl_unpin_error:
 inc jwl_cleanup_errors
 mov eax,20
jwl_unpin_done:
 add rsp,40
 ret
jwl_unpin ENDP

; RCX Job128, RDX address, R8 size, R9D access (1 read, 2 write).
jwl_pin PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rdi,rcx
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rax,boom_main_native_memory_owner
 mov [rbx],rax
 mov [rbx+8],rdx
 mov [rbx+16],r8
 mov [rbx+68],r9d
 mov DWORD PTR [rbx+72],8
 mov rcx,rbx
 call boom_native_memory_service
 cmp QWORD PTR [rbx+48],0
 je jwl_pin_error
 inc jwl_borrowed
 test eax,eax
 jnz jwl_pin_malformed
 mov rdx,[rbx+8]
 cmp [rbx+40],rdx
 jne jwl_pin_malformed
 mov rdx,[rbx+16]
 cmp [rbx+88],rdx
 jne jwl_pin_malformed
 cmp QWORD PTR [rbx+56],0
 jne jwl_pin_done
jwl_pin_malformed:
 mov rcx,rbx
 call jwl_unpin
jwl_pin_error:
 inc jwl_span_errors
 mov eax,20
jwl_pin_done:
 add rsp,40
 pop rdi
 pop rbx
 ret
jwl_pin ENDP

; Copy the GUID under a read lease. Windows receives only the checked
; stack copy, so no untrusted Java address is passed to CoCreateInstance.
JWL_COPY_GUID MACRO addrreg, slot, expected
 lea rcx,[rsp+80]
 mov rdx,addrreg
 mov r8d,16
 mov r9d,1
 call jwl_pin
 test eax,eax
 jnz jwl_create_done
 movdqu xmm0,XMMWORD PTR [addrreg]
 movdqa XMMWORD PTR [rsp+slot],xmm0
 lea rcx,[rsp+80]
 call jwl_unpin
 test eax,eax
 jnz jwl_create_done
 mov rax,QWORD PTR [rsp+slot]
 cmp rax,QWORD PTR [expected]
 jne jwl_bad_guid
 mov rax,QWORD PTR [rsp+slot+8]
 cmp rax,QWORD PTR [expected+8]
 jne jwl_bad_guid
ENDM

; RCX, RDX and R8 are the three checked Java memory peers. Return EAX
; HRESULT and EDX adapter status. The caller holds admission, no SRW lock.
jwl_create PROC PRIVATE FRAME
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
 sub rsp,224
 .allocstack 224
 .endprolog
 mov r12,rcx
 mov rsi,rdx
 mov rbx,r8
 mov r13d,20
 mov DWORD PTR [rsp+208],0
 call GetCurrentThreadId
 cmp eax,jco_owner
 jne jwl_create_done
 cmp jco_closed,0
 jne jwl_create_done
 cmp jco_outstanding,0
 je jwl_create_done
 cmp jwl_live,-1
 je jwl_create_done
 mov jwl_thread,eax
 JWL_COPY_GUID r12,48,jwl_clsid
 JWL_COPY_GUID rsi,64,jwl_iid
 lea rcx,[rsp+80]
 mov rdx,rbx
 mov r8d,8
 mov r9d,2
 call jwl_pin
 test eax,eax
 jnz jwl_create_done

 ; Reserve ownership first. No allocation can fail between a successful
 ; COM call, recording the reference, and publishing it to the caller.
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,16
 call HeapAlloc
 test rax,rax
 jz jwl_unpin_output
 mov rdi,rax
 mov QWORD PTR [rsp+40],0
 lea rax,[rsp+40]
 mov [rsp+32],rax
 lea rcx,[rsp+48]
 xor edx,edx
 mov r8d,1
 lea r9,[rsp+64]
 inc jwl_activations
 call CoCreateInstance
 mov [rsp+208],eax
 mov jwl_hresult,eax
 test eax,eax
 js jwl_com_failed
 mov rax,[rsp+40]
 test rax,rax
 jz jwl_missing_result
 mov [rdi+8],rax
 mov rcx,jwl_head
 mov [rdi],rcx
 mov jwl_head,rdi
 inc jwl_created
 inc jwl_live
 mov ecx,jwl_live
 cmp ecx,jwl_peak
 jbe jwl_publish
 mov jwl_peak,ecx
jwl_publish:
 mov [rbx],rax
 inc jwl_published
 xor r13d,r13d
 jmp jwl_unpin_output
jwl_com_failed:
 ; Return the actual failure HRESULT and a null interface to Java.
 xor r13d,r13d
jwl_missing_result:
 inc jwl_failed
 mov QWORD PTR [rbx],0
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rdi
 call HeapFree
 test eax,eax
 jnz jwl_unpin_output
 inc jwl_cleanup_errors
 mov r13d,20
jwl_unpin_output:
 lea rcx,[rsp+80]
 call jwl_unpin
 test eax,eax
 cmovnz r13d,eax
 jmp jwl_create_done
jwl_bad_guid:
 inc jwl_guid_mismatch
jwl_create_done:
 mov edx,r13d
 mov eax,[rsp+208]
 add rsp,224
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
jwl_create ENDP

; Called on the apartment owner after closing admission. Detach each
; node before IUnknown::Release, which may re-enter Windows services.
jwl_release_all PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 cmp jwl_head,0
 je jwl_empty
 mov jco_active,1
 mov eax,jco_drain_thread
 mov jwl_drain_thread,eax
jwl_pop:
 mov rbx,jwl_head
 mov rax,[rbx]
 mov jwl_head,rax
 dec jwl_live
 mov rcx,[rbx+8]
 mov rax,[rcx]
 call QWORD PTR [rax+16]
 inc jwl_released
 call GetProcessHeap
 mov rcx,rax
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz jwl_next
 inc jwl_cleanup_errors
jwl_next:
 cmp jwl_head,0
 jne jwl_pop
 mov jco_active,0
jwl_empty:
 add rsp,32
 pop rbx
 ret
jwl_release_all ENDP
