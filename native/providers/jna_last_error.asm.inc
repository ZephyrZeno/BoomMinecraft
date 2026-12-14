; com.sun.jna.Native.getLastError()I used by the NativeLibrary$2 override.
; Preserve the calling thread's captured result across Java lookup, memory
; management and repeated reads. No Win32 error is sampled at read time.
.code
PUBLIC boom_jna_last_error_service
boom_jna_last_error_service PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 xor esi,esi
 mov rbx,rcx
 test rbx,rbx
 jz jle_done
 cmp DWORD PTR [rbx],0
 jne jle_done
 cmp QWORD PTR [rbx+16],0
 jne jle_done
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jle_bad
 cmp r9d,11
 jne jle_bad
 cmp DWORD PTR [rax],2
 jne jle_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jle_unavailable
 cmp QWORD PTR [rax+8],0
 je jle_unavailable
 cmp DWORD PTR [rax+44],1
 jne jle_unavailable
 ; The same lock excludes TLS cleanup during shutdown. No OS module
 ; lookup is needed for this static JNA declaration.
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc jpq_requests
 cmp jpq_peak,0
 jne jle_check
 mov jpq_peak,1
jle_check:
 cmp jsl_stopping,0
 jne jle_missing
 mov ecx,jpq_index
 cmp ecx,-1
 je jle_missing
 call TlsGetValue
 test rax,rax
 jz jle_missing
 dec rax
 mov esi,eax
 inc jpq_completed
 inc jpq_reads
 inc jpq_direct_reads
 mov jpq_returned_error,esi
 jmp jle_unlock
jle_missing:
 inc jpq_unsupported
 mov DWORD PTR [rbx],20
jle_unlock:
 lea rcx,jsl_lock
 call ReleaseSRWLockExclusive
 jmp jle_done
jle_bad:
 mov DWORD PTR [rbx],7
 jmp jle_done
jle_unavailable:
 mov DWORD PTR [rbx],20
jle_done:
 mov eax,esi
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_jna_last_error_service ENDP
