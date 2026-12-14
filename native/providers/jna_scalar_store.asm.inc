; Win64 scalar stores on the JNA Native class. The Java wrapper retains its
; Pointer, reads peer and packs the offset and value into 8-byte argument slots.
; The owner validates and writes under a single lock, including unaligned stores.
.const
jstore_widths BYTE 1,2,2,4,8,4,8
.data
ALIGN 8
PUBLIC boom_jna_scalar_store_report
boom_jna_scalar_store_report DWORD 053534E4Ah,1,64,7
jstore_success DWORD 7 DUP(0)
jstore_rejected DWORD 0
jstore_reserved DWORD 4 DUP(0)

.code
PUBLIC boom_jna_scalar_store_service
boom_jna_scalar_store_service PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,176
 .allocstack 176
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jstore_done
 cmp DWORD PTR [rbx],0
 jne jstore_done
 cmp QWORD PTR [rbx+16],0
 jne jstore_done
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jstore_bad
 cmp DWORD PTR [rax],2
 jne jstore_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jstore_unavailable
 cmp QWORD PTR [rax+8],0
 je jstore_unavailable
 cmp DWORD PTR [rax+44],1
 jne jstore_unavailable
 test rdx,rdx
 jz jstore_bad
 dec r9d
 cmp r9d,6
 ja jstore_bad
 mov DWORD PTR [rsp+160],r9d

 ; Reject unsigned wrap in either direction, even at signed LONG_MIN.
 mov rax,QWORD PTR [rdx+8]
 mov r8,QWORD PTR [rdx+16]
 test r8,r8
 js jstore_negative
 add rax,r8
 jc jstore_bad
 jmp jstore_job
jstore_negative:
 add rax,r8
 jnc jstore_bad
jstore_job:
 lea rcx,[rsp+32]
 pxor xmm0,xmm0
 movdqa XMMWORD PTR [rcx],xmm0
 movdqa XMMWORD PTR [rcx+16],xmm0
 movdqa XMMWORD PTR [rcx+32],xmm0
 movdqa XMMWORD PTR [rcx+48],xmm0
 movdqa XMMWORD PTR [rcx+64],xmm0
 movdqa XMMWORD PTR [rcx+80],xmm0
 movdqa XMMWORD PTR [rcx+96],xmm0
 movdqa XMMWORD PTR [rcx+112],xmm0
 mov QWORD PTR [rcx+8],rax
 lea rax,boom_main_native_memory_owner
 mov QWORD PTR [rcx],rax
 lea rax,jstore_widths
 movzx eax,BYTE PTR [rax+r9]
 mov QWORD PTR [rcx+16],rax
 mov DWORD PTR [rcx+64],eax
 mov DWORD PTR [rcx+72],4
 ; Preserve raw integer and floating-point bits, including signed zero and NaN.
 mov rax,QWORD PTR [rdx+24]
 mov QWORD PTR [rcx+32],rax
 call boom_native_memory_service
 test eax,eax
 jnz jstore_unavailable
 mov rax,QWORD PTR [rsp+48]
 cmp QWORD PTR [rsp+120],rax
 jne jstore_unavailable
 mov ecx,DWORD PTR [rsp+160]
 lea rax,jstore_success
 lock inc DWORD PTR [rax+rcx*4]
 jmp jstore_done
jstore_bad:
 mov DWORD PTR [rbx],7
 jmp jstore_reject
jstore_unavailable:
 mov DWORD PTR [rbx],20
jstore_reject:
 lock inc DWORD PTR [jstore_rejected]
jstore_done:
 xor eax,eax
 add rsp,176
 pop rbx
 ret
boom_jna_scalar_store_service ENDP
