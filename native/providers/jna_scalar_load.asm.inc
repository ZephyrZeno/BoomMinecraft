; JNA scalar reads. RDX points to packed (Pointer keepAlive, long peer, long offset).
; The native owner performs the entire checked read under its lock (Job128 op 3).
.const
jload_widths BYTE 1,2,2,4,8,4,8
.data
ALIGN 8
PUBLIC boom_jna_scalar_load_report
boom_jna_scalar_load_report DWORD 04C534E4Ah,1,64,7
jload_success DWORD 7 DUP(0)
jload_rejected DWORD 0
jload_reserved DWORD 4 DUP(0)

.code
PUBLIC boom_jna_scalar_load_service
boom_jna_scalar_load_service PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,176
 .allocstack 176
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jload_zero
 cmp DWORD PTR [rbx],0
 jne jload_zero
 cmp QWORD PTR [rbx+16],0
 jne jload_zero
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jload_bad
 cmp DWORD PTR [rax],2
 jne jload_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jload_unavailable
 cmp QWORD PTR [rax+8],0
 je jload_unavailable
 cmp DWORD PTR [rax+44],1
 jne jload_unavailable
 test rdx,rdx
 jz jload_bad
 dec r9d
 cmp r9d,6
 ja jload_bad
 mov DWORD PTR [rsp+160],r9d

 ; A negative Java offset is valid only when the unsigned addition carries.
 mov rax,QWORD PTR [rdx+8]
 mov r8,QWORD PTR [rdx+16]
 test r8,r8
 js jload_negative
 add rax,r8
 jc jload_bad
 jmp jload_job
jload_negative:
 add rax,r8
 jnc jload_bad
jload_job:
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
 lea rax,jload_widths
 movzx eax,BYTE PTR [rax+r9]
 mov QWORD PTR [rcx+16],rax
 mov DWORD PTR [rcx+64],eax
 mov DWORD PTR [rcx+72],3
 call boom_native_memory_service
 test eax,eax
 jnz jload_unavailable
 mov rax,QWORD PTR [rsp+48]
 cmp QWORD PTR [rsp+120],rax
 jne jload_unavailable
 mov ecx,DWORD PTR [rsp+160]
 lea rax,jload_success
 lock inc DWORD PTR [rax+rcx*4]

 ; All Java slots return through RAX. Only byte and short need widening to int.
 ; char is unsigned. int, long, float and double retain their original bits.
 mov rax,QWORD PTR [rsp+72]
 test ecx,ecx
 jz jload_byte
 cmp ecx,1
 jne jload_return
 movsx eax,ax
 jmp jload_return
jload_byte:
 movsx eax,al
 jmp jload_return
jload_bad:
 mov DWORD PTR [rbx],7
 jmp jload_reject
jload_unavailable:
 mov DWORD PTR [rbx],20
jload_reject:
 lock inc DWORD PTR [jload_rejected]
jload_zero:
 xor eax,eax
jload_return:
 add rsp,176
 pop rbx
 ret
boom_jna_scalar_load_service ENDP
