; JNA Native.setWideString(Pointer, peer, offset, String) on Windows x64.
; The original String.toCharArray runs before the exclusive native memory
; lease. Copy exactly the Java UTF-16 units, then append one WCHAR NUL.
.data
ALIGN 8
PUBLIC boom_jna_wide_store_report
boom_jna_wide_store_report DWORD 053574E4Ah,1,48,2
jws_completed DWORD 0
jws_rejected DWORD 0
jws_borrowed DWORD 0
jws_released DWORD 0
jws_bytes QWORD 0
jws_reserved QWORD 0
.code
PUBLIC boom_jna_wide_store_service
boom_jna_wide_store_service PROC FRAME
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
 sub rsp,176
 .allocstack 176
 .endprolog
 mov rbx,rcx
 test rcx,rcx
 jz jws_done
 cmp DWORD PTR [rbx],0
 jne jws_done
 cmp QWORD PTR [rbx+16],0
 jne jws_done
 cmp r9d,1
 jne jws_invalid
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jws_invalid
 cmp DWORD PTR [rax],2
 jne jws_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jws_unavailable
 cmp QWORD PTR [rax+8],0
 je jws_unavailable
 cmp DWORD PTR [rax+44],1
 jne jws_unavailable
 test rdx,rdx
 jz jws_invalid
 cmp QWORD PTR [rdx],0
 je jws_invalid
 mov r12,[rdx+8]
 mov rax,[rdx+16]
 test rax,rax
 js jws_negative
 add r12,rax
 jc jws_invalid
 jmp jws_string
jws_negative:
 add r12,rax
 jnc jws_invalid
jws_string:
 mov rsi,[rdx+24]
 test rsi,rsi
 jz jws_null
 mov rcx,[boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jws_invalid
 mov rcx,rsi
 lea rdx,JWS_STRING_LAYOUT
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne jws_rejected_call
 test rax,rax
 jz jws_invalid
 mov [rsp+160],rsi
 mov rcx,rbx
 lea rdx,[rsp+160]
 call JWS_STRING_CHARS
 cmp DWORD PTR [rbx],0
 jne jws_rejected_call
 cmp QWORD PTR [rbx+16],0
 jne jws_rejected_call
 mov rsi,rax
 mov rcx,[boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jws_invalid
 cmp DWORD PTR [rsi-20],0
 jne jws_invalid
 cmp QWORD PTR [rsi-8],261
 jne jws_invalid
 mov r13,[rsi-16]
 test r13,1
 jnz jws_invalid
 mov eax,0FFFFFFFEh
 cmp r13,rax
 ja jws_invalid
 add r13,2
 ; Borrow the entire write span, including the terminator, in one Job128.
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
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov [rcx+8],r12
 mov [rcx+16],r13
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jws_unavailable
 lock inc jws_borrowed
 mov edi,1
 test eax,eax
 jnz jws_release
 cmp [rsp+72],r12
 jne jws_release
 cmp [rsp+120],r13
 jne jws_release
 cmp QWORD PTR [rsp+88],0
 je jws_release
 mov rdi,r12
 lea rcx,[r13-2]
 rep movsb
 mov WORD PTR [rdi],0
 xor edi,edi
jws_release:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jws_unavailable
 lock inc jws_released
 test edi,edi
 jnz jws_unavailable
 lock inc jws_completed
 lock add jws_bytes,r13
 jmp jws_done
jws_null:
 mov DWORD PTR [rbx],4
 jmp jws_rejected_call
jws_invalid:
 mov DWORD PTR [rbx],7
 jmp jws_rejected_call
jws_unavailable:
 mov DWORD PTR [rbx],20
jws_rejected_call:
 lock inc jws_rejected
jws_done:
 xor eax,eax
 add rsp,176
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wide_store_service ENDP
