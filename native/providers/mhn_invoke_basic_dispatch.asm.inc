; A genuine kind6 cache entry executes through the existing normal LF frontend.
; Signature parameters exclude MH; raw argv includes the implicit MH at slot0.
; The temporary Site64 is native IDs only and immutable for the entire call.
PUBLIC boom_mhn_invoke_basic_dispatch
.code
boom_mhn_invoke_basic_dispatch PROC FRAME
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
 sub rsp,144
 .allocstack 144
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov QWORD PTR [rsp+96],0
 mov DWORD PTR [rsp+104],0
 test rbx,rbx
 jz mhbd_done
 cmp DWORD PTR [rbx],0
 jne mhbd_done
 cmp QWORD PTR [rbx+16],0
 jne mhbd_done
 test rsi,rsi
 jz mhbd_bad
 test rdi,rdi
 jz mhbd_bad
 lea r13,boom_mhn_method_pool
 call mhbi_pool_valid
 test eax,eax
 jz mhbd_bad
 call mhbi_signature_pool_valid
 test eax,eax
 jz mhbd_bad
 lea r14,boom_mhn_invoke_basic_pool
 mov rcx,QWORD PTR [r14+24]
 call boom_mhn_intrinsic_owner_enter
 test eax,eax
 jnz mhbd_unsupported
 mov DWORD PTR [rsp+104],1
 mov rcx,QWORD PTR [r14+24]
 mov rdx,rdi
 call boom_mhn_intrinsic_owner_validate_record
 cmp rax,rdi
 jne mhbd_bad
 test rax,rax
 jz mhbd_bad
 cmp DWORD PTR [rdi+4],6
 jne mhbd_unsupported
 cmp DWORD PTR [rdi+52],01110h
 jne mhbd_bad
 lea rax,boom_mhn_invoke_basic_dispatch
 cmp QWORD PTR [rdi+40],rax
 jne mhbd_bad
 cmp DWORD PTR [rdi+68],2
 jne mhbd_bad
 mov eax,DWORD PTR [rdi+84]
 cmp eax,31
 ja mhbd_unsupported
 mov DWORD PTR [rsp+48],eax
 mov eax,DWORD PTR [rdi+92]
 mov DWORD PTR [rsp+52],eax
 mov DWORD PTR [rsp+32],04953484Dh
 mov DWORD PTR [rsp+36],1
 mov DWORD PTR [rsp+40],64
 mov DWORD PTR [rsp+44],2
 ; VM-internal request provenance: declared MethodHandle holder, no Java CP.
 mov eax,DWORD PTR [r14+56]
 mov DWORD PTR [rsp+56],eax
 mov DWORD PTR [rsp+60],0
 lea rax,[rdi+128]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [r14+80]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [r14+88]
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],0
 mov rcx,rbx
 mov rdx,rsi
 lea r8,[rsp+32]
 mov r9,QWORD PTR [r14+48]
 call boom_mhn_invoke_exact_external
 mov QWORD PTR [rsp+96],rax
 jmp mhbd_done
mhbd_bad:
 cmp DWORD PTR [rbx],0
 jne mhbd_done
 cmp QWORD PTR [rbx+16],0
 jne mhbd_done
 mov DWORD PTR [rbx],7
 jmp mhbd_done
mhbd_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhbd_done
 cmp QWORD PTR [rbx+16],0
 jne mhbd_done
 mov DWORD PTR [rbx],20
mhbd_done:
 cmp DWORD PTR [rsp+104],0
 je mhbd_return
 mov rcx,QWORD PTR [r14+24]
 call boom_mhn_intrinsic_owner_leave
 test eax,eax
 jz mhbd_return
 cmp DWORD PTR [rbx],0
 jne mhbd_return
 cmp QWORD PTR [rbx+16],0
 jne mhbd_return
 mov DWORD PTR [rbx],7
mhbd_return:
 xor eax,eax
 test rbx,rbx
 jz mhbd_epilogue
 cmp DWORD PTR [rbx],0
 jne mhbd_epilogue
 cmp QWORD PTR [rbx+16],0
 jne mhbd_epilogue
 mov rax,QWORD PTR [rsp+96]
mhbd_epilogue:
 add rsp,144
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_invoke_basic_dispatch ENDP
