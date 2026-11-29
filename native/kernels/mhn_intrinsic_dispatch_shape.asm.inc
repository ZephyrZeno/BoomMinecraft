; Pure machine admission: (BSPC128 RCX, canonical BSGN RDX) -> EAX 0/20.
; Readable immutable spans are supplied by the owner/canonicalizer. No Context,
; oop, lock, Java callback or output write. Basic source ABI remains max255;
; this dispatch implementation explicitly admits at most32 QWORD arguments.
.code
PUBLIC boom_mhn_intrinsic_dispatch_shape
boom_mhn_intrinsic_dispatch_shape PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rbx,rbx
 jz mids_shape_bad
 test rsi,rsi
 jz mids_shape_bad
 cmp DWORD PTR [rbx],043505342h
 jne mids_shape_bad
 cmp DWORD PTR [rbx+4],1
 jne mids_shape_bad
 cmp DWORD PTR [rbx+8],128
 jne mids_shape_bad
 cmp DWORD PTR [rbx+44],255
 jne mids_shape_bad
 cmp QWORD PTR [rbx+16],0
 je mids_shape_bad
 cmp QWORD PTR [rbx+24],0
 je mids_shape_bad
 cmp DWORD PTR [rsi],04E475342h
 jne mids_shape_bad
 cmp DWORD PTR [rsi+4],1
 jne mids_shape_bad
 cmp DWORD PTR [rsi+8],64
 jne mids_shape_bad
 mov edi,DWORD PTR [rsi+20]
 test edi,edi
 jz mids_shape_bad
 cmp edi,32
 ja mids_shape_bad
 lea eax,[rdi*4+64]
 cmp DWORD PTR [rsi+12],eax
 jne mids_shape_bad
 mov eax,DWORD PTR [rbx+12]
 test eax,eax
 jz mids_shape_bad
 cmp DWORD PTR [rsi+48],eax
 jne mids_shape_bad
 cmp DWORD PTR [rbx+40],eax
 jne mids_shape_bad
 cmp DWORD PTR [rsi+52],1
 jne mids_shape_bad
 cmp QWORD PTR [rsi+56],0
 jne mids_shape_bad
 mov rax,QWORD PTR [rbx+16]
 cmp QWORD PTR [rsi+32],rax
 jne mids_shape_bad
 mov rax,QWORD PTR [rbx+24]
 cmp QWORD PTR [rsi+40],rax
 jne mids_shape_bad
 mov r12d,DWORD PTR [rsi+16]
 cmp r12d,2
 je mids_shape_return
 cmp r12d,3
 jne mids_shape_bad
 cmp edi,2
 jb mids_shape_bad
 mov eax,DWORD PTR [rbx+48]
 cmp DWORD PTR [rsi+64],eax
 jne mids_shape_bad
 mov eax,DWORD PTR [rbx+92]
 cmp DWORD PTR [rsi+28],eax
 jne mids_shape_bad
mids_shape_return:
 mov eax,DWORD PTR [rsi+28]
 cmp eax,DWORD PTR [rbx+48]
 je mids_shape_args
 cmp eax,DWORD PTR [rbx+76]
 je mids_shape_args
 cmp eax,DWORD PTR [rbx+80]
 je mids_shape_args
 cmp eax,DWORD PTR [rbx+84]
 je mids_shape_args
 cmp eax,DWORD PTR [rbx+88]
 je mids_shape_args
 cmp eax,DWORD PTR [rbx+92]
 jne mids_shape_bad
mids_shape_args:
 xor ecx,ecx
 xor r13d,r13d
mids_shape_loop:
 mov eax,DWORD PTR [rsi+rcx*4+64]
 lea edx,[rdi-1]
 cmp ecx,edx
 je mids_shape_last
 cmp eax,DWORD PTR [rbx+48]
 je mids_shape_one
 cmp eax,DWORD PTR [rbx+76]
 je mids_shape_one
 cmp eax,DWORD PTR [rbx+80]
 je mids_shape_two
 cmp eax,DWORD PTR [rbx+84]
 je mids_shape_one
 cmp eax,DWORD PTR [rbx+88]
 je mids_shape_two
 jmp mids_shape_bad
mids_shape_last:
 cmp eax,DWORD PTR [rbx+52]
 jne mids_shape_bad
 jmp mids_shape_one
mids_shape_two:
 inc r13d
mids_shape_one:
 inc r13d
 inc ecx
 cmp ecx,edi
 jb mids_shape_loop
 cmp DWORD PTR [rsi+24],r13d
 jne mids_shape_bad
 xor eax,eax
 jmp mids_shape_done
mids_shape_bad:
 mov eax,20
mids_shape_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_intrinsic_dispatch_shape ENDP
