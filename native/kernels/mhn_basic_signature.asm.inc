; Pure native-ID signature canonicalization. No Java oop, Context or lookup.
; RCX=BSPC128, RDX=BSIN64, R8=output native span, R9=output span bytes.
; RAX=status. All readable inputs are immutable for the entire call.
; No output byte changes on failure. Written output must not alias any input.
.code
PUBLIC boom_mhn_basic_signature
boom_mhn_basic_signature PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov rbp,r9
 test rbx,rbx
 jz bsg_bad_pool
 mov rax,rbx
 add rax,128
 jc bsg_bad_pool
 mov QWORD PTR [rsp+32],rax
 cmp DWORD PTR [rbx],043505342h
 jne bsg_bad_pool
 cmp DWORD PTR [rbx+4],1
 jne bsg_bad_pool
 cmp DWORD PTR [rbx+8],128
 jne bsg_bad_pool
 mov eax,DWORD PTR [rbx+12]
 test eax,eax
 jz bsg_bad_pool
 cmp DWORD PTR [rbx+40],eax
 jne bsg_bad_pool
 cmp DWORD PTR [rbx+44],255
 jne bsg_bad_pool
 cmp QWORD PTR [rbx+16],0
 je bsg_bad_pool
 cmp QWORD PTR [rbx+24],0
 je bsg_bad_pool
 mov r12,QWORD PTR [rbx+32]
 test r12,r12
 jz bsg_bad_pool
 add rax,r12
 jc bsg_bad_pool
 mov QWORD PTR [rsp+16],rax
 mov rax,QWORD PTR [rbx+96]
 or rax,QWORD PTR [rbx+104]
 or rax,QWORD PTR [rbx+112]
 or rax,QWORD PTR [rbx+120]
 jnz bsg_bad_pool
 xor ecx,ecx
bsg_ref_ids:
 mov eax,DWORD PTR [rbx+48+rcx*4]
 cmp eax,DWORD PTR [rbx+12]
 jae bsg_bad_pool
 cmp BYTE PTR [r12+rax],1
 jne bsg_bad_pool
 inc ecx
 cmp ecx,3
 jb bsg_ref_ids
 mov eax,DWORD PTR [rbx+48]
 cmp eax,DWORD PTR [rbx+52]
 je bsg_bad_pool
 cmp eax,DWORD PTR [rbx+56]
 je bsg_bad_pool
 mov eax,DWORD PTR [rbx+52]
 cmp eax,DWORD PTR [rbx+56]
 je bsg_bad_pool
 xor ecx,ecx
bsg_primitive_ids:
 mov eax,DWORD PTR [rbx+60+rcx*4]
 cmp eax,DWORD PTR [rbx+12]
 jae bsg_bad_pool
 lea edx,[rcx+2]
 cmp BYTE PTR [r12+rax],dl
 jne bsg_bad_pool
 inc ecx
 cmp ecx,9
 jb bsg_primitive_ids
 test rsi,rsi
 jz bsg_bad_request
 mov rax,rsi
 add rax,64
 jc bsg_bad_request
 mov QWORD PTR [rsp+24],rax
 cmp DWORD PTR [rsi],04E495342h
 jne bsg_bad_request
 cmp DWORD PTR [rsi+4],1
 jne bsg_bad_request
 cmp DWORD PTR [rsi+8],64
 jne bsg_bad_request
 cmp QWORD PTR [rsi+56],0
 jne bsg_bad_request
 mov eax,DWORD PTR [rsi+12]
 dec eax
 cmp eax,4
 ja bsg_bad_kind
 mov rax,QWORD PTR [rbx+16]
 cmp rax,QWORD PTR [rsi+24]
 jne bsg_bad_namespace
 mov rax,QWORD PTR [rbx+24]
 cmp rax,QWORD PTR [rsi+32]
 jne bsg_bad_namespace
 mov r13d,DWORD PTR [rsi+16]
 test r13d,r13d
 jz bsg_bad_trailing
 cmp r13d,255
 ja bsg_bad_slots
 mov eax,r13d
 shl rax,2
 cmp rax,QWORD PTR [rsi+48]
 jne bsg_bad_request
 mov r10,QWORD PTR [rsi+40]
 test r10,r10
 jz bsg_bad_request
 add rax,r10
 jc bsg_bad_request
 mov QWORD PTR [rsp],rax
 lea eax,[r13*4+64]
 cmp rbp,rax
 jb bsg_bad_output
 mov rbp,rax
 test rdi,rdi
 jz bsg_bad_output
 mov r10,rdi
 add r10,rbp
 jc bsg_bad_output
 mov QWORD PTR [rsp+8],r10
 ; Reject exact and partial output overlap with every readable input span.
 cmp rdi,QWORD PTR [rsp+32]
 jae bsg_no_pool_alias
 cmp rbx,r10
 jb bsg_alias
bsg_no_pool_alias:
 cmp rdi,QWORD PTR [rsp+24]
 jae bsg_no_request_alias
 cmp rsi,r10
 jb bsg_alias
bsg_no_request_alias:
 cmp rdi,QWORD PTR [rsp+16]
 jae bsg_no_table_alias
 cmp r12,r10
 jb bsg_alias
bsg_no_table_alias:
 cmp rdi,QWORD PTR [rsp]
 jae bsg_no_args_alias
 cmp QWORD PTR [rsi+40],r10
 jb bsg_alias
bsg_no_args_alias:
 ; Return type: references -> Object; Z/B/C/S/I -> I; J/F/D/V exact.
 mov eax,DWORD PTR [rsi+20]
 cmp eax,DWORD PTR [rbx+12]
 jae bsg_bad_type
 movzx edx,BYTE PTR [r12+rax]
 test edx,edx
 jz bsg_bad_type
 cmp edx,10
 ja bsg_bad_type
 cmp edx,1
 je bsg_return_ref
 lea ecx,[rdx-2]
 cmp eax,DWORD PTR [rbx+60+rcx*4]
 jne bsg_bad_type
 cmp edx,6
 ja bsg_return_ready
 mov eax,DWORD PTR [rbx+76]
 jmp bsg_return_ready
bsg_return_ref:
 mov eax,DWORD PTR [rbx+48]
bsg_return_ready:
 mov r15d,eax
 xor r14d,r14d
 xor r11d,r11d
 mov r10,QWORD PTR [rsi+40]
bsg_validate_arguments:
 mov eax,DWORD PTR [r10+r11*4]
 cmp eax,DWORD PTR [rbx+12]
 jae bsg_bad_type
 movzx edx,BYTE PTR [r12+rax]
 test edx,edx
 jz bsg_bad_type
 cmp edx,10
 ja bsg_bad_type
 cmp edx,1
 je bsg_one_slot
 lea ecx,[rdx-2]
 cmp eax,DWORD PTR [rbx+60+rcx*4]
 jne bsg_bad_type
 cmp edx,10
 je bsg_void_argument
 cmp edx,7
 je bsg_two_slots
 cmp edx,9
 jne bsg_one_slot
bsg_two_slots:
 inc r14d
bsg_one_slot:
 inc r14d
 cmp r14d,255
 ja bsg_bad_slots
 inc r11d
 cmp r11d,r13d
 jb bsg_validate_arguments
 lea ecx,[r13-1]
 mov eax,DWORD PTR [r10+rcx*4]
 mov edx,DWORD PTR [rbx+52]
 cmp DWORD PTR [rsi+12],5
 jne bsg_check_trailing
 mov edx,DWORD PTR [rbx+56]
bsg_check_trailing:
 cmp eax,edx
 jne bsg_bad_trailing
 mov eax,DWORD PTR [rsi+12]
 cmp eax,2
 je bsg_publish
 cmp eax,5
 je bsg_publish
 cmp r13d,2
 jb bsg_bad_receiver
 mov eax,DWORD PTR [r10]
 cmp BYTE PTR [r12+rax],1
 jne bsg_bad_receiver
bsg_publish:
 ; Every rejection precedes the first store. Inputs remain immutable.
 mov DWORD PTR [rdi],04E475342h
 mov DWORD PTR [rdi+4],1
 mov DWORD PTR [rdi+8],64
 mov DWORD PTR [rdi+12],ebp
 mov eax,DWORD PTR [rsi+12]
 mov DWORD PTR [rdi+16],eax
 mov DWORD PTR [rdi+20],r13d
 mov DWORD PTR [rdi+24],r14d
 mov DWORD PTR [rdi+28],r15d
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rdi+32],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rdi+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rdi+48],eax
 mov DWORD PTR [rdi+52],1
 mov QWORD PTR [rdi+56],0
 xor r11d,r11d
 lea r8,[rdi+64]
 lea r9d,[r13-1]
bsg_write_arguments:
 mov eax,DWORD PTR [r10+r11*4]
 cmp r11d,r9d
 je bsg_store_argument
 movzx edx,BYTE PTR [r12+rax]
 cmp edx,1
 je bsg_write_ref
 cmp edx,6
 ja bsg_store_argument
 mov eax,DWORD PTR [rbx+76]
 jmp bsg_store_argument
bsg_write_ref:
 mov eax,DWORD PTR [rbx+48]
bsg_store_argument:
 mov DWORD PTR [r8+r11*4],eax
 inc r11d
 cmp r11d,r13d
 jb bsg_write_arguments
 xor eax,eax
 jmp bsg_done
bsg_bad_pool:
 mov eax,1
 jmp bsg_done
bsg_bad_request:
 mov eax,2
 jmp bsg_done
bsg_bad_namespace:
 mov eax,3
 jmp bsg_done
bsg_bad_type:
 mov eax,4
 jmp bsg_done
bsg_bad_trailing:
 mov eax,5
 jmp bsg_done
bsg_bad_receiver:
 mov eax,6
 jmp bsg_done
bsg_bad_slots:
 mov eax,7
 jmp bsg_done
bsg_bad_output:
 mov eax,8
 jmp bsg_done
bsg_alias:
 mov eax,9
 jmp bsg_done
bsg_bad_kind:
 mov eax,10
 jmp bsg_done
bsg_void_argument:
 mov eax,11
bsg_done:
 add rsp,40
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_mhn_basic_signature ENDP
