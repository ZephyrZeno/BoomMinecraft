; Pure native-ID signature canonicalization. No Java oop, Context or lookup.
; RCX=BSPC128, RDX=BSIN64, R8=output native span, R9=output span bytes.
; RAX=status. All readable inputs are immutable for the entire call.
; No output byte changes on failure. Written output must not alias any input.
.code
PUBLIC boom_mhn_basic_signature_invoke_basic
boom_mhn_basic_signature_invoke_basic PROC FRAME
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
 jz bgb_bad_pool
 mov rax,rbx
 add rax,128
 jc bgb_bad_pool
 mov QWORD PTR [rsp+32],rax
 cmp DWORD PTR [rbx],043505342h
 jne bgb_bad_pool
 cmp DWORD PTR [rbx+4],1
 jne bgb_bad_pool
 cmp DWORD PTR [rbx+8],128
 jne bgb_bad_pool
 mov eax,DWORD PTR [rbx+12]
 test eax,eax
 jz bgb_bad_pool
 cmp DWORD PTR [rbx+40],eax
 jne bgb_bad_pool
 cmp DWORD PTR [rbx+44],255
 jne bgb_bad_pool
 cmp QWORD PTR [rbx+16],0
 je bgb_bad_pool
 cmp QWORD PTR [rbx+24],0
 je bgb_bad_pool
 mov r12,QWORD PTR [rbx+32]
 test r12,r12
 jz bgb_bad_pool
 add rax,r12
 jc bgb_bad_pool
 mov QWORD PTR [rsp+16],rax
 mov rax,QWORD PTR [rbx+96]
 or rax,QWORD PTR [rbx+104]
 or rax,QWORD PTR [rbx+112]
 or rax,QWORD PTR [rbx+120]
 jnz bgb_bad_pool
 xor ecx,ecx
bgb_ref_ids:
 mov eax,DWORD PTR [rbx+48+rcx*4]
 cmp eax,DWORD PTR [rbx+12]
 jae bgb_bad_pool
 cmp BYTE PTR [r12+rax],1
 jne bgb_bad_pool
 inc ecx
 cmp ecx,3
 jb bgb_ref_ids
 mov eax,DWORD PTR [rbx+48]
 cmp eax,DWORD PTR [rbx+52]
 je bgb_bad_pool
 cmp eax,DWORD PTR [rbx+56]
 je bgb_bad_pool
 mov eax,DWORD PTR [rbx+52]
 cmp eax,DWORD PTR [rbx+56]
 je bgb_bad_pool
 xor ecx,ecx
bgb_primitive_ids:
 mov eax,DWORD PTR [rbx+60+rcx*4]
 cmp eax,DWORD PTR [rbx+12]
 jae bgb_bad_pool
 lea edx,[rcx+2]
 cmp BYTE PTR [r12+rax],dl
 jne bgb_bad_pool
 inc ecx
 cmp ecx,9
 jb bgb_primitive_ids
 test rsi,rsi
 jz bgb_bad_request
 mov rax,rsi
 add rax,64
 jc bgb_bad_request
 mov QWORD PTR [rsp+24],rax
 cmp DWORD PTR [rsi],04E495342h
 jne bgb_bad_request
 cmp DWORD PTR [rsi+4],2
 jne bgb_bad_request
 cmp DWORD PTR [rsi+8],64
 jne bgb_bad_request
 cmp QWORD PTR [rsi+56],0
 jne bgb_bad_request
 cmp DWORD PTR [rsi+12],6
 jne bgb_bad_kind
 mov rax,QWORD PTR [rbx+16]
 cmp rax,QWORD PTR [rsi+24]
 jne bgb_bad_namespace
 mov rax,QWORD PTR [rbx+24]
 cmp rax,QWORD PTR [rsi+32]
 jne bgb_bad_namespace
 mov r13d,DWORD PTR [rsi+16]
 cmp r13d,254
 ja bgb_bad_slots
 mov eax,r13d
 shl rax,2
 cmp rax,QWORD PTR [rsi+48]
 jne bgb_bad_request
 mov r10,QWORD PTR [rsi+40]
 test r13d,r13d
 jz bgb_empty_span_ready
 test r10,r10
 jz bgb_bad_request
bgb_empty_span_ready:
 add rax,r10
 jc bgb_bad_request
 mov QWORD PTR [rsp],rax
 lea eax,[r13*4+64]
 cmp rbp,rax
 jb bgb_bad_output
 mov rbp,rax
 test rdi,rdi
 jz bgb_bad_output
 mov r10,rdi
 add r10,rbp
 jc bgb_bad_output
 mov QWORD PTR [rsp+8],r10
 ; Reject exact and partial output overlap with every readable input span.
 cmp rdi,QWORD PTR [rsp+32]
 jae bgb_no_pool_alias
 cmp rbx,r10
 jb bgb_alias
bgb_no_pool_alias:
 cmp rdi,QWORD PTR [rsp+24]
 jae bgb_no_request_alias
 cmp rsi,r10
 jb bgb_alias
bgb_no_request_alias:
 cmp rdi,QWORD PTR [rsp+16]
 jae bgb_no_table_alias
 cmp r12,r10
 jb bgb_alias
bgb_no_table_alias:
 cmp rdi,QWORD PTR [rsp]
 jae bgb_no_args_alias
 cmp QWORD PTR [rsi+40],r10
 jb bgb_alias
bgb_no_args_alias:
 ; Return type: references -> Object; Z/B/C/S/I -> I; J/F/D/V exact.
 mov eax,DWORD PTR [rsi+20]
 cmp eax,DWORD PTR [rbx+12]
 jae bgb_bad_type
 movzx edx,BYTE PTR [r12+rax]
 test edx,edx
 jz bgb_bad_type
 cmp edx,10
 ja bgb_bad_type
 cmp edx,1
 je bgb_return_ref
 lea ecx,[rdx-2]
 cmp eax,DWORD PTR [rbx+60+rcx*4]
 jne bgb_bad_type
 cmp edx,6
 ja bgb_return_ready
 mov eax,DWORD PTR [rbx+76]
 jmp bgb_return_ready
bgb_return_ref:
 mov eax,DWORD PTR [rbx+48]
bgb_return_ready:
 mov r15d,eax
 xor r14d,r14d
 xor r11d,r11d
 mov r10,QWORD PTR [rsi+40]
 test r13d,r13d
 jz bgb_publish
bgb_validate_arguments:
 mov eax,DWORD PTR [r10+r11*4]
 cmp eax,DWORD PTR [rbx+12]
 jae bgb_bad_type
 movzx edx,BYTE PTR [r12+rax]
 test edx,edx
 jz bgb_bad_type
 cmp edx,10
 ja bgb_bad_type
 cmp edx,1
 je bgb_one_slot
 lea ecx,[rdx-2]
 cmp eax,DWORD PTR [rbx+60+rcx*4]
 jne bgb_bad_type
 cmp edx,10
 je bgb_void_argument
 cmp edx,7
 je bgb_two_slots
 cmp edx,9
 jne bgb_one_slot
bgb_two_slots:
 inc r14d
bgb_one_slot:
 inc r14d
 cmp r14d,254
 ja bgb_bad_slots
 inc r11d
 cmp r11d,r13d
 jb bgb_validate_arguments
bgb_publish:
 ; Every rejection precedes the first store. Inputs remain immutable.
 mov DWORD PTR [rdi],04E475342h
 mov DWORD PTR [rdi+4],2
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
 test r13d,r13d
 jz bgb_write_done
bgb_write_arguments:
 mov eax,DWORD PTR [r10+r11*4]
 movzx edx,BYTE PTR [r12+rax]
 cmp edx,1
 je bgb_write_ref
 cmp edx,6
 ja bgb_store_argument
 mov eax,DWORD PTR [rbx+76]
 jmp bgb_store_argument
bgb_write_ref:
 mov eax,DWORD PTR [rbx+48]
bgb_store_argument:
 mov DWORD PTR [r8+r11*4],eax
 inc r11d
 cmp r11d,r13d
 jb bgb_write_arguments
bgb_write_done:
 xor eax,eax
 jmp bgb_done
bgb_bad_pool:
 mov eax,1
 jmp bgb_done
bgb_bad_request:
 mov eax,2
 jmp bgb_done
bgb_bad_namespace:
 mov eax,3
 jmp bgb_done
bgb_bad_type:
 mov eax,4
 jmp bgb_done
bgb_bad_trailing:
 mov eax,5
 jmp bgb_done
bgb_bad_receiver:
 mov eax,6
 jmp bgb_done
bgb_bad_slots:
 mov eax,7
 jmp bgb_done
bgb_bad_output:
 mov eax,8
 jmp bgb_done
bgb_alias:
 mov eax,9
 jmp bgb_done
bgb_bad_kind:
 mov eax,10
 jmp bgb_done
bgb_void_argument:
 mov eax,11
bgb_done:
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
boom_mhn_basic_signature_invoke_basic ENDP
