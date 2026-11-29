.const
ufsm_widths BYTE 1,1,2,2,4,8,4,8,8
.code
ufsm_pool_valid PROC PRIVATE
 xor eax,eax
 test r13,r13
 jz ufsm_pool_done
 cmp DWORD PTR [r13],055464D50h
 jne ufsm_pool_done
 mov ecx,DWORD PTR [r13+4]
 dec ecx
 cmp ecx,1
 ja ufsm_pool_done
 mov ecx,DWORD PTR [r13+8]
 dec ecx
 cmp ecx,0FFFFFh
 ja ufsm_pool_done
 mov ecx,DWORD PTR [r13+12]
 dec ecx
 cmp ecx,0FFFFFEh
 ja ufsm_pool_done
 shr ecx,10
 inc ecx
 cmp ecx,DWORD PTR [r13+92]
 jne ufsm_pool_done
 mov ecx,DWORD PTR [r13+88]
 dec ecx
 cmp ecx,0FFFFFFh
 ja ufsm_pool_done
 cmp DWORD PTR [r13+108],64
 jne ufsm_pool_done
 mov r10,055464C4400000000h
 cmp DWORD PTR [r13+4],1
 je ufsm_pool_tag_ready
 mov r10,055464C3200000000h
ufsm_pool_tag_ready:
 cmp QWORD PTR [r13+112],r10
 jne ufsm_pool_done
 cmp QWORD PTR [r13+120],0
 jne ufsm_pool_done
 mov ecx,16
ufsm_pool_pointers:
 cmp QWORD PTR [r13+rcx],0
 je ufsm_pool_done
 add ecx,8
 cmp ecx,88
 jb ufsm_pool_pointers
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],04A434C53h
 jne ufsm_pool_done
 cmp DWORD PTR [r10+4],1
 jne ufsm_pool_done
 mov ecx,DWORD PTR [r13+8]
 cmp ecx,DWORD PTR [r10+12]
 jne ufsm_pool_done
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],052545950h
 jne ufsm_pool_done
 cmp DWORD PTR [r10+4],2
 jne ufsm_pool_done
 cmp ecx,DWORD PTR [r10+12]
 jne ufsm_pool_done
 cmp DWORD PTR [r13+104],ecx
 jae ufsm_pool_done
 mov r10,QWORD PTR [r13+48]
 cmp DWORD PTR [r10],04A554E53h
 jne ufsm_pool_done
 cmp DWORD PTR [r10+4],1
 jne ufsm_pool_done
 mov r11,QWORD PTR [r13+16]
 cmp r11,QWORD PTR [r10+32]
 jne ufsm_pool_done
 mov r11,QWORD PTR [r13+40]
 cmp r11,QWORD PTR [r10+40]
 jne ufsm_pool_done
 mov r10,QWORD PTR [r13+56]
 cmp DWORD PTR [r10],04F424A43h
 jne ufsm_pool_done
 cmp DWORD PTR [r10+4],2
 jne ufsm_pool_done
 mov ecx,DWORD PTR [r13+96]
 test cl,7
 jnz ufsm_pool_done
 add rcx,8
 mov r11d,DWORD PTR [r10+16]
 shl r11,3
 cmp rcx,r11
 ja ufsm_pool_done
 mov ecx,DWORD PTR [r13+100]
 cmp rcx,QWORD PTR [r10+8]
 jae ufsm_pool_done
 cmp rcx,r11
 jb ufsm_pool_done
 mov eax,1
ufsm_pool_done:
 ret
ufsm_pool_valid ENDP

; R13 pool, ECX field ID -> row or NULL. All row identities stay source-bound.
ufsm_record PROC PRIVATE
 mov r9d,ecx
 cmp ecx,DWORD PTR [r13+12]
 jae ufsm_record_bad
 mov eax,ecx
 shr eax,10
 mov r10,QWORD PTR [r13+80]
 mov r10,QWORD PTR [r10+rax*8]
 test r10,r10
 jz ufsm_record_bad
 and ecx,1023
 shl ecx,6
 add r10,rcx
 cmp DWORD PTR [r10+48],r9d
 jne ufsm_record_bad
 cmp QWORD PTR [r10+40],0
 jne ufsm_record_bad
 cmp DWORD PTR [r10+52],0
 jne ufsm_record_bad
 cmp QWORD PTR [r10+56],0
 jne ufsm_record_bad
 mov eax,DWORD PTR [r10]
 cmp eax,DWORD PTR [r13+8]
 jae ufsm_record_bad
 mov r11,QWORD PTR [r13+72]
 lea r11,[r11+rax*8]
 mov eax,DWORD PTR [r11]
 add eax,DWORD PTR [r10+4]
 jc ufsm_record_bad
 cmp eax,r9d
 jne ufsm_record_bad
 mov eax,DWORD PTR [r10+4]
 cmp eax,DWORD PTR [r11+4]
 jae ufsm_record_bad
 cmp DWORD PTR [r10+8],0FFFFh
 ja ufsm_record_bad
 mov eax,DWORD PTR [r10+12]
 dec eax
 cmp eax,8
 ja ufsm_record_bad
 lea r11,ufsm_widths
 movzx ecx,BYTE PTR [r11+rax]
 cmp ecx,DWORD PTR [r10+24]
 jne ufsm_record_bad
 xor ecx,ecx
 cmp eax,8
 sete cl
 mov edx,DWORD PTR [r10+8]
 and edx,8
 shr edx,2
 or ecx,edx
 cmp ecx,DWORD PTR [r10+28]
 jne ufsm_record_bad
 mov ecx,DWORD PTR [r10+20]
 dec ecx
 cmp ecx,65534
 ja ufsm_record_bad
 inc ecx
 mov eax,DWORD PTR [r10+16]
 add rax,rcx
 mov ecx,DWORD PTR [r13+88]
 cmp rax,rcx
 ja ufsm_record_bad
 mov rax,r10
 ret
ufsm_record_bad:
 xor eax,eax
 ret
ufsm_record ENDP

; UFST128 is immutable, independently source/actual-storage/root proved.
; No allocation, callback, Class initialization, new root or field-page writes.
ufs_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_unsafe_static_pool
 cmp DWORD PTR [r10],054534655h
 jne ufs_pv_done
 cmp DWORD PTR [r10+4],1
 jne ufs_pv_done
 cmp DWORD PTR [r10+8],128
 jne ufs_pv_done
 lea r11,boom_java_unsafe_field_pool
 cmp QWORD PTR [r10+16],r11
 jne ufs_pv_done
 cmp DWORD PTR [r11],055464D50h
 jne ufs_pv_done
 cmp DWORD PTR [r11+4],2
 jne ufs_pv_done
 mov edx,DWORD PTR [r11+12]
 cmp edx,DWORD PTR [r10+12]
 jne ufs_pv_done
 dec edx
 cmp edx,0FFFFFEh
 ja ufs_pv_done
 lea rax,boom_unsafe_static_rows
 cmp QWORD PTR [r10+24],rax
 jne ufs_pv_no
 mov eax,DWORD PTR [r10+72]
 test eax,eax
 jz ufs_pv_no
 cmp eax,DWORD PTR [r10+12]
 ja ufs_pv_no
 cmp DWORD PTR [r10+76],48
 jne ufs_pv_no
 mov eax,DWORD PTR [r11+8]
 cmp eax,DWORD PTR [r10+80]
 jne ufs_pv_no
 dec eax
 cmp eax,0FFFFFh
 ja ufs_pv_no
 mov rax,QWORD PTR [r11+24]
 cmp rax,QWORD PTR [r10+48]
 jne ufs_pv_no
 mov rax,QWORD PTR [r11+32]
 cmp rax,QWORD PTR [r10+56]
 jne ufs_pv_no
 mov rax,QWORD PTR [r11+16]
 cmp rax,QWORD PTR [r10+64]
 jne ufs_pv_no
 mov rax,QWORD PTR [r10+32]
 test rax,rax
 jz ufs_pv_no
 test al,7
 jnz ufs_pv_no
 mov rax,QWORD PTR [r10+40]
 test rax,rax
 jz ufs_pv_no
 test al,7
 jnz ufs_pv_no
 mov edx,DWORD PTR [r10+84]
 test edx,edx
 jz ufs_pv_no
 cmp edx,0FFFFFFh
 ja ufs_pv_no
 cmp rdx,QWORD PTR [rax]
 jne ufs_pv_no
 cmp QWORD PTR [r10+88],0
 jne ufs_pv_no
 mov rax,QWORD PTR [r10+96]
 or rax,QWORD PTR [r10+104]
 or rax,QWORD PTR [r10+112]
 or rax,QWORD PTR [r10+120]
 jz ufs_pv_no
 mov eax,1
 ret
ufs_pv_no:
 xor eax,eax
ufs_pv_done:
 ret
ufs_pool_valid ENDP

; Original FieldID ECX -> source binding RAX/NULL, EDX status0/7.
PUBLIC boom_unsafe_static_find
boom_unsafe_static_find PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov ebx,ecx
 call ufs_pool_valid
 test eax,eax
 jz ufs_find_bad
 xor edx,edx
 lea r11,boom_unsafe_static_pool
 mov r10,QWORD PTR [r11+24]
 mov r8d,DWORD PTR [r11+72]
ufs_find_loop:
 cmp edx,r8d
 jae ufs_find_absent
 mov eax,edx
 add eax,r8d
 shr eax,1
 imul r9,rax,48
 cmp ebx,DWORD PTR [r10+r9]
 je ufs_find_hit
 jb ufs_find_high
 lea edx,[eax+1]
 jmp ufs_find_loop
ufs_find_high:
 mov r8d,eax
 jmp ufs_find_loop
ufs_find_hit:
 lea rax,[r10+r9]
 xor edx,edx
 jmp ufs_find_done
ufs_find_absent:
 xor eax,eax
 xor edx,edx
 jmp ufs_find_done
ufs_find_bad:
 xor eax,eax
 mov edx,7
ufs_find_done:
 add rsp,32
 pop rbx
 ret
boom_unsafe_static_find ENDP

; ctx RCX, actual canonical Class base RDX, exact Field64 R8, binding Row48 R9.
; This real address callback revalidates the original metadata/root identity.
PUBLIC boom_unsafe_static_address
boom_unsafe_static_address PROC FRAME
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
 mov rdi,r8
 mov r12,r9
 lea r13,boom_unsafe_static_pool
 test rbx,rbx
 jz ufs_a_zero
 cmp DWORD PTR [rbx],0
 jne ufs_a_zero
 call ufs_pool_valid
 test eax,eax
 jz ufs_a_bad
 test rsi,rsi
 jz ufs_a_null
 test rdi,rdi
 jz ufs_a_bad
 mov rax,r12
 sub rax,QWORD PTR [r13+24]
 jc ufs_a_bad
 xor edx,edx
 mov ecx,48
 div rcx
 test rdx,rdx
 jnz ufs_a_bad
 mov edx,DWORD PTR [r13+72]
 cmp rax,rdx
 jae ufs_a_bad
 cmp QWORD PTR [r12+40],rdi
 jne ufs_a_bad
 mov eax,DWORD PTR [r12]
 cmp eax,DWORD PTR [rdi+48]
 jne ufs_a_bad
 cmp eax,DWORD PTR [r13+12]
 jae ufs_a_bad
 mov eax,DWORD PTR [r12+4]
 cmp eax,DWORD PTR [rdi]
 jne ufs_a_bad
 cmp eax,DWORD PTR [r13+80]
 jae ufs_a_bad
 mov eax,DWORD PTR [r12+8]
 cmp eax,DWORD PTR [rdi+4]
 jne ufs_a_bad
 mov eax,DWORD PTR [r12+36]
 cmp eax,DWORD PTR [rdi+8]
 jne ufs_a_bad
 test eax,8
 jz ufs_a_bad
 cmp eax,0FFFFh
 ja ufs_a_bad
 mov eax,DWORD PTR [r12+12]
 cmp eax,DWORD PTR [rdi+12]
 jne ufs_a_bad
 dec eax
 cmp eax,8
 ja ufs_a_bad
 lea r10,ufsm_widths
 movzx eax,BYTE PTR [r10+rax]
 cmp eax,DWORD PTR [r12+16]
 jne ufs_a_bad
 cmp eax,DWORD PTR [rdi+24]
 jne ufs_a_bad
 xor edx,edx
 cmp DWORD PTR [r12+12],9
 sete dl
 cmp edx,DWORD PTR [r12+20]
 jne ufs_a_bad
 mov eax,edx
 or eax,2
 cmp eax,DWORD PTR [rdi+28]
 jne ufs_a_bad
 cmp QWORD PTR [rdi+32],0
 jne ufs_a_bad
 cmp QWORD PTR [rdi+40],0
 jne ufs_a_bad
 cmp DWORD PTR [rdi+52],0
 jne ufs_a_bad
 cmp QWORD PTR [rdi+56],0
 jne ufs_a_bad
 mov rax,QWORD PTR [r12+24]
 test rax,rax
 jz ufs_a_bad
 test al,7
 jnz ufs_a_bad
 test edx,edx
 jz ufs_a_scalar
 mov edx,DWORD PTR [r12+32]
 cmp edx,DWORD PTR [r13+84]
 jae ufs_a_bad
 shl rdx,3
 add rdx,QWORD PTR [r13+32]
 jc ufs_a_bad
 cmp rax,rdx
 jne ufs_a_bad
 jmp ufs_a_Class
ufs_a_scalar:
 cmp DWORD PTR [r12+32],0FFFFFFFFh
 jne ufs_a_bad
 mov rdx,rax
 sub rdx,QWORD PTR [r13+32]
 jc ufs_a_Class
 mov ecx,DWORD PTR [r13+84]
 shl rcx,3
 cmp rdx,rcx
 jb ufs_a_bad
ufs_a_Class:
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+48]
 mov r8,rsi
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne ufs_a_zero
 cmp eax,DWORD PTR [r12+4]
 jne ufs_a_bad
 mov rax,QWORD PTR [r12+24]
 jmp ufs_a_done
ufs_a_null:
 mov DWORD PTR [rbx],4
 jmp ufs_a_zero
ufs_a_bad:
 mov DWORD PTR [rbx],7
ufs_a_zero:
 xor eax,eax
ufs_a_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_unsafe_static_address ENDP

; Route only a proven static cookie into the new domain. Other input domains
; retain the original DLL implementation and its flags2/unbound rejection.
PUBLIC boom_unsafe_static_memory_external
boom_unsafe_static_memory_external PROC FRAME
 sub rsp,88
 .allocstack 88
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov DWORD PTR [rsp+56],r9d
 test rcx,rcx
 jz ufs_delegate
 cmp DWORD PTR [rcx],0
 jne ufs_delegate
 test rdx,rdx
 jz ufs_delegate
 cmp QWORD PTR [rdx+8],0
 je ufs_delegate
 lea rax,boom_java_unsafe_field_pool
 cmp r8,rax
 jne ufs_delegate
 cmp DWORD PTR [r8+4],2
 jne ufs_delegate
 mov rax,QWORD PTR [rdx+16]
 xor rax,QWORD PTR [r8+112]
 shr rax,32
 test rax,rax
 jnz ufs_delegate
 mov ecx,DWORD PTR [rdx+16]
 shr ecx,8
 sub ecx,1
 jc ufs_delegate
 call boom_unsafe_static_find
 test edx,edx
 jnz ufs_facade_bad
 test rax,rax
 jz ufs_delegate
 mov r10,rax
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsp+48]
 mov r9d,DWORD PTR [rsp+56]
 add rsp,88
 jmp ufs_memory
ufs_facade_bad:
 mov rcx,QWORD PTR [rsp+32]
 mov DWORD PTR [rcx],7
 xor eax,eax
 add rsp,88
 ret
ufs_delegate:
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsp+48]
 mov r9d,DWORD PTR [rsp+56]
 add rsp,88
 jmp boom_java_unsafe_memory
boom_unsafe_static_memory_external ENDP


ufs_memory PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push rbp
 .pushreg rbp
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+56],r10
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 mov r14d,r9d
 and r14d,15
 mov r15d,r9d
 shr r15d,4
 mov DWORD PTR [rsp+32],0        ; ABI2 displacement within a declared field
 mov DWORD PTR [rsp+48],0        ; narrow field projected into a DWORD carrier
 test rbx,rbx
 jz ufsm_zero
 cmp DWORD PTR [rbx],0
 jne ufsm_zero
 call ufsm_pool_valid
 test eax,eax
 jz ufsm_bad
 mov eax,r14d
 dec eax
 cmp eax,8
 ja ufsm_bad
 cmp r15d,5
 ja ufsm_bad
 cmp r15d,4
 jb ufsm_width
 cmp r14d,5
 je ufsm_width
 cmp r14d,6
 je ufsm_width
 cmp r14d,9
 jne ufsm_bad
ufsm_width:
 lea r10,ufsm_widths
 movzx ebp,BYTE PTR [r10+rax]
 mov r10,QWORD PTR [r13+48]
 cmp DWORD PTR [r10+8],2
 jne ufsm_unbound
 test r12,r12
 jz ufsm_bad
 mov rsi,QWORD PTR [r12]
 test rsi,rsi
 jz ufsm_null
 mov rcx,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz ufsm_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+40]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz ufsm_zero
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+32]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz ufsm_zero
 mov ecx,DWORD PTR [r13+104]
 cmp ecx,DWORD PTR [rax+16]
 jne ufsm_bad
 mov rsi,QWORD PTR [r12+8]
 test rsi,rsi
 jz ufsm_null
 mov rax,QWORD PTR [r12+16]
 xor rax,QWORD PTR [r13+112]
 shr rax,32
 test rax,rax
 jnz ufsm_bad
 mov ecx,DWORD PTR [r12+16]
 mov eax,ecx
 and eax,255
 sub eax,80h
 cmp eax,7
 ja ufsm_bad
 mov DWORD PTR [rsp+32],eax
 shr ecx,8
 sub ecx,1
 jc ufsm_bad
 call ufsm_record
 test rax,rax
 jz ufsm_bad
 test DWORD PTR [rax+28],2
 jz ufsm_bad
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 mov rdx,rsi
 mov r8,rax
 mov r9,QWORD PTR [rsp+56]
 call boom_unsafe_static_address
 test rax,rax
 jz ufsm_zero
 mov rdi,rax
 mov rax,QWORD PTR [rsp+64]
ufsm_virtual_field:
 cmp r14d,9
 je ufsm_virtual_reference
 test DWORD PTR [rax+28],1       ; primitive views never read GC reference slots
 jnz ufsm_bad
 mov ecx,DWORD PTR [rsp+32]
 mov edx,ecx
 add edx,ebp
 cmp edx,DWORD PTR [rax+24]
 jbe ufsm_field_address
 ; A source byte/short field is a complete virtual DWORD for the JDK's
 ; original compareAndExchangeByte/Short Java loop. Physical padding and
 ; adjacent fields are not part of this carrier, even at an object tail.
 test ecx,ecx
 jnz ufsm_bad
 cmp r14d,5
 jne ufsm_bad
 mov ecx,DWORD PTR [rax+24]
 cmp ecx,1
 je ufsm_narrow_carrier
 cmp ecx,2
 jne ufsm_bad
ufsm_narrow_carrier:
 mov ebp,ecx
 mov DWORD PTR [rsp+48],1
 jmp ufsm_field_address
ufsm_virtual_reference:
 cmp DWORD PTR [rsp+32],0
 jne ufsm_bad
 cmp DWORD PTR [rax+24],8
 jne ufsm_bad
 test DWORD PTR [rax+28],1
 jz ufsm_bad
ufsm_field_address:
 mov eax,DWORD PTR [rsp+32]
 add rdi,rax
 jmp ufsm_address_ready
ufsm_address_ready:
 ; Scalar plain byte views may be unaligned; atomic/volatile access must be
 ; naturally aligned. Unsupported unaligned atomic views fail explicitly.
 cmp r15d,2
 jb ufsm_reference_inputs
 lea eax,[rbp-1]
 test rdi,rax
 jnz ufsm_unbound
ufsm_reference_inputs:
 cmp r14d,9
 jne ufsm_operation
 cmp r15d,4
 jae ufsm_both_references
 cmp r15d,1
 je ufsm_one_reference
 cmp r15d,3
 jne ufsm_operation
ufsm_one_reference:
 mov DWORD PTR [rsp+32],24
 jmp ufsm_check_reference
ufsm_both_references:
 mov DWORD PTR [rsp+32],32
ufsm_check_reference:
 mov ecx,DWORD PTR [rsp+32]
 mov rdx,QWORD PTR [r12+rcx]
 test rdx,rdx
 jz ufsm_reference_next
 mov rcx,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rcx]
 call boom_heap_contains
 test eax,eax
 jz ufsm_bad
ufsm_reference_next:
 cmp DWORD PTR [rsp+32],32
 jne ufsm_operation
 mov DWORD PTR [rsp+32],24
 jmp ufsm_check_reference
ufsm_operation:
 cmp r15d,4
 jae ufsm_compare_exchange
 cmp r15d,1
 je ufsm_store
 cmp r15d,3
 je ufsm_store
 test r15d,r15d
 jz ufsm_load
 ; Conservative sequential consistency before optimizing memory barriers.
 mfence
ufsm_load:
 cmp ebp,8
 je ufsm_load8
 cmp ebp,4
 je ufsm_load4
 cmp ebp,2
 je ufsm_load2
 movzx eax,BYTE PTR [rdi]
 jmp ufsm_loaded
ufsm_load2:
 movzx eax,WORD PTR [rdi]
 jmp ufsm_loaded
ufsm_load4:
 mov eax,DWORD PTR [rdi]
 jmp ufsm_loaded
ufsm_load8:
 mov rax,QWORD PTR [rdi]
ufsm_loaded:
 cmp r15d,2
 jne ufsm_normalize
 mfence
ufsm_normalize:
 cmp r14d,1
 je ufsm_boolean
 cmp r14d,2
 je ufsm_byte
 cmp r14d,4
 je ufsm_short
 cmp r14d,5
 je ufsm_int
 cmp r14d,9
 je ufsm_result_reference
 jmp ufsm_done
ufsm_boolean:
 test eax,eax
 setne al
 movzx eax,al
 jmp ufsm_done
ufsm_byte:
 movsx rax,al
 jmp ufsm_done
ufsm_short:
 movsx rax,ax
 jmp ufsm_done
ufsm_int:
 movsxd rax,eax
 jmp ufsm_done
ufsm_result_reference:
 test rax,rax
 jz ufsm_done
 mov QWORD PTR [rsp+40],rax
 mov rdx,rax
 mov rcx,QWORD PTR [r13+16]
 mov rcx,QWORD PTR [rcx]
 call boom_heap_contains
 test eax,eax
 jz ufsm_bad
 mov rax,QWORD PTR [rsp+40]
 jmp ufsm_done
ufsm_store:
 mov rdx,QWORD PTR [r12+24]
 cmp DWORD PTR [rsp+48],0
 je ufsm_store_input_ready
 mov edx,edx                    ; a Java int slot has only 32 significant bits
 mov ecx,ebp
 shl ecx,3
 mov rax,rdx
 shr rax,cl
 test rax,rax
 jnz ufsm_unbound                 ; the virtual carrier's padding stays zero
ufsm_store_input_ready:
 cmp r14d,1
 jne ufsm_store_width
 and edx,1
ufsm_store_width:
 cmp r15d,3
 je ufsm_store_volatile
 cmp ebp,8
 je ufsm_store8
 cmp ebp,4
 je ufsm_store4
 cmp ebp,2
 je ufsm_store2
 mov BYTE PTR [rdi],dl
 jmp ufsm_zero
ufsm_store2:
 mov WORD PTR [rdi],dx
 jmp ufsm_zero
ufsm_store4:
 mov DWORD PTR [rdi],edx
 jmp ufsm_zero
ufsm_store8:
 mov QWORD PTR [rdi],rdx
 jmp ufsm_zero
ufsm_store_volatile:
 cmp ebp,8
 je ufsm_xchg8
 cmp ebp,4
 je ufsm_xchg4
 cmp ebp,2
 je ufsm_xchg2
 xchg BYTE PTR [rdi],dl
 jmp ufsm_zero
ufsm_xchg2:
 xchg WORD PTR [rdi],dx
 jmp ufsm_zero
ufsm_xchg4:
 xchg DWORD PTR [rdi],edx
 jmp ufsm_zero
ufsm_xchg8:
 xchg QWORD PTR [rdi],rdx
 jmp ufsm_zero
ufsm_compare_exchange:
 mov rax,QWORD PTR [r12+24]
 mov rdx,QWORD PTR [r12+32]
 cmp DWORD PTR [rsp+48],0
 je ufsm_compare_width
 mov eax,eax
 mov edx,edx
 mov ecx,ebp
 shl ecx,3
 mov r9,rax
 shr r9,cl
 test r9,r9
 jnz ufsm_virtual_compare_mismatch
 mov r9,rdx
 shr r9,cl
 test r9,r9
 jnz ufsm_unbound
ufsm_compare_width:
 cmp ebp,1
 je ufsm_cmpxchg1
 cmp ebp,2
 je ufsm_cmpxchg2
 cmp ebp,4
 jne ufsm_cmpxchg8
 lock cmpxchg DWORD PTR [rdi],edx
 jmp ufsm_exchanged
ufsm_cmpxchg8:
 lock cmpxchg QWORD PTR [rdi],rdx
 jmp ufsm_exchanged
ufsm_cmpxchg1:
 lock cmpxchg BYTE PTR [rdi],dl
 movzx eax,al                   ; MOVZX preserves the CMPXCHG ZF
 jmp ufsm_exchanged
ufsm_cmpxchg2:
 lock cmpxchg WORD PTR [rdi],dx
 movzx eax,ax
 jmp ufsm_exchanged
ufsm_virtual_compare_mismatch:
 ; Nonzero expected padding cannot match the virtual zero bits. A locked
 ; same-value CAS reads the actual field without changing any byte, while
 ; retaining the ordering of the normal compare/exchange path.
 cmp ebp,1
 jne ufsm_virtual_compare_mismatch2
 lock cmpxchg BYTE PTR [rdi],al
 movzx eax,al
 jmp ufsm_virtual_mismatch_observed
ufsm_virtual_compare_mismatch2:
 lock cmpxchg WORD PTR [rdi],ax
 movzx eax,ax
ufsm_virtual_mismatch_observed:
 cmp r15d,4
 je ufsm_zero
 jmp ufsm_done
ufsm_exchanged:
 ; Preserve the instruction's ZF until the boolean result is captured.
 setz dl
 cmp r15d,4
 jne ufsm_normalize
 movzx eax,dl
 jmp ufsm_done
ufsm_unbound:
 mov DWORD PTR [rbx],20
 jmp ufsm_zero
ufsm_null:
 mov DWORD PTR [rbx],4
 jmp ufsm_zero
ufsm_bad:
 mov DWORD PTR [rbx],7
ufsm_zero:
 xor eax,eax
ufsm_done:
 add rsp,72
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbp
 pop rdi
 pop rsi
 pop rbx
 ret
ufs_memory ENDP
