; True MethodHandle.invoke reference-call frontend. No Java oop in native ROM.
; MHIV128/MHIA128 are separate from the frozen exact/basic ABI.
MHA_FRAME EQU 2600
MHA_ARGV EQU 128
MHA_TOKENS EQU 1024
MHA_TOKENCOUNT EQU 56
MHA_MATCH EQU 2304
MHA_POOL EQU 2320
MHA_REQUEST EQU 2328
MHA_OPAQUE EQU 2344
MHA_BSIN EQU 2384
MHA_BSGN EQU 2448
.code
; RBX Context,R13 original MHFE160,R14 MHRM,R15 internal strict MHSI64.
; Return1 valid,2 unsupported reference-call shape,0 malformed metadata.
mha_adapt_pool_valid PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov r10,[rbp+MHA_POOL]
 lea rax,boom_mhn_invoke_adapt_pool
 cmp r10,rax
 jne mha_ap_bad
 cmp DWORD PTR [r10],04149484Dh
 jne mha_ap_bad
 cmp DWORD PTR [r10+4],1
 jne mha_ap_bad
 cmp DWORD PTR [r10+8],128
 jne mha_ap_bad
 cmp DWORD PTR [r10+12],8
 jne mha_ap_bad
 cmp [r10+16],r13
 jne mha_ap_bad
 cmp [r10+24],r14
 jne mha_ap_bad
 cmp QWORD PTR [r10+32],0
 je mha_ap_bad
 cmp DWORD PTR [r10+40],46754
 jne mha_ap_bad
 cmp DWORD PTR [r10+44],4941
 jne mha_ap_bad
 cmp DWORD PTR [r10+48],12
 jne mha_ap_bad
 cmp DWORD PTR [r10+52],011h
 jne mha_ap_bad
 mov rax,[r13+104]
 cmp [r10+56],rax
 jne mha_ap_bad
 mov rax,[r13+112]
 cmp [r10+64],rax
 jne mha_ap_bad
 mov rax,[r13+32]
 cmp [r10+72],rax
 jne mha_ap_bad
 mov rax,[r13+24]
 cmp [r10+80],rax
 jne mha_ap_bad
 cmp DWORD PTR [r13+72],4941
 jne mha_ap_bad
 cmp DWORD PTR [r13+92],47337
 jne mha_ap_bad
 cmp DWORD PTR [r10+88],1
 jne mha_ap_bad
 cmp DWORD PTR [r10+92],0
 jne mha_ap_bad
 mov ecx,96
mha_ap_reserved:
 cmp QWORD PTR [r10+rcx],0
 jne mha_ap_bad
 add ecx,8
 cmp ecx,128
 jb mha_ap_reserved
 call mha_pool_valid
 test eax,eax
 jz mha_ap_bad
 mov r10,[rbp+MHA_REQUEST]
 cmp DWORD PTR [r10],05649484Dh
 jne mha_ap_bad
 cmp DWORD PTR [r10+4],1
 jne mha_ap_bad
 cmp DWORD PTR [r10+8],128
 jne mha_ap_bad
 cmp DWORD PTR [r10+12],3
 jne mha_ap_bad
 cmp DWORD PTR [r15+12],1
 jne mha_ap_bad
 cmp DWORD PTR [r15+28],0
 je mha_ap_bad
 mov ecx,16
mha_ap_same_fields:
 mov eax,[r10+rcx]
 cmp [r15+rcx],eax
 jne mha_ap_bad
 add ecx,4
 cmp ecx,32
 jb mha_ap_same_fields
 mov ecx,32
mha_ap_same_qwords:
 mov rax,[r10+rcx]
 cmp [r15+rcx],rax
 jne mha_ap_bad
 add ecx,8
 cmp ecx,56
 jb mha_ap_same_qwords
 cmp DWORD PTR [r15+16],8
 ja mha_ap_unsupported
 cmp DWORD PTR [r15+16],0
 jne mha_ap_span
 cmp QWORD PTR [r15+32],0
 jne mha_ap_bad
mha_ap_span:
 mov r11,[r13+32]
 mov rdx,[r11+32]
 mov eax,[r15+20]
 cmp BYTE PTR [rdx+rax],1
 jne mha_ap_unsupported
 xor ecx,ecx
mha_ap_refs:
 cmp ecx,[r15+16]
 jae mha_ap_shape
 mov rax,[r15+32]
 mov eax,[rax+rcx*4]
 cmp eax,[r11+12]
 jae mha_ap_bad
 cmp BYTE PTR [rdx+rax],1
 jne mha_ap_unsupported
 inc ecx
 jmp mha_ap_refs
mha_ap_shape:
 ; Kind6 is only basic ABI normalization, never an intrinsic cache operation.
 lea rcx,[rbp+MHA_BSIN]
 mov edx,8
mha_ap_zero:
 mov QWORD PTR [rcx],0
 add rcx,8
 dec edx
 jnz mha_ap_zero
 mov DWORD PTR [rbp+MHA_BSIN],04E495342h
 mov DWORD PTR [rbp+MHA_BSIN+4],2
 mov DWORD PTR [rbp+MHA_BSIN+8],64
 mov DWORD PTR [rbp+MHA_BSIN+12],6
 mov eax,[r15+16]
 mov [rbp+MHA_BSIN+16],eax
 shl rax,2
 mov [rbp+MHA_BSIN+48],rax
 mov eax,[r15+20]
 mov [rbp+MHA_BSIN+20],eax
 mov rax,[r15+40]
 mov [rbp+MHA_BSIN+24],rax
 mov rax,[r15+48]
 mov [rbp+MHA_BSIN+32],rax
 mov rax,[r15+32]
 mov [rbp+MHA_BSIN+40],rax
 mov rcx,[r13+32]
 lea rdx,[rbp+MHA_BSIN]
 lea r8,[rbp+MHA_BSGN]
 mov r9d,96
 call boom_mhn_basic_signature_invoke_basic
 test eax,eax
 jnz mha_ap_bad
 mov r10,[rbp+MHA_REQUEST]
 mov r10,[r10+56]
 test r10,r10
 jz mha_ap_bad
 test r10b,3
 jnz mha_ap_bad
 lea r11,[rbp+MHA_BSGN]
 mov ecx,[r15+16]
 lea ecx,[rcx*4+64]
mha_ap_compare:
 mov al,[r10]
 cmp al,[r11]
 jne mha_ap_bad
 inc r10
 inc r11
 dec ecx
 jnz mha_ap_compare
 mov eax,1
 jmp mha_ap_done
mha_ap_unsupported:
 mov eax,2
 jmp mha_ap_done
mha_ap_bad:
 xor eax,eax
mha_ap_done:
 add rsp,40
 ret
mha_adapt_pool_valid ENDP

PUBLIC boom_mhn_invoke_adapt_external
boom_mhn_invoke_adapt_external PROC FRAME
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
 sub rsp,MHA_FRAME
 .allocstack MHA_FRAME
 .endprolog
 mov rbp,rsp
 mov rbx,rcx
 mov rsi,rdx
 mov [rbp+MHA_POOL],r9
 mov [rbp+MHA_REQUEST],r8
 mov QWORD PTR [rbp+32],0
 mov DWORD PTR [rbp+52],0
 mov DWORD PTR [rbp+MHA_TOKENCOUNT],0
 test rbx,rbx
 jz mha_return
 cmp DWORD PTR [rbx],0
 jne mha_return
 cmp QWORD PTR [rbx+16],0
 jne mha_return
 mov rax,[rbx+4]
 mov [rbp+40],rax
 mov eax,[rbx+12]
 mov [rbp+48],eax
 mov rax,[rbx+24]
 mov [rbp+MHA_OPAQUE],rax
 test rsi,rsi
 jz mha_bad
 test r8,r8
 jz mha_bad
 test r8b,7
 jnz mha_bad
 mov rax,r8
 add rax,128
 jc mha_bad
 lea r15,[r8+64]
 lea rax,boom_mhn_invoke_adapt_pool
 cmp r9,rax
 jne mha_bad
 mov r13,[r9+16]
 lea rax,boom_mhn_invoke_exact_pool
 cmp r13,rax
 jne mha_bad
 mov r14,[r13+16]
 test r14,r14
 jz mha_bad
 call mha_adapt_pool_valid
 cmp eax,2
 je mha_unsupported
 test eax,eax
 jz mha_bad
 mov rax,[r14+16]
 test rax,rax
 jz mha_bad
 mov r12,[rax]
 test r12,r12
 jz mha_unsupported
 mov rcx,[r14+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mha_unsupported
 mov DWORD PTR [rbp+52],1
 ; Own the lease before any further join can fail; all joins precede roots.
 mov r10,[r14+56]
 mov rax,[r14+16]
 cmp [r10+16],rax
 jne mha_bad
 mov rax,[r14+32]
 cmp [r10+80],rax
 jne mha_bad
 mov rax,[r14+24]
 cmp [r10+88],rax
 jne mha_bad
 mov rax,[r13+104]
 cmp [r10+48],rax
 jne mha_bad
 mov ecx,[r15+16]
 inc ecx
 xor edx,edx
mha_copy_args:
 mov rax,[rsi+rdx*8]
 mov [rbp+rdx*8+MHA_ARGV],rax
 inc edx
 cmp edx,ecx
 jb mha_copy_args
 mov rdi,[rbp+MHA_ARGV]
 test rdi,rdi
 jz mha_null
 mov rdx,rdi
 mov ecx,[r13+72]
 call mha_instance
 test eax,eax
 jz mha_finally
 mov r8,rdi
 call mha_root_value
 test rax,rax
 jz mha_finally
 ; Full live MethodType equality; basic all-L equality is insufficient.
 mov rcx,rdi
 xor edx,edx
 call mha_field
 test rax,rax
 jz mha_finally
 mov rdx,[rax]
 mov [rbp+64],rdx
 mov r8,[r14+104]
 call mha_check_object
 test rax,rax
 jz mha_finally
 mov rcx,rax
 mov edx,3
 call mha_field
 test rax,rax
 jz mha_finally
 mov r8,[rax]
 mov rcx,rbx
 mov rdx,[r14+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mha_finally
 cmp eax,-1
 je mha_bad
 mov [rbp+796],eax
 mov DWORD PTR [rbp+MHA_MATCH],1
 cmp eax,[r15+20]
 je mha_read_parameters
 mov DWORD PTR [rbp+MHA_MATCH],0
mha_read_parameters:
 mov rcx,[rbp+64]
 mov edx,4
 call mha_field
 test rax,rax
 jz mha_finally
 mov rsi,[rax]
 test rsi,rsi
 jz mha_bad
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mha_bad
 mov rcx,rsi
 mov rdx,[r14+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mha_finally
 mov ecx,[r13+88]
 cmp [rax+16],ecx
 jne mha_bad
 cmp DWORD PTR [rax+20],2
 jne mha_bad
 cmp DWORD PTR [rax+36],3
 jne mha_bad
 mov rax,[rsi-16]
 test al,7
 jnz mha_bad
 shr rax,3
 cmp rax,255
 ja mha_bad
 cmp eax,[rsi-20]
 jne mha_bad
 cmp eax,[r15+16]
 je mha_parameters_equal_length
 mov DWORD PTR [rbp+MHA_MATCH],0
 jmp mha_type_compared
mha_parameters_equal_length:
 mov DWORD PTR [rbp+792],0
mha_compare_parameter:
 mov edx,[rbp+792]
 cmp edx,[r15+16]
 jae mha_type_compared
 mov r8,[rsi+rdx*8]
 mov rcx,rbx
 mov rdx,[r14+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mha_finally
 cmp eax,-1
 je mha_bad
 mov edx,[rbp+792]
 mov r10,[r15+32]
 cmp eax,[r10+rdx*4]
 je mha_compare_next
 mov DWORD PTR [rbp+MHA_MATCH],0
mha_compare_next:
 inc DWORD PTR [rbp+792]
 jmp mha_compare_parameter
mha_type_compared:
 cmp DWORD PTR [rbp+MHA_MATCH],1
 je mha_delegate
 ; All caller inputs are references, even if target arity/type differs.
 mov DWORD PTR [rbp+792],0
mha_root_arguments:
 mov edx,[rbp+792]
 cmp edx,[r15+16]
 jae mha_expected_type
 mov r8,[rbp+rdx*8+MHA_ARGV+8]
 call mha_root_value
 test rax,rax
 jz mha_finally
 inc DWORD PTR [rbp+792]
 jmp mha_root_arguments
mha_expected_type:
 call mha_make_expected_type
 test rax,rax
 jz mha_finally
 mov [rbp+768],rax
 mov r8,rax
 call mha_root_value
 test rax,rax
 jz mha_finally
 mov rax,[rbp+MHA_ARGV]
 mov [rbp+888],rax
 mov rax,[rbp+768]
 mov [rbp+896],rax
 call mha_call_as_type
 test rax,rax
 jz mha_finally
 mov [rbp+768],rax
 mov rdx,rax
 mov ecx,[r13+72]
 call mha_instance
 test eax,eax
 jz mha_finally
 mov r8,[rbp+768]
 call mha_root_value
 test rax,rax
 jz mha_finally
 mov rax,[rbp+768]
 mov [rbp+MHA_ARGV],rax
mha_delegate:
 ; Reserve the result root before any target-side effect.
 xor r8d,r8d
 call mha_root_value
 test rax,rax
 jz mha_finally
 mov [rbp+808],rax
 mov rcx,rbx
 lea rdx,[rbp+MHA_ARGV]
 mov r8,r15
 mov r9,r13
 call boom_mhn_invoke_exact_external
 cmp DWORD PTR [rbx],0
 jne mha_finally
 cmp QWORD PTR [rbx+16],0
 jne mha_finally
 mov [rbp+32],rax
 mov rcx,[r14+48]
 mov rdx,[rbp+808]
 mov r8,[rbp+MHA_ARGV]
 mov r9,rax
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mha_unsupported
 mov rax,[rbp+40]
 mov [rbx+4],rax
 mov eax,[rbp+48]
 mov [rbx+12],eax
 mov rax,[rbp+MHA_OPAQUE]
 mov [rbx+24],rax
 jmp mha_finally
mha_null:
 mov DWORD PTR [rbx],4
 jmp mha_finally
mha_bad:
 cmp DWORD PTR [rbx],0
 jne mha_finally
 cmp QWORD PTR [rbx+16],0
 jne mha_finally
 mov DWORD PTR [rbx],7
 jmp mha_finally
mha_unsupported:
 cmp DWORD PTR [rbx],0
 jne mha_finally
 cmp QWORD PTR [rbx+16],0
 jne mha_finally
 mov DWORD PTR [rbx],20
mha_finally:
 cmp DWORD PTR [rbp+MHA_TOKENCOUNT],0
 je mha_leave
 dec DWORD PTR [rbp+MHA_TOKENCOUNT]
 mov eax,[rbp+MHA_TOKENCOUNT]
 shl rax,5
 lea rdx,[rbp+rax+MHA_TOKENS]
 mov rcx,[r14+48]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mha_finally
 cmp DWORD PTR [rbx],0
 jne mha_finally
 cmp QWORD PTR [rbx+16],0
 jne mha_finally
 mov DWORD PTR [rbx],7
 jmp mha_finally
mha_leave:
 cmp DWORD PTR [rbp+52],1
 jne mha_return
 mov rcx,[r14+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mha_return
 cmp DWORD PTR [rbx],0
 jne mha_return
 cmp QWORD PTR [rbx+16],0
 jne mha_return
 mov DWORD PTR [rbx],7
mha_return:
 xor eax,eax
 test rbx,rbx
 jz mha_epilogue
 cmp DWORD PTR [rbx],0
 jne mha_epilogue
 cmp QWORD PTR [rbx+16],0
 jne mha_epilogue
 mov rax,[rbp+32]
mha_epilogue:
 add rsp,MHA_FRAME
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_mhn_invoke_adapt_external ENDP

; A real Class[] and the original static MethodType factory. No native fake MT.
mha_make_expected_type PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov eax,[r15+16]
 mov [rbp+880],rax
 mov [rsp+32],rbx
 mov rcx,r12
 lea rdx,[rbp+880]
 mov r8,[r14+152]
 mov r9d,1
 call boom_typed_multi_new
 test rax,rax
 jz mha_mt_done
 cmp DWORD PTR [rbx],0
 jne mha_mt_done
 cmp QWORD PTR [rbx+16],0
 jne mha_mt_done
 mov [rbp+776],rax
 mov r8,rax
 call mha_root_value
 test rax,rax
 jz mha_mt_done
 mov DWORD PTR [rbp+792],0
mha_mt_classes:
 mov edx,[rbp+792]
 cmp edx,[r15+16]
 jae mha_mt_return_class
 mov r10,[r15+32]
 mov r8d,[r10+rdx*4]
 mov rcx,rbx
 mov rdx,[r14+32]
 call boom_java_class_load
 test rax,rax
 jz mha_mt_done
 cmp DWORD PTR [rbx],0
 jne mha_mt_done
 cmp QWORD PTR [rbx+16],0
 jne mha_mt_done
 mov r10,[rbp+776]
 mov edx,[rbp+792]
 mov [r10+rdx*8],rax
 inc DWORD PTR [rbp+792]
 jmp mha_mt_classes
mha_mt_return_class:
 mov rcx,rbx
 mov rdx,[r14+32]
 mov r8d,[r15+20]
 call boom_java_class_load
 test rax,rax
 jz mha_mt_done
 cmp DWORD PTR [rbx],0
 jne mha_mt_done
 cmp QWORD PTR [rbx+16],0
 jne mha_mt_done
 mov [rbp+888],rax
 mov rax,[rbp+776]
 mov [rbp+896],rax
 mov eax,[r13+92]
 mov [rbp+840],eax
 mov rax,[r13+56]
 mov [rbp+848],rax
 call mha_error_factory
 test rax,rax
 jz mha_mt_done
 mov [rbp+768],rax
 mov rdx,rax
 mov r8,[r14+104]
 call mha_check_object
 test rax,rax
 jz mha_mt_done
 mov rax,[rbp+768]
mha_mt_done:
 test rax,rax
 jnz mha_mt_return
 cmp DWORD PTR [rbx],0
 jne mha_mt_return
 cmp QWORD PTR [rbx+16],0
 jne mha_mt_return
 mov DWORD PTR [rbx],7
mha_mt_return:
 add rsp,40
 ret
mha_make_expected_type ENDP

; The final public asType is an INSTANCE method. No static-factory guard/init.
mha_call_as_type PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov r10,[rbp+MHA_POOL]
 mov edx,[r10+40]
 call mha_call_target
 test rax,rax
 jz mha_at_unsupported
 mov r10,[rbp+MHA_POOL]
 mov ecx,[r10+40]
 cmp [rax],ecx
 jne mha_at_bad
 mov ecx,[r10+44]
 cmp [rax+4],ecx
 jne mha_at_bad
 mov ecx,[r10+52]
 cmp [rax+8],ecx
 jne mha_at_bad
 test ecx,8
 jnz mha_at_bad
 test ecx,10h
 jz mha_at_bad
 cmp DWORD PTR [rax+12],1
 jne mha_at_unsupported
 cmp QWORD PTR [rax+24],0
 jne mha_at_bad
 mov rdx,[rax+16]
 cmp rdx,[r10+32]
 jne mha_at_bad
 mov [rbp+848],rdx
 mov ecx,[r10+44]
 cmp ecx,[r14+208]
 jae mha_at_bad
 mov r11,[r14+88]
 mov eax,[r10+48]
 cmp eax,[r11+rcx*8+4]
 jae mha_at_bad
 add eax,[r11+rcx*8]
 cmp eax,[r10+40]
 jne mha_at_bad
 mov rcx,rbx
 lea rdx,[rbp+888]
 call QWORD PTR [rbp+848]
 cmp DWORD PTR [rbx],0
 jne mha_at_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_at_zero
 test rax,rax
 jz mha_at_bad
 jmp mha_at_done
mha_at_unsupported:
 cmp DWORD PTR [rbx],0
 jne mha_at_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_at_zero
 mov DWORD PTR [rbx],20
 jmp mha_at_zero
mha_at_bad:
 cmp DWORD PTR [rbx],0
 jne mha_at_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_at_zero
 mov DWORD PTR [rbx],7
mha_at_zero:
 xor eax,eax
mha_at_done:
 add rsp,40
 ret
mha_call_as_type ENDP

; Verified584 helper bodies, only private label/EQU namespace renamed.
mha_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_invoke_exact_pool
 cmp r13,r10
 jne mha_pv_done
 cmp DWORD PTR [r13],04546484Dh
 jne mha_pv_done
 cmp DWORD PTR [r13+4],1
 jne mha_pv_done
 cmp DWORD PTR [r13+8],160
 jne mha_pv_done
 cmp DWORD PTR [r13+12],32
 jne mha_pv_done
 mov ecx,16
mha_pv_ptrs:
 cmp QWORD PTR [r13+rcx],0
 je mha_pv_done
 add ecx,8
 cmp ecx,72
 jb mha_pv_ptrs
 cmp QWORD PTR [r13+16],r14
 jne mha_pv_done
 cmp DWORD PTR [r14],04D48524Dh
 jne mha_pv_done
 cmp DWORD PTR [r14+4],1
 jne mha_pv_done
 cmp DWORD PTR [r14+8],512
 jne mha_pv_done
 cmp QWORD PTR [r14+48],0
 je mha_pv_done
 mov r10,QWORD PTR [r14+56]
 test r10,r10
 jz mha_pv_done
 mov r11,QWORD PTR [r13+104]
 test r11,r11
 jz mha_pv_done
 cmp r11,QWORD PTR [r10+48]
 jne mha_pv_done
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],043505342h
 jne mha_pv_done
 cmp DWORD PTR [r10+4],1
 jne mha_pv_done
 cmp DWORD PTR [r10+8],128
 jne mha_pv_done
 cmp QWORD PTR [r10+16],r11
 jne mha_pv_done
 mov r11,QWORD PTR [r13+112]
 test r11,r11
 jz mha_pv_done
 cmp QWORD PTR [r10+24],r11
 jne mha_pv_done
 cmp QWORD PTR [r10+32],0
 je mha_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp ecx,DWORD PTR [r10+40]
 jne mha_pv_done
 mov r11,QWORD PTR [r14+32]
 test r11,r11
 jz mha_pv_done
 cmp DWORD PTR [r11],04A434C53h
 jne mha_pv_done
 cmp DWORD PTR [r11+4],1
 jne mha_pv_done
 cmp ecx,DWORD PTR [r11+12]
 jne mha_pv_done
 mov eax,DWORD PTR [r14+304]
 cmp eax,DWORD PTR [r13+80]
 jne mha_pv_no
 mov eax,DWORD PTR [r14+308]
 cmp eax,DWORD PTR [r13+84]
 jne mha_pv_no
 mov eax,DWORD PTR [r14+320]
 cmp eax,DWORD PTR [r13+88]
 jne mha_pv_no
 cmp DWORD PTR [r13+100],5
 jne mha_pv_no
 mov edx,72
mha_pv_type_ids:
 mov eax,DWORD PTR [r13+rdx]
 cmp eax,ecx
 jae mha_pv_no
 add edx,4
 cmp edx,92
 jb mha_pv_type_ids
 mov r10,QWORD PTR [r13+48]
 xor edx,edx
mha_pv_fields:
 cmp QWORD PTR [r10+rdx],0
 je mha_pv_no
 add edx,8
 cmp edx,40
 jb mha_pv_fields
 mov edx,120
mha_pv_reserved:
 cmp QWORD PTR [r13+rdx],0
 jne mha_pv_no
 add edx,8
 cmp edx,160
 jb mha_pv_reserved
 test r15,r15
 jz mha_pv_no
 cmp DWORD PTR [r15],04953484Dh
 jne mha_pv_no
 cmp DWORD PTR [r15+4],1
 jne mha_pv_no
 cmp DWORD PTR [r15+8],64
 jne mha_pv_no
 mov eax,DWORD PTR [r15+12]
 dec eax
 cmp eax,1
 ja mha_pv_no
 cmp DWORD PTR [r15+16],31
 ja mha_pv_no
 cmp DWORD PTR [r15+20],ecx
 jae mha_pv_no
 cmp DWORD PTR [r15+24],ecx
 jae mha_pv_no
 cmp DWORD PTR [r15+28],0FFFFh
 ja mha_pv_no
 cmp QWORD PTR [r15+56],0
 jne mha_pv_no
 mov rax,QWORD PTR [r13+104]
 cmp QWORD PTR [r15+40],rax
 jne mha_pv_no
 mov rax,QWORD PTR [r13+112]
 cmp QWORD PTR [r15+48],rax
 jne mha_pv_no
 cmp DWORD PTR [r15+16],0
 je mha_pv_ok
 mov rax,QWORD PTR [r15+32]
 test rax,rax
 jz mha_pv_no
 test al,3
 jnz mha_pv_no
mha_pv_ok:
 mov eax,1
 ret
mha_pv_no:
 xor eax,eax
mha_pv_done:
 ret
mha_pool_valid ENDP

mha_check_object PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rsi,rdx
 mov rdi,r8
 test rsi,rsi
 jz mha_co_bad
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mha_co_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,rbx
 call boom_object_check
 jmp mha_co_done
mha_co_bad:
 cmp DWORD PTR [rbx],0
 jne mha_co_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_co_zero
 mov DWORD PTR [rbx],7
mha_co_zero:
 xor eax,eax
mha_co_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mha_check_object ENDP

mha_instance PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rsi,rdx
 mov edi,ecx
 test rsi,rsi
 jz mha_inst_bad
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mha_inst_bad
 mov r10,QWORD PTR [r14+32]
 cmp edi,DWORD PTR [r10+12]
 jae mha_inst_bad
 imul rax,rdi,48
 add rax,QWORD PTR [r10+24]
 mov r8,QWORD PTR [rax]
 test r8,r8
 jz mha_inst_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r14+24]
 mov r9,rbx
 call boom_runtime_instanceof
 test eax,eax
 jz mha_inst_bad
 jmp mha_inst_done
mha_inst_bad:
 cmp DWORD PTR [rbx],0
 jne mha_inst_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_inst_zero
 mov DWORD PTR [rbx],7
mha_inst_zero:
 xor eax,eax
mha_inst_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mha_instance ENDP

mha_field PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp edx,5
 jae mha_field_bad
 mov r10,QWORD PTR [r13+48]
 mov rax,QWORD PTR [r10+rdx*8]
 mov rdx,rbx
 call rax
 jmp mha_field_done
mha_field_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
mha_field_done:
 add rsp,40
 ret
mha_field ENDP

mha_root_value PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rsi,r8
 mov eax,DWORD PTR [rbp+MHA_TOKENCOUNT]
 cmp eax,40
 jae mha_root_bad
 shl rax,5
 lea rdi,[rbp+rax+MHA_TOKENS]
 mov rcx,QWORD PTR [r14+48]
 mov rdx,rdi
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mha_root_bad
 inc DWORD PTR [rbp+MHA_TOKENCOUNT]
 mov rcx,QWORD PTR [r14+48]
 mov rdx,rdi
 mov r8,QWORD PTR [rbp+MHA_ARGV]
 mov r9,rsi
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mha_root_bad
 mov rax,rdi
 jmp mha_root_done
mha_root_bad:
 cmp DWORD PTR [rbx],0
 jne mha_root_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_root_zero
 mov DWORD PTR [rbx],20
mha_root_zero:
 xor eax,eax
mha_root_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mha_root_value ENDP

mha_call_target PROC PRIVATE
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],05443484Dh
 jne mha_ct_no
 cmp DWORD PTR [r10+4],1
 jne mha_ct_no
 cmp DWORD PTR [r10+8],128
 jne mha_ct_no
 mov rax,QWORD PTR [r13+104]
 cmp QWORD PTR [r10+16],rax
 jne mha_ct_no
 mov rax,QWORD PTR [r13+112]
 cmp QWORD PTR [r10+24],rax
 jne mha_ct_no
 mov rax,QWORD PTR [r14+64]
 cmp QWORD PTR [r10+32],rax
 jne mha_ct_no
 cmp QWORD PTR [r10+40],r14
 jne mha_ct_no
 mov eax,DWORD PTR [r14+212]
 cmp eax,DWORD PTR [r10+56]
 jne mha_ct_no
 cmp edx,eax
 jae mha_ct_no
 mov eax,DWORD PTR [r14+208]
 cmp eax,DWORD PTR [r10+60]
 jne mha_ct_no
 cmp DWORD PTR [r10+64],32
 jne mha_ct_no
 cmp DWORD PTR [r10+68],144
 jne mha_ct_no
 mov eax,DWORD PTR [r10+72]
 add eax,DWORD PTR [r10+76]
 jc mha_ct_no
 add eax,DWORD PTR [r10+80]
 jc mha_ct_no
 cmp eax,DWORD PTR [r10+12]
 jne mha_ct_no
 cmp eax,DWORD PTR [r10+56]
 ja mha_ct_no
 cmp DWORD PTR [r10+84],0
 jne mha_ct_no
 mov ecx,88
mha_ct_res:
 cmp QWORD PTR [r10+rcx],0
 jne mha_ct_no
 add ecx,8
 cmp ecx,128
 jb mha_ct_res
 mov r11,QWORD PTR [r10+48]
 test r11,r11
 jz mha_ct_no
 mov r9d,edx
 mov r8d,DWORD PTR [r10+12]
 xor ecx,ecx
mha_ct_search:
 cmp ecx,r8d
 jae mha_ct_no
 mov eax,ecx
 add eax,r8d
 shr eax,1
 imul rdx,rax,32
 add rdx,r11
 cmp r9d,DWORD PTR [rdx]
 je mha_ct_hit
 jb mha_ct_high
 lea ecx,[eax+1]
 jmp mha_ct_search
mha_ct_high:
 mov r8d,eax
 jmp mha_ct_search
mha_ct_hit:
 mov rax,rdx
 ret
mha_ct_no:
 xor eax,eax
 ret
mha_call_target ENDP

mha_initialize_target PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ecx,DWORD PTR [rbp+820]
 mov r10,QWORD PTR [r14+32]
 cmp ecx,DWORD PTR [r10+12]
 jae mha_init_bad
 mov r10,QWORD PTR [r13+40]
 shl rcx,4
 add r10,rcx
 mov rcx,QWORD PTR [r10]
 mov rax,QWORD PTR [r10+8]
 test rcx,rcx
 jz mha_init_pending
 test rax,rax
 jnz mha_init_bad
 cmp DWORD PTR [rcx],0434C4153h
 jne mha_init_bad
 cmp DWORD PTR [rcx+4],2
 jne mha_init_bad
 cmp DWORD PTR [rcx+8],3
 ja mha_init_bad
 mov eax,DWORD PTR [rbp+820]
 cmp DWORD PTR [rcx+24],eax
 jne mha_init_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mha_init_zero
 cmp DWORD PTR [rbx],0
 jne mha_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_init_zero
 mov eax,1
 jmp mha_init_done
mha_init_pending:
 test rax,rax
 jz mha_init_unsupported
 mov rcx,rbx
 call rax
 cmp DWORD PTR [rbx],0
 jne mha_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_init_zero
mha_init_bad:
 cmp DWORD PTR [rbx],0
 jne mha_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_init_zero
 mov DWORD PTR [rbx],7
 jmp mha_init_zero
mha_init_unsupported:
 cmp DWORD PTR [rbx],0
 jne mha_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_init_zero
 mov DWORD PTR [rbx],20
mha_init_zero:
 xor eax,eax
mha_init_done:
 add rsp,40
 ret
mha_initialize_target ENDP

mha_error_factory PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov edx,DWORD PTR [rbp+840]
 call mha_call_target
 test rax,rax
 jz mha_ef_unsupported
 mov ecx,DWORD PTR [rbp+840]
 cmp DWORD PTR [rax],ecx
 jne mha_ef_bad
 test DWORD PTR [rax+8],8
 jz mha_ef_bad
 test DWORD PTR [rax+8],0500h
 jnz mha_ef_unsupported
 mov ecx,DWORD PTR [rax+4]
 cmp ecx,DWORD PTR [r14+208]
 jae mha_ef_bad
 mov DWORD PTR [rbp+820],ecx
 cmp DWORD PTR [rax+12],1
 je mha_ef_ready
 cmp DWORD PTR [rax+12],2
 jne mha_ef_unsupported
 cmp QWORD PTR [rax+16],0
 jne mha_ef_bad
 mov rdx,QWORD PTR [rax+24]
 cmp rdx,QWORD PTR [rbp+848]
 jne mha_ef_bad
 mov DWORD PTR [rbp+856],2
 jmp mha_ef_initialize
mha_ef_ready:
 cmp QWORD PTR [rax+24],0
 jne mha_ef_bad
 mov rdx,QWORD PTR [rax+16]
 cmp rdx,QWORD PTR [rbp+848]
 jne mha_ef_bad
 mov DWORD PTR [rbp+856],1
mha_ef_initialize:
 test rdx,rdx
 jz mha_ef_bad
 call mha_initialize_target
 test eax,eax
 jz mha_ef_zero
 mov rcx,rbx
 lea rdx,[rbp+888]
 call QWORD PTR [rbp+848]
 cmp DWORD PTR [rbx],0
 jne mha_ef_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_ef_zero
 cmp DWORD PTR [rbp+856],1
 jne mha_ef_bad
 test rax,rax
 jz mha_ef_bad
 jmp mha_ef_done
mha_ef_bad:
 cmp DWORD PTR [rbx],0
 jne mha_ef_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_ef_zero
 mov DWORD PTR [rbx],7
 jmp mha_ef_zero
mha_ef_unsupported:
 cmp DWORD PTR [rbx],0
 jne mha_ef_zero
 cmp QWORD PTR [rbx+16],0
 jne mha_ef_zero
 mov DWORD PTR [rbx],20
mha_ef_zero:
 xor eax,eax
mha_ef_done:
 add rsp,40
 ret
mha_error_factory ENDP
