; MHFE160/MHSI64 validated fixed-image metadata. No Java oop is stored here.
MHX_FRAME EQU 2600
MHX_ARGV EQU 128
MHX_IDS EQU 384
MHX_TARGET_IDS EQU 640
MHX_TOKENS EQU 1024
MHX_TOKENCOUNT EQU 56
.code
; Native-only pool/request gate. RBX ctx,R13 pool,R14 MHRM,R15 Site,RBP frame.
mhx_pool_valid PROC PRIVATE
 xor eax,eax
 lea r10,boom_mhn_invoke_exact_pool
 cmp r13,r10
 jne mhx_pv_done
 cmp DWORD PTR [r13],04546484Dh
 jne mhx_pv_done
 cmp DWORD PTR [r13+4],1
 jne mhx_pv_done
 cmp DWORD PTR [r13+8],160
 jne mhx_pv_done
 cmp DWORD PTR [r13+12],32
 jne mhx_pv_done
 mov ecx,16
mhx_pv_ptrs:
 cmp QWORD PTR [r13+rcx],0
 je mhx_pv_done
 add ecx,8
 cmp ecx,72
 jb mhx_pv_ptrs
 cmp QWORD PTR [r13+16],r14
 jne mhx_pv_done
 cmp DWORD PTR [r14],04D48524Dh
 jne mhx_pv_done
 cmp DWORD PTR [r14+4],1
 jne mhx_pv_done
 cmp DWORD PTR [r14+8],512
 jne mhx_pv_done
 cmp QWORD PTR [r14+48],0
 je mhx_pv_done
 mov r10,QWORD PTR [r14+56]
 test r10,r10
 jz mhx_pv_done
 mov r11,QWORD PTR [r13+104]
 test r11,r11
 jz mhx_pv_done
 cmp r11,QWORD PTR [r10+48]
 jne mhx_pv_done
 mov r10,QWORD PTR [r13+32]
 cmp DWORD PTR [r10],043505342h
 jne mhx_pv_done
 cmp DWORD PTR [r10+4],1
 jne mhx_pv_done
 cmp DWORD PTR [r10+8],128
 jne mhx_pv_done
 cmp QWORD PTR [r10+16],r11
 jne mhx_pv_done
 mov r11,QWORD PTR [r13+112]
 test r11,r11
 jz mhx_pv_done
 cmp QWORD PTR [r10+24],r11
 jne mhx_pv_done
 cmp QWORD PTR [r10+32],0
 je mhx_pv_done
 mov ecx,DWORD PTR [r10+12]
 cmp ecx,DWORD PTR [r10+40]
 jne mhx_pv_done
 mov r11,QWORD PTR [r14+32]
 test r11,r11
 jz mhx_pv_done
 cmp DWORD PTR [r11],04A434C53h
 jne mhx_pv_done
 cmp DWORD PTR [r11+4],1
 jne mhx_pv_done
 cmp ecx,DWORD PTR [r11+12]
 jne mhx_pv_done
 mov eax,DWORD PTR [r14+304]
 cmp eax,DWORD PTR [r13+80]
 jne mhx_pv_no
 mov eax,DWORD PTR [r14+308]
 cmp eax,DWORD PTR [r13+84]
 jne mhx_pv_no
 mov eax,DWORD PTR [r14+320]
 cmp eax,DWORD PTR [r13+88]
 jne mhx_pv_no
 cmp DWORD PTR [r13+100],5
 jne mhx_pv_no
 mov edx,72
mhx_pv_type_ids:
 mov eax,DWORD PTR [r13+rdx]
 cmp eax,ecx
 jae mhx_pv_no
 add edx,4
 cmp edx,92
 jb mhx_pv_type_ids
 mov r10,QWORD PTR [r13+48]
 xor edx,edx
mhx_pv_fields:
 cmp QWORD PTR [r10+rdx],0
 je mhx_pv_no
 add edx,8
 cmp edx,40
 jb mhx_pv_fields
 mov edx,120
mhx_pv_reserved:
 cmp QWORD PTR [r13+rdx],0
 jne mhx_pv_no
 add edx,8
 cmp edx,160
 jb mhx_pv_reserved
 test r15,r15
 jz mhx_pv_no
 cmp DWORD PTR [r15],04953484Dh
 jne mhx_pv_no
 cmp DWORD PTR [r15+4],1
 jne mhx_pv_no
 cmp DWORD PTR [r15+8],64
 jne mhx_pv_no
 mov eax,DWORD PTR [r15+12]
 dec eax
 cmp eax,1
 ja mhx_pv_no
 cmp DWORD PTR [r15+16],31
 ja mhx_pv_no
 cmp DWORD PTR [r15+20],ecx
 jae mhx_pv_no
 cmp DWORD PTR [r15+24],ecx
 jae mhx_pv_no
 cmp DWORD PTR [r15+28],0FFFFh
 ja mhx_pv_no
 cmp QWORD PTR [r15+56],0
 jne mhx_pv_no
 mov rax,QWORD PTR [r13+104]
 cmp QWORD PTR [r15+40],rax
 jne mhx_pv_no
 mov rax,QWORD PTR [r13+112]
 cmp QWORD PTR [r15+48],rax
 jne mhx_pv_no
 cmp DWORD PTR [r15+16],0
 je mhx_pv_ok
 mov rax,QWORD PTR [r15+32]
 test rax,rax
 jz mhx_pv_no
 test al,3
 jnz mhx_pv_no
mhx_pv_ok:
 mov eax,1
 ret
mhx_pv_no:
 xor eax,eax
mhx_pv_done:
 ret
mhx_pool_valid ENDP

; ECX canonical full TypeID,EDX allowVoid -> basic canonical ID or FFFFFFFF.
; This does not implement exact checking; callers must do full IDs first.
mhx_basic_id PROC PRIVATE
 mov r10,QWORD PTR [r13+32]
 cmp ecx,DWORD PTR [r10+12]
 jae mhx_basic_bad
 mov r11,QWORD PTR [r10+32]
 movzx eax,BYTE PTR [r11+rcx]
 cmp eax,1
 je mhx_basic_L
 cmp eax,2
 jb mhx_basic_bad
 cmp eax,6
 jbe mhx_basic_I
 cmp eax,7
 je mhx_basic_J
 cmp eax,8
 je mhx_basic_F
 cmp eax,9
 je mhx_basic_D
 cmp eax,10
 jne mhx_basic_bad
 test edx,edx
 jz mhx_basic_bad
 mov eax,DWORD PTR [r10+92]
 ret
mhx_basic_L:
 mov eax,DWORD PTR [r10+48]
 ret
mhx_basic_I:
 mov eax,DWORD PTR [r10+76]
 ret
mhx_basic_J:
 mov eax,DWORD PTR [r10+80]
 ret
mhx_basic_F:
 mov eax,DWORD PTR [r10+84]
 ret
mhx_basic_D:
 mov eax,DWORD PTR [r10+88]
 ret
mhx_basic_bad:
 mov eax,-1
 ret
mhx_basic_id ENDP

; RDX oop, R8 exact LOUT -> normal object/NULL. Native Context/heap are inherited.
mhx_check_object PROC PRIVATE FRAME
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
 jz mhx_co_bad
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mhx_co_bad
 mov rcx,rsi
 mov rdx,rdi
 mov r8,rbx
 call boom_object_check
 jmp mhx_co_done
mhx_co_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_co_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_co_zero
 mov DWORD PTR [rbx],7
mhx_co_zero:
 xor eax,eax
mhx_co_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhx_check_object ENDP

; RDX oop,ECX required typeID -> EAX boolean. No allocation or Java callback.
mhx_instance PROC PRIVATE FRAME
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
 jz mhx_inst_bad
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mhx_inst_bad
 mov r10,QWORD PTR [r14+32]
 cmp edi,DWORD PTR [r10+12]
 jae mhx_inst_bad
 imul rax,rdi,48
 add rax,QWORD PTR [r10+24]
 mov r8,QWORD PTR [rax]
 test r8,r8
 jz mhx_inst_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r14+24]
 mov r9,rbx
 call boom_runtime_instanceof
 test eax,eax
 jz mhx_inst_bad
 jmp mhx_inst_done
mhx_inst_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_inst_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_inst_zero
 mov DWORD PTR [rbx],7
mhx_inst_zero:
 xor eax,eax
mhx_inst_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhx_instance ENDP

; RCX validated normal receiver,EDX field ordinal0..4 -> actual field address.
mhx_field PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp edx,5
 jae mhx_field_bad
 mov r10,QWORD PTR [r13+48]
 mov rax,QWORD PTR [r10+rdx*8]
 mov rdx,rbx
 call rax
 jmp mhx_field_done
mhx_field_bad:
 mov DWORD PTR [rbx],7
 xor eax,eax
mhx_field_done:
 add rsp,40
 ret
mhx_field ENDP

; R8 oop or NULL -> Scratch32 token pointer/NULL. MH anchors every pair.
mhx_root_value PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rsi,r8
 mov eax,DWORD PTR [rbp+MHX_TOKENCOUNT]
 cmp eax,40
 jae mhx_root_bad
 shl rax,5
 lea rdi,[rbp+rax+MHX_TOKENS]
 mov rcx,QWORD PTR [r14+48]
 mov rdx,rdi
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz mhx_root_bad
 inc DWORD PTR [rbp+MHX_TOKENCOUNT]
 mov rcx,QWORD PTR [r14+48]
 mov rdx,rdi
 mov r8,QWORD PTR [rbp+MHX_ARGV]
 mov r9,rsi
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhx_root_bad
 mov rax,rdi
 jmp mhx_root_done
mhx_root_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_root_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_root_zero
 mov DWORD PTR [rbx],20
mhx_root_zero:
 xor eax,eax
mhx_root_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhx_root_value ENDP

; EDX original UID -> exact sorted MHCT Row32/NULL. No Code0/native admission.
mhx_call_target PROC PRIVATE
 mov r10,QWORD PTR [r13+24]
 cmp DWORD PTR [r10],05443484Dh
 jne mhx_ct_no
 cmp DWORD PTR [r10+4],1
 jne mhx_ct_no
 cmp DWORD PTR [r10+8],128
 jne mhx_ct_no
 mov rax,QWORD PTR [r13+104]
 cmp QWORD PTR [r10+16],rax
 jne mhx_ct_no
 mov rax,QWORD PTR [r13+112]
 cmp QWORD PTR [r10+24],rax
 jne mhx_ct_no
 mov rax,QWORD PTR [r14+64]
 cmp QWORD PTR [r10+32],rax
 jne mhx_ct_no
 cmp QWORD PTR [r10+40],r14
 jne mhx_ct_no
 mov eax,DWORD PTR [r14+212]
 cmp eax,DWORD PTR [r10+56]
 jne mhx_ct_no
 cmp edx,eax
 jae mhx_ct_no
 mov eax,DWORD PTR [r14+208]
 cmp eax,DWORD PTR [r10+60]
 jne mhx_ct_no
 cmp DWORD PTR [r10+64],32
 jne mhx_ct_no
 cmp DWORD PTR [r10+68],144
 jne mhx_ct_no
 mov eax,DWORD PTR [r10+72]
 add eax,DWORD PTR [r10+76]
 jc mhx_ct_no
 add eax,DWORD PTR [r10+80]
 jc mhx_ct_no
 cmp eax,DWORD PTR [r10+12]
 jne mhx_ct_no
 cmp eax,DWORD PTR [r10+56]
 ja mhx_ct_no
 cmp DWORD PTR [r10+84],0
 jne mhx_ct_no
 mov ecx,88
mhx_ct_res:
 cmp QWORD PTR [r10+rcx],0
 jne mhx_ct_no
 add ecx,8
 cmp ecx,128
 jb mhx_ct_res
 mov r11,QWORD PTR [r10+48]
 test r11,r11
 jz mhx_ct_no
 mov r9d,edx
 mov r8d,DWORD PTR [r10+12]
 xor ecx,ecx
mhx_ct_search:
 cmp ecx,r8d
 jae mhx_ct_no
 mov eax,ecx
 add eax,r8d
 shr eax,1
 imul rdx,rax,32
 add rdx,r11
 cmp r9d,DWORD PTR [rdx]
 je mhx_ct_hit
 jb mhx_ct_high
 lea ecx,[eax+1]
 jmp mhx_ct_search
mhx_ct_high:
 mov r8d,eax
 jmp mhx_ct_search
mhx_ct_hit:
 mov rax,rdx
 ret
mhx_ct_no:
 xor eax,eax
 ret
mhx_call_target ENDP

; Ordinary MethodHandle exact/basic frontend. No fabricated Java frame/member.
; The full source MethodType is checked before reading LambdaForm/vmentry.
.code
PUBLIC boom_mhn_invoke_exact_external
boom_mhn_invoke_exact_external PROC FRAME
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
 sub rsp,MHX_FRAME
 .allocstack MHX_FRAME
 .endprolog
 mov rbp,rsp
 mov rbx,rcx
 mov rsi,rdx
 mov r15,r8
 mov r13,r9
 mov QWORD PTR [rbp+32],0
 mov DWORD PTR [rbp+52],0
 mov DWORD PTR [rbp+MHX_TOKENCOUNT],0
 mov QWORD PTR [rbp+808],0
 test rbx,rbx
 jz mhx_return
 cmp DWORD PTR [rbx],0
 jne mhx_return
 cmp QWORD PTR [rbx+16],0
 jne mhx_return
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rbp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rbp+48],eax
 test rsi,rsi
 jz mhx_bad
 lea rax,boom_mhn_invoke_exact_pool
 cmp r13,rax
 jne mhx_bad
 mov r14,QWORD PTR [r13+16]
 test r14,r14
 jz mhx_bad
 call mhx_pool_valid
 test eax,eax
 jz mhx_bad
 mov rax,QWORD PTR [r14+16]
 test rax,rax
 jz mhx_bad
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz mhx_unsupported
 mov rcx,QWORD PTR [r14+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz mhx_unsupported
 mov DWORD PTR [rbp+52],1
 mov ecx,DWORD PTR [r15+16]
 inc ecx
 xor edx,edx
mhx_copy_args:
 mov rax,QWORD PTR [rsi+rdx*8]
 mov QWORD PTR [rbp+rdx*8+MHX_ARGV],rax
 inc edx
 cmp edx,ecx
 jb mhx_copy_args
 mov rdi,QWORD PTR [rbp+MHX_ARGV]
 test rdi,rdi
 jz mhx_null
 mov rdx,rdi
 mov ecx,DWORD PTR [r13+72]
 call mhx_instance
 test eax,eax
 jz mhx_finally
 mov r8,rdi
 call mhx_root_value
 test rax,rax
 jz mhx_finally

 ; Read real MH.type through its original inherited-field map.
 mov rcx,rdi
 xor edx,edx
 call mhx_field
 test rax,rax
 jz mhx_finally
 mov rdx,QWORD PTR [rax]
 mov QWORD PTR [rbp+64],rdx
 mov r8,QWORD PTR [r14+104]
 call mhx_check_object
 test rax,rax
 jz mhx_finally
 mov rcx,rax
 mov edx,3
 call mhx_field
 test rax,rax
 jz mhx_finally
 mov r8,QWORD PTR [rax]
 mov rcx,rbx
 mov rdx,QWORD PTR [r14+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mhx_finally
 cmp eax,-1
 je mhx_bad
 mov DWORD PTR [rbp+796],eax
 mov rcx,QWORD PTR [rbp+64]
 mov edx,4
 call mhx_field
 test rax,rax
 jz mhx_finally
 mov rsi,QWORD PTR [rax]
 test rsi,rsi
 jz mhx_bad
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz mhx_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r14+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz mhx_finally
 mov ecx,DWORD PTR [r13+88]
 cmp DWORD PTR [rax+16],ecx
 jne mhx_bad
 cmp DWORD PTR [rax+20],2
 jne mhx_bad
 cmp DWORD PTR [rax+36],3
 jne mhx_bad
 mov rax,QWORD PTR [rsi-16]
 test al,7
 jnz mhx_bad
 shr rax,3
 cmp rax,255
 ja mhx_bad
 cmp eax,DWORD PTR [rsi-20]
 jne mhx_bad
 mov DWORD PTR [rbp+116],eax
 cmp eax,DWORD PTR [r15+16]
 jne mhx_type_mismatch
 mov ecx,DWORD PTR [rbp+796]
 cmp DWORD PTR [r15+12],1
 jne mhx_basic_return
 cmp ecx,DWORD PTR [r15+20]
 jne mhx_type_mismatch
 jmp mhx_return_basic
mhx_basic_return:
 mov edx,1
 call mhx_basic_id
 cmp eax,-1
 je mhx_unsupported
 mov DWORD PTR [rbp+800],eax
 mov ecx,DWORD PTR [r15+20]
 mov edx,1
 call mhx_basic_id
 cmp eax,-1
 je mhx_unsupported
 cmp eax,DWORD PTR [rbp+800]
 jne mhx_type_mismatch
 jmp mhx_type_parameters
mhx_return_basic:
 mov edx,1
 call mhx_basic_id
 cmp eax,-1
 je mhx_unsupported
 mov DWORD PTR [rbp+800],eax
mhx_type_parameters:
 mov DWORD PTR [rbp+792],0
mhx_type_parameter_loop:
 mov ecx,DWORD PTR [rbp+792]
 cmp ecx,DWORD PTR [r15+16]
 jae mhx_type_valid
 mov r8,QWORD PTR [rsi+rcx*8]
 mov rcx,rbx
 mov rdx,QWORD PTR [r14+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mhx_finally
 cmp eax,-1
 je mhx_bad
 mov edx,DWORD PTR [rbp+792]
 mov DWORD PTR [rbp+rdx*4+MHX_IDS],eax
 mov r10,QWORD PTR [r15+32]
 cmp DWORD PTR [r15+12],1
 jne mhx_parameter_basic
 cmp eax,DWORD PTR [r10+rdx*4]
 jne mhx_type_mismatch
mhx_parameter_basic:
 mov ecx,eax
 xor edx,edx
 call mhx_basic_id
 cmp eax,-1
 je mhx_unsupported
 mov edx,DWORD PTR [rbp+792]
 mov DWORD PTR [rbp+rdx*4+512],eax
 cmp DWORD PTR [r15+12],1
 je mhx_parameter_next
 mov r10,QWORD PTR [r15+32]
 mov ecx,DWORD PTR [r10+rdx*4]
 xor edx,edx
 call mhx_basic_id
 mov edx,DWORD PTR [rbp+792]
 cmp eax,-1
 je mhx_unsupported
 cmp eax,DWORD PTR [rbp+rdx*4+512]
 jne mhx_type_mismatch
mhx_parameter_next:
 inc DWORD PTR [rbp+792]
 jmp mhx_type_parameter_loop

mhx_type_valid:
 ; Root all actual L inputs before the first possible Java callback.
 mov DWORD PTR [rbp+792],0
mhx_root_user_args:
 mov edx,DWORD PTR [rbp+792]
 cmp edx,DWORD PTR [r15+16]
 jae mhx_form
 mov r10,QWORD PTR [r13+32]
 mov eax,DWORD PTR [rbp+rdx*4+512]
 cmp eax,DWORD PTR [r10+48]
 jne mhx_root_user_next
 mov r8,QWORD PTR [rbp+rdx*8+MHX_ARGV+8]
 call mhx_root_value
 test rax,rax
 jz mhx_finally
mhx_root_user_next:
 inc DWORD PTR [rbp+792]
 jmp mhx_root_user_args

mhx_form:
 mov rcx,rdi
 mov edx,1
 call mhx_field
 test rax,rax
 jz mhx_finally
 mov rdx,QWORD PTR [rax]
 mov QWORD PTR [rbp+72],rdx
 mov ecx,DWORD PTR [r13+76]
 call mhx_instance
 test eax,eax
 jz mhx_finally
 mov r8,QWORD PTR [rbp+72]
 call mhx_root_value
 test rax,rax
 jz mhx_finally
 mov rcx,QWORD PTR [rbp+72]
 mov edx,2
 call mhx_field
 test rax,rax
 jz mhx_finally
 mov rdx,QWORD PTR [rax]
 test rdx,rdx
 jz mhx_unsupported
 mov QWORD PTR [rbp+80],rdx
 mov r8,QWORD PTR [r14+120]
 call mhx_check_object
 test rax,rax
 jz mhx_finally
 mov r8,QWORD PTR [rbp+80]
 call mhx_root_value
 test rax,rax
 jz mhx_finally
 call mhx_select_vmentry
 test eax,eax
 jz mhx_finally
 ; Return-reference token is acquired before any target side effect.
 mov r10,QWORD PTR [r13+32]
 mov eax,DWORD PTR [rbp+800]
 cmp eax,DWORD PTR [r10+48]
 jne mhx_target_initialize
 xor r8d,r8d
 call mhx_root_value
 test rax,rax
 jz mhx_finally
 mov QWORD PTR [rbp+808],rax
mhx_target_initialize:
 call mhx_initialize_target
 test eax,eax
 jz mhx_finally
 mov rcx,rbx
 lea rdx,[rbp+MHX_ARGV]
 call QWORD PTR [rbp+104]
 cmp DWORD PTR [rbx],0
 jne mhx_finally
 cmp QWORD PTR [rbx+16],0
 jne mhx_finally
 cmp DWORD PTR [rbp+112],1
 jne mhx_bad
 mov QWORD PTR [rbp+32],rax
 cmp QWORD PTR [rbp+808],0
 je mhx_success
 test rax,rax
 jz mhx_root_return
 mov rdx,rax
 mov ecx,DWORD PTR [rbp+796]
 call mhx_instance
 test eax,eax
 jz mhx_finally
mhx_root_return:
 mov rcx,QWORD PTR [r14+48]
 mov rdx,QWORD PTR [rbp+808]
 mov r8,rdi
 mov r9,QWORD PTR [rbp+32]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz mhx_unsupported
mhx_success:
 mov rax,QWORD PTR [rbp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rbp+48]
 mov DWORD PTR [rbx+12],eax
 jmp mhx_finally

mhx_type_mismatch:
 cmp DWORD PTR [r15+12],1
 jne mhx_unsupported
 call mhx_materialize_wrong_type
 jmp mhx_finally
mhx_null:
 mov DWORD PTR [rbx],4
 jmp mhx_finally
mhx_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_finally
 cmp QWORD PTR [rbx+16],0
 jne mhx_finally
 mov DWORD PTR [rbx],7
 jmp mhx_finally
mhx_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhx_finally
 cmp QWORD PTR [rbx+16],0
 jne mhx_finally
 mov DWORD PTR [rbx],20
mhx_finally:
 cmp DWORD PTR [rbp+MHX_TOKENCOUNT],0
 je mhx_leave
 dec DWORD PTR [rbp+MHX_TOKENCOUNT]
 mov eax,DWORD PTR [rbp+MHX_TOKENCOUNT]
 shl rax,5
 lea rdx,[rbp+rax+MHX_TOKENS]
 mov rcx,QWORD PTR [r14+48]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz mhx_finally
 cmp DWORD PTR [rbx],0
 jne mhx_finally
 cmp QWORD PTR [rbx+16],0
 jne mhx_finally
 mov DWORD PTR [rbx],7
 jmp mhx_finally
mhx_leave:
 cmp DWORD PTR [rbp+52],1
 jne mhx_return
 mov rcx,QWORD PTR [r14+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz mhx_return
 cmp DWORD PTR [rbx],0
 jne mhx_return
 cmp QWORD PTR [rbx+16],0
 jne mhx_return
 mov DWORD PTR [rbx],7
mhx_return:
 xor eax,eax
 test rbx,rbx
 jz mhx_epilogue
 cmp DWORD PTR [rbx],0
 jne mhx_epilogue
 cmp QWORD PTR [rbx+16],0
 jne mhx_epilogue
 mov rax,QWORD PTR [rbp+32]
mhx_epilogue:
 add rsp,MHX_FRAME
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_mhn_invoke_exact_external ENDP

; Ordinary LF vmentry authority. No intrinsic record reinterpretation.
.code
mhx_select_vmentry PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rsi,QWORD PTR [rbp+80]
 mov ecx,DWORD PTR [r14+236]
 mov rdx,QWORD PTR [rsi+rcx]
 mov QWORD PTR [rbp+824],rdx
 test rdx,rdx
 jz mhx_sv_unsupported
 mov r8,QWORD PTR [r14+168]
 call mhx_check_object
 test rax,rax
 jz mhx_sv_zero
 mov rcx,QWORD PTR [r14+48]
 mov rdx,QWORD PTR [rbp+824]
 call boom_mhn_method_owner_find
 test rax,rax
 jz mhx_sv_unsupported
 mov QWORD PTR [rbp+88],rax
 cmp DWORD PTR [rax],2
 jne mhx_sv_bad
 cmp DWORD PTR [rax+4],1
 jne mhx_sv_bad
 cmp QWORD PTR [rax+48],0
 jne mhx_sv_bad
 cmp QWORD PTR [rax+56],0
 jne mhx_sv_bad
 mov rcx,QWORD PTR [r13+104]
 cmp QWORD PTR [rax+32],rcx
 jne mhx_sv_bad
 mov ecx,DWORD PTR [r14+244]
 mov ecx,DWORD PTR [rsi+rcx]
 cmp ecx,DWORD PTR [rax+28]
 jne mhx_sv_bad
 mov edx,ecx
 shr edx,24
 cmp edx,6
 jne mhx_sv_unsupported
 mov ecx,DWORD PTR [rax+20]
 cmp ecx,DWORD PTR [r14+208]
 jae mhx_sv_bad
 mov DWORD PTR [rbp+820],ecx
 mov r10,QWORD PTR [r14+88]
 mov edx,DWORD PTR [rax+24]
 cmp edx,DWORD PTR [r10+rcx*8+4]
 jae mhx_sv_bad
 add edx,DWORD PTR [r10+rcx*8]
 jc mhx_sv_bad
 cmp edx,DWORD PTR [rax+16]
 jne mhx_sv_bad
 mov DWORD PTR [rbp+832],edx
 mov rdx,QWORD PTR [rax+40]
 mov QWORD PTR [rbp+96],rdx
 mov r10,QWORD PTR [r14+64]
 cmp DWORD PTR [r10],04E4D5448h
 jne mhx_sv_bad
 cmp DWORD PTR [r10+4],1
 jne mhx_sv_bad
 cmp DWORD PTR [r10+120],144
 jne mhx_sv_bad
 mov rax,rdx
 sub rax,QWORD PTR [r10+40]
 jc mhx_sv_bad
 mov ecx,DWORD PTR [r10+12]
 imul rcx,144
 cmp rax,rcx
 jae mhx_sv_bad
 xor edx,edx
 mov ecx,144
 div rcx
 test rdx,rdx
 jnz mhx_sv_bad
 mov rdi,QWORD PTR [rbp+96]
 mov eax,DWORD PTR [rbp+820]
 cmp DWORD PTR [rdi],eax
 jne mhx_sv_bad
 mov r10,QWORD PTR [rbp+88]
 mov ecx,DWORD PTR [r10+24]
 cmp DWORD PTR [rdi+4],ecx
 jne mhx_sv_bad
 mov eax,DWORD PTR [rdi+8]
 test eax,8
 jz mhx_sv_bad
 test eax,0500h
 jnz mhx_sv_unsupported
 mov ecx,eax
 and ecx,0FFFFE200h
 jnz mhx_sv_bad
 or eax,06010000h
 mov r10,QWORD PTR [r14+96]
 test r10,r10
 jz mhx_sv_bad
 mov edx,DWORD PTR [rbp+832]
 cmp edx,DWORD PTR [r14+212]
 jae mhx_sv_bad
 movzx ecx,BYTE PTR [r10+rdx]
 cmp ecx,1
 ja mhx_sv_bad
 shl ecx,20
 or eax,ecx
 mov r10,QWORD PTR [rbp+88]
 cmp eax,DWORD PTR [r10+28]
 jne mhx_sv_bad
 cmp DWORD PTR [rdi+36],0
 jne mhx_sv_unsupported
 mov eax,DWORD PTR [r15+16]
 inc eax
 cmp DWORD PTR [rdi+12],eax
 jne mhx_sv_unsupported
 mov ecx,DWORD PTR [r14+224]
 mov r8,QWORD PTR [rsi+rcx]
 mov rcx,rbx
 mov rdx,QWORD PTR [r14+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mhx_sv_zero
 cmp eax,DWORD PTR [rbp+820]
 jne mhx_sv_bad
 mov ecx,DWORD PTR [rdi+52]
 mov edx,1
 call mhx_basic_id
 cmp eax,-1
 je mhx_sv_unsupported
 cmp eax,DWORD PTR [rbp+800]
 jne mhx_sv_unsupported
 mov DWORD PTR [rbp+792],0
mhx_sv_params:
 mov edx,DWORD PTR [rbp+792]
 cmp edx,DWORD PTR [rdi+12]
 jae mhx_sv_directory
 mov r10,QWORD PTR [rdi+16]
 test r10,r10
 jz mhx_sv_bad
 mov ecx,DWORD PTR [r10+rdx*4]
 mov DWORD PTR [rbp+rdx*4+MHX_TARGET_IDS],ecx
 xor edx,edx
 call mhx_basic_id
 cmp eax,-1
 je mhx_sv_unsupported
 mov edx,DWORD PTR [rbp+792]
 test edx,edx
 jz mhx_sv_receiver_basic
 dec edx
 cmp eax,DWORD PTR [rbp+rdx*4+512]
 jne mhx_sv_unsupported
 jmp mhx_sv_next
mhx_sv_receiver_basic:
 mov r10,QWORD PTR [r13+32]
 cmp eax,DWORD PTR [r10+48]
 jne mhx_sv_unsupported
mhx_sv_next:
 inc DWORD PTR [rbp+792]
 jmp mhx_sv_params
mhx_sv_directory:
 mov edx,DWORD PTR [rbp+832]
 call mhx_call_target
 test rax,rax
 jz mhx_sv_unsupported
 mov ecx,DWORD PTR [rbp+820]
 cmp DWORD PTR [rax+4],ecx
 jne mhx_sv_bad
 mov ecx,DWORD PTR [rdi+8]
 cmp DWORD PTR [rax+8],ecx
 jne mhx_sv_bad
 cmp DWORD PTR [rax+12],1
 je mhx_sv_ready
 cmp DWORD PTR [rax+12],2
 jne mhx_sv_unsupported
 cmp QWORD PTR [rax+16],0
 jne mhx_sv_bad
 mov rdx,QWORD PTR [rax+24]
 test rdx,rdx
 jz mhx_sv_bad
 mov QWORD PTR [rbp+104],rdx
 mov DWORD PTR [rbp+112],2
 jmp mhx_sv_references
mhx_sv_ready:
 cmp QWORD PTR [rax+24],0
 jne mhx_sv_bad
 mov rdx,QWORD PTR [rax+16]
 test rdx,rdx
 jz mhx_sv_bad
 mov QWORD PTR [rbp+104],rdx
 mov DWORD PTR [rbp+112],1
mhx_sv_references:
 mov DWORD PTR [rbp+792],0
mhx_sv_reference_loop:
 mov edx,DWORD PTR [rbp+792]
 cmp edx,DWORD PTR [rdi+12]
 jae mhx_sv_ok
 mov ecx,DWORD PTR [rbp+rdx*4+MHX_TARGET_IDS]
 mov r10,QWORD PTR [r13+32]
 cmp ecx,DWORD PTR [r10+12]
 jae mhx_sv_bad
 mov r11,QWORD PTR [r10+32]
 cmp BYTE PTR [r11+rcx],1
 jne mhx_sv_reference_next
 mov rax,QWORD PTR [rbp+rdx*8+MHX_ARGV]
 test rax,rax
 jz mhx_sv_reference_next
 mov r10,QWORD PTR [r14+32]
 cmp ecx,DWORD PTR [r10+12]
 jae mhx_sv_bad
 imul rdx,rcx,48
 add rdx,QWORD PTR [r10+24]
 mov r8,QWORD PTR [rdx]
 test r8,r8
 jz mhx_sv_bad
 mov rcx,rax
 mov rdx,QWORD PTR [r14+24]
 mov r9,rbx
 call boom_runtime_instanceof
 test eax,eax
 jnz mhx_sv_reference_next
 cmp DWORD PTR [rbx],0
 jne mhx_sv_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_sv_zero
 mov DWORD PTR [rbx],12
 jmp mhx_sv_zero
mhx_sv_reference_next:
 inc DWORD PTR [rbp+792]
 jmp mhx_sv_reference_loop
mhx_sv_ok:
 mov eax,1
 jmp mhx_sv_done
mhx_sv_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_sv_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_sv_zero
 mov DWORD PTR [rbx],7
 jmp mhx_sv_zero
mhx_sv_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhx_sv_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_sv_zero
 mov DWORD PTR [rbx],20
mhx_sv_zero:
 xor eax,eax
mhx_sv_done:
 add rsp,40
 pop rdi
 pop rsi
 ret
mhx_select_vmentry ENDP

; Original normal Class initialization only, after all input/result roots exist.
mhx_initialize_target PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov ecx,DWORD PTR [rbp+820]
 mov r10,QWORD PTR [r14+32]
 cmp ecx,DWORD PTR [r10+12]
 jae mhx_init_bad
 mov r10,QWORD PTR [r13+40]
 shl rcx,4
 add r10,rcx
 mov rcx,QWORD PTR [r10]
 mov rax,QWORD PTR [r10+8]
 test rcx,rcx
 jz mhx_init_pending
 test rax,rax
 jnz mhx_init_bad
 cmp DWORD PTR [rcx],0434C4153h
 jne mhx_init_bad
 cmp DWORD PTR [rcx+4],2
 jne mhx_init_bad
 cmp DWORD PTR [rcx+8],3
 ja mhx_init_bad
 mov eax,DWORD PTR [rbp+820]
 cmp DWORD PTR [rcx+24],eax
 jne mhx_init_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz mhx_init_zero
 cmp DWORD PTR [rbx],0
 jne mhx_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_init_zero
 mov eax,1
 jmp mhx_init_done
mhx_init_pending:
 test rax,rax
 jz mhx_init_unsupported
 mov rcx,rbx
 call rax
 cmp DWORD PTR [rbx],0
 jne mhx_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_init_zero
mhx_init_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_init_zero
 mov DWORD PTR [rbx],7
 jmp mhx_init_zero
mhx_init_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhx_init_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_init_zero
 mov DWORD PTR [rbx],20
mhx_init_zero:
 xor eax,eax
mhx_init_done:
 add rsp,40
 ret
mhx_initialize_target ENDP

; Mismatch-only original MethodType and WrongMethodTypeException factory path.
; Success path never constructs an expected MT or invokes either factory.
.code
mhx_materialize_wrong_type PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 ; Actual Java input reference slots use the source call-site type, even when
 ; the handle type/count differs. Root them before any allocation/callback.
 mov DWORD PTR [rbp+792],0
mhx_wmt_roots:
 mov edx,DWORD PTR [rbp+792]
 cmp edx,DWORD PTR [r15+16]
 jae mhx_wmt_array
 mov r10,QWORD PTR [r15+32]
 mov ecx,DWORD PTR [r10+rdx*4]
 xor edx,edx
 call mhx_basic_id
 cmp eax,-1
 je mhx_wmt_unsupported
 mov r10,QWORD PTR [r13+32]
 cmp eax,DWORD PTR [r10+48]
 jne mhx_wmt_root_next
 mov edx,DWORD PTR [rbp+792]
 mov r8,QWORD PTR [rbp+rdx*8+MHX_ARGV+8]
 call mhx_root_value
 test rax,rax
 jz mhx_wmt_done
mhx_wmt_root_next:
 inc DWORD PTR [rbp+792]
 jmp mhx_wmt_roots
mhx_wmt_array:
 mov eax,DWORD PTR [r15+16]
 mov QWORD PTR [rbp+880],rax
 mov QWORD PTR [rsp+32],rbx
 mov rcx,r12
 lea rdx,[rbp+880]
 mov r8,QWORD PTR [r14+152]
 mov r9d,1
 call boom_typed_multi_new
 test rax,rax
 jz mhx_wmt_done
 cmp DWORD PTR [rbx],0
 jne mhx_wmt_done
 cmp QWORD PTR [rbx+16],0
 jne mhx_wmt_done
 mov QWORD PTR [rbp+776],rax
 mov r8,rax
 call mhx_root_value
 test rax,rax
 jz mhx_wmt_done
 mov DWORD PTR [rbp+792],0
mhx_wmt_classes:
 mov edx,DWORD PTR [rbp+792]
 cmp edx,DWORD PTR [r15+16]
 jae mhx_wmt_return_Class
 mov r10,QWORD PTR [r15+32]
 mov r8d,DWORD PTR [r10+rdx*4]
 mov rcx,rbx
 mov rdx,QWORD PTR [r14+32]
 call boom_java_class_load
 test rax,rax
 jz mhx_wmt_done
 cmp DWORD PTR [rbx],0
 jne mhx_wmt_done
 cmp QWORD PTR [rbx+16],0
 jne mhx_wmt_done
 mov r10,QWORD PTR [rbp+776]
 mov edx,DWORD PTR [rbp+792]
 mov QWORD PTR [r10+rdx*8],rax
 inc DWORD PTR [rbp+792]
 jmp mhx_wmt_classes
mhx_wmt_return_Class:
 mov rcx,rbx
 mov rdx,QWORD PTR [r14+32]
 mov r8d,DWORD PTR [r15+20]
 call boom_java_class_load
 test rax,rax
 jz mhx_wmt_done
 cmp DWORD PTR [rbx],0
 jne mhx_wmt_done
 cmp QWORD PTR [rbx+16],0
 jne mhx_wmt_done
 mov QWORD PTR [rbp+888],rax
 mov rax,QWORD PTR [rbp+776]
 mov QWORD PTR [rbp+896],rax
 mov eax,DWORD PTR [r13+92]
 mov DWORD PTR [rbp+840],eax
 mov rax,QWORD PTR [r13+56]
 mov QWORD PTR [rbp+848],rax
 call mhx_error_factory
 test rax,rax
 jz mhx_wmt_done
 mov QWORD PTR [rbp+768],rax
 mov rdx,rax
 mov r8,QWORD PTR [r14+104]
 call mhx_check_object
 test rax,rax
 jz mhx_wmt_done
 mov r8,QWORD PTR [rbp+768]
 call mhx_root_value
 test rax,rax
 jz mhx_wmt_done
 ; Original factory signature: actual MethodType, expected MethodType.
 mov rax,QWORD PTR [rbp+64]
 mov QWORD PTR [rbp+888],rax
 mov rax,QWORD PTR [rbp+768]
 mov QWORD PTR [rbp+896],rax
 mov eax,DWORD PTR [r13+96]
 mov DWORD PTR [rbp+840],eax
 mov rax,QWORD PTR [r13+64]
 mov QWORD PTR [rbp+848],rax
 call mhx_error_factory
 test rax,rax
 jz mhx_wmt_done
 mov QWORD PTR [rbp+768],rax
 mov r8,rax
 call mhx_root_value
 test rax,rax
 jz mhx_wmt_done
 ; Raise the real returned Throwable at the original invokeExact instruction.
 mov rax,QWORD PTR [rbp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rbp+48]
 mov DWORD PTR [rbx+12],eax
 mov rcx,rbx
 mov rdx,QWORD PTR [rbp+768]
 mov r8,QWORD PTR [r14+24]
 mov r9,QWORD PTR [r14+176]
 call boom_exception_set32
 jmp mhx_wmt_done
mhx_wmt_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhx_wmt_done
 cmp QWORD PTR [rbx+16],0
 jne mhx_wmt_done
 mov DWORD PTR [rbx],20
mhx_wmt_done:
 cmp DWORD PTR [rbx],0
 jne mhx_wmt_return
 cmp QWORD PTR [rbx+16],0
 jne mhx_wmt_return
 ; A failed mismatch-only factory/allocation must never look like success.
 mov DWORD PTR [rbx],20
mhx_wmt_return:
 xor eax,eax
 add rsp,40
 ret
mhx_materialize_wrong_type ENDP

; [840] original callbackUID,[848] exact source-proven entry,[888] raw args.
; Source/actual MHCT authority and ordinary class initialization are retained.
mhx_error_factory PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov edx,DWORD PTR [rbp+840]
 call mhx_call_target
 test rax,rax
 jz mhx_ef_unsupported
 mov ecx,DWORD PTR [rbp+840]
 cmp DWORD PTR [rax],ecx
 jne mhx_ef_bad
 test DWORD PTR [rax+8],8
 jz mhx_ef_bad
 test DWORD PTR [rax+8],0500h
 jnz mhx_ef_unsupported
 mov ecx,DWORD PTR [rax+4]
 cmp ecx,DWORD PTR [r14+208]
 jae mhx_ef_bad
 mov DWORD PTR [rbp+820],ecx
 cmp DWORD PTR [rax+12],1
 je mhx_ef_ready
 cmp DWORD PTR [rax+12],2
 jne mhx_ef_unsupported
 cmp QWORD PTR [rax+16],0
 jne mhx_ef_bad
 mov rdx,QWORD PTR [rax+24]
 cmp rdx,QWORD PTR [rbp+848]
 jne mhx_ef_bad
 mov DWORD PTR [rbp+856],2
 jmp mhx_ef_initialize
mhx_ef_ready:
 cmp QWORD PTR [rax+24],0
 jne mhx_ef_bad
 mov rdx,QWORD PTR [rax+16]
 cmp rdx,QWORD PTR [rbp+848]
 jne mhx_ef_bad
 mov DWORD PTR [rbp+856],1
mhx_ef_initialize:
 test rdx,rdx
 jz mhx_ef_bad
 call mhx_initialize_target
 test eax,eax
 jz mhx_ef_zero
 mov rcx,rbx
 lea rdx,[rbp+888]
 call QWORD PTR [rbp+848]
 cmp DWORD PTR [rbx],0
 jne mhx_ef_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_ef_zero
 cmp DWORD PTR [rbp+856],1
 jne mhx_ef_bad
 test rax,rax
 jz mhx_ef_bad
 jmp mhx_ef_done
mhx_ef_bad:
 cmp DWORD PTR [rbx],0
 jne mhx_ef_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_ef_zero
 mov DWORD PTR [rbx],7
 jmp mhx_ef_zero
mhx_ef_unsupported:
 cmp DWORD PTR [rbx],0
 jne mhx_ef_zero
 cmp QWORD PTR [rbx+16],0
 jne mhx_ef_zero
 mov DWORD PTR [rbx],20
mhx_ef_zero:
 xor eax,eax
mhx_ef_done:
 add rsp,40
 ret
mhx_error_factory ENDP
