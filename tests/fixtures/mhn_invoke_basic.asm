option casemap:none
.data
ALIGN 8
PUBLIC boom_mhn_intrinsic_owner_pool
boom_mhn_intrinsic_owner_pool BYTE 192 DUP(0)
PUBLIC boom_mhn_basic_signature_pool
boom_mhn_basic_signature_pool BYTE 128 DUP(0)
PUBLIC fixture_intrinsic_handler_rows
fixture_intrinsic_handler_rows BYTE 96 DUP(0)
.code
PUBLIC fixture_intrinsic_static_entry
fixture_intrinsic_static_entry PROC
 xor eax,eax
 ret
fixture_intrinsic_static_entry ENDP
PUBLIC fixture_intrinsic_special_entry
fixture_intrinsic_special_entry PROC
 xor eax,eax
 ret
fixture_intrinsic_special_entry ENDP

; Controlled native ABI targets. Only the separately appended m65268 entry/body
; are original Java compiler output. No whole-Class initialization claim.
EXTERN boom_mhn_method_owner:BYTE
EXTERN boom_mhn_intrinsic_owner:BYTE
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_class_ensure32:PROC
EXTERN boom_trace_enter:PROC
EXTERN boom_trace_leave:PROC
EXTERN boom_exception_materialize:PROC
.data
ALIGN 8
PUBLIC boom_mhn_call_target_pool
boom_mhn_call_target_pool BYTE 128 DUP(0)
PUBLIC boom_provider_constructor_invoke_pool
boom_provider_constructor_invoke_pool BYTE 96 DUP(0)
PUBLIC boom_class6537
boom_class6537 DWORD 0434C4153h,2,0,0
 QWORD OFFSET fixture_original_class_init
 DWORD 6537,0
 QWORD 0,0,0,0
PUBLIC boom_trace_pool
boom_trace_pool BYTE 48 DUP(0)
PUBLIC boom_trace_method65268
boom_trace_method65268 DWORD 65268,8
 QWORD 0
 DWORD 10,6537
 QWORD 0
PUBLIC fixture_typed_state
fixture_typed_state BYTE 512 DUP(0)
; +0 calls Q,+8 configured argc D,+12 mode D,+16 return bits Q,
; +24 heap Q,+32 GC freed Q,+40 survivor OOP Q,+48 contains D,
; +52 old lease D,+56 new lease D,+60 live roots D,
; +64 observed rawargv32*8,+320 pending Context32,+352 original init calls D.
.code
fixture_original_class_init PROC
 inc DWORD PTR [fixture_typed_state+352]
 xor eax,eax
 ret
fixture_original_class_init ENDP
PUBLIC fixture_fill_target_member
fixture_fill_target_member PROC
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rcx],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [rcx+24],rax
 mov eax,DWORD PTR [rdx+16]
 mov DWORD PTR [rcx+40],eax
 ret
fixture_fill_target_member ENDP
PUBLIC fixture_typed_target
fixture_typed_target PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 lea rdi,fixture_typed_state
 inc QWORD PTR [rdi]
 mov eax,DWORD PTR [boom_mhn_method_owner+72]
 mov DWORD PTR [rdi+52],eax
 mov eax,DWORD PTR [boom_mhn_intrinsic_owner+64]
 mov DWORD PTR [rdi+56],eax
 xor ecx,ecx
 xor edx,edx
 lea r10,boom_mhn_resolved_method_roots
fixture_count_roots:
 cmp QWORD PTR [r10+rcx*8],0
 je fixture_count_next
 inc edx
fixture_count_next:
 inc ecx
 cmp ecx,8192
 jb fixture_count_roots
 mov DWORD PTR [rdi+60],edx
 xor ecx,ecx
fixture_capture_arguments:
 cmp ecx,DWORD PTR [rdi+8]
 jae fixture_target_mode
 mov rax,QWORD PTR [rsi+rcx*8]
 mov QWORD PTR [rdi+rcx*8+64],rax
 inc ecx
 jmp fixture_capture_arguments
fixture_target_mode:
 cmp DWORD PTR [rdi+12],1
 je fixture_target_pending
 cmp DWORD PTR [rdi+12],2
 jne fixture_target_result
 mov rcx,QWORD PTR [rdi+24]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 mov QWORD PTR [rdi+32],rax
 mov rcx,QWORD PTR [rdi+24]
 mov rdx,QWORD PTR [rdi+40]
 call boom_heap_contains
 mov DWORD PTR [rdi+48],eax
 jmp fixture_target_result
fixture_target_pending:
 mov rax,QWORD PTR [rdi+320]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [rdi+328]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [rdi+336]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [rdi+344]
 mov QWORD PTR [rbx+24],rax
fixture_target_result:
 mov rax,QWORD PTR [rdi+16]
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_typed_target ENDP

PUBLIC boom_m65268
boom_m65268 PROC FRAME
    sub rsp, 72
    .allocstack 72
    .endprolog
    mov QWORD PTR [rsp+48], rcx
    mov QWORD PTR [rsp+56], rdx
    lea rcx, boom_class6537
    mov rdx, QWORD PTR [rsp+48]
    call boom_class_ensure32
    test eax, eax
    jz boom_m65268_ready
    xor eax, eax
    jmp boom_m65268_exit
boom_m65268_ready:
    mov rcx, QWORD PTR [rsp+48]
    mov rdx, QWORD PTR [rsp+56]
    call boom_m65268_body
boom_m65268_exit:
    add rsp, 72
    ret
boom_m65268 ENDP
PUBLIC boom_m65268_body
boom_m65268_body PROC FRAME
    sub rsp, 280
    .allocstack 280
    .endprolog
    mov QWORD PTR [rsp+48], rcx
    mov QWORD PTR [rsp+208], 0
    mov QWORD PTR [rsp+264], rdx
    cmp DWORD PTR [rcx+12], 128
    jae boom_m65268_body_stack_limit
    inc DWORD PTR [rcx+12]
    lea rcx, boom_trace_pool
    lea rdx, [rsp+208]
    lea r8, boom_trace_method65268
    mov r9, QWORD PTR [rsp+48]
    call boom_trace_enter
    test eax, eax
    jz boom_m65268_body_trace_ready
    mov r10, QWORD PTR [rsp+48]
    mov DWORD PTR [r10+4], 0
    mov DWORD PTR [r10+8], 65268
    jmp boom_m65268_body_throw
boom_m65268_body_trace_ready:
    mov rdx, QWORD PTR [rsp+264]
    mov rax, QWORD PTR [rdx+0]
    mov QWORD PTR [rsp+192], rax
boom_m65268_body_L0:
    mov DWORD PTR [rsp+232], 0
    ; bytecode 0 Load(AnyRef, 0)
    mov rax, QWORD PTR [rsp+192]
    mov QWORD PTR [rsp+200], rax
boom_m65268_body_L1:
    mov DWORD PTR [rsp+232], 1
    ; bytecode 1 IfNull(false, 8)
    cmp QWORD PTR [rsp+200], 0
    je boom_m65268_body_L8
boom_m65268_body_L4:
    mov DWORD PTR [rsp+232], 4
    ; bytecode 4 Constant(I32, 1)
    mov rax, 00000000000000001h
    mov QWORD PTR [rsp+200], rax
boom_m65268_body_L5:
    mov DWORD PTR [rsp+232], 5
    ; bytecode 5 Goto(9)
    jmp boom_m65268_body_L9
boom_m65268_body_L8:
    mov DWORD PTR [rsp+232], 8
    ; bytecode 8 Constant(I32, 0)
    mov rax, 00000000000000000h
    mov QWORD PTR [rsp+200], rax
boom_m65268_body_L9:
    mov DWORD PTR [rsp+232], 9
    ; bytecode 9 Return(I32)
    mov eax, DWORD PTR [rsp+200]
    and eax, 1
    jmp boom_m65268_body_return
boom_m65268_body_throw:
    mov rcx, QWORD PTR [rsp+48]
    call boom_exception_materialize
    xor eax, eax
boom_m65268_body_return:
    mov QWORD PTR [rsp+256], rax
    lea rcx, boom_trace_pool
    lea rdx, [rsp+208]
    mov r8, QWORD PTR [rsp+48]
    call boom_trace_leave
    mov rax, QWORD PTR [rsp+256]
    mov r10, QWORD PTR [rsp+48]
    dec DWORD PTR [r10+12]
    jmp boom_m65268_body_exit
boom_m65268_body_stack_limit:
    mov r10, QWORD PTR [rsp+48]
    mov DWORD PTR [r10], 10
    mov DWORD PTR [r10+4], 0
    mov DWORD PTR [r10+8], 65268
    xor eax, eax
boom_m65268_body_exit:
    add rsp, 280
    ret
boom_m65268_body ENDP

; Controlled native fixture only. Production basic cache/resolver is supplied separately.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_mhn_method_pool:BYTE
.data
ALIGN 8
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
PUBLIC boom_mhn_invoke_basic_pool
boom_mhn_invoke_basic_pool BYTE 128 DUP(0)
PUBLIC fixture_basic_state
fixture_basic_state BYTE 192 DUP(0)
; D0 mode1=RMN-GC,2=Long-GC,3=error; D4 calls,Q8heap,Q16MN,Q24other,
; Q32gcFreed,D40MNcontains,D44otherContains,D48ownerUsers,Q64lastView.
PUBLIC fixture_legacy_resolve_count
fixture_legacy_resolve_count DWORD 0
PUBLIC fixture_legacy_info_count
fixture_legacy_info_count DWORD 0
.const
PUBLIC fixture_basic_name
fixture_basic_name WORD 105,110,118,111,107,101,66,97,115,105,99
.code
PUBLIC boom_mhn_virtual_resolve_external
boom_mhn_virtual_resolve_external PROC
 inc DWORD PTR [fixture_legacy_resolve_count]
 mov eax,05760h
 ret
boom_mhn_virtual_resolve_external ENDP
PUBLIC boom_mhn_virtual_vm_info_external
boom_mhn_virtual_vm_info_external PROC
 inc DWORD PTR [fixture_legacy_info_count]
 mov eax,05761h
 ret
boom_mhn_virtual_vm_info_external ENDP

PUBLIC fixture_new_symbolic_member
fixture_new_symbolic_member PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rcx,QWORD PTR [rsi]
 lea rax,boom_mhn_method_pool
 mov rdx,QWORD PTR [rax+120]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_symbolic_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax],rdx
 mov rdx,QWORD PTR [rsi+16]
 mov QWORD PTR [rax+8],rdx
 mov rdx,QWORD PTR [rsi+24]
 mov QWORD PTR [rax+16],rdx
 mov rdx,QWORD PTR [rsi+32]
 mov QWORD PTR [rax+32],rdx
 mov edx,DWORD PTR [rsi+40]
 mov DWORD PTR [rax+40],edx
fixture_symbolic_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_new_symbolic_member ENDP

PUBLIC fixture_clone_member_view
; ctx,argv{heap,originalMN,newflags}->fresh normal MN; same RMN reference.
fixture_clone_member_view PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rcx,QWORD PTR [rsi]
 lea rax,boom_mhn_method_pool
 mov rdx,QWORD PTR [rax+120]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_clone_done
 mov rdx,QWORD PTR [rsi+8]
 xor ecx,ecx
fixture_clone_refs:
 mov r8,QWORD PTR [rdx+rcx]
 mov QWORD PTR [rax+rcx],r8
 add ecx,8
 cmp ecx,40
 jb fixture_clone_refs
 mov edx,DWORD PTR [rsi+16]
 mov DWORD PTR [rax+40],edx
 mov QWORD PTR [fixture_basic_state+64],rax
fixture_clone_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_clone_member_view ENDP

PUBLIC fixture_basic_gc_initialize
fixture_basic_gc_initialize PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 inc DWORD PTR [fixture_basic_state+4]
 cmp DWORD PTR [fixture_basic_state],3
 je fixture_basic_init_error
 cmp DWORD PTR [fixture_basic_state],0
 je fixture_basic_init_done
 mov eax,DWORD PTR [boom_mhn_method_owner+72]
 mov DWORD PTR [fixture_basic_state+48],eax
 mov rcx,QWORD PTR [fixture_basic_state+8]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 mov QWORD PTR [fixture_basic_state+32],rax
 mov rcx,QWORD PTR [fixture_basic_state+8]
 mov rdx,QWORD PTR [fixture_basic_state+16]
 call boom_heap_contains
 mov DWORD PTR [fixture_basic_state+40],eax
 mov rcx,QWORD PTR [fixture_basic_state+8]
 mov rdx,QWORD PTR [fixture_basic_state+24]
 call boom_heap_contains
 mov DWORD PTR [fixture_basic_state+44],eax
 jmp fixture_basic_init_done
fixture_basic_init_error:
 mov DWORD PTR [rbx],20
fixture_basic_init_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
fixture_basic_gc_initialize ENDP
END
