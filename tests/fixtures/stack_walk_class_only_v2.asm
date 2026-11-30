; Controlled native SWCP144 fixture. No original Java body is supplied here.
; Java heap allocation and Class/Trace/RTYP operations use the real ASM runtime.
OPTION CASEMAP:NONE
EXTERN boom_provider_stack_walk_service:PROC
EXTERN boom_trace_enter:PROC
EXTERN boom_trace_leave:PROC
EXTERN boom_object_new:PROC
EXTERN boom_heap_alloc:PROC
.data
ALIGN 8
; Test metadata initialized from the explicitly verified runtime DLL exports.
; Do not reference importlib thunks for symbols also defined by these shims.
PUBLIC fixture_sw_real_runtime_type
fixture_sw_real_runtime_type QWORD 0
PUBLIC fixture_sw_real_class_load
fixture_sw_real_class_load QWORD 0
PUBLIC boom_provider_stack_walk_pool
boom_provider_stack_walk_pool BYTE 144 DUP(0)
PUBLIC boom_java_class_pool
boom_java_class_pool BYTE 144 DUP(0)
PUBLIC boom_provider_access_pool
boom_provider_access_pool BYTE 192 DUP(0)
PUBLIC boom_class_protection_domain_pool
boom_class_protection_domain_pool BYTE 64 DUP(0)
PUBLIC fixture_sw_state
fixture_sw_state BYTE 384 DUP(0)
; heap0,receiver8,Thread16,originalBuffer24,result32,callbackCount40,
; mode56,helperOrdinal60,failAt64,callbackReturn80,callbackArgs136..183,
; newBuffer184,anchor192,fetchEnd200,nestedReceiver208,nestedBuffer216,
; nestedResult224,outerAnchor248,sourceContext288..319.
PUBLIC fixture_sw_receiver_layout
fixture_sw_receiver_layout DWORD 04F424A43h,2
 QWORD 72
 DWORD 6,10
.code

; A controlled callback error is copied as all 32 bytes, including pending-only.
fixture_sw_fault PROC PRIVATE
 inc DWORD PTR [fixture_sw_state+60]
 mov eax,DWORD PTR [fixture_sw_state+60]
 cmp eax,DWORD PTR [fixture_sw_state+64]
 jne fsw_fault_done
 movdqu xmm0,XMMWORD PTR [fixture_sw_state+288]
 movdqu XMMWORD PTR [rcx],xmm0
 movdqu xmm0,XMMWORD PTR [fixture_sw_state+304]
 movdqu XMMWORD PTR [rcx+16],xmm0
fsw_fault_done:
 ret
fixture_sw_fault ENDP

; Shim the real runtime, retaining its nonzero return on injected errors.
PUBLIC boom_runtime_type
boom_runtime_type PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],r8
 call QWORD PTR [fixture_sw_real_runtime_type]
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [rsp+32]
 call fixture_sw_fault
 mov rax,QWORD PTR [rsp+40]
 add rsp,56
 ret
boom_runtime_type ENDP
PUBLIC boom_java_class_load
boom_java_class_load PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 call QWORD PTR [fixture_sw_real_class_load]
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [rsp+32]
 call fixture_sw_fault
 mov rax,QWORD PTR [rsp+40]
 add rsp,56
 ret
boom_java_class_load ENDP

; The real OS thread identity is still enforced by the production anchor list.
; This controlled registry returns a normal heap object in the fixture's realm.
PUBLIC boom_threads_current
boom_threads_current PROC
 mov rax,QWORD PTR [fixture_sw_state+16]
 ret
boom_threads_current ENDP

fixture_sw_fmap PROC PRIVATE FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 add rcx,r8
 mov QWORD PTR [rsp+40],rcx
 mov rcx,rdx
 call fixture_sw_fault
 mov rax,QWORD PTR [rsp+40]
 add rsp,56
 ret
fixture_sw_fmap ENDP
PUBLIC fixture_sw_thread
fixture_sw_thread PROC
 mov r8d,8
 jmp fixture_sw_fmap
fixture_sw_thread ENDP
PUBLIC fixture_sw_mode
fixture_sw_mode PROC
 mov r8d,48
 jmp fixture_sw_fmap
fixture_sw_mode ENDP
PUBLIC fixture_sw_scope
fixture_sw_scope PROC
 mov r8d,24
 jmp fixture_sw_fmap
fixture_sw_scope ENDP
PUBLIC fixture_sw_continuation
fixture_sw_continuation PROC
 mov r8d,32
 jmp fixture_sw_fmap
fixture_sw_continuation ENDP

; init(ctx,metadata argv{heap,Thread,Class[] type,count,result}) -> receiver.
; Object fields are written only by ASM, never by the host test.
PUBLIC fixture_sw_new_receiver
fixture_sw_new_receiver PROC FRAME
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
 lea rdx,fixture_sw_receiver_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fsw_new_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax+8],rdx
 mov QWORD PTR [rax+48],6
fsw_new_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_sw_new_receiver ENDP

; Real normal reference array: len QWORD slots, runtime tag = TypeDesc.
PUBLIC fixture_sw_new_buffer
fixture_sw_new_buffer PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov rcx,QWORD PTR [rdx]
 mov r8d,DWORD PTR [rdx+24]
 mov r9,QWORD PTR [rdx+16]
 mov edx,r8d
 shl rdx,3
 call boom_heap_alloc
 add rsp,40
 ret
fixture_sw_new_buffer ENDP

; Insert a genuine TraceNode2 around the native call. Row addresses are supplied
; from controlled readonly metadata, not from an original Java implementation.
; first/fetch(ctx,argv) preserve the first complete Context across Trace.leave.
PUBLIC fixture_sw_first
fixture_sw_first PROC
 mov r9d,1
 jmp fixture_sw_call
fixture_sw_first ENDP
PUBLIC fixture_sw_fetch
fixture_sw_fetch PROC
 mov r9d,2
 jmp fixture_sw_call
fixture_sw_fetch ENDP
fixture_sw_call PROC PRIVATE FRAME
 sub rsp,184
 .allocstack 184
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov DWORD PTR [rsp+152],r9d
 pxor xmm0,xmm0
 movdqu XMMWORD PTR [rsp+56],xmm0
 movdqu XMMWORD PTR [rsp+72],xmm0
 movdqu XMMWORD PTR [rsp+88],xmm0
 mov r8,QWORD PTR [boom_provider_stack_walk_pool+24]
 mov rax,QWORD PTR [r8+24]
 cmp r9d,1
 je fsw_row_ready
 add rax,32
fsw_row_ready:
 mov r9,rcx
 mov rcx,r8
 mov r8,rax
 lea rdx,[rsp+56]
 call boom_trace_enter
 test eax,eax
 jnz fsw_call_zero
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 lea r8,boom_provider_stack_walk_pool
 mov r9d,DWORD PTR [rsp+152]
 call boom_provider_stack_walk_service
 mov QWORD PTR [rsp+48],rax
 mov rax,QWORD PTR [rsp+32]
 movdqu xmm0,XMMWORD PTR [rax]
 movdqu XMMWORD PTR [rsp+112],xmm0
 movdqu xmm0,XMMWORD PTR [rax+16]
 movdqu XMMWORD PTR [rsp+128],xmm0
 mov rcx,QWORD PTR [boom_provider_stack_walk_pool+24]
 lea rdx,[rsp+56]
 mov r8,rax
 call boom_trace_leave
 mov rax,QWORD PTR [rsp+32]
 cmp DWORD PTR [rsp+112],0
 jne fsw_restore
 cmp QWORD PTR [rsp+128],0
 je fsw_return
fsw_restore:
 movdqu xmm0,XMMWORD PTR [rsp+112]
 movdqu XMMWORD PTR [rax],xmm0
 movdqu xmm0,XMMWORD PTR [rsp+128]
 movdqu XMMWORD PTR [rax+16],xmm0
fsw_return:
 cmp DWORD PTR [rax],0
 jne fsw_call_zero
 cmp QWORD PTR [rax+16],0
 jne fsw_call_zero
 mov rax,QWORD PTR [rsp+48]
 add rsp,184
 ret
fsw_call_zero:
 xor eax,eax
 add rsp,184
 ret
fixture_sw_call ENDP

; Controlled ASM callback. It is never named or represented as boom_m43024.
; Modes: 0 return Object; 1 copy error; 2 copy error+bad magic; 3 bad magic;
; 4 one continuation fetch; 5 nested walk with a distinct receiver/array.
PUBLIC fixture_sw_callback
fixture_sw_callback PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,104
 .allocstack 104
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 inc QWORD PTR [fixture_sw_state+40]
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [fixture_sw_state+192],rax
 movdqu xmm0,XMMWORD PTR [rsi]
 movdqu XMMWORD PTR [fixture_sw_state+136],xmm0
 movdqu xmm0,XMMWORD PTR [rsi+16]
 movdqu XMMWORD PTR [fixture_sw_state+152],xmm0
 movdqu xmm0,XMMWORD PTR [rsi+32]
 movdqu XMMWORD PTR [fixture_sw_state+168],xmm0
 mov eax,DWORD PTR [fixture_sw_state+56]
 cmp eax,4
 je fsw_callback_fetch
 cmp eax,5
 je fsw_callback_nested
 cmp eax,2
 je fsw_corrupt
 cmp eax,3
 jne fsw_error_mode
fsw_corrupt:
 mov rax,QWORD PTR [fixture_sw_state+24]
 mov QWORD PTR [rax],123
fsw_error_mode:
 mov eax,DWORD PTR [fixture_sw_state+56]
 cmp eax,1
 je fsw_callback_error
 cmp eax,2
 jne fsw_callback_result
fsw_callback_error:
 movdqu xmm0,XMMWORD PTR [fixture_sw_state+288]
 movdqu XMMWORD PTR [rbx],xmm0
 movdqu xmm0,XMMWORD PTR [fixture_sw_state+304]
 movdqu XMMWORD PTR [rbx+16],xmm0
 mov rax,QWORD PTR [fixture_sw_state+80]
 jmp fsw_callback_done
fsw_callback_fetch:
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],6
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],2
 mov QWORD PTR [rsp+64],2
 mov rax,QWORD PTR [fixture_sw_state+184]
 mov QWORD PTR [rsp+72],rax
 mov rdx,QWORD PTR [fixture_sw_state+24]
 movdqu xmm0,XMMWORD PTR [rdx]
 movdqu XMMWORD PTR [rax],xmm0
 mov rcx,rbx
 lea rdx,[rsp+32]
 call fixture_sw_fetch
 mov QWORD PTR [fixture_sw_state+200],rax
 jmp fsw_callback_result
fsw_callback_nested:
 mov DWORD PTR [fixture_sw_state+56],0
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [fixture_sw_state+248],rax
 mov rax,QWORD PTR [fixture_sw_state+208]
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],6
 mov QWORD PTR [rsp+48],0
 mov QWORD PTR [rsp+56],0
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],1
 mov QWORD PTR [rsp+80],2
 mov rax,QWORD PTR [fixture_sw_state+216]
 mov QWORD PTR [rsp+88],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call fixture_sw_first
 mov QWORD PTR [fixture_sw_state+224],rax
fsw_callback_result:
 mov rax,QWORD PTR [fixture_sw_state+32]
fsw_callback_done:
 add rsp,104
 pop rsi
 pop rbx
 ret
fixture_sw_callback ENDP
END
