option casemap:none
EXTERN boom_provider_stack_walk_general_service:PROC
EXTERN boom_provider_stack_walk_general_pool:BYTE
EXTERN boom_class_ensure32:PROC
EXTERN boom_provider_stack_walk_service:PROC
EXTERN boom_trace_enter:PROC
EXTERN boom_trace_leave:PROC
EXTERN boom_class4663:BYTE
EXTERN boom_provider_stack_walk_pool:BYTE
EXTERN boom_trace_method43032:BYTE
EXTERN boom_trace_method43033:BYTE
EXTERN boom_trace_pool:BYTE
PUBLIC boom_m43032
PUBLIC boom_m43032_native
.code
boom_m43032 PROC FRAME
 sub rsp,152
 .allocstack 152
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 test rcx,rcx
 jz boom_m43032_zero
 cmp DWORD PTR [rcx],0
 jne boom_m43032_zero
 cmp QWORD PTR [rcx+16],0
 jne boom_m43032_zero
 lea rcx,boom_class4663
 mov rdx,QWORD PTR [rsp+32]
 call boom_class_ensure32
 test eax,eax
 jnz boom_m43032_zero
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne boom_m43032_zero
 cmp QWORD PTR [rcx+16],0
 jne boom_m43032_zero
 cmp DWORD PTR [rcx+12],128
 jae boom_m43032_limit
 inc DWORD PTR [rcx+12]
 mov QWORD PTR [rsp+56],0
 lea rcx,boom_trace_pool
 lea rdx,[rsp+56]
 lea r8,boom_trace_method43032
 mov r9,QWORD PTR [rsp+32]
 call boom_trace_enter
 test eax,eax
 jnz boom_m43032_entered_error
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne boom_m43032_entered_error
 cmp QWORD PTR [rcx+16],0
 jne boom_m43032_entered_error
 mov rdx,QWORD PTR [rsp+40]
 call boom_m43032_native
 jmp boom_m43032_leave
boom_m43032_entered_error:
 xor eax,eax
boom_m43032_leave:
 mov QWORD PTR [rsp+48],rax
 mov r10,QWORD PTR [rsp+32]
 movdqu xmm0,XMMWORD PTR [r10]
 movdqu XMMWORD PTR [rsp+104],xmm0
 movdqu xmm0,XMMWORD PTR [r10+16]
 movdqu XMMWORD PTR [rsp+120],xmm0
 lea rcx,boom_trace_pool
 lea rdx,[rsp+56]
 mov r8,QWORD PTR [rsp+32]
 call boom_trace_leave
 mov rcx,QWORD PTR [rsp+32]
 dec DWORD PTR [rcx+12]
 cmp DWORD PTR [rsp+104],0
 jne boom_m43032_restore_first
 cmp QWORD PTR [rsp+120],0
 jne boom_m43032_restore_first
 cmp DWORD PTR [rcx],0
 jne boom_m43032_zero
 cmp QWORD PTR [rcx+16],0
 jne boom_m43032_zero
 mov rax,QWORD PTR [rsp+48]
 add rsp,152
 ret
boom_m43032_restore_first:
 sub DWORD PTR [rsp+116],1
 movdqu xmm0,XMMWORD PTR [rsp+104]
 movdqu XMMWORD PTR [rcx],xmm0
 movdqu xmm0,XMMWORD PTR [rsp+120]
 movdqu XMMWORD PTR [rcx+16],xmm0
 jmp boom_m43032_zero
boom_m43032_limit:
 mov DWORD PTR [rcx],10
boom_m43032_zero:
 xor eax,eax
 add rsp,152
 ret
boom_m43032 ENDP
boom_m43032_native PROC
 mov r9d,1
 jmp boom_provider_stack_walk_dispatch
boom_m43032_native ENDP
PUBLIC boom_m43033
PUBLIC boom_m43033_native
.code
boom_m43033 PROC FRAME
 sub rsp,152
 .allocstack 152
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 test rcx,rcx
 jz boom_m43033_zero
 cmp DWORD PTR [rcx],0
 jne boom_m43033_zero
 cmp QWORD PTR [rcx+16],0
 jne boom_m43033_zero
 lea rcx,boom_class4663
 mov rdx,QWORD PTR [rsp+32]
 call boom_class_ensure32
 test eax,eax
 jnz boom_m43033_zero
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne boom_m43033_zero
 cmp QWORD PTR [rcx+16],0
 jne boom_m43033_zero
 cmp DWORD PTR [rcx+12],128
 jae boom_m43033_limit
 inc DWORD PTR [rcx+12]
 mov QWORD PTR [rsp+56],0
 lea rcx,boom_trace_pool
 lea rdx,[rsp+56]
 lea r8,boom_trace_method43033
 mov r9,QWORD PTR [rsp+32]
 call boom_trace_enter
 test eax,eax
 jnz boom_m43033_entered_error
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne boom_m43033_entered_error
 cmp QWORD PTR [rcx+16],0
 jne boom_m43033_entered_error
 mov rdx,QWORD PTR [rsp+40]
 call boom_m43033_native
 jmp boom_m43033_leave
boom_m43033_entered_error:
 xor eax,eax
boom_m43033_leave:
 mov QWORD PTR [rsp+48],rax
 mov r10,QWORD PTR [rsp+32]
 movdqu xmm0,XMMWORD PTR [r10]
 movdqu XMMWORD PTR [rsp+104],xmm0
 movdqu xmm0,XMMWORD PTR [r10+16]
 movdqu XMMWORD PTR [rsp+120],xmm0
 lea rcx,boom_trace_pool
 lea rdx,[rsp+56]
 mov r8,QWORD PTR [rsp+32]
 call boom_trace_leave
 mov rcx,QWORD PTR [rsp+32]
 dec DWORD PTR [rcx+12]
 cmp DWORD PTR [rsp+104],0
 jne boom_m43033_restore_first
 cmp QWORD PTR [rsp+120],0
 jne boom_m43033_restore_first
 cmp DWORD PTR [rcx],0
 jne boom_m43033_zero
 cmp QWORD PTR [rcx+16],0
 jne boom_m43033_zero
 mov rax,QWORD PTR [rsp+48]
 add rsp,152
 ret
boom_m43033_restore_first:
 sub DWORD PTR [rsp+116],1
 movdqu xmm0,XMMWORD PTR [rsp+104]
 movdqu XMMWORD PTR [rcx],xmm0
 movdqu xmm0,XMMWORD PTR [rsp+120]
 movdqu XMMWORD PTR [rcx+16],xmm0
 jmp boom_m43033_zero
boom_m43033_limit:
 mov DWORD PTR [rcx],10
boom_m43033_zero:
 xor eax,eax
 add rsp,152
 ret
boom_m43033 ENDP
boom_m43033_native PROC
 mov r9d,2
 jmp boom_provider_stack_walk_dispatch
boom_m43033_native ENDP
; Leaf routing only. All original traced facade/Context preservation stays exact.
PUBLIC boom_provider_stack_walk_dispatch
boom_provider_stack_walk_dispatch PROC
 test rcx,rcx
 jz swg_dispatch_legacy
 cmp DWORD PTR [rcx],0
 jne swg_dispatch_legacy
 cmp QWORD PTR [rcx+16],0
 jne swg_dispatch_legacy
 test rdx,rdx
 jz swg_dispatch_legacy
 cmp QWORD PTR [rdx+8],0
 je swg_dispatch_general
swg_dispatch_legacy:
 lea r8,boom_provider_stack_walk_pool
 jmp boom_provider_stack_walk_service
swg_dispatch_general:
 lea r8,boom_provider_stack_walk_general_pool
 jmp boom_provider_stack_walk_general_service
boom_provider_stack_walk_dispatch ENDP
END
