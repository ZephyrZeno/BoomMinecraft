; Source-owned client ColorModulator float[4] value reader; execution is MASM.
; read(Context32 RCX, actual managed float[] RDX, exclusive native output16 R8).
; 0 success;1 first/new Context failure;2 invalid/aliased output, Context unchanged.
; No static getter, render-thread check, allocation, root lease or GPU operation.
option casemap:none
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_array_length:PROC
EXTERN boom_array_load:PROC
; @SOURCE_METADATA@
.code
PUBLIC boom_vulkan_java_color_read_v1
boom_vulkan_java_color_read_v1 PROC FRAME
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
 sub rsp,72
 .allocstack 72
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov DWORD PTR [rsp+56],1
 test rbx,rbx
 jz vjc_done
 cmp DWORD PTR [rbx],0
 jne vjc_done
 cmp QWORD PTR [rbx+16],0
 jne vjc_done
 test rdi,rdi
 jz vjc_output
 test dil,3
 jnz vjc_output
 mov rax,rdi
 add rax,16
 jc vjc_output
 mov r10,00007FFFFFFFFFFFh
 cmp rax,r10
 ja vjc_output
 mov QWORD PTR [rsp+48],rax
 lea r10,[rbx+32]
 cmp rdi,r10
 jae vjc_context_ok
 cmp rax,rbx
 ja vjc_output
vjc_context_ok:
 lea r12,boom_vulkan_java_color_pool_v1
 cmp DWORD PTR [r12],031434A56h
 jne vjc_bad
 cmp DWORD PTR [r12+4],1
 jne vjc_bad
 cmp DWORD PTR [r12+8],128
 jne vjc_bad
 cmp DWORD PTR [r12+12],4
 jne vjc_bad
 cmp DWORD PTR [r12+88],262
 jne vjc_bad
 cmp DWORD PTR [r12+92],6
 jne vjc_bad
 cmp DWORD PTR [r12+96],4
 jne vjc_bad
 cmp DWORD PTR [r12+100],4
 jne vjc_bad
 cmp QWORD PTR [r12+104],0
 jne vjc_bad
 cmp QWORD PTR [r12+112],0
 jne vjc_bad
 cmp QWORD PTR [r12+120],0
 jne vjc_bad
 mov rax,QWORD PTR [rsp+48]
 cmp rdi,QWORD PTR [r12+56]
 jae vjc_ro_ok
 cmp rax,QWORD PTR [r12+48]
 ja vjc_output
vjc_ro_ok:
 cmp rdi,QWORD PTR [r12+72]
 jae vjc_rw_ok
 cmp rax,QWORD PTR [r12+64]
 ja vjc_output
vjc_rw_ok:
 mov rax,QWORD PTR [r12+16]
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz vjc_unbound
 cmp DWORD PTR [r13],048454150h
 jne vjc_bad
 cmp DWORD PTR [r13+4],1
 jne vjc_bad
 mov rax,QWORD PTR [r13+40]
 cmp rax,008000000h
 ja vjc_bad
 shl rax,3
 add rax,QWORD PTR [r13+32]
 jc vjc_bad
 cmp rax,r13
 jbe vjc_bad
 cmp rdi,rax
 jae vjc_heap_output_ok
 mov rax,QWORD PTR [rsp+48]
 cmp rax,r13
 ja vjc_output
vjc_heap_output_ok:
 test rsi,rsi
 jz vjc_null
 mov rcx,r13
 mov rdx,rsi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vjc_done
 cmp QWORD PTR [rbx+16],0
 jne vjc_done
 test eax,eax
 jz vjc_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+24]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne vjc_done
 cmp QWORD PTR [rbx+16],0
 jne vjc_done
 cmp rax,QWORD PTR [r12+32]
 jne vjc_bad
 mov rcx,rsi
 mov rdx,rbx
 call boom_array_length
 cmp DWORD PTR [rbx],0
 jne vjc_done
 cmp QWORD PTR [rbx+16],0
 jne vjc_done
 cmp rax,4
 jne vjc_bad
 xor r14d,r14d
vjc_lane:
 mov rcx,rsi
 mov edx,r14d
 mov r8d,6
 mov r9,rbx
 call boom_array_load
 cmp DWORD PTR [rbx],0
 jne vjc_done
 cmp QWORD PTR [rbx+16],0
 jne vjc_done
 mov DWORD PTR [rsp+r14*4+32],eax
 inc r14d
 cmp r14d,4
 jb vjc_lane
 ; Four raw binary32 lanes captured; this is the only output publication.
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [rdi],rax
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rdi+8],rax
 mov DWORD PTR [rsp+56],0
 jmp vjc_done
vjc_null:
 mov edx,4
 jmp vjc_error
vjc_unbound:
 mov edx,20
 jmp vjc_error
vjc_bad:
 mov edx,7
vjc_error:
 cmp DWORD PTR [rbx],0
 jne vjc_done
 cmp QWORD PTR [rbx+16],0
 jne vjc_done
 mov DWORD PTR [rbx],edx
 jmp vjc_done
vjc_output:
 mov DWORD PTR [rsp+56],2
vjc_done:
 mov eax,DWORD PTR [rsp+56]
 add rsp,72
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_vulkan_java_color_read_v1 ENDP
END
