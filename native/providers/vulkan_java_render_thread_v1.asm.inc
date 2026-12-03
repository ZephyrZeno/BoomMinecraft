; Current attached Java Thread identity versus one explicitly bound original
; RenderSystem.renderThread reference cell. This is not a Java method entry.
; RCX Context32* -> EAX0/1, with full Context required to interpret the result.
option casemap:none
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_threads_current:PROC
; @SOURCE_METADATA@
.code
PUBLIC boom_vulkan_java_render_thread_is_current_v1
boom_vulkan_java_render_thread_is_current_v1 PROC FRAME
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
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov DWORD PTR [rsp+32],0
 test rbx,rbx
 jz vrt_done
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 lea r12,boom_vulkan_java_render_thread_pool_v1
 cmp DWORD PTR [r12],031544A56h
 jne vrt_bad
 cmp DWORD PTR [r12+4],1
 jne vrt_bad
 cmp DWORD PTR [r12+8],128
 jne vrt_bad
 cmp DWORD PTR [r12+12],4708
 jne vrt_bad
 cmp QWORD PTR [r12+120],0
 jne vrt_bad
 mov rax,QWORD PTR [r12+16]
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz vrt_unbound
 cmp DWORD PTR [r13],048454150h
 jne vrt_bad
 cmp DWORD PTR [r13+4],1
 jne vrt_bad
 mov rax,QWORD PTR [r12+24]
 mov rsi,QWORD PTR [rax]
 test rsi,rsi
 jz vrt_unbound
 cmp DWORD PTR [rsi],054524547h
 jne vrt_bad
 cmp DWORD PTR [rsi+4],1
 jne vrt_bad
 cmp QWORD PTR [rsi+8],r13
 jne vrt_bad
 mov rax,QWORD PTR [r12+32]
 mov r14,QWORD PTR [rax]
 test r14,r14
 jz vrt_unbound
 test r14b,7
 jnz vrt_bad
 ; Match the original bytecode order: currentThread(), then GETSTATIC.
 mov rcx,rsi
 call boom_threads_current
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 test rax,rax
 jz vrt_unbound
 mov rdi,rax
 mov rcx,r13
 mov rdx,rdi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 test eax,eax
 jz vrt_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r12+56]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 test rax,rax
 jz vrt_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r12+40]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 cmp rax,QWORD PTR [r12+48]
 jne vrt_bad
 ; Borrowed cell must remain rooted/live for this no-allocation observation.
 mov rsi,QWORD PTR [r14]
 test rsi,rsi
 jz vrt_done
 mov rcx,r13
 mov rdx,rsi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 test eax,eax
 jz vrt_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+56]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 test rax,rax
 jz vrt_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+40]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 cmp rax,QWORD PTR [r12+48]
 jne vrt_bad
 xor eax,eax
 cmp rdi,rsi
 sete al
 mov DWORD PTR [rsp+32],eax
 jmp vrt_done
vrt_unbound:
 mov edx,20
 jmp vrt_error
vrt_bad:
 mov edx,7
vrt_error:
 cmp DWORD PTR [rbx],0
 jne vrt_done
 cmp QWORD PTR [rbx+16],0
 jne vrt_done
 mov DWORD PTR [rbx],edx
vrt_done:
 mov eax,DWORD PTR [rsp+32]
 add rsp,40
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_vulkan_java_render_thread_is_current_v1 ENDP
END
