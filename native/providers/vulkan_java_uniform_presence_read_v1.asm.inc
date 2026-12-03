; Explicit real client gfn object -> b/c/f presence bits. All execution is MASM.
; RCX Context32*, RDX actual gfn oop -> EAX mask(b1,c2,f4), or0 on Context failure.
; A healthy0 means all three references are null; the required caller needs7.
; Nonnull references must be actual same-heap faz instances, not arbitrary oops.
option casemap:none
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_field_address:PROC
; @SOURCE_METADATA@
.code
PUBLIC boom_vulkan_java_uniform_presence_read_v1
boom_vulkan_java_uniform_presence_read_v1 PROC FRAME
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
 push r15
 .pushreg r15
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov DWORD PTR [rsp+32],0
 test rbx,rbx
 jz vup_done
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 lea r12,boom_vulkan_java_uniform_presence_pool_v1
 cmp DWORD PTR [r12],031504A56h
 jne vup_bad
 cmp DWORD PTR [r12+4],1
 jne vup_bad
 cmp DWORD PTR [r12+8],128
 jne vup_bad
 cmp DWORD PTR [r12+12],3
 jne vup_bad
 cmp QWORD PTR [r12+120],0
 jne vup_bad
 mov rax,QWORD PTR [r12+16]
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz vup_unbound
 cmp DWORD PTR [r13],048454150h
 jne vup_bad
 cmp DWORD PTR [r13+4],1
 jne vup_bad
 test rsi,rsi
 jz vup_null
 mov rcx,r13
 mov rdx,rsi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 test eax,eax
 jz vup_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+64]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 test rax,rax
 jz vup_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+24]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 cmp rax,QWORD PTR [r12+32]
 jne vup_bad
 xor r14d,r14d
 xor r15d,r15d
vup_field:
 mov rcx,rsi
 mov rdx,rbx
 mov rax,QWORD PTR [r12+48]
 call QWORD PTR [rax+r14*8]
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 test rax,rax
 jz vup_bad
 mov rdi,QWORD PTR [rax]
 test rdi,rdi
 jz vup_next
 mov rcx,r13
 mov rdx,rdi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 test eax,eax
 jz vup_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r12+72]
 mov r8,rbx
 call boom_object_check
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 test rax,rax
 jz vup_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r12+24]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 cmp rax,QWORD PTR [r12+40]
 jne vup_bad
 bts r15d,r14d
vup_next:
 inc r14d
 cmp r14d,3
 jb vup_field
 ; No partial mask escapes a failed third field or reference-type check.
 mov DWORD PTR [rsp+32],r15d
 jmp vup_done
vup_null:
 mov edx,4
 jmp vup_error
vup_unbound:
 mov edx,20
 jmp vup_error
vup_bad:
 mov edx,7
vup_error:
 cmp DWORD PTR [rbx],0
 jne vup_done
 cmp QWORD PTR [rbx+16],0
 jne vup_done
 mov DWORD PTR [rbx],edx
vup_done:
 mov eax,DWORD PTR [rsp+32]
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_vulkan_java_uniform_presence_read_v1 ENDP
END
