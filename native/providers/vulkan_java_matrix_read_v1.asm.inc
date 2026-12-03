; Source-owned client Matrix4f/Matrix4fStack logical-lane reader. All execution MASM.
; read(Context32 RCX, actual Java oop RDX, exclusive native output64 R8)->DWORD.
; 0 success,1 retained/new Context failure,2 invalid/aliased native destination.
; Source producer supplies immutable Pool128, TYPE/RTYP/FMAP and their span bounds.
; No allocation/GC/Java callback/thread/program registry/Vulkan operation occurs.
option casemap:none
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_field_address:PROC
; @SOURCE_METADATA@
.code
PUBLIC boom_vulkan_java_matrix_read_v1
boom_vulkan_java_matrix_read_v1 PROC FRAME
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
 sub rsp,128
 .allocstack 128
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov DWORD PTR [rsp+120],1
 test rbx,rbx
 jz vjm_done
 cmp DWORD PTR [rbx],0
 jne vjm_done
 cmp QWORD PTR [rbx+16],0
 jne vjm_done
 ; Output is live exclusive native scratch, never a Java payload or metadata.
 test rdi,rdi
 jz vjm_output
 test dil,3
 jnz vjm_output
 mov rax,rdi
 add rax,64
 jc vjm_output
 mov r10,00007FFFFFFFFFFFh
 cmp rax,r10
 ja vjm_output
 mov QWORD PTR [rsp+96],rax
 lea r10,[rbx+32]
 cmp rdi,r10
 jae vjm_output_context_ok
 cmp rax,rbx
 ja vjm_output
vjm_output_context_ok:
 lea r12,boom_vulkan_java_matrix_pool_v1
 cmp DWORD PTR [r12],0314D4A56h
 jne vjm_bad
 cmp DWORD PTR [r12+4],1
 jne vjm_bad
 cmp DWORD PTR [r12+8],128
 jne vjm_bad
 cmp DWORD PTR [r12+12],16
 jne vjm_bad
 cmp QWORD PTR [r12+120],0
 jne vjm_bad
 ; Reject both owned metadata sections as native output destinations.
 mov rax,QWORD PTR [rsp+96]
 cmp rdi,QWORD PTR [r12+88]
 jae vjm_output_ro_ok
 cmp rax,QWORD PTR [r12+80]
 ja vjm_output
vjm_output_ro_ok:
 cmp rdi,QWORD PTR [r12+104]
 jae vjm_output_rw_ok
 cmp rax,QWORD PTR [r12+96]
 ja vjm_output
vjm_output_rw_ok:
 mov rax,QWORD PTR [r12+16]
 mov r13,QWORD PTR [rax]
 test r13,r13
 jz vjm_unbound
 cmp DWORD PTR [r13],048454150h
 jne vjm_bad
 cmp DWORD PTR [r13+4],1
 jne vjm_bad
 ; Heap arena and its in-budget worklist are both excluded from native output.
 mov rax,QWORD PTR [r13+40]
 cmp rax,008000000h
 ja vjm_bad
 shl rax,3
 add rax,QWORD PTR [r13+32]
 jc vjm_bad
 cmp rax,r13
 jbe vjm_bad
 cmp rdi,rax
 jae vjm_output_heap_ok
 mov rax,QWORD PTR [rsp+96]
 cmp rax,r13
 ja vjm_output
vjm_output_heap_ok:
 test rsi,rsi
 jz vjm_null
 mov rcx,r13
 mov rdx,rsi
 call boom_heap_contains
 cmp DWORD PTR [rbx],0
 jne vjm_done
 cmp QWORD PTR [rbx+16],0
 jne vjm_done
 test eax,eax
 jz vjm_bad
 mov rcx,rsi
 mov rdx,QWORD PTR [r12+24]
 mov r8,rbx
 call boom_runtime_type
 cmp DWORD PTR [rbx],0
 jne vjm_done
 cmp QWORD PTR [rbx+16],0
 jne vjm_done
 test rax,rax
 jz vjm_failure
 cmp rax,QWORD PTR [r12+32]
 je vjm_type_ready
 cmp rax,QWORD PTR [r12+40]
 jne vjm_bad
vjm_type_ready:
 mov r15,QWORD PTR [r12+48]
 xor r14d,r14d
vjm_lane:
 mov rcx,rsi
 mov rdx,rbx
 call QWORD PTR [r15+r14*8]
 test rax,rax
 jz vjm_failure
 cmp DWORD PTR [rbx],0
 jne vjm_done
 cmp QWORD PTR [rbx+16],0
 jne vjm_done
 mov eax,DWORD PTR [rax]
 mov DWORD PTR [rsp+r14*4+32],eax
 inc r14d
 cmp r14d,16
 jb vjm_lane
 ; All16 checked addresses succeeded. This is the only caller-output write.
 mov rsi,rdi
 lea rdx,[rsp+32]
 mov ecx,8
vjm_copy:
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rsi],rax
 add rdx,8
 add rsi,8
 dec ecx
 jnz vjm_copy
 mov DWORD PTR [rsp+120],0
 jmp vjm_done
vjm_failure:
 cmp DWORD PTR [rbx],0
 jne vjm_done
 cmp QWORD PTR [rbx+16],0
 jne vjm_done
 jmp vjm_bad
vjm_null:
 mov edx,4
 jmp vjm_error
vjm_unbound:
 mov edx,20
 jmp vjm_error
vjm_bad:
 mov edx,7
vjm_error:
 cmp DWORD PTR [rbx],0
 jne vjm_done
 cmp QWORD PTR [rbx+16],0
 jne vjm_done
 mov DWORD PTR [rbx],edx
 jmp vjm_done
vjm_output:
 ; A Context-aliased output cannot both remain unchanged and receive a kind.
 ; Status2 preserves the complete Context and every destination byte instead.
 mov DWORD PTR [rsp+120],2
vjm_done:
 mov eax,DWORD PTR [rsp+120]
 add rsp,128
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_vulkan_java_matrix_read_v1 ENDP
END
