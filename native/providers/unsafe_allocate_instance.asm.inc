; UAIP192/1. All execution is ASM. Source-proven canonical Class -> actual LOUT.
; Neither a default constructor nor any constructor UID participates.
; Scratch32 uses the existing MHRO root bank and never holds its lock over Java.
PUBLIC boom_unsafe_allocate_instance_service
.code
boom_unsafe_allocate_instance_service PROC FRAME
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
 sub rsp,224
 .allocstack 224
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r13,r8
 xor eax,eax
 mov QWORD PTR [rsp+112],rax
 mov QWORD PTR [rsp+120],rax
 mov QWORD PTR [rsp+128],rax
 mov QWORD PTR [rsp+136],rax
 test rbx,rbx
 jz uai_done
 cmp DWORD PTR [rbx],0
 jne uai_done
 cmp QWORD PTR [rbx+16],0
 jne uai_done
 test rsi,rsi
 jz uai_bad
 lea rax,boom_unsafe_allocate_instance_pool
 cmp r13,rax
 jne uai_bad
 test r9d,r9d
 jnz uai_bad
 cmp DWORD PTR [r13],050494155h
 jne uai_bad
 cmp DWORD PTR [r13+4],1
 jne uai_bad
 cmp DWORD PTR [r13+8],192
 jne uai_bad
 mov eax,DWORD PTR [r13+12]
 dec eax
 cmp eax,0FFFFFh
 ja uai_bad
 cmp DWORD PTR [r13+184],1
 jne uai_bad
 cmp DWORD PTR [r13+188],0
 jne uai_bad
 cmp QWORD PTR [r13+152],0
 je uai_bad
 cmp QWORD PTR [r13+160],0
 je uai_bad
 mov ecx,16
uai_pool_pointer_loop:
 cmp QWORD PTR [r13+rcx],0
 je uai_bad
 add ecx,8
 cmp ecx,152
 jb uai_pool_pointer_loop
 mov r14,QWORD PTR [r13+32]
 cmp DWORD PTR [r14],04A434C53h
 jne uai_bad
 cmp DWORD PTR [r14+4],1
 jne uai_bad
 mov eax,DWORD PTR [r13+12]
 cmp DWORD PTR [r14+12],eax
 jne uai_bad
 mov rdx,QWORD PTR [r13+24]
 cmp DWORD PTR [rdx],052545950h
 jne uai_bad
 cmp DWORD PTR [rdx+4],2
 jne uai_bad
 cmp DWORD PTR [rdx+12],eax
 jne uai_bad
 cmp QWORD PTR [r14+40],rdx
 jne uai_bad
 mov ecx,DWORD PTR [rdx+8]
 dec ecx
 cmp ecx,0FFFFFh
 ja uai_bad
 cmp QWORD PTR [rdx+16],0
 je uai_bad
 mov rdx,QWORD PTR [r13+40]
 cmp DWORD PTR [rdx],04A434647h
 jne uai_bad
 cmp DWORD PTR [rdx+4],1
 jne uai_bad
 cmp DWORD PTR [rdx+8],eax
 jne uai_bad
 cmp DWORD PTR [rdx+12],16
 jne uai_bad
 cmp QWORD PTR [rdx+16],r14
 jne uai_bad
 cmp QWORD PTR [rdx+24],0
 je uai_bad
 mov rax,QWORD PTR [r13+16]
 cmp QWORD PTR [r14+48],rax
 jne uai_bad
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz uai_unsupported
 cmp DWORD PTR [r12],048454150h
 jne uai_bad
 cmp DWORD PTR [r12+4],1
 jne uai_bad
 mov rdi,QWORD PTR [rsi]
 test rdi,rdi
 jz uai_null
 mov rcx,r12
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz uai_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+64]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz uai_done
 mov rcx,rdi
 mov rdx,QWORD PTR [r13+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz uai_done
 mov ecx,DWORD PTR [r13+168]
 cmp DWORD PTR [rax+16],ecx
 jne uai_bad
 cmp DWORD PTR [rax+20],0
 jne uai_bad
 mov r15,QWORD PTR [rsi+8]
 test r15,r15
 jz uai_null
 mov rcx,rbx
 mov rdx,r14
 mov r8,r15
 call boom_java_class_typeid
 cmp eax,0FFFFFFFFh
 je uai_done
 mov DWORD PTR [rsp+104],eax
 mov rcx,QWORD PTR [r13+72]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz uai_lifecycle_error
 mov QWORD PTR [rsp+120],1
 mov rcx,QWORD PTR [r13+72]
 ; The Scratch bank must belong to this exact heap, namespace metadata and epoch.
 mov rax,QWORD PTR [rcx+56]
 cmp rax,QWORD PTR [r13+16]
 jne uai_bad
 mov rax,QWORD PTR [rcx+64]
 cmp rax,QWORD PTR [r13+152]
 jne uai_bad
 mov rax,QWORD PTR [rcx+48]
 mov rdx,QWORD PTR [rax+80]
 cmp rdx,r14
 jne uai_bad
 mov rdx,QWORD PTR [rax+88]
 cmp rdx,QWORD PTR [r13+24]
 jne uai_bad
 lea rdx,[rsp+64]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz uai_scratch_error
 mov QWORD PTR [rsp+128],1
 mov rcx,QWORD PTR [r13+72]
 lea rdx,[rsp+64]
 mov r8,rdi
 mov r9,r15
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz uai_bad
 mov eax,DWORD PTR [rsp+104]
 cmp eax,DWORD PTR [r13+12]
 jae uai_bad
 imul rax,48
 add rax,QWORD PTR [r14+24]
 mov rdx,QWORD PTR [rax]
 test rdx,rdx
 jz uai_bad
 cmp DWORD PTR [rdx],054595045h
 jne uai_bad
 cmp DWORD PTR [rdx+4],1
 jne uai_bad
 mov ecx,DWORD PTR [rdx+8]
 test ecx,ecx
 jz uai_primitive
 cmp ecx,3
 je uai_instantiation_named
 cmp ecx,1
 je uai_ordinary
 cmp ecx,2
 je uai_instantiation_named
 jmp uai_bad
uai_ordinary:
 mov eax,DWORD PTR [rsp+104]
 mov r10,QWORD PTR [r13+40]
 mov r10,QWORD PTR [r10+24]
 shl rax,4
 add r10,rax
 cmp DWORD PTR [r10+8],1
 jne uai_unsupported
 cmp DWORD PTR [r10+12],0
 jne uai_bad
 test DWORD PTR [r10],0600h
 jnz uai_instantiation_named
 mov eax,DWORD PTR [rsp+104]
 cmp eax,DWORD PTR [r13+172]
 je uai_illegal_access
 mov r10,QWORD PTR [r13+56]
 mov r10,QWORD PTR [r10+rax*8]
 test r10,r10
 jz uai_unsupported
 ; Exact pointer in the immutable actual Row40 span, not a copied fake row.
 mov r11,QWORD PTR [r13+24]
 mov rcx,r10
 sub rcx,QWORD PTR [r11+16]
 jc uai_bad
 mov eax,DWORD PTR [r11+8]
 imul rax,40
 cmp rcx,rax
 jae uai_bad
 mov rax,rcx
 xor edx,edx
 mov ecx,40
 div rcx
 test rdx,rdx
 jnz uai_bad
 mov eax,DWORD PTR [rsp+104]
 cmp DWORD PTR [r10+16],eax
 jne uai_bad
 cmp DWORD PTR [r10+20],0
 jne uai_bad
 cmp DWORD PTR [r10+36],0
 jne uai_bad
 imul rax,48
 add rax,QWORD PTR [r14+24]
 mov rax,QWORD PTR [rax]
 cmp QWORD PTR [r10+8],rax
 jne uai_bad
 mov r15,QWORD PTR [r10]
 test r15,r15
 jz uai_bad
 cmp DWORD PTR [r15],04F424A43h
 jne uai_bad
 cmp DWORD PTR [r15+4],1
 je uai_layout_version_ready
 cmp DWORD PTR [r15+4],2
 jne uai_bad
uai_layout_version_ready:
 mov rax,QWORD PTR [r15+8]
 cmp QWORD PTR [r10+24],rax
 jne uai_bad
 mov eax,DWORD PTR [r15+16]
 cmp DWORD PTR [r10+32],eax
 jne uai_bad
 mov eax,DWORD PTR [r15+20]
 cmp eax,65536
 ja uai_bad
 mov ecx,DWORD PTR [r15+16]
 cmp ecx,eax
 ja uai_bad
 mov edx,eax
 sub edx,ecx
 lea rdx,[rdx+rcx*8]
 cmp QWORD PTR [r15+8],rdx
 jb uai_bad
 shl rax,3
 cmp QWORD PTR [r15+8],rax
 ja uai_bad
 cmp DWORD PTR [r15+4],1
 jne uai_layout_bounds_ready
 cmp QWORD PTR [r15+8],rax
 jne uai_bad
uai_layout_bounds_ready:
 ; Initialize the original class only after instantiability/layout checks.
 mov eax,DWORD PTR [rsp+104]
 mov r10,QWORD PTR [r13+48]
 shl rax,4
 add r10,rax
 mov rcx,QWORD PTR [r10]
 mov rax,QWORD PTR [r10+8]
 test rcx,rcx
 jz uai_init_pending
 test rax,rax
 jnz uai_bad
 cmp DWORD PTR [rcx],0434C4153h
 jne uai_bad
 cmp DWORD PTR [rcx+4],2
 jne uai_bad
 cmp DWORD PTR [rcx+8],3
 ja uai_bad
 mov eax,DWORD PTR [rsp+104]
 cmp DWORD PTR [rcx+24],eax
 jne uai_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz uai_done
 cmp DWORD PTR [rbx],0
 jne uai_done
 cmp QWORD PTR [rbx+16],0
 jne uai_done
 mov rcx,r12
 mov rdx,r15
 mov r8,rbx
 call boom_object_new
 mov QWORD PTR [rsp+112],rax
 jmp uai_done
uai_init_pending:
 test rax,rax
 jz uai_unsupported
 mov rcx,rbx
 call rax
 cmp DWORD PTR [rbx],0
 jne uai_done
 cmp QWORD PTR [rbx+16],0
 jne uai_done
 jmp uai_bad
uai_primitive:
 xor r14d,r14d
 jmp uai_throw
uai_instantiation_named:
 mov r14d,1
 jmp uai_throw
uai_illegal_access:
 mov r14d,2
uai_throw:
 call uai_materialize_exception
 jmp uai_done
uai_lifecycle_error:
 cmp eax,2
 je uai_unsupported
 jmp uai_bad
uai_scratch_error:
 cmp eax,3
 je uai_oom
 cmp eax,2
 je uai_unsupported
 jmp uai_bad
uai_bad:
 cmp DWORD PTR [rbx],0
 jne uai_done
 cmp QWORD PTR [rbx+16],0
 jne uai_done
 mov DWORD PTR [rbx],7
 jmp uai_done
uai_null:
 mov DWORD PTR [rbx],4
 jmp uai_done
uai_unsupported:
 cmp DWORD PTR [rbx],0
 jne uai_done
 cmp QWORD PTR [rbx+16],0
 jne uai_done
 mov DWORD PTR [rbx],20
 jmp uai_done
uai_oom:
 mov DWORD PTR [rbx],3
uai_done:
 cmp QWORD PTR [rsp+136],0
 je uai_no_exception_scratch
 mov rcx,QWORD PTR [r13+72]
 lea rdx,[rsp+144]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz uai_no_exception_scratch
 test rbx,rbx
 jz uai_no_exception_scratch
 cmp DWORD PTR [rbx],0
 jne uai_no_exception_scratch
 cmp QWORD PTR [rbx+16],0
 jne uai_no_exception_scratch
 mov DWORD PTR [rbx],7
uai_no_exception_scratch:
 cmp QWORD PTR [rsp+128],0
 je uai_no_scratch
 mov rcx,QWORD PTR [r13+72]
 lea rdx,[rsp+64]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz uai_no_scratch
 test rbx,rbx
 jz uai_no_scratch
 cmp DWORD PTR [rbx],0
 jne uai_no_scratch
 cmp QWORD PTR [rbx+16],0
 jne uai_no_scratch
 mov DWORD PTR [rbx],7
uai_no_scratch:
 cmp QWORD PTR [rsp+120],0
 je uai_return
 mov rcx,QWORD PTR [r13+72]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz uai_return
 cmp DWORD PTR [rbx],0
 jne uai_return
 cmp QWORD PTR [rbx+16],0
 jne uai_return
 mov DWORD PTR [rbx],7
uai_return:
 mov rax,QWORD PTR [rsp+112]
 test rbx,rbx
 jz uai_epilogue
 cmp DWORD PTR [rbx],0
 jne uai_return_null
 cmp QWORD PTR [rbx+16],0
 je uai_epilogue
uai_return_null:
 xor eax,eax
uai_epilogue:
 add rsp,224
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_unsafe_allocate_instance_service ENDP

; mode R14D=0 primitive/no-message IEX,1 named IEX,2 named IAE.
; All referenced Java temporaries are published through the existing Scratch32.
uai_materialize_exception PROC PRIVATE FRAME
 sub rsp,104
 .allocstack 104
 .endprolog
 mov QWORD PTR [rsp+64],0
 mov QWORD PTR [rsp+72],0
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+80],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+88],rax
 mov rcx,QWORD PTR [r13+72]
 lea rdx,[rsp+256]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jz uai_ex_scratch_ready
 cmp eax,3
 jne uai_ex_bad
 mov DWORD PTR [rbx],3
 jmp uai_ex_done
uai_ex_scratch_ready:
 mov QWORD PTR [rsp+248],1
 test r14d,r14d
 jz uai_ex_select
 mov rax,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [r13+136]
 cmp DWORD PTR [rbx],0
 jne uai_ex_done
 cmp QWORD PTR [rbx+16],0
 jne uai_ex_done
 test rax,rax
 jz uai_ex_bad
 mov QWORD PTR [rsp+64],rax
 ; Exception Scratch32 starts at callerSP+144 = thisSP+256. The first
 ; token keeps Unsafe/Class alive independently through both callbacks.
 mov rcx,QWORD PTR [r13+72]
 lea rdx,[rsp+256]
 mov r8,rdi
 mov r9,rax
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz uai_ex_bad
uai_ex_select:
 mov rcx,QWORD PTR [r13+80]
 cmp r14d,2
 jne uai_ex_descriptor
 mov rcx,QWORD PTR [r13+112]
uai_ex_descriptor:
 cmp DWORD PTR [rcx],0434C4153h
 jne uai_ex_bad
 cmp DWORD PTR [rcx+4],2
 jne uai_ex_bad
 mov edx,DWORD PTR [r13+176]
 cmp r14d,2
 jne uai_ex_id
 mov edx,DWORD PTR [r13+180]
uai_ex_id:
 cmp DWORD PTR [rcx+24],edx
 jne uai_ex_bad
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz uai_ex_done
 cmp DWORD PTR [rbx],0
 jne uai_ex_done
 cmp QWORD PTR [rbx+16],0
 jne uai_ex_done
 mov rdx,QWORD PTR [r13+88]
 cmp r14d,2
 jne uai_ex_layout
 mov rdx,QWORD PTR [r13+120]
uai_ex_layout:
 mov rcx,r12
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne uai_ex_done
 test rax,rax
 jz uai_ex_bad
 mov QWORD PTR [rsp+72],rax
 ; Root both exception and message before the original Java constructor.
 mov rcx,QWORD PTR [r13+72]
 lea rdx,[rsp+256]
 mov r8,rax
 mov r9,QWORD PTR [rsp+64]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz uai_ex_bad
 mov rax,QWORD PTR [rsp+72]
 mov QWORD PTR [rsp+32],rax
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [rsp+40],rax
 mov rax,QWORD PTR [r13+96]
 test r14d,r14d
 jz uai_ex_ctor
 mov rax,QWORD PTR [r13+104]
 cmp r14d,2
 jne uai_ex_ctor
 mov rax,QWORD PTR [r13+128]
uai_ex_ctor:
 mov rcx,rbx
 lea rdx,[rsp+32]
 call rax
 cmp DWORD PTR [rbx],0
 jne uai_ex_done
 cmp QWORD PTR [rbx+16],0
 jne uai_ex_done
 ; Attribute the thrown Java exception to the original Unsafe call site.
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [rsp+88]
 mov QWORD PTR [rbx+8],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+72]
 mov r8,QWORD PTR [r13+24]
 mov r9,QWORD PTR [r13+144]
 call boom_exception_set32
 jmp uai_ex_done
uai_ex_bad:
 cmp DWORD PTR [rbx],0
 jne uai_ex_done
 cmp QWORD PTR [rbx+16],0
 jne uai_ex_done
 mov DWORD PTR [rbx],7
uai_ex_done:
 add rsp,104
 ret
uai_materialize_exception ENDP
