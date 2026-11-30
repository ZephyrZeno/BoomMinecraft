; Controlled Class initialization and error callbacks; no original Java body claim.
option casemap:none
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_mhn_resolved_method_roots:BYTE
EXTERN boom_mhn_method_owner:BYTE
.data
ALIGN 8
PUBLIC boom_unsafe_allocate_instance_pool
boom_unsafe_allocate_instance_pool BYTE 192 DUP(0)
PUBLIC fixture_allocate_state
fixture_allocate_state BYTE 256 DUP(0)
; D0 initcalls,D4 targetCtorTrap,D8 getNameCalls,D12 IEX0,D16 IEXString,D20 IAEString,
; D24 mode,Q32 heap,Q40 propertypool,Q48 exception,Q56 message,Q64 Class,
; Q72 ctorException,Q80 ctorMessage,Q88 gcFreed,D100 UnsafeContains,
; D104 ClassContains,D108 exceptionContains,D112 messageContains,D116 ownerUsers,
; Q120 expectedUnsafe,Q128 expectedClass,Q136 initHeapCount,Context32 at160.
PUBLIC fixture_allocate_target_layout
fixture_allocate_target_layout DWORD 04F424A43h,2
 QWORD 28
 DWORD 2,4
PUBLIC fixture_allocate_IEX_layout
fixture_allocate_IEX_layout DWORD 04F424A43h,2
 QWORD 44
 DWORD 5,6
PUBLIC fixture_allocate_IAE_layout
fixture_allocate_IAE_layout DWORD 04F424A43h,2
 QWORD 44
 DWORD 5,6
.const
fixture_allocate_name WORD 102,105,120,116,117,114,101,46,84,121,112,101
.code
PUBLIC fixture_allocate_initialize
fixture_allocate_initialize PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 inc DWORD PTR [fixture_allocate_state]
 mov rax,QWORD PTR [fixture_allocate_state+32]
 mov rax,QWORD PTR [rax+56]
 mov QWORD PTR [fixture_allocate_state+136],rax
 cmp DWORD PTR [fixture_allocate_state+24],1
 je fixture_allocate_init_gc
 cmp DWORD PTR [fixture_allocate_state+24],2
 je fixture_allocate_init_pending
 cmp DWORD PTR [fixture_allocate_state+24],3
 jne fixture_allocate_init_done
 mov DWORD PTR [rbx],20
 jmp fixture_allocate_init_done
fixture_allocate_init_gc:
 call fixture_allocate_gc
 jmp fixture_allocate_init_done
fixture_allocate_init_pending:
 call fixture_allocate_pending
fixture_allocate_init_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
fixture_allocate_initialize ENDP
PUBLIC fixture_allocate_target_constructor_trap
fixture_allocate_target_constructor_trap PROC
 inc DWORD PTR [fixture_allocate_state+4]
 mov DWORD PTR [rcx],20
 xor eax,eax
 ret
fixture_allocate_target_constructor_trap ENDP

PUBLIC fixture_allocate_get_name
fixture_allocate_get_name PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 inc DWORD PTR [fixture_allocate_state+8]
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [fixture_allocate_state+64],rax
 cmp DWORD PTR [fixture_allocate_state+24],4
 jne fixture_allocate_name_create
 call fixture_allocate_gc
fixture_allocate_name_create:
 mov rcx,rbx
 mov rdx,QWORD PTR [fixture_allocate_state+40]
 lea r8,fixture_allocate_name
 mov r9d,12
 call boom_java_property_copy
 mov QWORD PTR [fixture_allocate_state+56],rax
 add rsp,32
 pop rbx
 ret
fixture_allocate_get_name ENDP

PUBLIC fixture_allocate_IEX_noarg
fixture_allocate_IEX_noarg PROC
 inc DWORD PTR [fixture_allocate_state+12]
 jmp fixture_allocate_exception_ctor
fixture_allocate_IEX_noarg ENDP
PUBLIC fixture_allocate_IEX_string
fixture_allocate_IEX_string PROC
 inc DWORD PTR [fixture_allocate_state+16]
 jmp fixture_allocate_exception_ctor
fixture_allocate_IEX_string ENDP
PUBLIC fixture_allocate_IAE_string
fixture_allocate_IAE_string PROC
 inc DWORD PTR [fixture_allocate_state+20]
 jmp fixture_allocate_exception_ctor
fixture_allocate_IAE_string ENDP
fixture_allocate_exception_ctor PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [fixture_allocate_state+72],rax
 mov r10,QWORD PTR [rdx+8]
 mov QWORD PTR [fixture_allocate_state+80],r10
 mov QWORD PTR [rax+8],r10
 cmp DWORD PTR [fixture_allocate_state+24],5
 je fixture_allocate_ctor_gc
 cmp DWORD PTR [fixture_allocate_state+24],6
 jne fixture_allocate_ctor_done
 call fixture_allocate_pending
 jmp fixture_allocate_ctor_done
fixture_allocate_ctor_gc:
 call fixture_allocate_gc
fixture_allocate_ctor_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
fixture_allocate_exception_ctor ENDP

fixture_allocate_pending PROC PRIVATE
 mov rax,QWORD PTR [fixture_allocate_state+160]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [fixture_allocate_state+168]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [fixture_allocate_state+176]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [fixture_allocate_state+184]
 mov QWORD PTR [rbx+24],rax
 ret
fixture_allocate_pending ENDP
fixture_allocate_gc PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov eax,DWORD PTR [boom_mhn_method_owner+72]
 mov DWORD PTR [fixture_allocate_state+116],eax
 mov rcx,QWORD PTR [fixture_allocate_state+32]
 lea rdx,boom_mhn_resolved_method_roots
 mov r8d,8192
 call boom_heap_collect
 mov QWORD PTR [fixture_allocate_state+88],rax
 mov rcx,QWORD PTR [fixture_allocate_state+32]
 mov rdx,QWORD PTR [fixture_allocate_state+120]
 call boom_heap_contains
 mov DWORD PTR [fixture_allocate_state+100],eax
 mov rcx,QWORD PTR [fixture_allocate_state+32]
 mov rdx,QWORD PTR [fixture_allocate_state+128]
 call boom_heap_contains
 mov DWORD PTR [fixture_allocate_state+104],eax
 mov rcx,QWORD PTR [fixture_allocate_state+32]
 mov rdx,QWORD PTR [fixture_allocate_state+72]
 call boom_heap_contains
 mov DWORD PTR [fixture_allocate_state+108],eax
 mov rcx,QWORD PTR [fixture_allocate_state+32]
 mov rdx,QWORD PTR [fixture_allocate_state+80]
 call boom_heap_contains
 mov DWORD PTR [fixture_allocate_state+112],eax
 add rsp,40
 ret
fixture_allocate_gc ENDP
END
