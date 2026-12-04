; Source-batch class initialization exceptions. All callbacks execute assembly.
; SCEX160/1: magic0 ABI4 bytes8 reserved12 init*16 failed*24 heapCell*32
; RTYP*40 ThrowableType*48 ErrorType*56 EIIE layout/class/ctor*64/72/80
; NCDF layout/class/ctor*88/96/104 Throwable.initCause*112 reserved120..152.
; Original constructors provide fields, sentinels and the normal ABI3 backtrace.
; Raw diagnostic kinds stay diagnostic. Collection requires quiescent callers.
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_type:PROC
EXTERN boom_type_assignable:PROC
EXTERN boom_class_ensure32:PROC
EXTERN boom_object_new:PROC
PUBLIC boom_normal_exception_init_failure
PUBLIC boom_normal_exception_class_failed
.code

normal_exception_pool_valid PROC PRIVATE
 test rdx,rdx
 jz ne_pool_bad
 cmp QWORD PTR [rcx+24],rdx
 jne ne_pool_bad
 cmp DWORD PTR [rdx],058454353h
 jne ne_pool_bad
 cmp DWORD PTR [rdx+4],1
 jne ne_pool_bad
 cmp DWORD PTR [rdx+8],160
 jne ne_pool_bad
 cmp DWORD PTR [rdx+12],0
 jne ne_pool_bad
 lea r10,boom_normal_exception_init_failure
 cmp QWORD PTR [rdx+16],r10
 jne ne_pool_bad
 lea r10,boom_normal_exception_class_failed
 cmp QWORD PTR [rdx+24],r10
 jne ne_pool_bad
 mov r10d,32
ne_pool_pointers:
 cmp QWORD PTR [rdx+r10],0
 je ne_pool_bad
 add r10d,8
 cmp r10d,120
 jb ne_pool_pointers
ne_pool_reserved:
 cmp QWORD PTR [rdx+r10],0
 jne ne_pool_bad
 add r10d,8
 cmp r10d,160
 jb ne_pool_reserved
 mov eax,1
 ret
ne_pool_bad:
 mov DWORD PTR [rcx],7
 mov QWORD PTR [rcx+16],0
 xor eax,eax
 ret
normal_exception_pool_valid ENDP

; ctx, oop, SCEX -> actual Throwable TypeDesc or NULL with kind7.
normal_exception_type PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 mov rcx,QWORD PTR [rsi+32]
 mov rcx,QWORD PTR [rcx]
 call boom_heap_contains
 test eax,eax
 jz ne_type_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [rsi+40]
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz ne_type_bad
 mov QWORD PTR [rsp+32],rax
 mov rcx,rax
 mov rdx,QWORD PTR [rsi+48]
 call boom_type_assignable
 test eax,eax
 jz ne_type_bad
 mov rax,QWORD PTR [rsp+32]
 jmp ne_type_done
ne_type_bad:
 mov DWORD PTR [rbx],7
 mov QWORD PTR [rbx+16],0
 xor eax,eax
ne_type_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
normal_exception_type ENDP

; ctx, pool, factory-offset(64 or88) -> allocated normal object.
; Failed factory initialization stays an explicit diagnostic, avoiding a
; recursive attempt to construct NoClassDefFoundError for its own failed class.
normal_exception_allocate PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 lea rdi,[rdx+r8]
 mov rcx,QWORD PTR [rdi+8]
 cmp DWORD PTR [rcx],0434C4153h
 jne ne_allocate_bad
 cmp DWORD PTR [rcx+4],2
 jne ne_allocate_bad
 cmp DWORD PTR [rcx+8],3
 je ne_allocate_unavailable
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ne_allocate_failed
 cmp DWORD PTR [rbx],0
 jne ne_allocate_zero
 cmp QWORD PTR [rbx+16],0
 jne ne_allocate_bad
 mov rcx,QWORD PTR [rsi+32]
 mov rcx,QWORD PTR [rcx]
 mov rdx,QWORD PTR [rdi]
 mov r8,rbx
 call boom_object_new
 jmp ne_allocate_done
ne_allocate_failed:
 cmp DWORD PTR [rbx],0
 jne ne_allocate_zero
 jmp ne_allocate_bad
ne_allocate_unavailable:
 mov DWORD PTR [rbx],20
 jmp ne_allocate_zero
ne_allocate_bad:
 mov DWORD PTR [rbx],7
 mov QWORD PTR [rbx+16],0
ne_allocate_zero:
 xor eax,eax
ne_allocate_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
normal_exception_allocate ENDP

; ctx, pool -> retained Throwable for the class failure root.
boom_normal_exception_init_failure PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 call normal_exception_pool_valid
 test eax,eax
 jz ne_init_zero
 cmp DWORD PTR [rbx],0
 je ne_init_bad
 cmp DWORD PTR [rbx],16
 jne ne_init_raw
 mov rdi,QWORD PTR [rbx+16]
 mov rcx,rbx
 mov rdx,rdi
 mov r8,rsi
 call normal_exception_type
 test rax,rax
 jz ne_init_zero
 mov rcx,rax
 mov rdx,QWORD PTR [rsi+56]
 call boom_type_assignable
 test eax,eax
 jnz ne_init_original
 mov DWORD PTR [rbx],0
 mov QWORD PTR [rbx+16],0
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,64
 call normal_exception_allocate
 test rax,rax
 jz ne_init_callback_error
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rdi
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+80]
 cmp DWORD PTR [rbx],0
 jne ne_init_callback_error
 cmp QWORD PTR [rbx+16],0
 jne ne_init_bad
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [rbx+16],rax
 mov DWORD PTR [rbx],16
 jmp ne_init_done
ne_init_callback_error:
 cmp DWORD PTR [rbx],16
 je ne_init_callback_throwable
 cmp QWORD PTR [rbx+16],0
 jne ne_init_bad
 jmp ne_init_original
ne_init_callback_throwable:
 mov rdi,QWORD PTR [rbx+16]
 mov rcx,rbx
 mov rdx,rdi
 mov r8,rsi
 call normal_exception_type
 test rax,rax
 jz ne_init_zero
ne_init_original:
 mov rax,rdi
 jmp ne_init_done
ne_init_raw:
 cmp QWORD PTR [rbx+16],0
 jne ne_init_bad
 xor eax,eax
 jmp ne_init_done
ne_init_bad:
 mov DWORD PTR [rbx],7
 mov QWORD PTR [rbx+16],0
ne_init_zero:
 xor eax,eax
ne_init_done:
 add rsp,48
 pop rdi
 pop rsi
 pop rbx
 ret
boom_normal_exception_init_failure ENDP

; ctx, failed CLAS64, pool. Publish a fresh normal NoClassDefFoundError.
boom_normal_exception_class_failed PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,56
 .allocstack 56
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 cmp DWORD PTR [rbx],0
 jne ne_failed_done
 cmp QWORD PTR [rbx+16],0
 jne ne_failed_bad
 mov rdx,rsi
 call normal_exception_pool_valid
 test eax,eax
 jz ne_failed_done
 test rdi,rdi
 jz ne_failed_bad
 cmp DWORD PTR [rdi],0434C4153h
 jne ne_failed_bad
 cmp DWORD PTR [rdi+4],2
 jne ne_failed_bad
 cmp DWORD PTR [rdi+8],3
 jne ne_failed_bad
 cmp DWORD PTR [rdi+32],16
 jne ne_failed_diagnostic
 mov rax,QWORD PTR [rdi+56]
 test rax,rax
 jz ne_failed_bad
 mov r12,QWORD PTR [rax]
 mov rcx,rbx
 mov rdx,r12
 mov r8,rsi
 call normal_exception_type
 test rax,rax
 jz ne_failed_done
 mov DWORD PTR [rbx],0
 mov QWORD PTR [rbx+16],0
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,88
 call normal_exception_allocate
 test rax,rax
 jz ne_failed_callback_error
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+104]
 cmp DWORD PTR [rbx],0
 jne ne_failed_callback_error
 cmp QWORD PTR [rbx+16],0
 jne ne_failed_bad
 mov QWORD PTR [rsp+40],r12
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+112]
 cmp DWORD PTR [rbx],0
 jne ne_failed_callback_error
 cmp rax,QWORD PTR [rsp+32]
 jne ne_failed_bad
 cmp QWORD PTR [rbx+16],0
 jne ne_failed_bad
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [rbx+16],rax
 mov DWORD PTR [rbx],16
 jmp ne_failed_done
ne_failed_callback_error:
 cmp DWORD PTR [rbx],16
 je ne_failed_callback_throwable
 cmp QWORD PTR [rbx+16],0
 jne ne_failed_bad
 jmp ne_failed_done
ne_failed_callback_throwable:
 mov rcx,rbx
 mov rdx,QWORD PTR [rbx+16]
 mov r8,rsi
 call normal_exception_type
 jmp ne_failed_done
ne_failed_diagnostic:
 mov eax,DWORD PTR [rdi+32]
 test eax,eax
 jz ne_failed_bad
 mov DWORD PTR [rbx],eax
 mov QWORD PTR [rbx+16],0
 jmp ne_failed_done
ne_failed_bad:
 mov DWORD PTR [rbx],7
 mov QWORD PTR [rbx+16],0
ne_failed_done:
 add rsp,56
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_normal_exception_class_failed ENDP
