; checkStackWalkModes only: no stack traversal or SWCP registration.
; SWMC32/1: magic0, ABI4, bytes8, op12, original constants16/20/24,
; reserved28. Only the unique source-bound global is readable by this service.
; Context32: kind0, PC4, method8, depth12, pending16, opaque24.
; RCX Context, RDX ignored raw argv, R8 pool, R9D operation0 -> EAX boolean.
.code
PUBLIC boom_stack_walk_mode_check_service
boom_stack_walk_mode_check_service PROC
 xor eax,eax
 test rcx,rcx
 jz swmc_return
 cmp DWORD PTR [rcx],0
 jne swmc_return
 cmp QWORD PTR [rcx+16],0
 jne swmc_return
 test r9d,r9d
 jnz swmc_bad
 lea r10,boom_stack_walk_mode_check_pool
 cmp r8,r10
 jne swmc_bad
 cmp DWORD PTR [r8],0434D5753h
 jne swmc_bad
 cmp DWORD PTR [r8+4],1
 jne swmc_bad
 cmp DWORD PTR [r8+8],32
 jne swmc_bad
 cmp DWORD PTR [r8+12],0
 jne swmc_bad
 cmp DWORD PTR [r8+28],0
 jne swmc_bad
 cmp DWORD PTR [r8+16],2
 jne swmc_return
 cmp DWORD PTR [r8+20],32
 jne swmc_return
 cmp DWORD PTR [r8+24],256
 jne swmc_return
 mov eax,1
swmc_return:
 ret
swmc_bad:
 mov DWORD PTR [rcx],7
 ret
boom_stack_walk_mode_check_service ENDP
