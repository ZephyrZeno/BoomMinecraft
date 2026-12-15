; Isolated adapter test with a strict Win64 callee. The original entry
; integration runs independently with the real Ole32 import.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN ExitProcess:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN WakeAllConditionVariable:PROC
JWC_PEER EQU 0
JII_I32 EQU 0
.data
ALIGN 8
jsl_lock QWORD 0
jsym_idle QWORD 0
reader QWORD 0
jsl_busy DWORD 0
jco_owner DWORD 0
jco_active DWORD 0
jco_closed DWORD 0
jco_outstanding DWORD 1
jwc_thread DWORD 0
jwc_live DWORD 2
invoked DWORD 0
bad DWORD 0
stage DWORD 1
ALIGN 8
service QWORD 0
peer QWORD OFFSET service
tail_node QWORD 0,OFFSET service
first_node QWORD OFFSET tail_node,9
jwc_head QWORD OFFSET first_node
ctx QWORD 4 DUP(0)
boom_heap_ptr QWORD 0
boom_runtime_type_map QWORD 0
JII_ARGS QWORD 0
JII_INTEGER QWORD 0
JWC_POINTER QWORD 0
ten QWORD 10
zero QWORD 0
three QWORD 3
DWORD 0,8
QWORD 64,0
params QWORD OFFSET peer,OFFSET ten,OFFSET zero,0,OFFSET three,OFFSET three,0,OFFSET zero
include jna_proxy_blanket.asm.inc

.code
boom_heap_contains PROC
 lea rcx,params
 cmp rdx,rcx
 sete al
 movzx eax,al
 ret
boom_heap_contains ENDP
boom_runtime_type PROC
 lea rax,JII_ARGS
 ret
boom_runtime_type ENDP
jil_object PROC
 lea rax,peer
 cmp rcx,rax
 jne integer_type
 lea rax,JWC_POINTER
 jmp match_type
integer_type:
 lea rax,JII_INTEGER
match_type:
 cmp rdx,rax
 mov rax,rcx
 je checked_type
 xor eax,eax
checked_type:
 ret
jil_object ENDP
GetProcAddress PROC
 lea rax,jpb_symbol
 cmp rdx,rax
 jne missing
 cmp rcx,42
 jne missing
 lea rax,CoSetProxyBlanket
 ret
missing:
 xor eax,eax
 ret
GetProcAddress ENDP
CoSetProxyBlanket PROC
 inc invoked
 lea rax,service
 cmp rcx,rax
 jne wrong
 cmp edx,10
 jne wrong
 or r8,r9
 jnz wrong
 cmp QWORD PTR [rsp+40],3
 jne wrong
 cmp QWORD PTR [rsp+48],3
 jne wrong
 mov rax,[rsp+56]
 or rax,[rsp+64]
 jnz wrong
 cmp jco_active,1
 jne wrong
 cmp jsl_lock,0
 jne wrong
 cmp reader,1
 jne wrong
 cmp jsl_busy,1
 jne wrong
 mov eax,080040005h
 ret
wrong:
 inc bad
 xor eax,eax
 ret
CoSetProxyBlanket ENDP

TRY_CALL MACRO target, status, hr
 lea rcx,jsl_lock
 call AcquireSRWLockExclusive
 inc reader
 inc jsl_busy
 mov QWORD PTR [ctx],0
 lea rcx,ctx
 lea rdx,params
 lea r8,target
 mov r9d,42
 lea rax,reader
 mov [rsp+32],rax
 call boom_jna_proxy_blanket
 cmp eax,hr
 jne failed
 cmp DWORD PTR [ctx],status
 jne failed
 cmp jsl_lock,0
 jne failed
 cmp reader,0
 jne failed
 cmp jsl_busy,0
 jne failed
ENDM
PUBLIC check_blanket
check_blanket PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jwc_thread,eax
 mov jco_owner,eax
 inc jco_active
 TRY_CALL CoSetProxyBlanket,20,0
 cmp jco_active,1
 jne failed
 dec jco_active
 inc jwc_thread
 TRY_CALL CoSetProxyBlanket,20,0
 dec jwc_thread
 inc jco_closed
 TRY_CALL CoSetProxyBlanket,20,0
 dec jco_closed
 TRY_CALL service,7,0
 mov stage,2
 dec DWORD PTR [params-20]
 TRY_CALL CoSetProxyBlanket,20,0
 inc DWORD PTR [params-20]
 inc QWORD PTR [params+48]
 TRY_CALL CoSetProxyBlanket,20,0
 dec QWORD PTR [params+48]
 dec jwc_live
 TRY_CALL CoSetProxyBlanket,20,0
 inc jwc_live
 inc peer
 TRY_CALL CoSetProxyBlanket,20,0
 dec peer
 inc three
 TRY_CALL CoSetProxyBlanket,20,0
 dec three
 cmp jpb_rejected_at,12
 jne failed
 cmp invoked,0
 jne failed
 mov stage,3
 TRY_CALL CoSetProxyBlanket,0,080040005h
 cmp invoked,1
 jne failed
 cmp bad,0
 jne failed
 cmp jpb_requests,10
 jne failed
 cmp jpb_completed,1
 jne failed
 cmp jpb_invalid,1
 jne failed
 cmp jpb_unsupported,8
 jne failed
 cmp jpb_failed,1
 jne failed
 cmp jpb_last_hresult,080040005h
 jne failed
 cmp jco_active,0
 jne failed
 cmp jwc_live,2
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_blanket ENDP
END
