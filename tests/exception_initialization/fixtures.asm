; Test-only Java constructor substitutes. They are never linked into game images.
; Context32 is followed by fixture oop32/mode40/counters48,52,56.
PUBLIC fixture_initializer_constructor
PUBLIC fixture_missing_constructor
PUBLIC fixture_init_cause
PUBLIC fixture_throw_initializer
.code
fixture_constructor_fault PROC
 cmp QWORD PTR [rcx+40],1
 je fixture_raw
 mov rax,QWORD PTR [rcx+32]
 mov QWORD PTR [rcx+16],rax
 cmp QWORD PTR [rcx+40],5
 je fixture_raw_pending
 cmp QWORD PTR [rcx+40],3
 je fixture_pending_only
 mov DWORD PTR [rcx],16
 ret
fixture_raw:
 mov DWORD PTR [rcx],45057
 mov QWORD PTR [rcx+16],0
 jmp fixture_pending_only
fixture_raw_pending:
 mov DWORD PTR [rcx],45057
fixture_pending_only:
 xor eax,eax
 ret
fixture_constructor_fault ENDP

fixture_initializer_constructor PROC
 inc DWORD PTR [rcx+48]
 cmp QWORD PTR [rcx+40],4
 je fixture_initializer_ok
 cmp QWORD PTR [rcx+40],0
 jne fixture_constructor_fault
fixture_initializer_ok:
 mov rax,QWORD PTR [rdx]
 mov r10,QWORD PTR [rdx+8]
 mov QWORD PTR [rax+16],r10
 xor eax,eax
 ret
fixture_initializer_constructor ENDP

fixture_missing_constructor PROC
 inc DWORD PTR [rcx+48]
 cmp QWORD PTR [rcx+40],4
 je fixture_missing_ok
 cmp QWORD PTR [rcx+40],0
 jne fixture_constructor_fault
fixture_missing_ok:
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rax+16],rax
 xor eax,eax
 ret
fixture_missing_constructor ENDP

fixture_init_cause PROC
 inc DWORD PTR [rcx+52]
 cmp QWORD PTR [rcx+40],4
 je fixture_bad_return
 mov rax,QWORD PTR [rdx]
 mov r10,QWORD PTR [rdx+8]
 mov QWORD PTR [rax+16],r10
 ret
fixture_bad_return:
 xor eax,eax
 ret
fixture_init_cause ENDP

fixture_throw_initializer PROC
 inc DWORD PTR [rcx+56]
 mov rax,QWORD PTR [rcx+32]
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],rax
 ret
fixture_throw_initializer ENDP
