; Test-only ASM callbacks observe the valueOf ABI; no Java boxing is claimed.
option casemap:none
.data
ALIGN 8
PUBLIC fixture_box_entries
fixture_box_entries QWORD OFFSET fixture_box0,OFFSET fixture_box1,OFFSET fixture_box2,OFFSET fixture_box3
 QWORD OFFSET fixture_box4,OFFSET fixture_box5,OFFSET fixture_box6,OFFSET fixture_box7
PUBLIC fixture_last_bits
fixture_last_bits QWORD 0
PUBLIC fixture_last_kind
fixture_last_kind DWORD 0
PUBLIC fixture_box_calls
fixture_box_calls DWORD 0
PUBLIC fixture_box_mode
fixture_box_mode DWORD 0
PUBLIC fixture_box_token
fixture_box_token QWORD 0
.code
fixture_box0 PROC
 mov r8d,0
 jmp fixture_box
fixture_box0 ENDP
fixture_box1 PROC
 mov r8d,1
 jmp fixture_box
fixture_box1 ENDP
fixture_box2 PROC
 mov r8d,2
 jmp fixture_box
fixture_box2 ENDP
fixture_box3 PROC
 mov r8d,3
 jmp fixture_box
fixture_box3 ENDP
fixture_box4 PROC
 mov r8d,4
 jmp fixture_box
fixture_box4 ENDP
fixture_box5 PROC
 mov r8d,5
 jmp fixture_box
fixture_box5 ENDP
fixture_box6 PROC
 mov r8d,6
 jmp fixture_box
fixture_box6 ENDP
fixture_box7 PROC
 mov r8d,7
 jmp fixture_box
fixture_box7 ENDP
fixture_box PROC
 inc DWORD PTR [fixture_box_calls]
 mov DWORD PTR [fixture_last_kind],r8d
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [fixture_last_bits],rax
 cmp DWORD PTR [fixture_box_mode],1
 je fixture_box_throw
 cmp DWORD PTR [fixture_box_mode],2
 je fixture_box_pending
 cmp DWORD PTR [fixture_box_mode],3
 je fixture_box_null
 lea rax,fixture_box_token
 ret
fixture_box_throw:
 mov DWORD PTR [rcx],16
fixture_box_pending:
 lea rax,fixture_box_token
 mov QWORD PTR [rcx+16],rax
fixture_box_null:
 xor eax,eax
 ret
fixture_box ENDP
END
