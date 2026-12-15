; Distinct descriptor states. The final QWORDs are deliberately invalid
; so following a cause-root pointer would fail the fixture.
option casemap:none
EXTERN ExitProcess:PROC
DESCRIPTOR MACRO item, id, state, kind, pc, uid, depth
 item DWORD 0434C4153h,2,state,0
 QWORD 1
 DWORD id,0,kind,pc,uid,depth
 QWORD 0,-1
ENDM
.const
ALIGN 8
DESCRIPTOR unstarted, 7, 0, 0, 0, 0, 0
DESCRIPTOR running, 10, 1, 0, 0, 0, 0
DESCRIPTOR done, 20, 2, 0, 0, 0, 0
DESCRIPTOR outer_class, 24, 3, 20, 212, 510, 3
DESCRIPTOR inner_class, 25, 3, 20, 8, 654, 9
DESCRIPTOR invalid, 26, 4, 0, 0, 0, 0
old_version DWORD 0434C4153h,1
bad_magic DWORD 0,2
slots QWORD OFFSET unstarted,OFFSET running,OFFSET done,OFFSET outer_class,OFFSET inner_class
 QWORD OFFSET invalid,OFFSET old_version,OFFSET bad_magic,0
.data
ALIGN 16
output_bytes BYTE 72 DUP(0ffh)
guard QWORD -1
include class_failure_collect.asm.inc
.code
PUBLIC check_class_failure
check_class_failure PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lea rcx,slots
 mov edx,9
 lea r8,output_bytes
 call boom_class_failure_collect
 cmp eax,72
 jne failed
 lea rcx,output_bytes
 cmp DWORD PTR [rcx],046494342h
 jne failed
 cmp DWORD PTR [rcx+4],1
 jne failed
 cmp DWORD PTR [rcx+8],9
 jne failed
 cmp DWORD PTR [rcx+12],1
 jne failed
 cmp DWORD PTR [rcx+16],1
 jne failed
 cmp DWORD PTR [rcx+20],1
 jne failed
 cmp DWORD PTR [rcx+24],2
 jne failed
 cmp DWORD PTR [rcx+28],4
 jne failed
 cmp DWORD PTR [rcx+32],24
 jne failed
 cmp DWORD PTR [rcx+36],20
 jne failed
 cmp DWORD PTR [rcx+40],212
 jne failed
 cmp DWORD PTR [rcx+44],510
 jne failed
 cmp DWORD PTR [rcx+48],3
 jne failed
 cmp DWORD PTR [rcx+52],25
 jne failed
 cmp DWORD PTR [rcx+56],20
 jne failed
 cmp DWORD PTR [rcx+60],8
 jne failed
 cmp DWORD PTR [rcx+64],654
 jne failed
 cmp DWORD PTR [rcx+68],9
 jne failed
 cmp guard,-1
 jne failed
 xor ecx,ecx
 xor edx,edx
 lea r8,output_bytes
 call boom_class_failure_collect
 cmp eax,32
 jne failed
 lea rcx,output_bytes
 mov rax,[rcx+8]
 or rax,[rcx+16]
 or rax,[rcx+24]
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
check_class_failure ENDP
END
