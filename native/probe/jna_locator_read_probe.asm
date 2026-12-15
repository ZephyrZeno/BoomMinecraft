; Test the real lookup with two controlled records. Targets are data markers.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN GetCurrentThreadId:PROC
.data
ALIGN 8
jco_owner DWORD 0
jco_closed DWORD 0
jco_outstanding DWORD 1
jco_active DWORD 0
jwl_live DWORD 2
jwl_thread DWORD 0
jwl_head QWORD OFFSET node1
node1 QWORD OFFSET node2,OFFSET obj1
node2 QWORD 0,OFFSET obj2
obj1 QWORD OFFSET table1
obj2 QWORD OFFSET table2
table1 QWORD 8,16,24,32
table2 QWORD 40,48,56,64
JLR_CONNECT_SLOT EQU 3
include jna_locator_read.asm.inc
READ_KEY MACRO key, expected
 lea rcx,key
 call boom_jna_locator_read
 cmp rax,expected
 jne failed
ENDM
.code
PUBLIC check_locator
check_locator PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jwl_thread,eax
 lea rcx,obj2
 call boom_jna_locator_read
 lea rdx,table2
 cmp rax,rdx
 jne failed
 READ_KEY table1+24,32
 READ_KEY table2+24,64
 READ_KEY table1+16,0
 READ_KEY table2+25,0
 READ_KEY table2,0
 mov ecx,8
 call boom_jna_locator_read
 test rax,rax
 jnz failed
 inc jco_owner
 READ_KEY obj2,0
 dec jco_owner
 inc jco_closed
 READ_KEY obj1,0
 dec jco_closed
 inc jco_active
 READ_KEY table1+24,0
 dec jco_active
 dec jco_outstanding
 READ_KEY obj1,0
 inc jco_outstanding
 mov QWORD PTR [node1],0
 dec jwl_live
 READ_KEY obj2,0
 READ_KEY table2+24,0
 mov QWORD PTR [table1+24],0
 READ_KEY table1+24,0
 mov jwl_head,0
 READ_KEY obj1,0
 cmp jlr_requests,15
 jne failed
 cmp jlr_tables,1
 jne failed
 cmp jlr_methods,2
 jne failed
 cmp jlr_rejected,12
 jne failed
 cmp jlr_wrong_owner,1
 jne failed
 cmp jlr_inactive,3
 jne failed
 cmp jlr_unknown,6
 jne failed
 cmp jlr_inconsistent,2
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
check_locator ENDP
END
