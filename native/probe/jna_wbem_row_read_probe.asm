; Exercise live, pending and retired rows without invoking an interface.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN ExitProcess:PROC
.data
ALIGN 8
jwn_head QWORD OFFSET node_a
node_a QWORD OFFSET node_b, OFFSET row_a, 0
node_b QWORD 0, OFFSET row_b, 0
row_a QWORD OFFSET table_a
row_b QWORD OFFSET table_b
table_a QWORD 4 DUP(0), OFFSET get_a
table_b QWORD 4 DUP(0), OFFSET get_b
get_a QWORD 0
get_b QWORD 0
jwn_live DWORD 2
jwn_published DWORD 2
jwn_readbacks DWORD 2
jwn_stage DWORD 0
jwn_drain_thread DWORD 0
jwn_thread DWORD 0
jco_owner DWORD 0
jco_outstanding DWORD 1
jco_closed DWORD 0
jco_active DWORD 0
stage DWORD 1
include jna_wbem_row_read.asm.inc

FOUND MACRO key, expected
 lea rcx,key
 call boom_jna_wbem_row_read
 lea rdx,expected
 cmp rax,rdx
 jne failed
ENDM
REFUSE MACRO key
 lea rcx,key
 call boom_jna_wbem_row_read
 test rax,rax
 jnz failed
ENDM
.code
PUBLIC check_wbem_row_read
check_wbem_row_read PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jwn_thread,eax
 mov jco_owner,eax
 FOUND row_a,table_a
 FOUND table_a+32,get_a
 FOUND row_b,table_b
 FOUND table_b+32,get_b
 mov stage,2
 mov ecx,8
 call boom_jna_wbem_row_read
 test rax,rax
 jnz failed
 REFUSE table_a+16
 REFUSE table_b+24
 REFUSE table_b+40
 REFUSE row_a+1
 xor ecx,ecx
 call boom_jna_wbem_row_read
 test rax,rax
 jnz failed
 inc jwn_thread
 REFUSE row_a
 dec jwn_thread
 inc jco_owner
 REFUSE table_b+32
 dec jco_owner
 inc jco_active
 REFUSE row_a
 dec jco_active
 inc jco_closed
 REFUSE row_b
 dec jco_closed
 dec jco_outstanding
 REFUSE row_a
 inc jco_outstanding
 inc jwn_drain_thread
 REFUSE table_b+32
 dec jwn_drain_thread
 inc jwn_stage
 REFUSE row_b
 dec jwn_stage
 mov stage,3
 dec jwn_published
 REFUSE row_a
 inc jwn_published
 inc jwn_readbacks
 REFUSE row_a
 mov jwn_readbacks,0
 REFUSE row_b
 mov jwn_readbacks,1
 mov QWORD PTR [node_a+16],8
 REFUSE row_a
 REFUSE table_a+32
 FOUND row_b,table_b
 mov QWORD PTR [node_a+16],0
 inc jwn_readbacks
 mov QWORD PTR [table_a+32],0
 REFUSE table_a+32
 mov stage,4
 lea rax,node_a
 mov [node_b],rax
 REFUSE row_b
 mov QWORD PTR [node_b],0
 dec jwn_live
 REFUSE row_a
 mov QWORD PTR [node_a],0
 REFUSE row_b
 REFUSE table_b+32
 dec jwn_live
 REFUSE row_a
 mov stage,5
 cmp jwr_tables,3
 jne failed
 cmp jwr_get_slots,2
 jne failed
 cmp jwr_wrong_thread,2
 jne failed
 cmp jwr_unmatched,7
 jne failed
 cmp jwr_broken,5
 jne failed
 cmp jwr_inactive,6
 jne failed
 cmp jwr_bad_key,2
 jne failed
 cmp jwr_pending,2
 jne failed
 cmp jwr_rejected,24
 jne failed
 cmp jwr_requests,29
 jne failed
 mov eax,jco_owner
 cmp jwr_thread,eax
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_wbem_row_read ENDP
END
