; A small owned list with distinct mock tables. Nothing read here
; may be invoked. Unowned addresses are used only as lookup keys.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN ExitProcess:PROC
.data
ALIGN 8
jwc_head QWORD OFFSET node_a
node_a QWORD OFFSET node_b, OFFSET object_a
node_b QWORD 0, OFFSET object_b
object_a QWORD OFFSET table_a
object_b QWORD OFFSET table_b
table_a QWORD 20 DUP(0), OFFSET value_a
table_b QWORD 20 DUP(0), OFFSET value_b
value_a QWORD 0
value_b QWORD 0
jwc_live DWORD 2
jwc_thread DWORD 0
jco_owner DWORD 0
jco_outstanding DWORD 1
jco_closed DWORD 0
jco_active DWORD 0
stage DWORD 1
include jna_services_read.asm.inc

MATCH_KEY MACRO key, expect
 lea rcx,key
 call boom_jna_services_read
 lea rdx,expect
 cmp rax,rdx
 jne failed
ENDM
REFUSE_KEY MACRO key
 lea rcx,key
 call boom_jna_services_read
 test rax,rax
 jnz failed
ENDM
.code
PUBLIC check_services_read
check_services_read PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jwc_thread,eax
 mov jco_owner,eax
 MATCH_KEY object_a,table_a
 MATCH_KEY table_a+160,value_a
 MATCH_KEY object_b,table_b
 MATCH_KEY table_b+160,value_b
 mov stage,2
 mov ecx,8
 call boom_jna_services_read
 test rax,rax
 jnz failed
 REFUSE_KEY table_a+16
 REFUSE_KEY table_b+152
 REFUSE_KEY table_b+168
 REFUSE_KEY object_a+1
 inc jwc_thread
 REFUSE_KEY object_a
 dec jwc_thread
 inc jco_owner
 REFUSE_KEY table_b+160
 dec jco_owner
 inc jco_active
 REFUSE_KEY table_a+160
 dec jco_active
 inc jco_closed
 REFUSE_KEY object_b
 dec jco_closed
 dec jco_outstanding
 REFUSE_KEY object_b
 inc jco_outstanding
 mov stage,3
 mov QWORD PTR [table_a+160],0
 REFUSE_KEY table_a+160
 dec jwc_live
 REFUSE_KEY object_b
 mov QWORD PTR [node_a],0
 REFUSE_KEY object_b
 REFUSE_KEY table_b+160
 mov stage,4
 cmp jqr_tables,2
 jne failed
 cmp jqr_queries,2
 jne failed
 cmp jqr_wrong_thread,2
 jne failed
 cmp jqr_unmatched,6
 jne failed
 cmp jqr_broken,2
 jne failed
 cmp jqr_inactive,3
 jne failed
 cmp jqr_bad_key,1
 jne failed
 cmp jqr_rejected,14
 jne failed
 cmp jqr_requests,18
 jne failed
 mov eax,jco_owner
 cmp jqr_thread,eax
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_services_read ENDP
END
