; Exercise the real list and vtable code with controlled IUnknown peers.
option casemap:none
EXTERN GetCurrentThreadId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN ExitProcess:PROC
JRL_RELEASE_SLOT EQU 2
.data
ALIGN 8
jco_owner DWORD 0
jco_active DWORD 0
jco_closed DWORD 0
jco_outstanding DWORD 1
jwg_live DWORD 0
bad DWORD 0
jwg_head QWORD 0
step DWORD 1
calls DWORD 0
table_a QWORD 0,0,OFFSET release_a,0
table_b QWORD 0,0,OFFSET release_b,0
row_a QWORD OFFSET table_a
row_b QWORD OFFSET table_b
enum_a QWORD OFFSET table_a
service_a QWORD OFFSET table_a
OWNER_FIELDS MACRO prefix
 ALIGN 8
 prefix&_head QWORD 0
 prefix&_live DWORD 0
 prefix&_thread DWORD 0
 prefix&_drain_thread DWORD 0
 prefix&_published DWORD 0
 prefix&_released DWORD 0
ENDM
OWNER_FIELDS jwn
OWNER_FIELDS jqx
OWNER_FIELDS jwc
include jna_wbem_release.asm.inc

ADD_NODE MACRO prefix,item
 call GetProcessHeap
 mov rcx,rax
 mov edx,8
 mov r8d,24
 call HeapAlloc
 test rax,rax
 jz failed
 lea rcx,item
 mov [rax+8],rcx
 mov rcx,prefix&_head
 mov [rax],rcx
 mov prefix&_head,rax
 inc prefix&_published
 inc prefix&_live
ENDM

READ_SLOT MACRO slot_addr,peer
 inc step
 lea rcx,slot_addr
 call boom_jna_wbem_release_read
 IFIDNI <peer>,<none>
  test rax,rax
  jnz failed
 ELSE
  lea rdx,peer
  cmp rax,rdx
  jne failed
 ENDIF
ENDM

CHECK_RELEASE MACRO receiver,peer,status,result
 inc step
 lea rcx,receiver
 lea rdx,peer
 call boom_jna_wbem_release
 cmp edx,status
 jne failed
 cmp eax,result
 jne failed
ENDM

.code
release_a PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 inc calls
 cmp jco_active,1
 jne unexpected
 lea rax,row_a
 cmp rcx,rax
 je check_row
 lea rax,enum_a
 cmp rcx,rax
 je check_enum
 lea rax,service_a
 cmp rcx,rax
 jne unexpected
 cmp jwc_head,0
 jne unexpected
 cmp jwc_live,0
 jne unexpected
 jmp released
check_enum:
 cmp jqx_head,0
 jne unexpected
 cmp jqx_live,0
 jne unexpected
 jmp released
check_row:
 cmp jwn_live,1
 jne unexpected
 mov rax,jwn_head
 cmp QWORD PTR [rax],0
 jne unexpected
 ; The receiver must be detached before a reentrant call.
 lea rcx,table_b+16
 call boom_jna_wbem_release_read
 test rax,rax
 jnz unexpected
 lea rcx,row_b
 lea rdx,release_b
 call boom_jna_wbem_release
 cmp edx,1
 jne unexpected
released:
 mov eax,080000001h
 jmp returned
unexpected:
 inc bad
 xor eax,eax
returned:
 add rsp,40
 ret
release_a ENDP
release_b PROC
 inc calls
 lea rax,row_b
 cmp rcx,rax
 jne wrong_b
 cmp jco_active,1
 jne wrong_b
 cmp jwn_head,0
 jne wrong_b
 cmp jwn_live,0
 jne wrong_b
 xor eax,eax
 ret
wrong_b:
 inc bad
 mov eax,1
 ret
release_b ENDP

check_release PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov jco_owner,eax
 mov jwn_thread,eax
 mov jqx_thread,eax
 mov jwc_thread,eax
 ADD_NODE jwn,row_a
 ADD_NODE jwn,row_b
 READ_SLOT table_a+8,none
 READ_SLOT table_a+16,release_a
 READ_SLOT table_a+24,none
 mov rax,jwn_head
 mov QWORD PTR [rax+16],8
 READ_SLOT table_b+16,none
 CHECK_RELEASE row_b,release_b,1,0
 mov rax,jwn_head
 mov QWORD PTR [rax+16],0
 inc jwn_thread
 CHECK_RELEASE row_b,release_b,1,0
 dec jwn_thread
 inc jco_owner
 READ_SLOT table_b+16,none
 dec jco_owner
 mov jco_closed,1
 CHECK_RELEASE row_b,release_b,1,0
 mov jco_closed,0
 mov jco_outstanding,0
 READ_SLOT table_b+16,none
 mov jco_outstanding,1
 mov jwn_drain_thread,1
 CHECK_RELEASE row_b,release_b,1,0
 mov jwn_drain_thread,0
 dec jwn_live
 CHECK_RELEASE row_b,release_b,1,0
 inc jwn_live
 mov jwg_live,1
 CHECK_RELEASE row_a,release_a,20,0
 mov jwg_live,0
 mov jwg_head,8
 CHECK_RELEASE row_a,release_a,20,0
 mov jwg_head,0
 CHECK_RELEASE row_a,release_b,20,0
 CHECK_RELEASE enum_a,release_a,1,0
 cmp calls,0
 jne failed
 ADD_NODE jqx,enum_a
 ADD_NODE jwc,service_a
 CHECK_RELEASE row_a,release_a,0,080000001h
 CHECK_RELEASE row_a,release_a,1,0
 READ_SLOT table_b+16,release_b
 CHECK_RELEASE row_b,release_b,0,0
 READ_SLOT table_b+16,none
 READ_SLOT table_a+16,release_a
 CHECK_RELEASE enum_a,release_a,0,080000001h
 CHECK_RELEASE enum_a,release_a,1,0
 READ_SLOT table_a+16,release_a
 CHECK_RELEASE service_a,release_a,0,080000001h
 READ_SLOT table_a+16,none
 CHECK_RELEASE service_a,release_a,1,0
 inc step
 cmp bad,0
 jne failed
 cmp calls,4
 jne failed
 cmp jwn_released,2
 jne failed
 cmp jqx_released,1
 jne failed
 cmp jwc_released,1
 jne failed
 cmp jir_reads,4
 jne failed
 cmp jir_requests,7
 jne failed
 cmp jir_completed,4
 jne failed
 cmp jir_refused,3
 jne failed
 cmp jir_busy,2
 jne failed
 cmp jir_wrong_peer,1
 jne failed
 cmp jir_heap_errors,0
 jne failed
 cmp jco_active,0
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,step
 call ExitProcess
check_release ENDP
END
