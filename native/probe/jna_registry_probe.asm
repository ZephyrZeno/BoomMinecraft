; Exercise the CPU reader against Win32 without a JVM or Java heap.
option casemap:none
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN ExitProcess:PROC
JRG_OWNER_TEST EQU 1
include jna_registry.asm.inc

.const
cpu WORD 72,65,82,68,87,65,82,69,92,68,69,83,67,82,73,80,84,73,79,78,92,83,121,115,116,101,109,92,67,101,110,116,114,97,108,80,114,111,99,101,115,115,111,114,0
CPU_SIZE EQU ($-cpu)
cpu_branch WORD 72,65,82,68,87,65,82,69,92,68,69,83,67,82,73,80,84,73,79,78,92,83,121,115,116,101,109,92,67,101,110,116,114,97,108,80,114,111,99,101,115,115,111,114,92,0
BRANCH_SIZE EQU ($-cpu_branch)
child WORD 104,97,114,100,119,97,114,101,92,100,101,115,99,114,105,112,116,105,111,110,92,115,121,115,116,101,109,92,99,101,110,116,114,97,108,112,114,111,99,101,115,115,111,114,92,48,0
CHILD_SIZE EQU ($-child)
wrong WORD 104,97,114,100,119,97,114,101,92,100,101,115,99,114,105,112,116,105,111,110,92,115,121,115,116,101,109,92,99,101,110,116,114,97,108,112,114,111,99,101,115,115,111,114,92,46,46,0
WRONG_SIZE EQU ($-wrong)
partial WORD 82,101,103,79,112,101,110,75,101,121,69,120,87,65,0
.data
key QWORD 0
stage DWORD 1
children DWORD 0
longest DWORD 0
name_units DWORD 256
key_name WORD 256 DUP(0)
guard DWORD 12345678h
TRY_OPEN MACRO root, stem, width, access
 inc stage
 lea rax,key
 mov [rsp+32],rax
 mov rcx,root
 lea rdx,stem
 mov r8d,width
 mov r9d,access
 call jrg_open
ENDM
DENY MACRO root, stem, width, access
 TRY_OPEN root, stem, width, access
 cmp edx,20
 jne failed
 cmp key,0
 jne failed
 cmp jrg_open_calls,0
 jne failed
ENDM

.code
check_registry PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lea rcx,partial
 mov edx,13
 call jrg_lookup
 cmp eax,1
 jne failed
 lea rcx,partial
 mov edx,14
 call jrg_lookup
 test eax,eax
 jnz failed
 lea rcx,partial
 mov edx,12
 call jrg_lookup
 test eax,eax
 jnz failed
 lea rcx,child
 mov edx,CHILD_SIZE
 call jrg_allowed
 cmp eax,1
 jne failed
 DENY 80000001h,cpu,CPU_SIZE,20019h
 DENY 80000002h,cpu,CPU_SIZE,2001Bh
 DENY 80000002h,cpu,CPU_SIZE,20319h
 DENY 80000002h,cpu,CPU_SIZE-1,20019h
 DENY 80000002h,cpu,CPU_SIZE-2,20019h
 DENY 80000002h,wrong,WRONG_SIZE,20019h
 TRY_OPEN 80000002h,cpu,CPU_SIZE,20019h
 or eax,edx
 jnz failed
 cmp key,0
 je failed
 inc stage
 mov rcx,key
 call jrg_slot
 test rax,rax
 jz failed
 mov rcx,key
 lea rdx,children
 lea r8,longest
 call jrg_query
 test eax,eax
 jnz failed
 cmp children,0
 je failed
 cmp longest,255
 ja failed
 inc stage
 mov rcx,key
 xor edx,edx
 lea r8,key_name
 lea r9,name_units
 call jrg_enum
 test eax,eax
 jnz failed
 cmp name_units,0
 je failed
 mov eax,longest
 cmp name_units,eax
 ja failed
 cmp guard,12345678h
 jne failed
 inc stage
 mov rcx,key
 call jrg_slot
 test rax,rax
 jz failed
 mov rcx,rax
 call jrg_close
 test eax,eax
 jnz failed
 mov rcx,key
 call jrg_slot
 test rax,rax
 jnz failed
 cmp jrg_live,0
 jne failed
 TRY_OPEN 0FFFFFFFF80000002h,cpu_branch,BRANCH_SIZE,20019h
 or eax,edx
 jnz failed
 TRY_OPEN 80000002h,cpu,CPU_SIZE,20019h
 or eax,edx
 jnz failed
 cmp jrg_live,2
 jne failed
 call boom_jna_registry_drain
 test eax,eax
 jnz failed
 call boom_jna_registry_drain
 test eax,eax
 jnz failed
 cmp jrg_drained,2
 jne failed
 cmp jrg_closed,3
 jne failed
 cmp jrg_live,0
 jne failed
 cmp jrg_open_errors,0
 jne failed
 cmp jrg_rejected_keys,6
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
 int 3
check_registry ENDP
END
