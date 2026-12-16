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
vendor_name WORD 86,101,110,100,111,114,73,100,101,110,116,105,102,105,101,114,0
VENDOR_BYTES EQU ($-vendor_name)
mhz_name WORD 126,77,72,122,0
MHZ_BYTES EQU ($-mhz_name)
other_name WORD 79,116,104,101,114,0
OTHER_BYTES EQU ($-other_name)
embedded WORD 126,77,72,122,0,65,0
EMBEDDED_BYTES EQU ($-embedded)
query_symbol WORD 82,101,103,81,117,101,114,121,86,97,108,117,101,69,120,87,0
.data
value_type DWORD 0
value_size DWORD 0
expected_size DWORD 0
value_data BYTE 256 DUP(0)
value_end DWORD 12345678h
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

CHECK_NAME MACRO stem, width, expected
 inc stage
 lea rcx,stem
 mov edx,width
 call jrg_cpu_value
 cmp eax,expected
 jne failed
ENDM
READ_VALUE MACRO stem, capacity
 inc stage
 IF capacity EQ 0
  xor eax,eax
 ELSE
  lea rax,value_data
 ENDIF
 mov [rsp+32],rax
 mov QWORD PTR [rsp+40],capacity
 mov rcx,key
 lea rdx,stem
 lea r8,value_type
 lea r9,value_size
 call jrg_value
ENDM

.code
check_registry PROC FRAME
 sub rsp,56
 .allocstack 56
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
 lea rcx,query_symbol
 mov edx,16
 call jrg_lookup
 cmp eax,5
 jne failed
 CHECK_NAME vendor_name,VENDOR_BYTES,1
 CHECK_NAME mhz_name,MHZ_BYTES,4
 CHECK_NAME vendor_name,VENDOR_BYTES-1,0
 CHECK_NAME vendor_name,VENDOR_BYTES-2,0
 CHECK_NAME other_name,OTHER_BYTES,0
 CHECK_NAME embedded,EMBEDDED_BYTES,0
 TRY_OPEN 80000002h,child,CHILD_SIZE,20019h
 or eax,edx
 jnz failed
 mov value_size,0FFFFFFFFh
 READ_VALUE vendor_name,0
 or eax,edx
 jnz failed
 cmp value_type,1
 jne failed
 mov eax,value_size
 cmp eax,2
 jbe failed
 cmp eax,256
 ja failed
 mov expected_size,eax
 READ_VALUE vendor_name,1
 cmp edx,20
 jne failed
 cmp jrg_value_reads,0
 jne failed
 cmp jrg_bad_spans,1
 jne failed
 mov value_size,1
 READ_VALUE vendor_name,1
 test edx,edx
 jnz failed
 cmp eax,234
 jne failed
 mov eax,expected_size
 cmp value_size,eax
 jne failed
 READ_VALUE vendor_name,256
 or eax,edx
 jnz failed
 mov eax,expected_size
 cmp value_size,eax
 jne failed
 cmp value_type,1
 jne failed
 cmp WORD PTR value_data,0
 je failed
 cmp value_end,12345678h
 jne failed
 READ_VALUE mhz_name,0
 or eax,edx
 jnz failed
 cmp value_size,4
 jne failed
 cmp value_type,4
 jne failed
 mov DWORD PTR value_data,0
 mov DWORD PTR value_data[4],12345678h
 READ_VALUE mhz_name,4
 or eax,edx
 jnz failed
 cmp DWORD PTR value_data,0
 je failed
 cmp DWORD PTR value_data[4],12345678h
 jne failed
 cmp jrg_value_sizes,2
 jne failed
 cmp jrg_size_success,2
 jne failed
 cmp jrg_value_reads,3
 jne failed
 cmp jrg_read_success,2
 jne failed
 cmp jrg_value_more_data,1
 jne failed
 mov rcx,key
 call jrg_slot
 test rax,rax
 jz failed
 mov rcx,rax
 call jrg_close
 test eax,eax
 jnz failed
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
 cmp jrg_closed,4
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
