; Exercise the read-only Win32 registry readers without a JVM or Java heap.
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
adapter_text WORD 72,97,114,100,119,97,114,101,73,110,102,111,114,109,97,116,105,111,110,46,65,100,97,112,116,101,114,83,116,114,105,110,103,0
ADAPTER_BYTES EQU ($-adapter_text)
description_text WORD 68,114,105,118,101,114,68,101,115,99,0
DESCRIPTION_BYTES EQU ($-description_text)
provider_text WORD 80,114,111,118,105,100,101,114,78,97,109,101,0
PROVIDER_BYTES EQU ($-provider_text)
driver_text WORD 68,114,105,118,101,114,86,101,114,115,105,111,110,0
DRIVER_BYTES EQU ($-driver_text)
vram64_text WORD 72,97,114,100,119,97,114,101,73,110,102,111,114,109,97,116,105,111,110,46,113,119,77,101,109,111,114,121,83,105,122,101,0
VRAM64_BYTES EQU ($-vram64_text)
vram32_text WORD 72,97,114,100,119,97,114,101,73,110,102,111,114,109,97,116,105,111,110,46,77,101,109,111,114,121,83,105,122,101,0
VRAM32_BYTES EQU ($-vram32_text)
.data
perf_os WORD 83,89,83,84,69,77,92,67,117,114,114,101,110,116,67,111,110,116,114,111,108,83,101,116,92,83,101,114,118,105
 WORD 99,101,115,92,80,101,114,102,79,83,92,80,101,114,102,111,114,109,97,110,99,101,0
PERF_OS_BYTES EQU ($-perf_os)
 WORD 0
perf_proc WORD 83,89,83,84,69,77,92,67,117,114,114,101,110,116,67,111,110,116,114,111,108,83,101,116,92,83,101,114,118,105
 WORD 99,101,115,92,80,101,114,102,80,114,111,99,92,80,101,114,102,111,114,109,97,110,99,101,0
PERF_PROC_BYTES EQU ($-perf_proc)
perf_disk WORD 83,89,83,84,69,77,92,67,117,114,114,101,110,116,67,111,110,116,114,111,108,83,101,116,92,83,101,114,118,105
 WORD 99,101,115,92,80,101,114,102,68,105,115,107,92,80,101,114,102,111,114,109,97,110,99,101,0
PERF_DISK_BYTES EQU ($-perf_disk)
disabled_text WORD 68,105,115,97,98,108,101,32,80,101,114,102,111,114,109,97,110,99,101,32,67,111,117,110,116,101,114,115,0
DISABLED_TEXT_BYTES EQU ($-disabled_text)
 WORD 0
; The final four extra words allow testing a complete device number in place.
display_root WORD 83,89,83,84,69,77,92,67,117,114,114,101,110,116,67,111,110,116,114,111,108,83,101,116,92,67,111,110,116,114,111,108,92,67,108,97,115,115,92
 WORD 123,52,100,51,54,101,57,54,56,45,101,51,50,53,45,49,49,99,101,45,98,102,99,49,45,48,56,48,48,50,98,101,49,48,51,49,56,125,92,0
DISPLAY_BYTES EQU ($-display_root)
 WORD 4 DUP(0)
DEVICE_BYTES EQU DISPLAY_BYTES+8
cpu_slot QWORD 0
display_slot QWORD 0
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

CHECK_NAME MACRO stem, width, expected, kind:=<JRG_CPU>
 inc stage
 lea rcx,stem
 mov edx,width
 mov r8d,kind
 call jrg_allowed_value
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
CHECK_COUNTER MACRO stem, width
 inc stage
 lea rcx,stem
 mov edx,width
 call jrg_allowed
 cmp eax,JRG_COUNTER
 jne failed
ENDM

; Windows may omit either the key or the value. Never seed the registry.
READ_COUNTER MACRO stem, width
 LOCAL unavailable, close_counter, checked
 TRY_OPEN 80000002h,stem,width,20019h
 test edx,edx
 jnz failed
 test eax,eax
 jnz unavailable
 mov rcx,key
 call jrg_slot
 test rax,rax
 jz failed
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],JRG_COUNTER
 jne failed
 mov value_size,0
 READ_VALUE disabled_text,0
 test edx,edx
 jnz failed
 test eax,eax
 jz close_counter
 cmp eax,2
 je close_counter
 cmp eax,5
 jne failed
close_counter:
 mov rcx,key
 call jrg_slot
 mov rcx,rax
 call jrg_close
 test eax,eax
 jnz failed
 cmp jrg_live,0
 jne failed
 jmp checked
unavailable:
 cmp eax,2
 je checked
 cmp eax,3
 je checked
 cmp eax,5
 jne failed
checked:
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
 DENY 80000002h,display_root,DISPLAY_BYTES,2001Bh
 DENY 80000001h,display_root,DISPLAY_BYTES,20019h
 DENY 80000002h,display_root,DISPLAY_BYTES-1,20019h
 DENY 80000002h,display_root,DISPLAY_BYTES-2,20019h
 ; Adjacent device class, embedded zero, wrong prefix, letter and separator.
 mov WORD PTR display_root[DISPLAY_BYTES-8],57
 DENY 80000002h,display_root,DISPLAY_BYTES,20019h
 mov WORD PTR display_root[DISPLAY_BYTES-8],56
 mov DWORD PTR display_root[DISPLAY_BYTES-2],00300030h
 mov DWORD PTR display_root[DISPLAY_BYTES+2],00320030h
 lea rcx,display_root
 mov edx,DEVICE_BYTES
 call jrg_allowed
 cmp eax,JRG_DISPLAY_DEVICE
 jne failed
 DENY 80000002h,display_root,DISPLAY_BYTES,20019h
 mov WORD PTR display_root[DISPLAY_BYTES],0
 DENY 80000002h,display_root,DEVICE_BYTES,20019h
 mov DWORD PTR display_root[DISPLAY_BYTES-2],00300031h
 DENY 80000002h,display_root,DEVICE_BYTES,20019h
 mov DWORD PTR display_root[DISPLAY_BYTES-2],00300030h
 mov WORD PTR display_root[DISPLAY_BYTES+2],65
 DENY 80000002h,display_root,DEVICE_BYTES,20019h
 mov WORD PTR display_root[DISPLAY_BYTES+2],92
 DENY 80000002h,display_root,DEVICE_BYTES,20019h
 mov WORD PTR display_root[DISPLAY_BYTES-2],0
 CHECK_COUNTER perf_os,PERF_OS_BYTES
 CHECK_COUNTER perf_proc,PERF_PROC_BYTES
 CHECK_COUNTER perf_disk,PERF_DISK_BYTES
 mov WORD PTR perf_os[0],115
 CHECK_COUNTER perf_os,PERF_OS_BYTES
 mov WORD PTR perf_os[0],83
 DENY 80000001h,perf_os,PERF_OS_BYTES,20019h
 DENY 80000002h,perf_os,PERF_OS_BYTES,2001Bh
 DENY 80000002h,perf_proc,PERF_PROC_BYTES-1,20019h
 DENY 80000002h,perf_disk,PERF_DISK_BYTES-2,20019h
 ; A real path followed by another UTF-16 unit is not an exact match.
 DENY 80000002h,perf_os,PERF_OS_BYTES+2,20019h
 mov WORD PTR perf_proc[68],88
 DENY 80000002h,perf_proc,PERF_PROC_BYTES,20019h
 mov WORD PTR perf_proc[68],80
 mov WORD PTR perf_disk[4],0
 DENY 80000002h,perf_disk,PERF_DISK_BYTES,20019h
 mov WORD PTR perf_disk[4],83
 mov WORD PTR perf_os[12],124
 DENY 80000002h,perf_os,PERF_OS_BYTES,20019h
 mov WORD PTR perf_os[12],92
 CHECK_NAME disabled_text,DISABLED_TEXT_BYTES,1,JRG_COUNTER
 CHECK_NAME disabled_text,DISABLED_TEXT_BYTES-2,0,JRG_COUNTER
 CHECK_NAME disabled_text,DISABLED_TEXT_BYTES+2,0,JRG_COUNTER
 CHECK_NAME disabled_text,DISABLED_TEXT_BYTES,0,JRG_CPU
 CHECK_NAME disabled_text,DISABLED_TEXT_BYTES,0,JRG_DISPLAY_DEVICE
 CHECK_NAME vendor_name,VENDOR_BYTES,0,JRG_COUNTER
 CHECK_NAME description_text,DESCRIPTION_BYTES,0,JRG_COUNTER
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
 CHECK_NAME adapter_text,ADAPTER_BYTES,1,JRG_DISPLAY_DEVICE
 CHECK_NAME description_text,DESCRIPTION_BYTES,2,JRG_DISPLAY_DEVICE
 CHECK_NAME provider_text,PROVIDER_BYTES,3,JRG_DISPLAY_DEVICE
 CHECK_NAME driver_text,DRIVER_BYTES,4,JRG_DISPLAY_DEVICE
 CHECK_NAME vram64_text,VRAM64_BYTES,5,JRG_DISPLAY_DEVICE
 CHECK_NAME vram32_text,VRAM32_BYTES,6,JRG_DISPLAY_DEVICE
 CHECK_NAME description_text,DESCRIPTION_BYTES-1,0,JRG_DISPLAY_DEVICE
 CHECK_NAME description_text,DESCRIPTION_BYTES-2,0,JRG_DISPLAY_DEVICE
 CHECK_NAME description_text,DESCRIPTION_BYTES,0,JRG_DISPLAY_ROOT
 CHECK_NAME description_text,DESCRIPTION_BYTES,0,JRG_CPU
 CHECK_NAME description_text,DESCRIPTION_BYTES,0,0
 CHECK_NAME mhz_name,MHZ_BYTES,0,JRG_DISPLAY_DEVICE
 CHECK_NAME other_name,OTHER_BYTES,0,JRG_DISPLAY_DEVICE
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
 cmp jrg_rejected_keys,24
 jne failed
 ; Keep both branches open. Closing one must not change the other's kind.
 TRY_OPEN 80000002h,cpu,CPU_SIZE,20019h
 or eax,edx
 jnz failed
 mov rcx,key
 call jrg_slot
 test rax,rax
 jz failed
 mov cpu_slot,rax
 TRY_OPEN 80000002h,display_root,DISPLAY_BYTES,20019h
 or eax,edx
 jnz failed
 mov rcx,key
 call jrg_slot
 test rax,rax
 jz failed
 mov display_slot,rax
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],JRG_DISPLAY_ROOT
 jne failed
 mov rcx,key
 lea rdx,children
 lea r8,longest
 call jrg_query
 test eax,eax
 jnz failed
 inc stage
 mov rcx,display_slot
 call jrg_close
 test eax,eax
 jnz failed
 mov rax,display_slot
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],0
 jne failed
 mov rax,cpu_slot
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],JRG_CPU
 jne failed
 TRY_OPEN 80000002h,child,CHILD_SIZE,20019h
 or eax,edx
 jnz failed
 mov rcx,key
 call jrg_slot
 cmp rax,display_slot
 jne failed
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],JRG_CPU
 jne failed
 call boom_jna_registry_drain
 test eax,eax
 jnz failed
 mov rax,cpu_slot
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],0
 jne failed
 mov rax,display_slot
 cmp QWORD PTR [rax+JRG_KIND_OFFSET],0
 jne failed
 cmp jrg_closed,7
 jne failed
 cmp jrg_live,0
 jne failed
 READ_COUNTER perf_os,PERF_OS_BYTES
 READ_COUNTER perf_proc,PERF_PROC_BYTES
 READ_COUNTER perf_disk,PERF_DISK_BYTES
 cmp jrg_open_calls,10
 jne failed
 mov eax,jrg_opened
 cmp eax,jrg_closed
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
 int 3
check_registry ENDP
END
