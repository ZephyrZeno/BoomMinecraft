; Synthetic JDK call stack and compact strings. No input files or real game code.
EXTERN GetCurrentThreadId:PROC
EXTERN ExitProcess:PROC
PF_STOP EQU 11
.data
ALIGN 8
owner_tid DWORD 0
report_gate DWORD 0
stop_id DWORD 0
loads DWORD 0
exports_ok DWORD 1
case_id DWORD 0
ctx DWORD 0,33,44,1,0,0,0,0
boom_trace_pool QWORD 0
boom_trace_method40 QWORD 0
sys_method DWORD 41,0,0,0,0,4
builder_method DWORD 52,0,0,0,0,5
sys_frame DWORD 04652414Dh,0
 QWORD OFFSET builder_frame, OFFSET sys_method,0,OFFSET ctx
builder_frame DWORD 04652414Dh,0
 QWORD 0,OFFSET builder_method,0,OFFSET ctx
boom_heap_ptr QWORD 0
boom_runtime_type_map QWORD 0
boom_provider_module_definitions_pool BYTE 52 DUP(0)
 DWORD 1
boom_dynamic_module_records DWORD 1,0,10,1
 QWORD OFFSET module_key,0
module_key WORD 106,100,107,46,112,114,111,120,121,49
ALIGN 8
boom_java_class_pool DWORD 0,0,0,3
 QWORD OFFSET roots,OFFSET types,0,0,0,OFFSET loaders,OFFSET modules,0
 DWORD 0,3,2,0,0,8
 QWORD 0,0,0,OFFSET module_loaders
roots QWORD 0,0,0
loaders QWORD 0,0,0
modules QWORD 0,OFFSET module
module_loaders DWORD 0,0
module QWORD 0,OFFSET module_name
types BYTE 96 DUP(0)
type_record QWORD 0,0
 DWORD 0,1,0,0,0,0,0,0
class_state DWORD 0,0,0,0
mirror QWORD 0,OFFSET module

; Nominal type, length and tag in a fixture header.
 QWORD 3,0,0
module_name QWORD OFFSET module_bytes,0
 QWORD 4,10,264
module_bytes BYTE "jdk.proxy1"
ALIGN 8
 QWORD 3,0,0
proxy_name QWORD OFFSET proxy_bytes,0
 QWORD 4,18,264
proxy_bytes BYTE "jdk.proxy1.$Proxy0"
ALIGN 8
 QWORD 3,0,0
proxy_source QWORD OFFSET source_bytes,0
 QWORD 4,17,264
source_bytes BYTE "__dynamic_proxy__"
ALIGN 8
 QWORD 4,18,264
definition BYTE 12,34,0CAh,0FEh,0BAh,0BEh,0,0,0,65,8 DUP(0)
ALIGN 8
argv QWORD 0,OFFSET proxy_name,OFFSET definition,2,16,0,OFFSET proxy_source
expected DWORD 059585250h,1,0,18
 BYTE "jdk.proxy1.$Proxy0",0CAh,0FEh,0BAh,0BEh,0,0,0,65,8 DUP(0)
ALIGN 8
hf_report DWORD 18 DUP(0)
hf_capture BYTE 65535 DUP(0)

.code
boom_trace_head PROC
 lea rax,sys_frame
 ret
boom_trace_head ENDP
boom_heap_contains PROC
 xor eax,eax
 test rdx,rdx
 setnz al
 ret
boom_heap_contains ENDP
boom_runtime_row PROC
 lea rax,[rcx-40]
 ret
boom_runtime_row ENDP
boom_module_definitions_is_exported PROC
 mov eax,exports_ok
 ret
boom_module_definitions_is_exported ENDP
boom_trace_enter PROC
 xor eax,eax
 ret
boom_trace_enter ENDP
boom_trace_leave PROC
 xor eax,eax
 ret
boom_trace_leave ENDP
boom_java_class_load PROC
 inc loads
 xor eax,eax
 cmp r8d,2
 jne bad_type
 lea rax,mirror
 mov QWORD PTR [roots+16],rax
bad_type:
 ret
boom_java_class_load ENDP
boom_unresolved PROC
 mov stop_id,r10d
 xor eax,eax
 ret
boom_unresolved ENDP

@CHECKS@
@KERNEL@

request MACRO
 inc case_id
 mov stop_id,0
 lea rcx,ctx
 lea rdx,argv
 call pf_define
ENDM

reject MACRO
 request
 cmp stop_id,PF_STOP
 jne failed
 cmp DWORD PTR [hf_report+4],0
 jne failed
 cmp DWORD PTR [hf_report+16],0
 jne failed
 cmp loads,0
 jne failed
ENDM

verify_proxy PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetCurrentThreadId
 mov owner_tid,eax
 inc builder_method
 reject
 dec builder_method
 mov BYTE PTR [source_bytes+4],0
 reject
 mov BYTE PTR [source_bytes+4],"n"
 mov QWORD PTR [argv+40],1
 reject
 mov QWORD PTR [argv+40],0
 mov QWORD PTR [argv],1
 reject
 mov QWORD PTR [argv],0
 mov QWORD PTR [argv+24],-1
 reject
 mov QWORD PTR [argv+24],2
 mov QWORD PTR [argv+32],17
 reject
 mov QWORD PTR [argv+32],16
 mov exports_ok,0
 reject
 mov exports_ok,1
 mov DWORD PTR [boom_dynamic_module_records],0
 reject
 mov DWORD PTR [boom_dynamic_module_records],1
 mov DWORD PTR [module_loaders+4],1
 reject
 mov DWORD PTR [module_loaders+4],0
 inc BYTE PTR [module_bytes+9]
 reject
 dec BYTE PTR [module_bytes+9]
 or DWORD PTR [type_record+24],2
 reject
 and DWORD PTR [type_record+24],-3
 mov DWORD PTR [class_state+8],1
 reject
 mov DWORD PTR [class_state+8],0
 mov QWORD PTR [roots+16],1
 reject
 mov QWORD PTR [roots+16],0

 ; Correct identity but changed bytes must produce an unclaimed request.
 inc BYTE PTR [definition+17]
 request
 cmp stop_id,PF_STOP
 jne failed
 cmp DWORD PTR [hf_report+4],50
 jne failed
 cmp BYTE PTR [hf_capture+49],1
 jne failed
 cmp DWORD PTR [hf_report+16],0
 jne failed
 cmp loads,0
 jne failed
 dec BYTE PTR [definition+17]
 mov DWORD PTR [hf_report+4],0

 request
 lea rdx,mirror
 cmp rax,rdx
 jne failed
 cmp stop_id,0
 jne failed
 cmp loads,1
 jne failed
 cmp DWORD PTR [ctx+12],1
 jne failed
 cmp DWORD PTR [hf_report+16],128
 jne failed
 cmp DWORD PTR [class_state+8],0
 jne failed
 call pf_status
 cmp DWORD PTR [hf_report+20],0
 jne failed
 request
 cmp stop_id,PF_STOP
 jne failed
 cmp loads,1
 jne failed
 cmp DWORD PTR [hf_report+4],0
 jne failed
 mov DWORD PTR [class_state+8],3
 call pf_status
 cmp DWORD PTR [hf_report+20],0
 jne failed
 mov DWORD PTR [class_state+8],2
 call pf_status
 cmp DWORD PTR [hf_report+20],128
 jne failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,case_id
 call ExitProcess
 int 3
verify_proxy ENDP
END
