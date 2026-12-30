; Windows x64 process entry for the no-account client diagnostic.
; Java calls use Context32 in RCX and argument slots in RDX.
; Record the first failure. No missing implementation can return to Java.
option casemap:none
EXTERN boom_heap_create:PROC
EXTERN boom_class_ensure32:PROC
@EARLY_CLASSES@
EXTERN boom_heap_ptr:QWORD
EXTERN boom_java_string_literals_bind_heap:PROC
EXTERN boom_java_property_copy:PROC
EXTERN boom_java_vm_properties_pool:BYTE
EXTERN boom_trace_pool:BYTE
EXTERN boom_trace_head:PROC
EXTERN boom_typed_multi_new:PROC
EXTERN boom_t@ARRAY@:BYTE
EXTERN boom_m@PHASE1@:PROC
EXTERN boom_m@PHASE2@:PROC
EXTERN boom_m@PHASE3@:PROC
EXTERN boom_m@MAIN@:PROC
EXTERN WriteFile:PROC
EXTERN GetStdHandle:PROC
EXTERN ExitProcess:PROC

check_java MACRO
 cmp DWORD PTR [ctx],0
 jne java_error
 cmp QWORD PTR [ctx+16],0
 jne java_error
ENDM

.const
@STRINGS@
.data
ALIGN 8
ctx QWORD 4 DUP(0)
trace_ctx QWORD 4 DUP(0)
arg QWORD 0,0
argc64 QWORD @ARGC@
; magic, version, stage, exit, terminal index, context kind/pc/id,
; pending exception present, phase 2 return code, reserved
receipt DWORD 04D4F4F42h,2,10 DUP(0)
frames DWORD 512 DUP(0)
.code
PUBLIC boom_start
boom_start PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov ecx,@HEAP@
 call boom_heap_create
 test rax,rax
 jz host_error
 mov rcx,rax
 call boom_java_string_literals_bind_heap
 test eax,eax
 jz host_error

@EARLY_INIT@
 mov DWORD PTR [receipt+8],1
 lea rcx,ctx
 lea rdx,arg
 call boom_m@PHASE1@
 check_java

 mov DWORD PTR [receipt+8],2
 ; initPhase2(false,false), using the two zero-initialized argument slots.
 lea rcx,ctx
 lea rdx,arg
 call boom_m@PHASE2@
 mov DWORD PTR [receipt+36],eax
 check_java
 test eax,eax
 jnz phase_error

 mov DWORD PTR [receipt+8],3
 lea rcx,ctx
 lea rdx,arg
 call boom_m@PHASE3@
 check_java

 mov DWORD PTR [receipt+8],4
 mov rcx,boom_heap_ptr
 lea rdx,argc64
 lea r8,boom_t@ARRAY@
 cmp QWORD PTR [boom_java_vm_properties_pool+32],r8
 jne host_error
 mov r9d,1
 lea rax,ctx
 mov QWORD PTR [rsp+32],rax
 call boom_typed_multi_new
 check_java
 test rax,rax
 jz host_error
 mov arg,rax
@COPIES@
 mov DWORD PTR [receipt+8],5
 lea rcx,ctx
 lea rdx,arg
 call boom_m@MAIN@
 check_java
 mov ecx,89
 jmp finish
phase_error:
 mov ecx,90
 jmp finish
java_error:
 mov ecx,87
 jmp finish
host_error:
 mov ecx,88
finish:
 mov DWORD PTR [receipt+12],ecx
 add rsp,56
 jmp write_report
boom_start ENDP
boom_unresolved PROC PRIVATE
 mov DWORD PTR [receipt+12],86
 mov DWORD PTR [receipt+16],r10d
 jmp write_report
boom_unresolved ENDP
write_report PROC PRIVATE FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov eax,DWORD PTR [ctx]
 mov DWORD PTR [receipt+20],eax
 mov eax,DWORD PTR [ctx+4]
 mov DWORD PTR [receipt+24],eax
 mov eax,DWORD PTR [ctx+8]
 mov DWORD PTR [receipt+28],eax
 cmp QWORD PTR [ctx+16],0
 setne BYTE PTR [receipt+32]
 lea rcx,boom_trace_pool
 lea rdx,trace_ctx
 call boom_trace_head
 lea r10,frames
 mov r11d,128
walk:
 test rax,rax
 jz done
 cmp DWORD PTR [rax],04652414Dh
 jne done
 mov rcx,QWORD PTR [rax+16]
 test rcx,rcx
 jz done
 mov edx,DWORD PTR [rcx]
 mov DWORD PTR [r10],edx
 mov edx,DWORD PTR [rax+24]
 mov DWORD PTR [r10+4],edx
 mov edx,DWORD PTR [rcx+20]
 mov DWORD PTR [r10+8],edx
 mov DWORD PTR [r10+12],1
 add r10,16
 mov rax,QWORD PTR [rax+8]
 dec r11d
 jnz walk
done:
 mov ecx,-11
 call GetStdHandle
 mov rcx,rax
 lea rdx,receipt
 mov r8d,2096
 lea r9,[rsp+48]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov ecx,DWORD PTR [receipt+12]
 call ExitProcess
 int 3
write_report ENDP
