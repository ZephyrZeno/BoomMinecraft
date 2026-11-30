; Fixture VM metadata and controlled native Frame/initialization callbacks.
; No original Reflection Java initializer or Trace implementation is simulated.
option casemap:none
.data
ALIGN 8
PUBLIC boom_runtime_type_map
boom_runtime_type_map BYTE 64 DUP(0)
PUBLIC fixture643_reflection_initializations
fixture643_reflection_initializations DWORD 0
PUBLIC fixture643_trace_enters
fixture643_trace_enters DWORD 0
PUBLIC fixture643_trace_leaves
fixture643_trace_leaves DWORD 0
PUBLIC fixture643_trace_valid
fixture643_trace_valid DWORD 0
PUBLIC boom_class12445
boom_class12445 DWORD 0434C4153h,2,0,0
 QWORD OFFSET fixture643_reflection_init
 DWORD 12445,0
 QWORD 0,0,0,OFFSET fixture643_failure
PUBLIC boom_trace_pool
boom_trace_pool QWORD 0
ALIGN 8
fixture643_reflection_type DWORD 054595045h,1,1,0
 QWORD 0,0
 DWORD 0,0
PUBLIC boom_trace_method117034
boom_trace_method117034 DWORD 117034,32
 QWORD OFFSET fixture643_reflection_type,0,0
.data?
fixture643_failure QWORD ?
.code
fixture643_reflection_init PROC
 inc DWORD PTR [fixture643_reflection_initializations]
 xor eax,eax
 ret
fixture643_reflection_init ENDP
PUBLIC boom_trace_enter
boom_trace_enter PROC
 inc DWORD PTR [fixture643_trace_enters]
 cmp DWORD PTR [r8],117034
 jne fixture643_trace_bad
 cmp DWORD PTR [r8+4],32
 jne fixture643_trace_bad
 cmp DWORD PTR [r9+12],1
 jne fixture643_trace_bad
 mov DWORD PTR [fixture643_trace_valid],1
 xor eax,eax
 ret
fixture643_trace_bad:
 mov DWORD PTR [r9],7
 mov eax,7
 ret
boom_trace_enter ENDP
PUBLIC boom_trace_leave
boom_trace_leave PROC
 inc DWORD PTR [fixture643_trace_leaves]
 xor eax,eax
 ret
boom_trace_leave ENDP
END
