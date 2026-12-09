; Controlled canonical-Class and trace peers. Never linked into a game image.
.data
ALIGN 8
PUBLIC test_typeid_kind
PUBLIC test_typeid_pending
PUBLIC test_ensure_kind
PUBLIC test_enter_kind
PUBLIC test_enter_pending
PUBLIC test_leave_kind
PUBLIC test_leave_pending
PUBLIC test_enters
PUBLIC test_leaves
PUBLIC test_trace_bad
test_typeid_kind QWORD 0
test_typeid_pending QWORD 0
test_ensure_kind QWORD 0
test_enter_kind QWORD 0
test_enter_pending QWORD 0
test_leave_kind QWORD 0
test_leave_pending QWORD 0
test_enters QWORD 0
test_leaves QWORD 0
test_trace_bad QWORD 0
.code
PUBLIC boom_java_class_typeid
boom_java_class_typeid PROC
 mov eax,DWORD PTR [test_typeid_kind]
 mov r10,QWORD PTR [test_typeid_pending]
 test eax,eax
 jnz sbnt_typeid_failure
 test r10,r10
 jnz sbnt_typeid_failure
 test r8,r8
 jz sbnt_typeid_null
 mov eax,DWORD PTR [r8]
 ret
sbnt_typeid_null:
 mov DWORD PTR [rcx],2
 mov eax,-1
 ret
sbnt_typeid_failure:
 mov DWORD PTR [rcx],eax
 mov QWORD PTR [rcx+16],r10
 mov eax,-1
 ret
boom_java_class_typeid ENDP
PUBLIC boom_class_ensure32
boom_class_ensure32 PROC
 mov eax,DWORD PTR [test_ensure_kind]
 test eax,eax
 jz sbnt_ensure_done
 mov DWORD PTR [rdx],eax
sbnt_ensure_done:
 ret
boom_class_ensure32 ENDP
PUBLIC boom_trace_enter
boom_trace_enter PROC
 lock inc QWORD PTR [test_enters]
 mov QWORD PTR [rdx],1
 mov QWORD PTR [rdx+32],r9
 mov QWORD PTR [rdx+40],rcx
 mov eax,DWORD PTR [test_enter_kind]
 mov r10,QWORD PTR [test_enter_pending]
 test eax,eax
 jnz sbnt_enter_failure
 test r10,r10
 jnz sbnt_enter_failure
 xor eax,eax
 ret
sbnt_enter_failure:
 mov DWORD PTR [r9],eax
 mov QWORD PTR [r9+16],r10
 mov eax,1
 ret
boom_trace_enter ENDP
PUBLIC boom_trace_leave
boom_trace_leave PROC
 lock inc QWORD PTR [test_leaves]
 cmp QWORD PTR [rdx+32],r8
 je sbnt_trace_valid
 lock inc QWORD PTR [test_trace_bad]
sbnt_trace_valid:
 mov eax,DWORD PTR [test_leave_kind]
 mov r10,QWORD PTR [test_leave_pending]
 test eax,eax
 jnz sbnt_leave_failure
 test r10,r10
 jnz sbnt_leave_failure
 xor eax,eax
 ret
sbnt_leave_failure:
 mov DWORD PTR [r8],eax
 mov QWORD PTR [r8+16],r10
 mov eax,1
 ret
boom_trace_leave ENDP
