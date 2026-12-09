; Controlled peers only. Original Java charset decoding is not emulated here.
; The constructor acknowledges raw-byte/charset ABI and writes a test String.
.data
ALIGN 8
PUBLIC test_get_calls,test_get_status,test_name_length,test_terminate,test_name
PUBLIC test_jnu_calls,test_jnu_oop,test_jnu_kind,test_jnu_pending,test_jnu_opaque
PUBLIC test_charset_calls,test_charset_fail,test_charset_kind,test_charset_marker
PUBLIC test_ctor_calls,test_ctor_kind,test_ctor_pending,test_ctor_array,test_ctor_charset
PUBLIC test_fallback_valid,test_ensure_kind,test_enter_kind,test_leave_kind
PUBLIC test_enters,test_leaves,test_trace_bad,test_callback_depth
test_get_calls QWORD 0
test_get_status QWORD 0
test_name_length QWORD 0
test_terminate QWORD 1
test_name BYTE 256 DUP(0)
test_jnu_calls QWORD 0
test_jnu_oop QWORD 0
test_jnu_kind QWORD 0
test_jnu_pending QWORD 0
test_jnu_opaque QWORD 0
test_charset_calls QWORD 0
test_charset_fail QWORD 0
test_charset_kind QWORD 0
test_charset_marker QWORD 012345678ABCDEFh
test_ctor_calls QWORD 0
test_ctor_kind QWORD 0
test_ctor_pending QWORD 0
test_ctor_array QWORD 0
test_ctor_charset QWORD 0
test_fallback_valid QWORD 0
test_ensure_kind QWORD 0
test_enter_kind QWORD 0
test_leave_kind QWORD 0
test_enters QWORD 0
test_leaves QWORD 0
test_trace_bad QWORD 0
test_callback_depth QWORD 0
.code
PUBLIC gethostname
gethostname PROC
 lock inc QWORD PTR [test_get_calls]
 cmp edx,256
 je test_get_buffer
 mov QWORD PTR [test_trace_bad],1
test_get_buffer:
 xor eax,eax
test_get_copy:
 cmp rax,QWORD PTR [test_name_length]
 jae test_get_zero
 cmp eax,256
 jae test_get_result
 lea r10,test_name
 mov r11b,BYTE PTR [r10+rax]
 mov BYTE PTR [rcx+rax],r11b
 inc eax
 jmp test_get_copy
test_get_zero:
 cmp QWORD PTR [test_terminate],0
 je test_get_result
 cmp eax,256
 jae test_get_result
 mov BYTE PTR [rcx+rax],0
test_get_result:
 mov eax,DWORD PTR [test_get_status]
 ret
gethostname ENDP

PUBLIC TEST_ENCODING_CALLBACK
TEST_ENCODING_CALLBACK PROC
 lock inc QWORD PTR [test_jnu_calls]
 mov DWORD PTR [rcx+4],91
 mov DWORD PTR [rcx+8],92
 mov rax,QWORD PTR [test_callback_depth]
 add DWORD PTR [rcx+12],eax
 mov rax,QWORD PTR [test_jnu_opaque]
 test rax,rax
 jz test_jnu_status
 mov QWORD PTR [rcx+24],rax
test_jnu_status:
 mov eax,DWORD PTR [test_jnu_kind]
 mov DWORD PTR [rcx],eax
 mov rax,QWORD PTR [test_jnu_pending]
 mov QWORD PTR [rcx+16],rax
 mov rax,QWORD PTR [test_jnu_oop]
 ret
TEST_ENCODING_CALLBACK ENDP

PUBLIC TEST_CHARSET_CALLBACK
TEST_CHARSET_CALLBACK PROC
 lock inc QWORD PTR [test_charset_calls]
 mov DWORD PTR [rcx+4],93
 mov DWORD PTR [rcx+8],94
 mov eax,DWORD PTR [test_charset_kind]
 test eax,eax
 jz test_charset_java
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
test_charset_java:
 cmp QWORD PTR [test_charset_fail],0
 je test_charset_good
 cmp QWORD PTR [test_charset_calls],1
 ja test_charset_fallback
 mov QWORD PTR [rcx+16],011223344h
 xor eax,eax
 ret
test_charset_fallback:
 cmp QWORD PTR [test_charset_fail],2
 jne test_charset_check_name
 mov QWORD PTR [rcx+16],011223355h
 xor eax,eax
 ret
test_charset_check_name:
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [r8+TEST_VALUE_OFFSET]
 movzx r10d,BYTE PTR [r8+TEST_CODER_OFFSET]
 mov eax,5
 mov ecx,r10d
 shl eax,cl
 cmp QWORD PTR [r9-16],rax
 jne test_charset_good
 xor eax,eax
test_charset_utf8:
 cmp eax,5
 jae test_charset_valid
 lea r8,test_expected_utf8
 movzx r11d,BYTE PTR [r8+rax]
 test r10d,r10d
 jnz test_charset_utf16
 cmp r11b,BYTE PTR [r9+rax]
 jne test_charset_good
 jmp test_charset_next
test_charset_utf16:
 cmp r11w,WORD PTR [r9+rax*2]
 jne test_charset_good
test_charset_next:
 inc eax
 jmp test_charset_utf8
test_charset_valid:
 mov QWORD PTR [test_fallback_valid],1
test_charset_good:
 mov rax,QWORD PTR [test_charset_marker]
 ret
TEST_CHARSET_CALLBACK ENDP

PUBLIC TEST_CONSTRUCTOR_CALLBACK
TEST_CONSTRUCTOR_CALLBACK PROC
 lock inc QWORD PTR [test_ctor_calls]
 mov DWORD PTR [rcx+4],95
 mov DWORD PTR [rcx+8],96
 mov eax,DWORD PTR [test_ctor_kind]
 mov DWORD PTR [rcx],eax
 mov rax,QWORD PTR [test_ctor_pending]
 mov QWORD PTR [rcx+16],rax
 mov r8,QWORD PTR [rdx]
 mov r9,QWORD PTR [rdx+8]
 mov r10,QWORD PTR [rdx+16]
 mov QWORD PTR [test_ctor_array],r9
 mov QWORD PTR [test_ctor_charset],r10
 ; ABI acknowledgement only, not a general charset implementation.
 mov QWORD PTR [r8+TEST_VALUE_OFFSET],r9
 mov BYTE PTR [r8+TEST_CODER_OFFSET],0
 xor eax,eax
 ret
TEST_CONSTRUCTOR_CALLBACK ENDP

PUBLIC boom_class_ensure32
boom_class_ensure32 PROC
 mov eax,DWORD PTR [test_ensure_kind]
 test eax,eax
 jz test_ensure_done
 mov DWORD PTR [rdx],eax
test_ensure_done:
 ret
boom_class_ensure32 ENDP
PUBLIC boom_trace_enter
boom_trace_enter PROC
 lock inc QWORD PTR [test_enters]
 cmp DWORD PTR [r9+12],4
 je test_trace_enter_shape
 mov QWORD PTR [test_trace_bad],1
test_trace_enter_shape:
 mov eax,DWORD PTR [test_enter_kind]
 test eax,eax
 jz test_trace_enter_done
 mov DWORD PTR [r9],eax
test_trace_enter_done:
 ret
boom_trace_enter ENDP
PUBLIC boom_trace_leave
boom_trace_leave PROC
 lock inc QWORD PTR [test_leaves]
 cmp DWORD PTR [r8+12],4
 je test_trace_leave_shape
 mov QWORD PTR [test_trace_bad],1
test_trace_leave_shape:
 mov eax,DWORD PTR [test_leave_kind]
 test eax,eax
 jz test_trace_leave_done
 mov DWORD PTR [r8],eax
test_trace_leave_done:
 ret
boom_trace_leave ENDP
.const
test_expected_utf8 BYTE 85,84,70,45,56
