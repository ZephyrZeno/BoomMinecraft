; WinNTFileSystem.createFileExclusively0 after checked UTF-16 path conversion.
; RCX = Context32, RDX = WFQY40, R8 = Windows path. No existing file is opened.
.const
wfx_default_error WORD 67,111,117,108,100,32,110,111,116,32,111,112,101,110,32,102,105,108,101
.code
wfx_create PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 ; Check the normalized device form with the same nine-unit window as the JDK.
 mov rcx,rdi
 mov edx,9
 lea r8,[rsp+64]
 lea r9,[rsp+88]
 call GetFullPathNameW
 cmp eax,7
 je wfx_device
 cmp eax,8
 jne wfx_open
wfx_device:
 mov rdx,005C002E005C005Ch
 cmp QWORD PTR [rsp+64],rdx
 jne wfx_open
 mov rdx,0000FFDFFFDFFFDFh
 and rdx,QWORD PTR [rsp+72]
 cmp eax,8
 je wfx_port
 mov rax,004E004F0043h
 cmp rdx,rax
 je wfx_false
 mov rax,004E00520050h
 cmp rdx,rax
 je wfx_false
 mov rax,005800550041h
 cmp rdx,rax
 je wfx_false
 mov rax,004C0055004Eh
 cmp rdx,rax
 je wfx_false
 jmp wfx_open
wfx_port:
 movzx eax,WORD PTR [rsp+78]
 sub eax,49
 cmp eax,8
 ja wfx_open
 mov rax,004D004F0043h
 cmp rdx,rax
 je wfx_false
 mov rax,00540050004Ch
 cmp rdx,rax
 je wfx_false
wfx_open:
 mov rcx,rdi
 mov edx,0C0000000h
 mov r8d,3
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1             ; CREATE_NEW
 mov DWORD PTR [rsp+40],00200080h     ; OPEN_REPARSE_POINT | NORMAL
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je wfx_failed
 mov rcx,rax
 call CloseHandle
 test eax,eax
 jz wfx_close_failed
 mov eax,1
 jmp wfx_done
wfx_close_failed:
 mov DWORD PTR [rbx],20
 jmp wfx_false
wfx_failed:
 call GetLastError
 cmp eax,80
 je wfx_false
 cmp eax,183
 je wfx_false
 ; A directory or another existing object also means the caller lost the race.
 mov DWORD PTR [rsp+96],eax
 mov rcx,rdi
 call GetFileAttributesW
 cmp eax,-1
 jne wfx_false
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 mov r8d,DWORD PTR [rsp+96]
 call wfx_throw
wfx_false:
 xor eax,eax
wfx_done:
 add rsp,112
 pop rdi
 pop rsi
 pop rbx
 ret
wfx_create ENDP

; Materialize the original IOException(String) using the saved creation error.
wfx_throw PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,608
 .allocstack 608
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test r8d,r8d
 jz wfx_default
 lea rdi,[rsp+64]
 mov ecx,1200h
 xor edx,edx
 xor r9d,r9d
 mov QWORD PTR [rsp+32],rdi
 mov DWORD PTR [rsp+40],256
 mov QWORD PTR [rsp+48],0
 call FormatMessageW
 mov r8,rdi
 mov r9d,eax
 cmp eax,3
 jbe wfx_string
 cmp WORD PTR [rdi+rax*2-2],10
 jne wfx_cr
 dec eax
wfx_cr:
 cmp WORD PTR [rdi+rax*2-2],13
 jne wfx_period
 dec eax
wfx_period:
 cmp WORD PTR [rdi+rax*2-2],46
 jne wfx_length
 dec eax
wfx_length:
 mov r9d,eax
 jmp wfx_string
wfx_default:
 lea r8,wfx_default_error
 mov r9d,19
wfx_string:
 mov rcx,rbx
 mov rdx,rsi
 call boom_java_property_copy
 test rax,rax
 jz wfx_throw_done
 mov QWORD PTR [rsp+584],rax
 lea rcx,WFQ_ERROR_CLASS
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne wfx_throw_done
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,WFQ_ERROR_LAYOUT
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz wfx_throw_done
 mov QWORD PTR [rsp+576],rax
 mov rcx,rbx
 lea rdx,[rsp+576]
 call WFQ_ERROR_CTOR
 cmp DWORD PTR [rbx],0
 jne wfx_throw_done
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+576]
 lea r8,boom_runtime_type_map
 lea r9,WFQ_THROWABLE_TYPE
 call boom_exception_set32
wfx_throw_done:
 add rsp,608
 pop rdi
 pop rsi
 pop rbx
 ret
wfx_throw ENDP
