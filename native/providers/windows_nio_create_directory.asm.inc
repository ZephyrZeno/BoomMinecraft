; WindowsNativeDispatcher.CreateDirectory0(long address, long sdAddress).
; Appended to the selected Context32 NIO attributes module. The existing
; WFAT pool owns a stable span, a registered exception root and drain state
; for each in-flight request. Context+24 is opaque execution metadata.
EXTERN CreateDirectoryW:PROC
.code
PUBLIC boom_windows_nio_create_directory
boom_windows_nio_create_directory PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 test rbx,rbx
 jz wcd_done
 cmp DWORD PTR [rbx],0
 jne wcd_done
 cmp QWORD PTR [rbx+16],0
 jne wcd_done
 test r12,r12
 jz wcd_invalid
 test r9d,r9d
 jnz wcd_unsupported
 ; The default security descriptor is the only supported input here.
 ; Never drop a requested descriptor or let Win32 follow unchecked pointers.
 cmp QWORD PTR [r12+8],0
 jne wcd_unsupported
 cmp QWORD PTR [r12],0
 je wcd_invalid
 test BYTE PTR [r12],1
 jnz wcd_invalid
 mov rcx,r8
 call wf_pool_valid
 test eax,eax
 jz wcd_invalid
 lea r10,boom_provider_owned_unsafe_pool
 cmp DWORD PTR [r10],04E574F55h
 jne wcd_unsupported
 cmp DWORD PTR [r10+4],1
 jne wcd_unsupported
 cmp DWORD PTR [r10+16],1
 jne wcd_unsupported
 cmp DWORD PTR [r10+20],32
 jne wcd_unsupported
 cmp QWORD PTR [r10+24],0
 jne wcd_unsupported
 mov r13,QWORD PTR [r10+8]
 test r13,r13
 jz wcd_unsupported
 test r13b,7
 jnz wcd_unsupported
 call wf_claim
 test rax,rax
 jz wcd_unsupported
 mov rsi,rax
 mov rdi,rdx
 mov QWORD PTR [rsi+144],rbx
 mov QWORD PTR [rsi],r13
 mov rax,QWORD PTR [r12]
 mov QWORD PTR [rsi+8],rax
 mov QWORD PTR [rsi+16],2
 mov DWORD PTR [rsi+48],1
 mov r13d,20
 mov rcx,rsi
 call wf_acquire
 test eax,eax
 jnz wcd_acquire_failed

 ; Only walk UTF-16 units in the leased allocation. Retain the read lease
 ; through the OS call, then release it before invoking any Java constructor.
 mov rcx,QWORD PTR [rsi+8]
 mov r10,QWORD PTR [rsi+24]
 shr r10,1
 mov r11,rcx
wcd_scan:
 test r10,r10
 jz wcd_unterminated
 cmp WORD PTR [r11],0
 je wcd_create
 add r11,2
 dec r10
 jmp wcd_scan
wcd_create:
 mov DWORD PTR [rsi+164],1
 xor edx,edx
 call CreateDirectoryW
 mov DWORD PTR [rsi+136],eax
 test eax,eax
 jnz wcd_release
 call GetLastError
 mov DWORD PTR [rsi+132],eax
 jmp wcd_release
wcd_acquire_failed:
 cmp eax,3
 jne wcd_release
wcd_unterminated:
 mov r13d,7
wcd_release:
 mov rcx,rsi
 call wf_release_spans
 test eax,eax
 jnz wcd_cleanup_failed
 cmp DWORD PTR [rsi+164],1
 jne wcd_fail
 cmp DWORD PTR [rsi+136],0
 jne wcd_retire
 mov rcx,rbx
 mov edx,DWORD PTR [rsi+132]
 mov r8,rdi
 call boom_windows_nio_throw_error
 jmp wcd_retire
wcd_cleanup_failed:
 mov r13d,20
wcd_fail:
 mov DWORD PTR [rbx],r13d
wcd_retire:
 mov rcx,rsi
 mov rdx,rdi
 call wf_retire
 test eax,eax
 jz wcd_done
 cmp DWORD PTR [rbx],0
 jne wcd_done
 cmp QWORD PTR [rbx+16],0
 jne wcd_done
wcd_unsupported:
 mov DWORD PTR [rbx],20
 jmp wcd_done
wcd_invalid:
 mov DWORD PTR [rbx],7
wcd_done:
 xor eax,eax
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_windows_nio_create_directory ENDP
