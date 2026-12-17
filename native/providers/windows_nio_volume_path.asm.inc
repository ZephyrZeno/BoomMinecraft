; WindowsNativeDispatcher.GetVolumePathName0(long address) -> String
; Reuse the NIO attribute pool for the input lease and WindowsException root.
; The 261 WCHARs at rsp+32, including the terminator, belong to this call.
EXTERN GetVolumePathNameW:PROC
EXTERN boom_java_platform_properties_pool:BYTE
EXTERN boom_java_property_copy:PROC
.code
PUBLIC boom_windows_nio_volume_path
boom_windows_nio_volume_path PROC FRAME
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
 sub rsp,560
 .allocstack 560
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 test rbx,rbx
 jz wvp_done
 cmp DWORD PTR [rbx],0
 jne wvp_done
 cmp QWORD PTR [rbx+16],0
 jne wvp_done
 test r12,r12
 jz wvp_invalid
 test r9d,r9d
 jnz wvp_unsupported
 cmp QWORD PTR [r12],0
 je wvp_invalid
 test BYTE PTR [r12],1
 jnz wvp_invalid
 mov rcx,r8
 call wf_pool_valid
 test eax,eax
 jz wvp_invalid
 lea r10,boom_provider_owned_unsafe_pool
 cmp DWORD PTR [r10],04E574F55h
 jne wvp_unsupported
 cmp DWORD PTR [r10+4],1
 jne wvp_unsupported
 cmp DWORD PTR [r10+16],1
 jne wvp_unsupported
 cmp DWORD PTR [r10+20],32
 jne wvp_unsupported
 cmp QWORD PTR [r10+24],0
 jne wvp_unsupported
 mov r13,QWORD PTR [r10+8]
 test r13,r13
 jz wvp_unsupported
 test r13b,7
 jnz wvp_unsupported
 call wf_claim
 test rax,rax
 jz wvp_unsupported
 mov rsi,rax
 mov rdi,rdx
 mov QWORD PTR [rsi+144],rbx
 mov QWORD PTR [rsi],r13
 mov rax,QWORD PTR [r12]
 xor r12d,r12d                 ; result stays null until the string is complete
 mov QWORD PTR [rsi+8],rax
 mov QWORD PTR [rsi+16],2
 mov DWORD PTR [rsi+48],1
 mov r13d,20
 mov rcx,rsi
 call wf_acquire
 test eax,eax
 jnz wvp_acquire_failed

 ; Only walk UTF-16 units in the leased allocation. Retain the read lease
 ; through the OS call, then release it before invoking any Java constructor.
 mov rcx,QWORD PTR [rsi+8]
 mov r10,QWORD PTR [rsi+24]
 shr r10,1
 mov r11,rcx
wvp_scan:
 test r10,r10
 jz wvp_unterminated
 cmp WORD PTR [r11],0
 je wvp_query
 add r11,2
 dec r10
 jmp wvp_scan
wvp_query:
 mov DWORD PTR [rsi+164],1
 lea rdx,[rsp+32]
 mov r8d,261
 call GetVolumePathNameW
 mov DWORD PTR [rsi+136],eax
 test eax,eax
 jnz wvp_release
 call GetLastError
 mov DWORD PTR [rsi+132],eax
 jmp wvp_release
wvp_acquire_failed:
 cmp eax,3
 jne wvp_release
wvp_unterminated:
 mov r13d,7
wvp_release:
 mov rcx,rsi
 call wf_release_spans
 test eax,eax
 jnz wvp_cleanup_failed
 cmp DWORD PTR [rsi+164],1
 jne wvp_fail
 cmp DWORD PTR [rsi+136],0
 jne wvp_string
 mov rcx,rbx
 mov edx,DWORD PTR [rsi+132]
 mov r8,rdi
 call boom_windows_nio_throw_error
 jmp wvp_retire

wvp_string:
 lea r8,[rsp+32]
 xor r9d,r9d
wvp_length:
 cmp r9d,261
 jae wvp_fail
 cmp WORD PTR [r8+r9*2],0
 je wvp_copy
 inc r9d
 jmp wvp_length
wvp_copy:
 ; Copy by UTF-16 code unit while the output buffer is still live.
 mov rcx,rbx
 ; The copy service consumes the ABI2 property pool, whose +24 points
 ; at the ABI1 literal pool and +104 selects the Java String factory.
 lea rdx,boom_java_platform_properties_pool
 call boom_java_property_copy
 mov r12,rax
 jmp wvp_retire

wvp_cleanup_failed:
 mov r13d,20
wvp_fail:
 mov DWORD PTR [rbx],r13d
wvp_retire:
 mov rcx,rsi
 mov rdx,rdi
 call wf_retire
 cmp DWORD PTR [rbx],0
 jne wvp_done
 cmp QWORD PTR [rbx+16],0
 jne wvp_done
 test eax,eax
 jnz wvp_unsupported
 test r12,r12
 jz wvp_unsupported
 mov rax,r12
 jmp wvp_return
wvp_unsupported:
 mov DWORD PTR [rbx],20
 jmp wvp_done
wvp_invalid:
 mov DWORD PTR [rbx],7
wvp_done:
 xor eax,eax
wvp_return:
 add rsp,560
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_windows_nio_volume_path ENDP
