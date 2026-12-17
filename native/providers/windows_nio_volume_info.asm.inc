; WindowsNativeDispatcher volume and disk queries, appended to the NIO
; attributes module. The generated field offsets belong to the original
; VolumeInformation and DiskFreeSpace classes. The caller owns both objects.
EXTERN GetVolumeInformationW:PROC
EXTERN GetDriveTypeW:PROC
EXTERN GetDiskFreeSpaceExW:PROC
EXTERN GetDiskFreeSpaceW:PROC
EXTERN boom_heap_ptr:QWORD
EXTERN boom_heap_contains:PROC
EXTERN boom_object_check:PROC

.code
; RCX context, R8 WCHAR[261]. Tail-call the ABI2 String copy service.
wvi_text PROC PRIVATE
 xor r9d,r9d
wvi_measure:
 cmp r9d,261
 jae wvi_no_nul
 cmp WORD PTR [r8+r9*2],0
 je wvi_copy
 inc r9d
 jmp wvi_measure
wvi_copy:
 lea rdx,boom_java_platform_properties_pool
 jmp boom_java_property_copy
wvi_no_nul:
 mov DWORD PTR [rcx],20
 xor eax,eax
 ret
wvi_text ENDP

; Win64 outbound arguments occupy [0,64), scalar results [64,96),
; volume label [96,618), file system name [624,1146). No shared scratch.
PUBLIC boom_windows_nio_volume_info
boom_windows_nio_volume_info PROC FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,1152
 .allocstack 1152
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 test rbx,rbx
 jz wvi_done
 cmp DWORD PTR [rbx],0
 jne wvi_done
 cmp QWORD PTR [rbx+16],0
 jne wvi_done
 test r12,r12
 jz wvi_invalid
 mov r15d,r9d
 cmp r15d,WVI_SECTOR
 ja wvi_unsupported
 cmp QWORD PTR [r12],0
 je wvi_invalid
 test BYTE PTR [r12],1
 jnz wvi_invalid
 mov rcx,r8
 call wf_pool_valid
 test eax,eax
 jz wvi_invalid

 ; GetDriveType0 takes one long. Other calls also take a live result
 ; object, with one native argument slot per Java value.
 cmp r15d,WVI_DRIVE
 je wvi_address
 mov r14,QWORD PTR [r12+8]
 mov rdx,r14
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz wvi_invalid
 lea rdx,WVI_DISK_LAYOUT
 cmp r15d,WVI_VOLUME
 jne wvi_check
 lea rdx,WVI_VOLUME_LAYOUT
wvi_check:
 mov rcx,r14
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz wvi_done
wvi_address:
 lea r10,boom_provider_owned_unsafe_pool
 cmp DWORD PTR [r10],04E574F55h
 jne wvi_unsupported
 cmp DWORD PTR [r10+4],1
 jne wvi_unsupported
 cmp DWORD PTR [r10+16],1
 jne wvi_unsupported
 cmp DWORD PTR [r10+20],32
 jne wvi_unsupported
 cmp QWORD PTR [r10+24],0
 jne wvi_unsupported
 mov r13,QWORD PTR [r10+8]
 test r13,r13
 jz wvi_unsupported
 test r13b,7
 jnz wvi_unsupported
 call wf_claim
 test rax,rax
 jz wvi_unsupported
 mov rsi,rax
 mov rdi,rdx
 mov QWORD PTR [rsi+144],rbx
 mov QWORD PTR [rsi],r13
 mov rax,QWORD PTR [r12]
 xor r12d,r12d                 ; return value for void operations
 mov QWORD PTR [rsi+8],rax
 mov QWORD PTR [rsi+16],2
 mov DWORD PTR [rsi+48],1
 mov r13d,20
 mov rcx,rsi
 call wf_acquire
 test eax,eax
 jnz wvi_acquire_failed

 ; Only walk UTF-16 units in the leased allocation. Retain the read lease
 ; through the OS call, then release it before invoking any Java constructor.
 mov rcx,QWORD PTR [rsi+8]
 mov r10,QWORD PTR [rsi+24]
 shr r10,1
 mov r11,rcx
wvi_scan:
 test r10,r10
 jz wvi_unterminated
 cmp WORD PTR [r11],0
 je wvi_query
 add r11,2
 dec r10
 jmp wvi_scan
wvi_query:
 mov DWORD PTR [rsi+164],1
 cmp r15d,WVI_DRIVE
 je wvi_drive
 cmp r15d,WVI_VOLUME
 je wvi_volume
 cmp r15d,WVI_SPACE
 je wvi_space

 ; GetDiskFreeSpace0 publishes only the unsigned sector size as a long.
 lea rdx,[rsp+64]
 lea r8,[rsp+68]
 lea r9,[rsp+72]
 lea rax,[rsp+76]
 mov QWORD PTR [rsp+32],rax
 call GetDiskFreeSpaceW
 jmp wvi_bool
wvi_space:
 lea rdx,[rsp+64]
 lea r8,[rsp+72]
 lea r9,[rsp+80]
 call GetDiskFreeSpaceExW
 jmp wvi_bool
wvi_drive:
 ; DRIVE_UNKNOWN (0) is a valid result, not a Win32 failure indicator.
 call GetDriveTypeW
 mov r12d,eax
 mov DWORD PTR [rsi+136],1
 jmp wvi_release
wvi_volume:
 lea rdx,[rsp+96]
 mov r8d,261
 lea r9,[rsp+64]
 lea rax,[rsp+68]
 mov QWORD PTR [rsp+32],rax
 lea rax,[rsp+72]
 mov QWORD PTR [rsp+40],rax
 lea rax,[rsp+624]
 mov QWORD PTR [rsp+48],rax
 mov DWORD PTR [rsp+56],261
 call GetVolumeInformationW
wvi_bool:
 mov DWORD PTR [rsi+136],eax
 test eax,eax
 jnz wvi_release
 call GetLastError
 mov DWORD PTR [rsi+132],eax
 jmp wvi_release
wvi_acquire_failed:
 cmp eax,3
 jne wvi_release
wvi_unterminated:
 mov r13d,7
wvi_release:
 mov rcx,rsi
 call wf_release_spans
 test eax,eax
 jnz wvi_cleanup_failed
 cmp DWORD PTR [rsi+164],1
 jne wvi_fail
 cmp DWORD PTR [rsi+136],0
 jne wvi_result
 mov rcx,rbx
 mov edx,DWORD PTR [rsi+132]
 mov r8,rdi
 call boom_windows_nio_throw_error
 jmp wvi_retire

wvi_result:
 cmp r15d,WVI_DRIVE
 je wvi_retire
 cmp r15d,WVI_VOLUME
 je wvi_strings
 cmp r15d,WVI_SPACE
 je wvi_bytes
 mov eax,DWORD PTR [rsp+68]
 mov QWORD PTR [r14+WVI_BYTES_PER_SECTOR],rax
 jmp wvi_retire
wvi_bytes:
 mov rax,QWORD PTR [rsp+64]
 mov QWORD PTR [r14+WVI_AVAILABLE],rax
 mov rax,QWORD PTR [rsp+72]
 mov QWORD PTR [r14+WVI_TOTAL],rax
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [r14+WVI_FREE],rax
 jmp wvi_retire
wvi_strings:
 ; Match JDK field write order. Publish the first reference into the live
 ; result before allocating the second. Stop at the first failed copy.
 mov rcx,rbx
 lea r8,[rsp+624]
 call wvi_text
 test rax,rax
 jz wvi_copy_failed
 mov QWORD PTR [r14+WVI_FS_NAME],rax
 mov rcx,rbx
 lea r8,[rsp+96]
 call wvi_text
 test rax,rax
 jz wvi_copy_failed
 mov QWORD PTR [r14+WVI_LABEL],rax
 mov eax,DWORD PTR [rsp+64]
 mov DWORD PTR [r14+WVI_SERIAL],eax
 mov eax,DWORD PTR [rsp+72]
 mov DWORD PTR [r14+WVI_FLAGS],eax
 jmp wvi_retire
wvi_copy_failed:
 cmp DWORD PTR [rbx],0
 jne wvi_retire
 cmp QWORD PTR [rbx+16],0
 jne wvi_retire
wvi_cleanup_failed:
 mov r13d,20
wvi_fail:
 mov DWORD PTR [rbx],r13d
wvi_retire:
 mov rcx,rsi
 mov rdx,rdi
 call wf_retire
 cmp DWORD PTR [rbx],0
 jne wvi_done
 cmp QWORD PTR [rbx+16],0
 jne wvi_done
 test eax,eax
 jnz wvi_unsupported
 mov eax,r12d
 jmp wvi_return
wvi_unsupported:
 mov DWORD PTR [rbx],20
 jmp wvi_done
wvi_invalid:
 mov DWORD PTR [rbx],7
wvi_done:
 xor eax,eax
wvi_return:
 add rsp,1152
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_windows_nio_volume_info ENDP
