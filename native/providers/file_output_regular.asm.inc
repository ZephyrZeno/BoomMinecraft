; Regular file operations in the existing input/RandomAccessFile registry.
; Both entry points are internal calls from the validated output service.
; Job96+88 holds the boolean published with the fresh handle under the lock.
.code
PUBLIC boom_file_output_open_owned
; RCX Context32, RDX checked FD, R8 path String, R9D append
boom_file_output_open_owned PROC FRAME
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
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 lea rdi,[rsp+64]
 xor eax,eax
 mov ecx,12
 rep stosq
 mov QWORD PTR [rsp+64],rbx
 mov QWORD PTR [rsp+72],rdx
 mov DWORD PTR [rsp+152],r9d
 mov r13d,-1                         ; unsupported unless completed or typed
 xor r12d,r12d
 mov rcx,rbx
 call rfio_request_claim
 mov rdi,rax
 test rdi,rdi
 jz fow_unsupported
 mov DWORD PTR [rdi+4],6
 lea rcx,[rsp+64]
 call rfio_reserve
 test eax,eax
 jnz fow_finish
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,1                            ; forbid truncating a name at embedded NUL
 call fir_path_checked
 mov r12d,edx
 test rax,rax
 jz fow_open_error
 mov QWORD PTR [rdi+16],rax
 mov QWORD PTR [rdi+24],131104
 mov rcx,rax
 mov edx,40000000h                    ; GENERIC_WRITE
 mov r8d,3                            ; FILE_SHARE_READ | FILE_SHARE_WRITE
 xor r9d,r9d
 mov eax,DWORD PTR [rsp+152]
 lea eax,[rax+rax+2]                  ; CREATE_ALWAYS or OPEN_ALWAYS
 mov DWORD PTR [rsp+32],eax
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je fow_system_error
 test rax,rax
 jz fow_system_error
 mov QWORD PTR [rsp+96],rax
 mov rcx,rax
 call GetFileType
 cmp eax,1
 jne fow_abort
 lea rcx,[rsp+64]
 call rfio_publish
 test eax,eax
 jnz fow_abort
 xor r13d,r13d
 jmp fow_finish
fow_system_error:
 call GetLastError
 mov r12d,eax
fow_open_error:
 mov r13d,1
fow_abort:
 lea rcx,[rsp+64]
 call rfio_abort
 test eax,eax
 jz fow_finish
 mov r13d,-1
 cmp eax,12
 je fow_finish
 or DWORD PTR [rdi+12],2
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [rdi+48],rax
 mov rax,QWORD PTR [rsp+96]
 mov QWORD PTR [rdi+40],rax
fow_finish:
 mov rcx,rdi
 call rfio_request_cleanup
 test eax,eax
 jnz fow_cleanup_error
 cmp r13d,1
 jne fow_retire
 cmp DWORD PTR [rbx],0
 jne fow_retire
 cmp QWORD PTR [rbx+16],0
 jne fow_retire
 mov rcx,rbx
 lea rdx,boom_provider_file_input_pool
 mov r8d,1                            ; FileNotFoundException(path, reason)
 mov r9d,r12d
 mov QWORD PTR [rsp+32],rsi
 mov QWORD PTR [rsp+40],0
 mov DWORD PTR [rsp+48],0
 call fir_throw
 jmp fow_retire
fow_cleanup_error:
 mov r13d,-1
fow_retire:
 mov rcx,rdi
 call rfio_request_retire
 test eax,eax
 jnz fow_unsupported
 test r13d,r13d
 jz fow_done
fow_unsupported:
 cmp DWORD PTR [rbx],0
 jne fow_done
 cmp QWORD PTR [rbx+16],0
 jne fow_done
 mov DWORD PTR [rbx],20
fow_done:
 xor eax,eax
 add rsp,160
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_file_output_open_owned ENDP

; RCX Context32, RDX FD, R8 native copy, R9D count, append, bytesWritten*
; EAX 0 success / 1 closed / 2 IOException (EDX Win32 error) / 20 unsupported.
; The caller handles partial progress and Java callbacks after all locks drop.
PUBLIC boom_file_output_write_owned
boom_file_output_write_owned PROC FRAME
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
 sub rsp,176
 .allocstack 176
 .endprolog
 mov rbx,rdx
 mov rsi,r8
 mov edi,r9d
 mov r13d,20
 xor r14d,r14d
 cmp DWORD PTR [rsp+272],1
 ja fow_write_done
 mov QWORD PTR [rsp+48],rcx
 mov QWORD PTR [rsp+56],rbx
 call rfio_request_claim
 test rax,rax
 jz fow_write_done
 mov r12,rax
 mov DWORD PTR [r12+4],7
 lea rcx,[rsp+48]
 call rfio_borrow
 test eax,eax
 jz fow_borrowed
 cmp eax,1
 jne fow_write_retire
 cmp QWORD PTR [rbx+FIR_FD_HANDLE],-1
 jne fow_write_retire
 mov r13d,1
 jmp fow_write_retire
fow_borrowed:
 mov r15,QWORD PTR [rsp+64]
 mov QWORD PTR [r12+48],r15
 mov rax,QWORD PTR [rsp+80]
 mov QWORD PTR [r12+40],rax
 lea rcx,[r15+16]
 call AcquireSRWLockExclusive
 movzx eax,BYTE PTR [rbx+FIR_FD_APPEND]
 cmp eax,DWORD PTR [rsp+272]
 jne fow_write_unlock
 mov QWORD PTR [rsp+32],0
 test eax,eax
 jz fow_write
 ; A synchronous Windows append uses both offsets set to -1 in OVERLAPPED.
 xor eax,eax
 mov QWORD PTR [rsp+144],rax
 mov QWORD PTR [rsp+152],rax
 mov QWORD PTR [rsp+160],-1
 mov QWORD PTR [rsp+168],rax
 lea rax,[rsp+144]
 mov QWORD PTR [rsp+32],rax
fow_write:
 mov rcx,QWORD PTR [rsp+80]
 mov rdx,rsi
 mov r8d,edi
 mov r9,QWORD PTR [rsp+280]
 call WriteFile
 xor r13d,r13d
 test eax,eax
 jnz fow_write_unlock
 call GetLastError
 mov r14d,eax
 mov r13d,2
fow_write_unlock:
 lea rcx,[r15+16]
 call ReleaseSRWLockExclusive
 lea rcx,[rsp+48]
 call rfio_release
 test eax,eax
 jz fow_write_retire
 or DWORD PTR [r12+12],1
fow_write_retire:
 mov rcx,r12
 call rfio_request_retire
 test eax,eax
 jz fow_write_done
 mov r13d,20
fow_write_done:
 mov eax,r13d
 mov edx,r14d
 add rsp,176
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_file_output_write_owned ENDP
