; Inside the registered FileOutputStream service after the receiver check.
; Use the source field extractor, including its registered offset and layout.
fos_open_owned:
 lea rax,boom_provider_file_output_standard_pool
 cmp rdi,rax
 jne fos_bad
 cmp DWORD PTR [rsi+16],1
 ja fos_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi]
 lea r8,boom_provider_file_bootstrap_pool
 mov r8,QWORD PTR [r8+16]
 call boom_stream_descriptor
 cmp DWORD PTR [rbx],0
 jne fos_cleanup
 mov r13,rax
 test r13,r13
 jz fos_bad
 cmp r13,QWORD PTR [FOS_STD_OUT]
 je fos_unsupported
 cmp r13,QWORD PTR [FOS_STD_ERR]
 je fos_unsupported
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz fos_bad
 mov rcx,r13
 lea rdx,FOS_FD_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz fos_cleanup
 mov rcx,rbx
 mov rdx,r13
 mov r8,QWORD PTR [rsi+8]
 mov r9d,DWORD PTR [rsi+16]
 call boom_file_output_open_owned
 jmp fos_cleanup

; RAX is the exact source FD, never the value of its handle field.
; Preserve the standard write loop's slice, progress and exception rules.
fos_write_owned:
 mov rdx,rax
 mov rcx,rbx
 lea r8,[r14+rbp]
 mov r9d,r12d
 mov eax,DWORD PTR [rsp+128]
 mov DWORD PTR [rsp+32],eax
 lea rax,[rsp+136]
 mov QWORD PTR [rsp+40],rax
 mov DWORD PTR [rsp+136],0
 call boom_file_output_write_owned
 test eax,eax
 jz fos_check_progress
 cmp eax,1
 je fos_closed
 cmp eax,2
 jne fos_unsupported
 mov DWORD PTR [rsp+64],edx
 jmp fos_write_error
