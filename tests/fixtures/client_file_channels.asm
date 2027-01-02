.const
ALIGN 8
FIR_FD_LAYOUT DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,4
other_layout DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,4
boom_provider_file_bootstrap_pool DWORD 04F49464Eh,1
 QWORD 0,0,OFFSET fd_pool,0,0
boom_provider_file_input_pool QWORD 0
.data
ALIGN 8
ctx QWORD 0,0,0,123
argv QWORD 0,0
boom_heap_ptr QWORD 0
FCH_FD_CLASS DWORD 0434C4153h,2,0,0
 QWORD OFFSET fd_initialize,0,0,0,0,OFFSET cause
cause QWORD 0
fd_pool DWORD 04644504Ch,1
 QWORD OFFSET fd_table,0,0
fd_table DWORD 046445442h,1
 QWORD OFFSET FIR_FD_LAYOUT
 DWORD FIR_FD_INT,4,FIR_FD_HANDLE,8,FIR_FD_APPEND,1
 QWORD 0

.code
boom_exception_init_failure:
boom_exception_class_failed:
fixture_error:
 ud2

; The class initializer publishes the real runtime descriptor table.
fd_initialize PROC
 lea r8,fd_pool
 xor r9d,r9d
 jmp boom_fd_service
fd_initialize ENDP

; Capture the Java exception request without needing a JDK library image.
fir_throw PROC
 cmp r8d,2
 jne fixture_error
 lea rax,boom_provider_file_input_pool
 cmp rdx,rax
 jne fixture_error
 mov QWORD PTR [rcx+16],987
 ret
fir_throw ENDP

channel_op PROC
 lea rcx,ctx
 lea rdx,argv
 lea r8,boom_file_channel_pool
 jmp boom_file_channel_service
channel_op ENDP

PUBLIC verify_file_channels
verify_file_channels PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,80
 .allocstack 80
 .endprolog
 mov r9d,1
 call channel_op
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [ctx+16],9
 xor r9d,r9d
 call channel_op
 cmp QWORD PTR [ctx+16],9
 jne failed
 cmp QWORD PTR [boom_file_channel_pool],0
 jne failed
 cmp DWORD PTR [FCH_FD_CLASS+8],0
 jne failed
 mov QWORD PTR [ctx+16],0
 xor r9d,r9d
 call channel_op
 cmp DWORD PTR [FCH_FD_CLASS+8],2
 jne failed
 lea rax,fd_table
 cmp QWORD PTR [fd_pool+16],rax
 jne failed
 cmp QWORD PTR [boom_file_channel_pool],rax
 jne failed
 xor r9d,r9d
 call channel_op
 cmp DWORD PTR [ctx],0
 jne failed
 mov r9d,1
 call channel_op
 cmp rax,16
 jne failed
 mov r9d,2
 call channel_op
 mov rdx,07FFFFFFFFFFFFFFFh
 cmp rax,rdx
 jne failed
 lea rcx,[rsp+32]
 call GetSystemInfo
 mov r9d,3
 call channel_op
 mov edx,DWORD PTR [rsp+72]
 test edx,edx
 jz failed
 cmp rax,rdx
 jne failed
 mov r9d,4
 call channel_op
 cmp rax,07FFFFFFEh
 jne failed
 mov ecx,4096
 call boom_heap_create
 test rax,rax
 jz failed
 mov QWORD PTR [boom_heap_ptr],rax
 mov rcx,rax
 lea rdx,FIR_FD_LAYOUT
 lea r8,ctx
 call boom_object_new
 test rax,rax
 jz failed
 mov rbx,rax
 mov QWORD PTR [argv],rbx
 mov rax,0123456789ABCDEFh
 mov QWORD PTR [rbx+8],rax
 mov DWORD PTR [rbx+20],055667701h
 mov QWORD PTR [argv+8],-1
 mov r9d,6
 call channel_op
 cmp DWORD PTR [rbx+16],-1
 jne failed
 mov r9d,5
 call channel_op
 cmp eax,-1
 jne failed
 mov DWORD PTR [argv+8],42
 mov r9d,6
 call channel_op
 mov r9d,5
 call channel_op
 cmp eax,42
 jne failed
 cmp DWORD PTR [ctx],0
 jne failed
 cmp QWORD PTR [ctx+24],123
 jne failed
 ; Wrong tag, an invalid address and changed registration must never write.
 mov DWORD PTR [argv+8],99
 lea rax,other_layout
 mov QWORD PTR [rbx-8],rax
 mov r9d,6
 call channel_op
 cmp DWORD PTR [ctx],7
 jne failed
 lea rax,FIR_FD_LAYOUT
 mov QWORD PTR [rbx-8],rax
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],1
 mov r9d,6
 call channel_op
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],rbx
 mov DWORD PTR [fd_table+24],16
 mov r9d,6
 call channel_op
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [fd_table+24],8
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],0
 mov r9d,5
 call channel_op
 cmp QWORD PTR [ctx+16],987
 jne failed
 mov QWORD PTR [argv],rbx
 mov r9d,6
 call channel_op
 cmp DWORD PTR [rbx+16],42
 jne failed
 cmp DWORD PTR [rbx+20],055667701h
 jne failed
 mov rax,0123456789ABCDEFh
 cmp QWORD PTR [rbx+8],rax
 jne failed
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_destroy
 test eax,eax
 jz failed
 xor eax,eax
 jmp finished
failed:
 mov eax,1
finished:
 add rsp,80
 pop rbx
 ret
verify_file_channels ENDP
