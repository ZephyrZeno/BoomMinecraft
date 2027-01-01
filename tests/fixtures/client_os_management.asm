; The Java heap fixture accepts a single receiver. All OS calls and the
; management state, sample lock and ratio arithmetic use the production code.
EXTERN Sleep:PROC
.data
ALIGN 8
ctx DWORD 8 DUP(0)
MOS_LAYOUT QWORD 0
boom_heap_ptr QWORD 1
boom_management_epoch DWORD 0
ALIGN 8
boom_management_ext_library_module QWORD 8 DUP(0)
receiver QWORD 0
argv QWORD OFFSET receiver
sample QWORD 4 DUP(0)
measured QWORD 9 DUP(0)
.code
boom_heap_contains:
 cmp rcx,1
 jne bad_check
 lea rax,receiver
 cmp rdx,rax
 sete al
 movzx eax,al
 ret
boom_object_check:
 lea rax,receiver
 cmp rcx,rax
 jne bad_check
 lea r10,MOS_LAYOUT
 cmp rdx,r10
 jne bad_check
 lea r10,ctx
 cmp r8,r10
 jne bad_check
 ret
bad_check:
 ud2

query PROC
 lea rcx,ctx
 lea rdx,argv
 lea r8,boom_management_os_pool
 jmp boom_management_os_service
query ENDP

verify_os_measurements PROC
 push rbx
 push rsi
 push rdi
 sub rsp,112
 ; Baseline, 1/2, repeated timestamp, saturation, rollback, new scale.
 mov rdi,0BFF0000000000000h
 lea rcx,sample
 mov edx,30
 mov r8d,100
 mov r9d,2
 call mos_ratio
 cmp rax,rdi
 jne failed
 mov edx,40
 mov r8d,110
 call mos_ratio
 mov rsi,03FE0000000000000h
 cmp rax,rsi
 jne failed
 mov edx,41
 call mos_ratio
 cmp rax,rsi
 jne failed
 cmp QWORD PTR [sample],40
 jne failed
 mov edx,100
 mov r8d,111
 call mos_ratio
 mov rsi,03FF0000000000000h
 cmp rax,rsi
 jne failed
 mov edx,0
 call mos_ratio
 cmp rax,rdi
 jne failed
 mov r8d,120
 mov r9d,4
 call mos_ratio
 cmp rax,rdi
 jne failed
 inc r8
 call mos_ratio
 test rax,rax
 jnz failed
 ; Before registration, or with a missing extension pin, no OS state.
 xor r9d,r9d
 call query
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [boom_management_epoch],2
 mov DWORD PTR [boom_management_ext_library_module+28],1
 mov QWORD PTR [boom_management_ext_library_module+16],1
 xor r9d,r9d
 call query
 cmp DWORD PTR [ctx],20
 jne failed
 cmp QWORD PTR [mos_process],0
 jne failed
 mov DWORD PTR [ctx],0
 mov DWORD PTR [boom_management_ext_library_module+12],1
 mov r9d,1
 call query
 cmp DWORD PTR [ctx],20
 jne failed
 mov DWORD PTR [ctx],0
 xor r9d,r9d
 call query
 cmp DWORD PTR [ctx],0
 jne failed
 call GetCurrentProcess
 cmp rax,QWORD PTR [mos_process]
 jne failed
 mov rbx,QWORD PTR [mos_process_sample+8]
 test rbx,rbx
 jz failed
 mov ecx,180
 call Sleep
 xor r9d,r9d
 call query
 cmp rbx,QWORD PTR [mos_process_sample+8]
 jne failed
 ; Read all eight Java measurements and verify memory data independently.
 mov ebx,1
next_measurement:
 mov r9d,ebx
 call query
 cmp DWORD PTR [ctx],0
 jne failed
 lea rdx,measured
 mov QWORD PTR [rdx+rbx*8],rax
 inc ebx
 cmp ebx,9
 jb next_measurement
 cmp QWORD PTR [measured+8],0
 jle failed
 mov DWORD PTR [rsp+32],64
 lea rcx,[rsp+32]
 call GlobalMemoryStatusEx
 test eax,eax
 jz failed
 mov rax,QWORD PTR [rsp+40]
 cmp rax,QWORD PTR [measured+16]
 jne failed
 cmp QWORD PTR [measured+24],rax
 ja failed
 mov rax,QWORD PTR [measured+32]
 test rax,rax
 jle failed
 cmp QWORD PTR [measured+40],rax
 ja failed
 mov rax,QWORD PTR [measured+48]
 test rax,rax
 js failed
 xor edx,edx
 mov ecx,100
 div rcx
 test rdx,rdx
 jnz failed
 mov r9d,6
 call query
 cmp rax,QWORD PTR [measured+48]
 jb failed
 cmp QWORD PTR [measured+64],rsi
 ja failed
 call GetActiveProcessorGroupCount
 cmp ax,1
 jne multiple_groups
 cmp QWORD PTR [measured+56],rsi
 ja failed
 jmp invalid_arguments
multiple_groups:
 cmp QWORD PTR [measured+56],rdi
 jne failed
invalid_arguments:
 mov r9d,9
 call query
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],0
 mov r9d,2
 call query
 cmp DWORD PTR [ctx],4
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [argv],1
 mov r9d,3
 call query
 cmp DWORD PTR [ctx],7
 jne failed
 mov DWORD PTR [ctx],0
 mov QWORD PTR [ctx+16],1
 mov r9d,1
 call query
 test rax,rax
 jnz failed
 cmp DWORD PTR [ctx],0
 jne failed
 cmp QWORD PTR [ctx+16],1
 jne failed
 xor eax,eax
 jmp finished
failed:
 mov eax,1
finished:
 add rsp,112
 pop rdi
 pop rsi
 pop rbx
 ret
verify_os_measurements ENDP
END
