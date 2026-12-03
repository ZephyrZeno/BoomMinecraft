; Original archive Manifest factory. All Java fields are written by original
; ByteArrayInputStream/Manifest Java constructors. RootSlots64 is leased and
; registered by the archive engine; this helper owns only cells1,2,3.
EXTERN boom_array_new:PROC
EXTERN boom_array_store:PROC
EXTERN boom_object_new:PROC
EXTERN boom_class_ensure32:PROC
PUBLIC boom_class_archive_manifest
.code
boom_class_archive_manifest PROC FRAME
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
 sub rsp,80
 .allocstack 80
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz cam_zero
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 test rsi,rsi
 jz cam_bad
 test sil,7
 jnz cam_bad
 test rdi,rdi
 jz cam_bad
 test dil,7
 jnz cam_bad
 cmp DWORD PTR [rsi],0464D4143h
 jne cam_bad
 cmp DWORD PTR [rsi+4],1
 jne cam_bad
 cmp DWORD PTR [rsi+8],128
 jne cam_bad
 mov eax,DWORD PTR [rsi+12]
 dec eax
 cmp eax,16777215
 ja cam_bad
 cmp QWORD PTR [rsi+16],0
 je cam_bad
 cmp QWORD PTR [rsi+96],0
 jne cam_bad
 cmp QWORD PTR [rsi+104],0
 jne cam_bad
 cmp QWORD PTR [rsi+112],0
 jne cam_bad
 cmp QWORD PTR [rsi+120],0
 jne cam_bad
 mov ecx,24
cam_pointers:
 cmp QWORD PTR [rsi+rcx],0
 je cam_bad
 add ecx,8
 cmp ecx,80
 jbe cam_pointers
 mov rax,QWORD PTR [rsi+24]
 test al,7
 jnz cam_bad
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz cam_unprovided
 cmp DWORD PTR [r12],048454150h
 jne cam_bad
 cmp DWORD PTR [r12+4],1
 jne cam_bad
 mov rax,QWORD PTR [r12+16]
 test rax,rax
 jz cam_bad
 cmp rax,040000000h
 ja cam_bad
 add rax,r12
 jc cam_bad
 add rax,128
 jc cam_bad
 cmp rax,QWORD PTR [r12+24]
 jne cam_bad
 ; Native output cells cannot overlap this heap arena, Context or metadata.
 mov r10,rdi
 add r10,64
 jc cam_bad
 cmp rdi,rax
 jae cam_no_heap_alias
 cmp r10,r12
 ja cam_bad
cam_no_heap_alias:
 mov r11,rbx
 add r11,32
 jc cam_bad
 cmp rdi,r11
 jae cam_no_context_alias
 cmp r10,rbx
 ja cam_bad
cam_no_context_alias:
 mov r11,rsi
 add r11,128
 jc cam_bad
 cmp rdi,r11
 jae cam_no_pool_alias
 cmp r10,rsi
 ja cam_bad
cam_no_pool_alias:
 mov rax,QWORD PTR [rsi+32]
 mov ecx,DWORD PTR [rsi+12]
 mov r11,rax
 add r11,rcx
 jc cam_bad
 cmp rdi,r11
 jae cam_no_bytes_alias
 cmp r10,rax
 ja cam_bad
cam_no_bytes_alias:
 cmp QWORD PTR [rdi+8],0
 jne cam_bad
 cmp QWORD PTR [rdi+16],0
 jne cam_bad
 cmp QWORD PTR [rdi+24],0
 jne cam_bad
 mov rax,QWORD PTR [rsi+40]
 cmp DWORD PTR [rax],0434C4153h
 jne cam_bad
 cmp DWORD PTR [rax+4],2
 jne cam_bad
 mov ecx,DWORD PTR [rsi+88]
 cmp DWORD PTR [rax+24],ecx
 jne cam_bad
 mov rax,QWORD PTR [rsi+64]
 cmp DWORD PTR [rax],0434C4153h
 jne cam_bad
 cmp DWORD PTR [rax+4],2
 jne cam_bad
 mov ecx,DWORD PTR [rsi+92]
 cmp DWORD PTR [rax+24],ecx
 jne cam_bad
 mov rcx,r12
 mov edx,DWORD PTR [rsi+12]
 mov r8d,8
 mov r9,rbx
 call boom_array_new
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 test rax,rax
 jz cam_bad
 mov r13,rax
 mov QWORD PTR [rdi+8],rax
 mov DWORD PTR [rsp+64],0
cam_byte_loop:
 mov edx,DWORD PTR [rsp+64]
 cmp edx,DWORD PTR [rsi+12]
 jae cam_stream
 mov rax,QWORD PTR [rsi+32]
 movzx r8d,BYTE PTR [rax+rdx]
 mov rcx,r13
 mov r9d,8
 mov QWORD PTR [rsp+32],rbx
 call boom_array_store
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 inc DWORD PTR [rsp+64]
 jmp cam_byte_loop
cam_stream:
 mov rcx,QWORD PTR [rsi+40]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 test eax,eax
 jnz cam_bad
 mov rcx,r12
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 test rax,rax
 jz cam_bad
 mov r14,rax
 mov QWORD PTR [rdi+16],rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],r13
 mov rcx,rbx
 lea rdx,[rsp+48]
 call QWORD PTR [rsi+56]
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 mov rcx,QWORD PTR [rsi+64]
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 test eax,eax
 jnz cam_bad
 mov rcx,r12
 mov rdx,QWORD PTR [rsi+72]
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 test rax,rax
 jz cam_bad
 mov r15,rax
 mov QWORD PTR [rdi+24],rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],r14
 mov rcx,rbx
 lea rdx,[rsp+48]
 call QWORD PTR [rsi+80]
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 mov QWORD PTR [rdi+8],r15
 mov rax,r15
 jmp cam_done
cam_unprovided:
 mov edx,20
 jmp cam_error
cam_bad:
 mov edx,7
cam_error:
 cmp DWORD PTR [rbx],0
 jne cam_zero
 cmp QWORD PTR [rbx+16],0
 jne cam_zero
 mov DWORD PTR [rbx],edx
cam_zero:
 xor eax,eax
cam_done:
 add rsp,80
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_archive_manifest ENDP
