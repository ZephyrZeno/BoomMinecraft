; Additional controlled Java callback peers. Not original Java Code execution.
.data
ALIGN 8
PUBLIC test_encoded_array,test_bytes_calls,test_bytes_receiver,test_bytes_charset
PUBLIC test_address_ctor_kind,test_address_ctor_pending,test_address_ctor_depth
PUBLIC test_concat_calls,test_concat_kind,test_allocate_ip,test_captured_hostname,test_captured_length
PUBLIC test_init_calls,test_init_kind
test_init_calls QWORD 0
test_init_kind QWORD 0
test_encoded_array QWORD 0
test_bytes_calls QWORD 0
test_bytes_receiver QWORD 0
test_bytes_charset QWORD 0
test_address_ctor_kind QWORD 0
test_address_ctor_pending QWORD 0
test_address_ctor_depth QWORD 0
test_concat_calls QWORD 0
test_concat_kind QWORD 0
test_allocate_ip QWORD 1
test_captured_length QWORD 0
test_captured_hostname BYTE 8192 DUP(0)
.code
; Controlled stage-cache acknowledgement; the actual game uses the retained
; source-replayed preparation provider, not this peer.
PUBLIC boom_network_inet_prepare
boom_network_inet_prepare PROC
 lock inc QWORD PTR [test_init_calls]
 mov eax,DWORD PTR [test_init_kind]
 test eax,eax
 jz test_init_ready
 mov DWORD PTR [rcx],eax
 xor eax,eax
 ret
test_init_ready:
 mov rax,QWORD PTR [r8+16]
 mov DWORD PTR [rax+8],2
 mov DWORD PTR [rcx+4],997
 mov DWORD PTR [rcx+8],998
 xor eax,eax
 ret
boom_network_inet_prepare ENDP
test_capture_hostname PROC PRIVATE
 xor eax,eax
 lea r10,test_captured_hostname
test_capture_char:
 cmp eax,8191
 jae test_capture_finish
 mov dl,BYTE PTR [rcx+rax]
 mov BYTE PTR [r10+rax],dl
 test dl,dl
 jz test_capture_finish
 inc eax
 jmp test_capture_char
test_capture_finish:
 mov BYTE PTR [r10+rax],0
 mov QWORD PTR [test_captured_length],rax
 ret
test_capture_hostname ENDP
PUBLIC TEST_GETBYTES_CALLBACK
TEST_GETBYTES_CALLBACK PROC
 lock inc QWORD PTR [test_bytes_calls]
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [test_bytes_receiver],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [test_bytes_charset],rax
 mov DWORD PTR [rcx+4],991
 mov DWORD PTR [rcx+8],992
 mov rax,QWORD PTR [test_encoded_array]
 ret
TEST_GETBYTES_CALLBACK ENDP

; Read a valid fixture String's unit count/payload. No allocation or callbacks.
test_string_parts PROC PRIVATE
 mov rdx,QWORD PTR [rcx+TEST_VALUE_OFFSET]
 movzx r8d,BYTE PTR [rcx+TEST_CODER_OFFSET]
 mov rax,QWORD PTR [rdx-16]
 mov ecx,r8d
 shr rax,cl
 ret
test_string_parts ENDP

PUBLIC TEST_CONCAT_CALLBACK
TEST_CONCAT_CALLBACK PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 lock inc QWORD PTR [test_concat_calls]
 mov eax,DWORD PTR [test_concat_kind]
 test eax,eax
 jz test_concat_parts
 mov DWORD PTR [rbx],eax
 xor eax,eax
 jmp test_concat_done
test_concat_parts:
 mov rcx,QWORD PTR [rsi]
 call test_string_parts
 mov r12,rax
 mov r13,rdx
 mov r14d,r8d
 mov rcx,QWORD PTR [rsi+8]
 call test_string_parts
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rdx
 mov DWORD PTR [rsp+48],r8d
 mov r15,rax
 add r15,r12
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,TEST_STRING_LAYOUT
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz test_concat_done
 mov rdi,rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,[r15*2]
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz test_concat_oom
 mov QWORD PTR [rdi+TEST_VALUE_OFFSET],rax
 mov BYTE PTR [rdi+TEST_CODER_OFFSET],1
 xor ecx,ecx
test_concat_first:
 cmp rcx,r12
 jae test_concat_second_start
 test r14d,r14d
 jnz test_concat_first_wide
 movzx edx,BYTE PTR [r13+rcx]
 jmp test_concat_first_store
test_concat_first_wide:
 movzx edx,WORD PTR [r13+rcx*2]
test_concat_first_store:
 mov WORD PTR [rax+rcx*2],dx
 inc ecx
 jmp test_concat_first
test_concat_second_start:
 mov r13,QWORD PTR [rsp+40]
 xor r10d,r10d
test_concat_second:
 cmp r10,QWORD PTR [rsp+32]
 jae test_concat_return
 cmp DWORD PTR [rsp+48],0
 jne test_concat_second_wide
 movzx edx,BYTE PTR [r13+r10]
 jmp test_concat_second_store
test_concat_second_wide:
 movzx edx,WORD PTR [r13+r10*2]
test_concat_second_store:
 mov WORD PTR [rax+rcx*2],dx
 inc ecx
 inc r10d
 jmp test_concat_second
test_concat_return:
 mov DWORD PTR [rbx+4],993
 mov DWORD PTR [rbx+8],994
 mov rax,rdi
 jmp test_concat_done
test_concat_oom:
 mov DWORD PTR [rbx],3
 xor eax,eax
test_concat_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
TEST_CONCAT_CALLBACK ENDP
