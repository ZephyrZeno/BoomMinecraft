; DNSM320/1. Original Java callbacks execute self-backend ASM, never a JVM.
; Native owner128: next0,heap8,hostname16,messageScratch24,DNSR64@32,
; hostnameLength96,reserved100..127. Native temporaries are not Java roots.
EXTERN boom_class_ensure32:PROC
EXTERN boom_object_new:PROC
EXTERN boom_object_check:PROC
EXTERN boom_heap_alloc:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_exception_set32:PROC
EXTERN boom_inet_resolver_query:PROC
EXTERN boom_inet_resolver_release:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN FormatMessageW:PROC
.data
ALIGN 8
PUBLIC boom_inet_resolver_native_resources
boom_inet_resolver_native_resources DWORD 0524E5344h,1
 QWORD 0,0,0
.const
dnsm_null WORD 104,111,115,116,32,97,114,103,117,109,101,110,116,32,105,115,32,110,117,108,108
dnsm_nul WORD 78,85,76,32,99,104,97,114,97,99,116,101,114,32,110,111,116,32,97,108,108,111,119,101,100,32,105,110,32,112,108,97,116,102,111,114,109,32,115,116,114,105,110,103
dnsm_native_oom WORD 78,97,116,105,118,101,32,104,101,97,112,32,97,108,108,111,99,97,116,105,111,110,32,102,97,105,108,101,100
dnsm_vm_limit WORD 114,101,113,117,101,115,116,101,100,32,97,114,114,97,121,32,115,105,122,101,32,101,120,99,101,101,100,115,32,86,77,32,108,105,109,105,116
dnsm_no_info WORD 110,111,32,102,117,114,116,104,101,114,32,105,110,102,111,114,109,97,116,105,111,110
.code
; new(ctx,pool,Class/layout/ctor*,message-or-zero) -> original initialized oop.
dnsm_new PROC PRIVATE FRAME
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
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov QWORD PTR [rsp+40],r9
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsp+80],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+88],rax
 mov rcx,QWORD PTR [rdi]
 mov rdx,rbx
 call boom_class_ensure32
 mov r13d,eax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_new_zero
 test r13d,r13d
 jnz dnsm_new_unbound
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,QWORD PTR [rdi+8]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz dnsm_new_zero
 mov r12,rax
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rdi+16]
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_new_zero
 mov rax,r12
 jmp dnsm_new_done
dnsm_new_unbound:
 mov DWORD PTR [rbx],20
dnsm_new_zero:
 xor eax,eax
dnsm_new_done:
 add rsp,96
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
dnsm_new ENDP

; throw(ctx,pool,exception-record,message). Preserve original callback errors.
dnsm_throw PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 call dnsm_new
 test rax,rax
 jz dnsm_throw_done
 mov rcx,rbx
 mov rdx,rax
 mov r8,QWORD PTR [rsi+40]
 mov r9,QWORD PTR [rsi+48]
 call boom_exception_set32
dnsm_throw_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
dnsm_throw ENDP

; JNI ExceptionClear admits a materialized Context32 Throwable (kind16),
; not arbitrary backend failures. Require the complete callback balance.
dnsm_encoding_clear PROC PRIVATE
 cmp DWORD PTR [rcx],0
 je dnsm_clear_balance
 cmp DWORD PTR [rcx],16
 jne dnsm_clear_no
 cmp QWORD PTR [rcx+16],0
 je dnsm_clear_no
dnsm_clear_balance:
 mov eax,DWORD PTR [rdx+12]
 cmp DWORD PTR [rcx+12],eax
 jne dnsm_clear_no
 mov rax,QWORD PTR [rdx+24]
 cmp QWORD PTR [rcx+24],rax
 jne dnsm_clear_no
 mov rax,QWORD PTR [rdx]
 mov QWORD PTR [rcx],rax
 mov rax,QWORD PTR [rdx+8]
 mov QWORD PTR [rcx+8],rax
 mov rax,QWORD PTR [rdx+16]
 mov QWORD PTR [rcx+16],rax
 mov rax,QWORD PTR [rdx+24]
 mov QWORD PTR [rcx+24],rax
 mov eax,1
 ret
dnsm_clear_no:
 xor eax,eax
 ret
dnsm_encoding_clear ENDP

; Release an owner. On HeapFree failure retain every still-owned pointer.
dnsm_owner_release PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 xor esi,esi
 lea rcx,[rbx+32]
 call boom_inet_resolver_release
 test eax,eax
 jz dnsm_owner_name
 mov esi,5
dnsm_owner_name:
 mov r8,QWORD PTR [rbx+16]
 test r8,r8
 jz dnsm_owner_message
 mov rcx,QWORD PTR [rbx+8]
 xor edx,edx
 call HeapFree
 test eax,eax
 jz dnsm_owner_name_failed
 mov QWORD PTR [rbx+16],0
 jmp dnsm_owner_message
dnsm_owner_name_failed:
 mov esi,5
dnsm_owner_message:
 mov r8,QWORD PTR [rbx+24]
 test r8,r8
 jz dnsm_owner_node
 mov rcx,QWORD PTR [rbx+8]
 xor edx,edx
 call HeapFree
 test eax,eax
 jz dnsm_owner_message_failed
 mov QWORD PTR [rbx+24],0
 jmp dnsm_owner_node
dnsm_owner_message_failed:
 mov esi,5
dnsm_owner_node:
 test esi,esi
 jnz dnsm_owner_done
 mov rcx,QWORD PTR [rbx+8]
 xor edx,edx
 mov r8,rbx
 call HeapFree
 test eax,eax
 jnz dnsm_owner_done
 mov esi,5
dnsm_owner_done:
 mov eax,esi
 add rsp,40
 pop rsi
 pop rbx
 ret
dnsm_owner_release ENDP

; Push an already-counted failed owner. Publish immutable next with CAS.
dnsm_owner_push PROC PRIVATE
 mov rax,QWORD PTR [rcx+8]
dnsm_owner_push_try:
 mov QWORD PTR [rdx],rax
 lock cmpxchg QWORD PTR [rcx+8],rdx
 jne dnsm_owner_push_try
 ret
dnsm_owner_push ENDP

; Drain only the list detached at entry. No looping forever on failed frees.
; Concurrent callers detach disjoint lists; new failed owners stay counted.
PUBLIC boom_inet_resolver_drain_resources
boom_inet_resolver_drain_resources PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov eax,1
 test rbx,rbx
 jz dnsm_drain_done
 cmp DWORD PTR [rbx],0524E5344h
 jne dnsm_drain_done
 cmp DWORD PTR [rbx+4],1
 jne dnsm_drain_done
 xor esi,esi
 xchg rsi,QWORD PTR [rbx+8]
dnsm_drain_next:
 test rsi,rsi
 jz dnsm_drain_status
 mov rdi,QWORD PTR [rsi]
 mov rcx,rsi
 call dnsm_owner_release
 test eax,eax
 jnz dnsm_drain_keep
 lock dec QWORD PTR [rbx+16]
 jmp dnsm_drain_advance
dnsm_drain_keep:
 mov rcx,rbx
 mov rdx,rsi
 call dnsm_owner_push
dnsm_drain_advance:
 mov rsi,rdi
 jmp dnsm_drain_next
dnsm_drain_status:
 xor eax,eax
 cmp QWORD PTR [rbx+16],0
 setne al
dnsm_drain_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_inet_resolver_drain_resources ENDP

; encode(ctx,actual String,pool,owner128) -> RAX bytes, EDX length on success.
; Failure RAX0: EDX -1 strict NUL, -2 OOM, -5 VM-limit OOM, or 0 for a
; preserved Java/backend error. Any allocated native bytes stay in owner16.
dnsm_encode PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,168
 .allocstack 168
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov rdi,r8
 mov QWORD PTR [rsp+112],r9
 mov rsi,QWORD PTR [rdi+32]
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsp+80],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+88],rax
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r12
 call dnsx_contains
 test eax,eax
 jz dnsm_enc_bad
 mov rcx,r12
 mov rdx,QWORD PTR [rsi+32]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz dnsm_enc_error
 mov ecx,DWORD PTR [rsi+84]
 mov r14,QWORD PTR [r12+rcx]
 mov ecx,DWORD PTR [rsi+88]
 movzx ebp,BYTE PTR [r12+rcx]
 cmp ebp,1
 ja dnsm_enc_bad
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r14
 call dnsx_contains
 test eax,eax
 jz dnsm_enc_bad
 cmp QWORD PTR [r14-8],264
 jne dnsm_enc_bad
 cmp DWORD PTR [r14-20],0
 jne dnsm_enc_bad
 mov r15,QWORD PTR [r14-16]
 test ebp,ebp
 jz dnsm_enc_length
 test r15b,1
 jnz dnsm_enc_bad
 shr r15,1
dnsm_enc_length:
 cmp r15,07FFFFFFFh
 jae dnsm_enc_vm_limit
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+56]
 mov QWORD PTR [rsp+96],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_enc_error
 cmp QWORD PTR [rsp+96],0
 je dnsm_enc_unbound
 mov rcx,rbx
 mov rdx,rsi
 mov r8,QWORD PTR [rsp+96]
 call dnsx_encoding
 mov r13d,eax
 cmp DWORD PTR [rbx],0
 jne dnsm_enc_error
 test r13d,r13d
 jz dnsm_enc_charset
 cmp r13d,1
 jne dnsm_enc_single
 test ebp,ebp
 jnz dnsm_enc_charset
 ; UTF8/Latin1 scans strict NUL and computes the exact expanded byte count
 ; before allocation, matching the original JNU fast path.
 mov r8,r15
 xor ecx,ecx
dnsm_enc_utf8_count:
 cmp rcx,r15
 jae dnsm_enc_utf8_size
 movzx eax,BYTE PTR [r14+rcx]
 test eax,eax
 jz dnsm_enc_nul
 cmp eax,128
 jb dnsm_enc_utf8_count_next
 inc r8
dnsm_enc_utf8_count_next:
 inc ecx
 jmp dnsm_enc_utf8_count
dnsm_enc_utf8_size:
 cmp r8,07FFFFFFFh
 jae dnsm_enc_vm_limit
 jmp dnsm_enc_allocate
dnsm_enc_single:
 mov r8,r15
 jmp dnsm_enc_allocate
dnsm_enc_charset:
 mov rax,QWORD PTR [rsp+96]
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+64]
 mov QWORD PTR [rsp+104],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_enc_charset_retry
 cmp QWORD PTR [rsp+104],0
 jne dnsm_enc_charset_ready
dnsm_enc_charset_retry:
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsm_encoding_clear
 test eax,eax
 jz dnsm_enc_error
 cmp r13d,1
 je dnsm_enc_unbound
 mov rcx,rbx
 mov rdx,rsi
 lea r8,dnsx_utf8
 mov r9d,5
 call dnsx_string
 test rax,rax
 jz dnsm_enc_error
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rsi+64]
 mov QWORD PTR [rsp+104],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_enc_error
 cmp QWORD PTR [rsp+104],0
 je dnsm_enc_unbound
dnsm_enc_charset_ready:
 mov QWORD PTR [rsp+32],r12
 mov rax,QWORD PTR [rsp+104]
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call QWORD PTR [rdi+64]
 mov r14,rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_enc_error
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r14
 call dnsx_contains
 test eax,eax
 jz dnsm_enc_bad
 cmp QWORD PTR [r14-8],264
 jne dnsm_enc_bad
 cmp DWORD PTR [r14-20],0
 jne dnsm_enc_bad
 mov r15,QWORD PTR [r14-16]
 cmp r15,07FFFFFFFh
 jae dnsm_enc_oom
 xor ebp,ebp
 xor r13d,r13d
 mov r8,r15
dnsm_enc_allocate:
 mov QWORD PTR [rsp+120],r8
 lea r8,[r8+1]
 cmp r8,4
 jae dnsm_enc_alloc_size
 mov r8d,4
dnsm_enc_alloc_size:
 mov r10,QWORD PTR [rsp+112]
 mov rcx,QWORD PTR [r10+8]
 xor edx,edx
 call HeapAlloc
 test rax,rax
 jz dnsm_enc_alloc_failed
 mov r10,QWORD PTR [rsp+112]
 mov QWORD PTR [r10+16],rax
 mov r12,rax
 xor ecx,ecx
 xor r9d,r9d
dnsm_enc_copy:
 cmp rcx,r15
 jae dnsm_enc_publish
 test ebp,ebp
 jnz dnsm_enc_unit
 movzx eax,BYTE PTR [r14+rcx]
 jmp dnsm_enc_char
dnsm_enc_unit:
 movzx eax,WORD PTR [r14+rcx*2]
dnsm_enc_char:
 test eax,eax
 jz dnsm_enc_nul
 cmp r13d,1
 je dnsm_enc_utf8_char
 test r13d,r13d
 jz dnsm_enc_store
 cmp r13d,2
 je dnsm_enc_latin
 cmp r13d,3
 je dnsm_enc_ascii
 cmp eax,128
 jb dnsm_enc_store
 cmp eax,159
 jbe dnsm_enc_question
 cmp eax,256
 jb dnsm_enc_store
 cmp eax,0FFFDh
 je dnsm_enc_question
 lea r10,dnsx_cp1252
 xor edx,edx
dnsm_enc_cp_find:
 cmp ax,WORD PTR [r10+rdx*2]
 je dnsm_enc_cp_found
 inc edx
 cmp edx,32
 jb dnsm_enc_cp_find
 jmp dnsm_enc_question
dnsm_enc_cp_found:
 lea eax,[rdx+128]
 jmp dnsm_enc_store
dnsm_enc_latin:
 cmp eax,256
 jb dnsm_enc_store
 jmp dnsm_enc_question
dnsm_enc_ascii:
 cmp eax,128
 jb dnsm_enc_store
dnsm_enc_question:
 mov eax,63
 jmp dnsm_enc_store
dnsm_enc_utf8_char:
 cmp eax,128
 jb dnsm_enc_store
 mov edx,eax
 shr edx,6
 or dl,0C0h
 mov BYTE PTR [r12+r9],dl
 inc r9d
 and eax,63
 or al,080h
dnsm_enc_store:
 mov BYTE PTR [r12+r9],al
 inc r9d
 inc ecx
 jmp dnsm_enc_copy
dnsm_enc_publish:
 cmp r9,QWORD PTR [rsp+120]
 jne dnsm_enc_bad
 mov BYTE PTR [r12+r9],0
 mov r10,QWORD PTR [rsp+112]
 mov DWORD PTR [r10+96],r9d
 mov rax,r12
 mov edx,r9d
 jmp dnsm_enc_done
dnsm_enc_bad:
 mov DWORD PTR [rbx],7
 jmp dnsm_enc_error
dnsm_enc_unbound:
 mov DWORD PTR [rbx],20
dnsm_enc_error:
 xor edx,edx
 jmp dnsm_enc_zero
dnsm_enc_alloc_failed:
 cmp r13d,1
 je dnsm_enc_vm_limit
dnsm_enc_oom:
 mov edx,-2
 jmp dnsm_enc_zero
dnsm_enc_vm_limit:
 mov edx,-5
 jmp dnsm_enc_zero
dnsm_enc_nul:
 mov edx,-1
dnsm_enc_zero:
 xor eax,eax
dnsm_enc_done:
 add rsp,168
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
dnsm_encode ENDP

; message(ctx,pool,Win32 error,owner) -> original Java String.
; JNU NewStringUTF suffix uses HotSpot's lenient MUTF8 length/next rules,
; not the platform decoder and not Unicode's four-byte UTF8 decoder.
dnsm_message PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,680
 .allocstack 680
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov ebp,r8d
 mov rsi,r9
 mov QWORD PTR [rsp+128],0
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+96],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+104],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsp+112],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+120],rax
 test ebp,ebp
 jz dnsm_msg_hostname
 mov ecx,01200h
 xor edx,edx
 mov r8d,ebp
 xor r9d,r9d
 lea rax,[rsp+160]
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],256
 mov QWORD PTR [rsp+48],0
 call FormatMessageW
 cmp eax,256
 ja dnsm_msg_bad
 mov r12d,eax
 cmp r12d,3
 jbe dnsm_msg_os_string
 cmp WORD PTR [rsp+r12*2+158],10
 jne dnsm_msg_trim_cr
 dec r12d
dnsm_msg_trim_cr:
 cmp WORD PTR [rsp+r12*2+158],13
 jne dnsm_msg_trim_dot
 dec r12d
dnsm_msg_trim_dot:
 cmp WORD PTR [rsp+r12*2+158],46
 jne dnsm_msg_os_string
 dec r12d
dnsm_msg_os_string:
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 lea r8,[rsp+160]
 mov r9d,r12d
 call dnsx_string
 test rax,rax
 jz dnsm_msg_error
 mov QWORD PTR [rsp+128],rax
dnsm_msg_hostname:
 mov r12d,DWORD PTR [rsi+96]
 test r12d,r12d
 jnz dnsm_msg_allocate
 cmp QWORD PTR [rsp+128],0
 jne dnsm_msg_os_only
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 lea r8,dnsm_no_info
 mov r9d,22
 call dnsx_string
 jmp dnsm_msg_done
dnsm_msg_os_only:
 mov rax,QWORD PTR [rsp+128]
 jmp dnsm_msg_done
dnsm_msg_allocate:
 mov r13,r12
 test ebp,ebp
 jz dnsm_msg_size
 add r13,3
dnsm_msg_size:
 cmp r13,07FFFFFFEh
 ja dnsm_msg_oom
 ; One scratch block holds the exact NUL-terminated JNI input and UTF16.
 lea r14,[r13+8]
 and r14,-8
 lea r8,[r14+r13*2]
 mov rcx,QWORD PTR [rsi+8]
 mov edx,8
 call HeapAlloc
 test rax,rax
 jz dnsm_msg_oom
 mov QWORD PTR [rsi+24],rax
 mov r15,rax
 add r14,rax
 xor ecx,ecx
 test ebp,ebp
 jz dnsm_msg_copy_name
 mov WORD PTR [r15],02820h ; ASCII space and open parenthesis.
 mov ecx,2
dnsm_msg_copy_name:
 mov r10,QWORD PTR [rsi+16]
 xor edx,edx
dnsm_msg_copy_loop:
 cmp edx,r12d
 jae dnsm_msg_close
 mov al,BYTE PTR [r10+rdx]
 mov BYTE PTR [r15+rcx],al
 inc edx
 inc ecx
 jmp dnsm_msg_copy_loop
dnsm_msg_close:
 test ebp,ebp
 jz dnsm_msg_zero
 mov BYTE PTR [r15+rcx],41
 inc ecx
dnsm_msg_zero:
 mov BYTE PTR [r15+rcx],0
 xor ecx,ecx
 xor r12d,r12d
dnsm_msg_count:
 cmp rcx,r13
 jae dnsm_msg_decode_start
 movzx eax,BYTE PTR [r15+rcx]
 and eax,0C0h
 cmp eax,080h
 je dnsm_msg_count_next
 inc r12d
dnsm_msg_count_next:
 inc ecx
 jmp dnsm_msg_count
dnsm_msg_decode_start:
 xor ecx,ecx
 xor r11d,r11d
dnsm_msg_decode:
 cmp r11d,r12d
 jae dnsm_msg_java
 movzx eax,BYTE PTR [r15+rcx]
 mov edx,eax
 shr edx,4
 cmp edx,12
 jb dnsm_msg_store_one
 cmp edx,13
 jbe dnsm_msg_decode_two
 cmp edx,14
 jne dnsm_msg_store_one
 lea rdx,[rcx+2]
 cmp rdx,r13
 jae dnsm_msg_store_one
 movzx edx,BYTE PTR [r15+rcx+1]
 mov r8d,edx
 and r8d,0C0h
 cmp r8d,080h
 jne dnsm_msg_store_one
 movzx r9d,BYTE PTR [r15+rcx+2]
 mov r8d,r9d
 and r8d,0C0h
 cmp r8d,080h
 jne dnsm_msg_store_one
 and eax,15
 shl eax,12
 and edx,63
 shl edx,6
 or eax,edx
 and r9d,63
 or eax,r9d
 add ecx,3
 jmp dnsm_msg_store
dnsm_msg_decode_two:
 lea rdx,[rcx+1]
 cmp rdx,r13
 jae dnsm_msg_store_one
 movzx edx,BYTE PTR [r15+rcx+1]
 mov r8d,edx
 and r8d,0C0h
 cmp r8d,080h
 jne dnsm_msg_store_one
 and eax,31
 shl eax,6
 and edx,63
 or eax,edx
 add ecx,2
 jmp dnsm_msg_store
dnsm_msg_store_one:
 inc ecx
dnsm_msg_store:
 mov WORD PTR [r14+r11*2],ax
 inc r11d
 jmp dnsm_msg_decode
dnsm_msg_java:
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 mov r8,r14
 mov r9d,r12d
 call dnsx_string
 test rax,rax
 jz dnsm_msg_error
 cmp QWORD PTR [rsp+128],0
 je dnsm_msg_done
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [rsp+128]
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call QWORD PTR [rdi+72]
 mov QWORD PTR [rsp+136],rax
 mov rcx,rbx
 lea rdx,[rsp+96]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_msg_error
 mov rax,QWORD PTR [rsp+136]
 test rax,rax
 jnz dnsm_msg_done
 mov rax,QWORD PTR [rsp+128]
 jmp dnsm_msg_done
dnsm_msg_bad:
 mov DWORD PTR [rbx],7
dnsm_msg_error:
 xor eax,eax
 xor edx,edx
 jmp dnsm_msg_done
dnsm_msg_oom:
 xor eax,eax
 mov edx,-2
dnsm_msg_done:
 add rsp,680
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
dnsm_message ENDP

PUBLIC boom_inet_resolver_managed_service
boom_inet_resolver_managed_service PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,184
 .allocstack 184
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov ebp,r9d
 xor r12d,r12d ; managed result
 xor r13d,r13d ; native owner
 test rbx,rbx
 jz dnsm_done
 cmp DWORD PTR [rbx],0
 jne dnsm_done
 cmp QWORD PTR [rbx+16],0
 jne dnsm_done
 cmp ebp,1
 ja dnsm_bad
 test rdi,rdi
 jz dnsm_bad
 test dil,7
 jnz dnsm_bad
 cmp DWORD PTR [rdi],04D534E44h
 jne dnsm_bad
 cmp DWORD PTR [rdi+4],1
 jne dnsm_bad
 cmp DWORD PTR [rdi+8],320
 jne dnsm_bad
 cmp DWORD PTR [rdi+12],0
 jne dnsm_bad
 cmp DWORD PTR [rdi+276],0
 jne dnsm_bad
 cmp QWORD PTR [rdi+296],0
 je dnsm_bad
 cmp QWORD PTR [rdi+304],0
 jne dnsm_bad
 cmp QWORD PTR [rdi+312],0
 jne dnsm_bad
 mov ecx,16
dnsm_validate_pointers:
 cmp QWORD PTR [rdi+rcx],0
 je dnsm_bad
 add ecx,8
 cmp ecx,240
 jb dnsm_validate_pointers
 mov rax,QWORD PTR [rdi+280]
 test rax,rax
 jz dnsm_bad
 mov rcx,QWORD PTR [rdi+288]
 call boom_inet_resolver_drain_resources
 test eax,eax
 jnz dnsm_unbound
 ; initInetAddressIDs prepares the three InetAddress families, not the
 ; unrelated NetworkInterface.init ready flag. Class initialization and
 ; immutable field/constructor cache checks use the retained ASM provider.
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsp+80],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+88],rax
 mov r15,QWORD PTR [rdi+280]
 mov r14d,3
dnsm_initialize_ids:
 mov rcx,rbx
 xor edx,edx
 mov r8,r15
 call QWORD PTR [rdi+296]
 mov rcx,rbx
 lea rdx,[rsp+64]
 call dnsx_callback_ok
 test eax,eax
 jz dnsm_cleanup
 mov rax,QWORD PTR [r15+16]
 cmp DWORD PTR [rax+8],2
 jne dnsm_unbound
 add r15,32
 dec r14d
 jnz dnsm_initialize_ids
 test rsi,rsi
 jz dnsm_bad
 mov r14,QWORD PTR [rsi+8] ; instance native: receiver, host, optional policy.
 test r14,r14
 jz dnsm_null_host
 call GetProcessHeap
 test rax,rax
 jz dnsm_native_oom_error
 mov QWORD PTR [rsp+32],rax
 mov rcx,rax
 mov edx,8
 mov r8d,128
 call HeapAlloc
 test rax,rax
 jz dnsm_native_oom_error
 mov r13,rax
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [r13+8],rax
 mov rcx,rbx
 mov rdx,r14
 mov r8,rdi
 mov r9,r13
 call dnsm_encode
 test rax,rax
 jnz dnsm_query
 cmp edx,-1
 je dnsm_nul_host
 cmp edx,-2
 je dnsm_plain_oom_error
 cmp edx,-5
 je dnsm_vm_limit_error
 jmp dnsm_cleanup
dnsm_query:
 lea r15,[rsp+64]
 mov DWORD PTR [r15],051534E44h
 mov DWORD PTR [r15+4],1
 mov DWORD PTR [r15+8],64
 mov DWORD PTR [r15+12],ebp
 mov QWORD PTR [r15+16],rax
 mov rax,QWORD PTR [rdi+24]
 mov QWORD PTR [r15+24],rax
 xor eax,eax
 test ebp,ebp
 jz dnsm_query_policy
 mov eax,DWORD PTR [rsi+16]
dnsm_query_policy:
 mov DWORD PTR [r15+32],eax
 mov DWORD PTR [r15+36],0
 mov QWORD PTR [r15+40],0
 mov QWORD PTR [r15+48],0
 mov QWORD PTR [r15+56],0
 mov rcx,r15
 lea rdx,[r13+32]
 call boom_inet_resolver_query
 test eax,eax
 jz dnsm_array
 cmp eax,1
 je dnsm_unknown_host
 cmp eax,2
 je dnsm_native_oom_error
 cmp eax,3
 je dnsm_bad
 jmp dnsm_unbound
dnsm_array:
 mov r9,QWORD PTR [rdi+56]
 cmp DWORD PTR [r9],054595045h
 jne dnsm_bad
 cmp DWORD PTR [r9+4],1
 jne dnsm_bad
 cmp DWORD PTR [r9+8],3
 jne dnsm_bad
 mov r8d,DWORD PTR [r13+56]
 test r8d,r8d
 js dnsm_bad
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov edx,r8d
 shl rdx,3
 call boom_heap_alloc
 test rax,rax
 jz dnsm_managed_oom
 mov r12,rax
 xor ebp,ebp
dnsm_address:
 cmp ebp,DWORD PTR [r13+56]
 jae dnsm_cleanup
 mov eax,ebp
 imul rax,rax,40
 mov r15,QWORD PTR [r13+40]
 add r15,rax
 lea r8,[rdi+96]
 cmp DWORD PTR [r15],2
 je dnsm_construct
 cmp DWORD PTR [r15],23
 jne dnsm_bad
 lea r8,[rdi+120]
dnsm_construct:
 mov rcx,rbx
 mov rdx,rdi
 xor r9d,r9d
 call dnsm_new
 test rax,rax
 jz dnsm_cleanup
 mov QWORD PTR [rsp+128],rax
 mov rcx,QWORD PTR [rax+DNSM_HOLDER]
 mov QWORD PTR [rsp+136],rcx
 mov rdx,QWORD PTR [rdi+80]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz dnsm_cleanup
 mov QWORD PTR [rax+DNSM_HOST_NAME],r14
 mov QWORD PTR [rax+DNSM_ORIGINAL_NAME],r14
 cmp DWORD PTR [r15],2
 jne dnsm_ipv6
 cmp DWORD PTR [rax+DNSM_FAMILY],1
 jne dnsm_bad
 mov ecx,DWORD PTR [r15+8]
 bswap ecx
 mov DWORD PTR [rax+DNSM_ADDRESS],ecx
 jmp dnsm_publish_address
dnsm_ipv6:
 cmp DWORD PTR [rax+DNSM_FAMILY],2
 jne dnsm_bad
 mov rax,QWORD PTR [rsp+128]
 mov rcx,QWORD PTR [rax+DNSM_HOLDER6]
 mov QWORD PTR [rsp+144],rcx
 mov rdx,QWORD PTR [rdi+88]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz dnsm_cleanup
 mov rsi,QWORD PTR [rax+DNSM_IP]
 test rsi,rsi
 jnz dnsm_ip_existing
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov edx,16
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz dnsm_managed_oom
 mov rsi,rax
 mov rax,QWORD PTR [rsp+144]
 mov QWORD PTR [rax+DNSM_IP],rsi
 jmp dnsm_ip_copy
dnsm_ip_existing:
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,rsi
 call dnsx_contains
 test eax,eax
 jz dnsm_bad
 cmp QWORD PTR [rsi-8],264
 jne dnsm_bad
 cmp DWORD PTR [rsi-20],0
 jne dnsm_bad
 cmp QWORD PTR [rsi-16],16
 jne dnsm_bad
dnsm_ip_copy:
 mov rax,QWORD PTR [r15+8]
 mov QWORD PTR [rsi],rax
 mov rax,QWORD PTR [r15+16]
 mov QWORD PTR [rsi+8],rax
 mov ecx,DWORD PTR [r15+24]
 test ecx,ecx
 jz dnsm_publish_address
 mov rax,QWORD PTR [rsp+144]
 mov DWORD PTR [rax+DNSM_SCOPE],ecx
 test ecx,ecx
 jle dnsm_publish_address
 mov BYTE PTR [rax+DNSM_SCOPE_SET],1
dnsm_publish_address:
 mov rax,QWORD PTR [rsp+128]
 mov QWORD PTR [r12+rbp*8],rax
 inc ebp
 jmp dnsm_address
dnsm_unknown_host:
 mov rcx,rbx
 mov rdx,rdi
 mov r8d,DWORD PTR [r13+36]
 mov r9,r13
 call dnsm_message
 test rax,rax
 jnz dnsm_throw_unknown
 cmp edx,-2
 je dnsm_plain_oom_error
 jmp dnsm_cleanup
dnsm_throw_unknown:
 mov r9,rax
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rdi+216]
 call dnsm_throw
 jmp dnsm_cleanup
dnsm_null_host:
 lea r8,dnsm_null
 mov r9d,21
 mov DWORD PTR [rsp+152],144
 jmp dnsm_literal_throw
dnsm_nul_host:
 lea r8,dnsm_nul
 mov r9d,44
 mov DWORD PTR [rsp+152],168
 jmp dnsm_literal_throw
dnsm_native_oom_error:
 lea r8,dnsm_native_oom
 mov r9d,29
 mov DWORD PTR [rsp+152],192
 jmp dnsm_literal_throw
dnsm_vm_limit_error:
 lea r8,dnsm_vm_limit
 mov r9d,37
 mov DWORD PTR [rsp+152],192
 jmp dnsm_literal_throw
dnsm_plain_oom_error:
 xor r9d,r9d
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rdi+192]
 call dnsm_throw
 jmp dnsm_cleanup
dnsm_literal_throw:
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 call dnsx_string
 test rax,rax
 jz dnsm_cleanup
 mov r9,rax
 mov rcx,rbx
 mov rdx,rdi
 mov r8d,DWORD PTR [rsp+152]
 add r8,rdi
 call dnsm_throw
 jmp dnsm_cleanup
dnsm_managed_oom:
 mov DWORD PTR [rbx],3
 jmp dnsm_cleanup
dnsm_bad:
 mov DWORD PTR [rbx],7
 jmp dnsm_cleanup
dnsm_unbound:
 mov DWORD PTR [rbx],20
dnsm_cleanup:
 test r13,r13
 jz dnsm_result_status
 mov rcx,r13
 call dnsm_owner_release
 test eax,eax
 jz dnsm_result_status
 mov rcx,QWORD PTR [rdi+288]
 lock inc QWORD PTR [rcx+16]
 mov rdx,r13
 call dnsm_owner_push
 cmp DWORD PTR [rbx],0
 jne dnsm_result_status
 cmp QWORD PTR [rbx+16],0
 jne dnsm_result_status
 mov DWORD PTR [rbx],20
dnsm_result_status:
 cmp DWORD PTR [rbx],0
 jne dnsm_zero
 cmp QWORD PTR [rbx+16],0
 je dnsm_done
dnsm_zero:
 xor r12d,r12d
dnsm_done:
 mov rax,r12
 add rsp,184
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_inet_resolver_managed_service ENDP
