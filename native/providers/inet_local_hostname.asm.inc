; HNAM128/1: original Windows Inet[46]AddressImpl.getLocalHostName.
; Context32 RCX, unused Java argv RDX, immutable pool R8, family operation R9D.
; gethostname has the original 256-byte bound and localhost-on-SOCKET_ERROR.
; JNU fast encodings run here; other decoding invokes original ASM Java Code.
; All temporaries use the current explicit/quiescent nonmoving heap boundary.
.const
hnam_localhost BYTE 108,111,99,97,108,104,111,115,116,0
hnam_cp1252 WORD 020ACh,0FFFDh,0201Ah,00192h,0201Eh,02026h,02020h,02021h
 WORD 002C6h,02030h,00160h,02039h,00152h,0FFFDh,0017Dh,0FFFDh
 WORD 0FFFDh,02018h,02019h,0201Ch,0201Dh,02022h,02013h,02014h
 WORD 002DCh,02122h,00161h,0203Ah,00153h,0FFFDh,0017Eh,00178h
.code
; contains() reads heap used/end as two cells. Serialize their snapshot with
; the existing allocation lock; release it before any Java call/allocation.
hnam_contains PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz hnam_contains_no
 cmp DWORD PTR [rbx],048454150h
 jne hnam_contains_no
 cmp DWORD PTR [rbx+4],1
 jne hnam_contains_no
hnam_contains_try:
 mov r10d,1
 xchg DWORD PTR [rbx+8],r10d
 test r10d,r10d
 jz hnam_contains_owned
hnam_contains_wait:
 pause
 cmp DWORD PTR [rbx+8],0
 jne hnam_contains_wait
 jmp hnam_contains_try
hnam_contains_owned:
 mov rcx,rbx
 call boom_heap_contains
 mov DWORD PTR [rbx+8],0
 jmp hnam_contains_done
hnam_contains_no:
 xor eax,eax
hnam_contains_done:
 add rsp,32
 pop rbx
 ret
hnam_contains ENDP

; Validate Java callback balance and restore only its normal caller origin.
hnam_callback_ok PROC PRIVATE
 cmp DWORD PTR [rcx],0
 jne hnam_cb_no
 cmp QWORD PTR [rcx+16],0
 jne hnam_cb_no
 mov eax,DWORD PTR [rdx+12]
 cmp DWORD PTR [rcx+12],eax
 jne hnam_cb_bad
 mov rax,QWORD PTR [rdx+24]
 cmp QWORD PTR [rcx+24],rax
 jne hnam_cb_bad
 mov rax,QWORD PTR [rdx+4]
 mov QWORD PTR [rcx+4],rax
 mov eax,1
 ret
hnam_cb_bad:
 mov DWORD PTR [rcx],7
hnam_cb_no:
 xor eax,eax
 ret
hnam_callback_ok ENDP

; JNU InitializeEncoding clears a Java lookup exception before UTF-8 fallback.
; Backend diagnostics are not Java exceptions and are never cleared here.
hnam_encoding_fallback PROC PRIVATE
 cmp DWORD PTR [rcx],0
 jne hnam_ef_no
 mov eax,DWORD PTR [rdx+12]
 cmp DWORD PTR [rcx+12],eax
 jne hnam_ef_no
 mov rax,QWORD PTR [rdx+24]
 cmp QWORD PTR [rcx+24],rax
 jne hnam_ef_no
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
hnam_ef_no:
 xor eax,eax
 ret
hnam_encoding_fallback ENDP

; encoding(ctx, pool, actual original jnuEncoding String) -> JNU mode0..4.
hnam_encoding PROC PRIVATE FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,rdi
 call hnam_contains
 test eax,eax
 jz hnam_enc_bad
 mov rcx,rdi
 mov rdx,QWORD PTR [rsi+32]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz hnam_enc_zero
 mov ecx,DWORD PTR [rsi+84]
 mov r12,QWORD PTR [rdi+rcx]
 mov ecx,DWORD PTR [rsi+88]
 movzx r14d,BYTE PTR [rdi+rcx]
 cmp r14d,1
 ja hnam_enc_bad
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r12
 call hnam_contains
 test eax,eax
 jz hnam_enc_bad
 cmp QWORD PTR [r12-8],264
 jne hnam_enc_bad
 cmp DWORD PTR [r12-20],0
 jne hnam_enc_bad
 mov r13,QWORD PTR [r12-16]
 test r14d,r14d
 jz hnam_enc_units
 test r13b,1
 jnz hnam_enc_bad
 shr r13,1
hnam_enc_units:
 mov r15,QWORD PTR [rsi+72]
 mov edi,DWORD PTR [rsi+80]
hnam_enc_row:
 test edi,edi
 jz hnam_enc_zero
 mov r10,QWORD PTR [r15]
 test r10,r10
 jz hnam_enc_bad
 test r10b,1
 jnz hnam_enc_bad
 mov r8d,DWORD PTR [r15+8]
 test r8d,r8d
 jz hnam_enc_bad
 cmp r8d,32
 ja hnam_enc_bad
 mov eax,DWORD PTR [r15+12]
 dec eax
 cmp eax,3
 ja hnam_enc_bad
 cmp r13,r8
 jne hnam_enc_next
 xor ecx,ecx
hnam_enc_char:
 cmp ecx,r8d
 jae hnam_enc_found
 test r14d,r14d
 jnz hnam_enc_wide
 movzx edx,BYTE PTR [r12+rcx]
 jmp hnam_enc_compare
hnam_enc_wide:
 movzx edx,WORD PTR [r12+rcx*2]
hnam_enc_compare:
 cmp dx,WORD PTR [r10+rcx*2]
 jne hnam_enc_next
 inc ecx
 jmp hnam_enc_char
hnam_enc_next:
 add r15,16
 dec edi
 jmp hnam_enc_row
hnam_enc_found:
 mov eax,DWORD PTR [r15+12]
 jmp hnam_enc_done
hnam_enc_bad:
 mov DWORD PTR [rbx],7
hnam_enc_zero:
 xor eax,eax
hnam_enc_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
hnam_encoding ENDP

; Fresh noninterned String from bounded UTF16; no Java callback/GC inside.
hnam_string PROC PRIVATE FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rdi,rdx
 mov rsi,r8
 mov r12d,r9d
 mov r14d,1
 cmp DWORD PTR [rdi+96],0
 je hnam_str_allocate
 xor ecx,ecx
hnam_str_scan:
 cmp ecx,r12d
 jae hnam_str_latin
 cmp WORD PTR [rsi+rcx*2],255
 ja hnam_str_allocate
 inc ecx
 jmp hnam_str_scan
hnam_str_latin:
 xor r14d,r14d
hnam_str_allocate:
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,QWORD PTR [rdi+32]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz hnam_str_zero
 mov r13,rax
 mov edx,r12d
 mov ecx,r14d
 shl edx,cl
 mov rcx,QWORD PTR [rdi+16]
 mov rcx,QWORD PTR [rcx]
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz hnam_str_oom
 xor ecx,ecx
hnam_str_copy:
 cmp ecx,r12d
 jae hnam_str_publish
 movzx edx,WORD PTR [rsi+rcx*2]
 test r14d,r14d
 jnz hnam_str_wide
 mov BYTE PTR [rax+rcx],dl
 jmp hnam_str_next
hnam_str_wide:
 mov WORD PTR [rax+rcx*2],dx
hnam_str_next:
 inc ecx
 jmp hnam_str_copy
hnam_str_publish:
 mov ecx,DWORD PTR [rdi+84]
 mov QWORD PTR [r13+rcx],rax
 mov ecx,DWORD PTR [rdi+88]
 mov BYTE PTR [r13+rcx],r14b
 mov rax,r13
 jmp hnam_str_done
hnam_str_oom:
 mov DWORD PTR [rbx],3
hnam_str_zero:
 xor eax,eax
hnam_str_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
hnam_string ENDP

PUBLIC boom_inet_local_hostname_service
boom_inet_local_hostname_service PROC FRAME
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
 sub rsp,976
 .allocstack 976
 .endprolog
 mov rbx,rcx
 mov rdi,r8
 xor r15d,r15d
 test rbx,rbx
 jz hnam_done
 cmp DWORD PTR [rbx],0
 jne hnam_done
 cmp QWORD PTR [rbx+16],0
 jne hnam_done
 cmp r9d,1
 ja hnam_bad
 test rdi,rdi
 jz hnam_bad
 test dil,7
 jnz hnam_bad
 cmp DWORD PTR [rdi],04D414E48h
 jne hnam_bad
 cmp DWORD PTR [rdi+4],1
 jne hnam_bad
 cmp DWORD PTR [rdi+8],128
 jne hnam_bad
 cmp DWORD PTR [rdi+12],256
 jne hnam_bad
 cmp DWORD PTR [rdi+80],7
 jne hnam_bad
 cmp DWORD PTR [rdi+84],0
 jne hnam_bad
 mov eax,DWORD PTR [rdi+88]
 cmp eax,8
 jb hnam_bad
 cmp eax,DWORD PTR [rdi+92]
 jae hnam_bad
 cmp DWORD PTR [rdi+96],1
 ja hnam_bad
 cmp DWORD PTR [rdi+100],264
 jne hnam_bad
 cmp DWORD PTR [rdi+112],5
 jne hnam_bad
 cmp DWORD PTR [rdi+116],0
 jne hnam_bad
 cmp QWORD PTR [rdi+120],0
 jne hnam_bad
 mov ecx,16
hnam_pool_pointers:
 cmp QWORD PTR [rdi+rcx],0
 je hnam_bad
 add ecx,8
 cmp ecx,80
 jb hnam_pool_pointers
 cmp QWORD PTR [rdi+104],0
 je hnam_bad
 mov r14,QWORD PTR [rdi+16]
 mov r14,QWORD PTR [r14]
 test r14,r14
 jz hnam_unavailable
 mov r10,QWORD PTR [rdi+32]
 cmp DWORD PTR [r10],04F424A43h
 jne hnam_bad
 cmp DWORD PTR [r10+4],2
 jne hnam_bad
 cmp DWORD PTR [r10+16],1
 jne hnam_bad
 mov eax,DWORD PTR [rdi+92]
 cmp QWORD PTR [r10+8],rax
 jne hnam_bad
 mov r10,QWORD PTR [rdi+40]
 cmp DWORD PTR [r10],0434C4153h
 jne hnam_bad
 cmp DWORD PTR [r10+4],2
 jne hnam_bad
 cmp DWORD PTR [r10+24],HNAM_STRING_CLASS
 jne hnam_bad
 ; Save the complete clean origin before any original Java callback.
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+96],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+104],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsp+112],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+120],rax
 mov rcx,QWORD PTR [rdi+24]
 call boom_builtin_net_platform_acquire
 test eax,eax
 jnz hnam_unavailable
 lea rsi,[rsp+192]
 xor ecx,ecx
hnam_prepare_buffer:
 mov BYTE PTR [rsi+rcx],255
 inc ecx
 cmp ecx,256
 jb hnam_prepare_buffer
 mov rcx,rsi
 mov edx,256
 call gethostname
 mov DWORD PTR [rsp+160],eax
 mov rcx,QWORD PTR [rdi+24]
 call boom_builtin_net_platform_release
 test eax,eax
 jnz hnam_unavailable
 cmp DWORD PTR [rsp+160],-1
 jne hnam_host_status
 lea rsi,hnam_localhost
 jmp hnam_host_scan_start
hnam_host_status:
 cmp DWORD PTR [rsp+160],0
 jne hnam_bad
hnam_host_scan_start:
 xor r12d,r12d
 xor r13d,r13d
hnam_host_scan:
 cmp r12d,256
 jae hnam_bad
 movzx eax,BYTE PTR [rsi+r12]
 test eax,eax
 jz hnam_host_ready
 or r13d,eax
 inc r12d
 jmp hnam_host_scan
hnam_host_ready:
 mov DWORD PTR [rsp+164],r13d
 mov rcx,rbx
 lea rdx,[rsp+64]
 call QWORD PTR [rdi+56]
 mov QWORD PTR [rsp+128],rax
 mov rcx,rbx
 lea rdx,[rsp+96]
 call hnam_callback_ok
 test eax,eax
 jz hnam_zero
 cmp QWORD PTR [rsp+128],0
 je hnam_unavailable
 mov rcx,rbx
 mov rdx,rdi
 mov r8,QWORD PTR [rsp+128]
 call hnam_encoding
 mov r13d,eax
 cmp DWORD PTR [rbx],0
 jne hnam_zero
 cmp QWORD PTR [rbx+16],0
 jne hnam_zero
 test r13d,r13d
 jz hnam_java_charset
 cmp r13d,1
 jne hnam_fast
 cmp DWORD PTR [rsp+164],128
 jae hnam_java_charset
hnam_fast:
 xor ecx,ecx
hnam_fast_char:
 cmp ecx,r12d
 jae hnam_fast_string
 movzx eax,BYTE PTR [rsi+rcx]
 cmp r13d,3
 jne hnam_fast_cp
 cmp eax,128
 jb hnam_fast_store
 mov eax,0FFFDh
 jmp hnam_fast_store
hnam_fast_cp:
 cmp r13d,4
 jne hnam_fast_store
 cmp eax,128
 jb hnam_fast_store
 cmp eax,159
 ja hnam_fast_store
 sub eax,128
 lea r10,hnam_cp1252
 movzx eax,WORD PTR [r10+rax*2]
hnam_fast_store:
 mov WORD PTR [rsp+rcx*2+448],ax
 inc ecx
 jmp hnam_fast_char
hnam_fast_string:
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rsp+448]
 mov r9d,r12d
 call hnam_string
 mov r15,rax
 jmp hnam_done
hnam_java_charset:
 mov rax,QWORD PTR [rsp+128]
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call QWORD PTR [rdi+64]
 mov QWORD PTR [rsp+136],rax
 mov rcx,rbx
 lea rdx,[rsp+96]
 call hnam_callback_ok
 test eax,eax
 jz hnam_charset_failed
 cmp QWORD PTR [rsp+136],0
 jne hnam_charset_ready
hnam_charset_failed:
 mov rcx,rbx
 lea rdx,[rsp+96]
 call hnam_encoding_fallback
 test eax,eax
 jz hnam_zero
 cmp r13d,1
 je hnam_unavailable
 ; Exact source fallback name, never a host-name fallback on decoding failure.
 mov r10,QWORD PTR [rdi+104]
 xor ecx,ecx
hnam_utf8_name:
 movzx eax,BYTE PTR [r10+rcx]
 mov WORD PTR [rsp+rcx*2+448],ax
 inc ecx
 cmp ecx,5
 jb hnam_utf8_name
 mov rcx,rbx
 mov rdx,rdi
 lea r8,[rsp+448]
 mov r9d,5
 call hnam_string
 test rax,rax
 jz hnam_zero
 mov QWORD PTR [rsp+64],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call QWORD PTR [rdi+64]
 mov QWORD PTR [rsp+136],rax
 mov rcx,rbx
 lea rdx,[rsp+96]
 call hnam_callback_ok
 test eax,eax
 jz hnam_zero
 cmp QWORD PTR [rsp+136],0
 je hnam_unavailable
hnam_charset_ready:
 mov rcx,r14
 mov edx,r12d
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz hnam_oom
 mov QWORD PTR [rsp+144],rax
 xor ecx,ecx
hnam_java_bytes:
 cmp ecx,r12d
 jae hnam_java_string
 mov dl,BYTE PTR [rsi+rcx]
 mov BYTE PTR [rax+rcx],dl
 inc ecx
 jmp hnam_java_bytes
hnam_java_string:
 mov rcx,r14
 mov rdx,QWORD PTR [rdi+32]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz hnam_zero
 mov QWORD PTR [rsp+152],rax
 mov QWORD PTR [rsp+64],rax
 mov rax,QWORD PTR [rsp+144]
 mov QWORD PTR [rsp+72],rax
 mov rax,QWORD PTR [rsp+136]
 mov QWORD PTR [rsp+80],rax
 mov rcx,rbx
 lea rdx,[rsp+64]
 call QWORD PTR [rdi+48]
 mov rcx,rbx
 lea rdx,[rsp+96]
 call hnam_callback_ok
 test eax,eax
 jz hnam_zero
 mov r15,QWORD PTR [rsp+152]
 jmp hnam_done
hnam_oom:
 mov DWORD PTR [rbx],3
 jmp hnam_zero
hnam_unavailable:
 mov DWORD PTR [rbx],20
 jmp hnam_zero
hnam_bad:
 mov DWORD PTR [rbx],7
hnam_zero:
 xor r15d,r15d
hnam_done:
 mov rax,r15
 add rsp,976
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_inet_local_hostname_service ENDP
