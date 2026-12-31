; Zip native arguments use Java slots. A range is a Span64 followed by a
; source tag (0 heap/empty, 1 writable owner, 2 read-only JDK image).
; RCX slots, EDX layout (0 array/off/len, 1 address/len, 2 address/off/len),
; R8 range, R9D access (1 read, 2 write). Never dereference a raw address
; until the entire range belongs to a live allocation or a leased mapping.
.code
zip_range PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rdi
 .pushreg rdi
 push rsi
 .pushreg rsi
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,r8
 mov rsi,rcx
 mov rdi,rbx
 xor eax,eax
 mov ecx,10
 rep stosq
 mov DWORD PTR [rbx+48],r9d
 mov rdi,QWORD PTR [rsi]
 test edx,edx
 jnz zr_address
 movsxd r8,DWORD PTR [rsi+8]
 movsxd r9,DWORD PTR [rsi+16]
 mov QWORD PTR [rbx+16],r9
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rdi
 lea rax,[rbx+8]
 mov QWORD PTR [rsp+32],rax
 call boom_primitive_heap_span
 test eax,eax
 jnz zr_bad
 cmp QWORD PTR [rdi-8],264
 jne zr_bad
 jmp zr_good
zr_address:
 cmp edx,1
 je zr_length
 movsxd rax,DWORD PTR [rsi+8]
 test rax,rax
 js zr_bad
 add rdi,rax
 jc zr_bad
 add rsi,8
zr_length:
 movsxd rax,DWORD PTR [rsi+8]
 test rax,rax
 js zr_bad
 mov QWORD PTR [rbx+8],rdi
 mov QWORD PTR [rbx+16],rax
 jz zr_good
 test rdi,rdi
 jz zr_bad
 add rax,rdi
 jc zr_bad
 ; The JDK module image has its own owner, which outlives all Java users.
 cmp DWORD PTR [rbx+48],1
 jne zr_native
 cmp client_jimage_state,3
 jne zr_native
 ; Job+24 is a lease ID. The mapped base and file length follow it.
 mov rdx,QWORD PTR [client_jimage_job+32]
 cmp rdi,rdx
 jb zr_native
 sub rax,rdx
 cmp rax,CLIENT_JIMAGE_BYTES
 ja zr_native
 lea rcx,[client_jimage_owner+16]
 call AcquireSRWLockShared
 mov DWORD PTR [rbx+64],2
 cmp client_jimage_state,3
 jne zr_bad
 cmp DWORD PTR [client_jimage_owner+24],1
 jne zr_bad
 mov r10,QWORD PTR [client_jimage_owner+48]
 test r10,r10
 jz zr_bad
 cmp QWORD PTR [r10+48],0
 je zr_bad
 mov rdx,QWORD PTR [r10+16]
 cmp rdx,QWORD PTR [client_jimage_job+32]
 jne zr_bad
 mov rax,QWORD PTR [r10+8]
 cmp rax,QWORD PTR [client_jimage_job+24]
 jne zr_bad
 cmp rdi,rdx
 jb zr_bad
 sub rdi,rdx
 add rdi,QWORD PTR [rbx+16]
 jc zr_bad
 cmp rdi,QWORD PTR [r10+24]
 ja zr_bad
 jmp zr_good
zr_native:
 lea rax,client_memory_owner
 mov QWORD PTR [rbx],rax
 mov rcx,rbx
 call boom_native_memory_span_acquire
 cmp QWORD PTR [rbx+32],0
 je zr_bad
 mov DWORD PTR [rbx+64],1
 test eax,eax
 jnz zr_bad
zr_good:
 xor eax,eax
 jmp zr_exit
zr_bad:
 mov eax,7
zr_exit:
 add rsp,48
 pop rsi
 pop rdi
 pop rbx
 ret
zip_range ENDP

zip_drop PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 xor eax,eax
 cmp DWORD PTR [rcx+64],0
 je zd_done
 cmp DWORD PTR [rcx+64],1
 mov DWORD PTR [rcx+64],0
 jne zd_image
 call boom_native_memory_span_release
 jmp zd_done
zd_image:
 lea rcx,[client_jimage_owner+16]
 call ReleaseSRWLockShared
 xor eax,eax
zd_done:
 add rsp,40
 ret
zip_drop ENDP

; Caller may still need the original exception kind and decoder reason.
zip_drop_pair PROC PRIVATE FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],r8
 mov QWORD PTR [rsp+48],r9
 add rcx,80
 call zip_drop
 mov DWORD PTR [rsp+56],eax
 mov rcx,QWORD PTR [rsp+32]
 call zip_drop
 or eax,DWORD PTR [rsp+56]
 mov r8,QWORD PTR [rsp+40]
 mov r9,QWORD PTR [rsp+48]
 add rsp,72
 ret
zip_drop_pair ENDP

; Install history only while holding the native inflater borrow. The Java
; totals and running payload checksum exclude the preset dictionary.
; ECX nowrap, RDX decoder state, R8 bytes, R9D length.
zip_dictionary PROC PRIVATE FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rdx
 mov rsi,r8
 mov ebp,r9d
 test ecx,ecx
 jnz zdict_raw
 ; RFC1950 FDICT, phase 7 means that the four DICTID bytes were read.
 cmp DWORD PTR [rbx+12],7
 jne zdict_wrong
 mov ecx,1
 mov rdx,rsi
 mov r8d,ebp
 call boom_zw_adler
 cmp eax,DWORD PTR [rbx+32]
 jne zdict_wrong
 mov DWORD PTR [rbx+12],3
 mov DWORD PTR [rbx+28],1
 add rbx,256
zdict_raw:
 ; Retain only the suffix addressable by a DEFLATE distance.
 cmp ebp,32768
 jb zdict_append
 lea rsi,[rsi+rbp-32768]
 mov ebp,32768
zdict_append:
 mov edx,DWORD PTR [rbx+64]
 cmp edx,32768
 jae zdict_wrong
 cmp DWORD PTR [rbx+68],32768
 ja zdict_wrong
 mov eax,ebp
 add rax,QWORD PTR [rbx+DS_PRESET_BYTES]
 jc zdict_wrong
 mov QWORD PTR [rbx+DS_PRESET_BYTES],rax
 lea rdi,[rbx+DS_HISTORY+rdx]
 mov ecx,32768
 sub ecx,edx
 cmp ecx,ebp
 cmova ecx,ebp
 mov r12d,ebp
 sub r12d,ecx
 rep movsb
 lea rdi,[rbx+DS_HISTORY]
 mov ecx,r12d
 rep movsb
 add edx,ebp
 and edx,32767
 mov DWORD PTR [rbx+64],edx
 add ebp,DWORD PTR [rbx+68]
 mov edx,32768
 cmp ebp,edx
 cmova ebp,edx
 mov DWORD PTR [rbx+68],ebp
 xor eax,eax
 jmp zdict_exit
zdict_wrong:
 mov eax,1
zdict_exit:
 add rsp,32
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
zip_dictionary ENDP

; CRC32 and Adler32 share the same verified input ranges. Operations 0..2
; are single byte, byte array and direct CRC, 3..5 their Adler equivalents.
boom_client_checksum PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,112
 .allocstack 112
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r9d
 test rbx,rbx
 jz zc_zero
 cmp DWORD PTR [rbx],0
 jne zc_zero
 cmp QWORD PTR [rbx+16],0
 jne zc_zero
 test rsi,rsi
 jz zc_bad
 lea rax,boom_provider_inflater_pool
 cmp r8,rax
 jne zc_bad
 cmp edi,5
 ja zc_bad
 mov QWORD PTR [rsp+96],0
 lea rcx,[rsi+8]
 mov edx,edi
 cmp edx,3
 jb zc_kind
 sub edx,3
zc_kind:
 test edx,edx
 jz zc_single
 cmp edx,2
 je zc_range
 xor edx,edx
zc_range:
 lea r8,[rsp+32]
 mov r9d,1
 call zip_range
 test eax,eax
 jnz zc_release_bad
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsp+48]
 jmp zc_calculate
zc_single:
 mov rdx,rcx
 mov r8d,1
zc_calculate:
 mov ecx,DWORD PTR [rsi]
 cmp edi,3
 jae zc_adler
 mov eax,ecx
 not eax
 lea r10,client_crc_table
 test r8,r8
 jz zc_crc_end
zc_crc_loop:
 movzx ecx,BYTE PTR [rdx]
 xor cl,al
 shr eax,8
 xor eax,DWORD PTR [r10+rcx*4]
 inc rdx
 dec r8
 jnz zc_crc_loop
zc_crc_end:
 not eax
 jmp zc_release
zc_adler:
 call boom_zw_adler
zc_release:
 mov edi,eax
 lea rcx,[rsp+32]
 call zip_drop
 test eax,eax
 jnz zc_bad
 movsxd rax,edi
 jmp zc_exit
zc_release_bad:
 lea rcx,[rsp+32]
 call zip_drop
zc_bad:
 mov DWORD PTR [rbx],7
zc_zero:
 xor eax,eax
zc_exit:
 add rsp,112
 pop rdi
 pop rsi
 pop rbx
 ret
boom_client_checksum ENDP
