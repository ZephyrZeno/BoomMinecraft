; The loader has exclusive state 1 while these buffers are being filled.
; The extraction must be under the current Windows temp directory and match
; the exact Windows x64 payload pinned from the selected application jar.
.data?
ALIGN 8
jna_library_path WORD 32768 DUP(?)
jna_file_encoding WORD 32768 DUP(?)
.code

; Context32, String -> checked source char[] / EDX units. Reject embedded NUL.
jna_text PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rsi,rsi
 jz jtxt_bad
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz jtxt_bad
 mov rcx,rsi
 lea rdx,NLL_STRING_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz jtxt_zero
 mov QWORD PTR [rsp+32],rsi
 mov rcx,rbx
 lea rdx,[rsp+32]
 call NLL_STRING_CHARS
 cmp DWORD PTR [rbx],0
 jne jtxt_zero
 mov rsi,rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz jtxt_bad
 cmp QWORD PTR [rsi-8],261
 jne jtxt_bad
 cmp DWORD PTR [rsi-20],0
 jne jtxt_bad
 mov rdx,QWORD PTR [rsi-16]
 cmp rdx,65534
 ja jtxt_unsupported
 shr rdx,1
 jc jtxt_bad
 xor ecx,ecx
jtxt_loop:
 cmp ecx,edx
 jae jtxt_ok
 cmp WORD PTR [rsi+rcx*2],0
 je jtxt_unsupported
 inc ecx
 jmp jtxt_loop
jtxt_ok:
 mov rax,rsi
 jmp jtxt_done
jtxt_bad:
 mov DWORD PTR [rbx],7
 jmp jtxt_zero
jtxt_unsupported:
 mov DWORD PTR [rbx],20
jtxt_zero:
 xor eax,eax
 xor edx,edx
jtxt_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
jna_text ENDP

; A single signed decimal directory suffix and the unsigned file nonce.
; RCX points into the bounded, NUL-terminated local path copy.
jna_digits PROC PRIVATE
 mov rdx,rcx
jnd_loop:
 movzx eax,WORD PTR [rcx]
 sub eax,48
 cmp eax,9
 ja jnd_end
 add rcx,2
 jmp jnd_loop
jnd_end:
 cmp rcx,rdx
 ret
jna_digits ENDP

; RCX char[], EDX length. No path is opened until the complete name checks.
jna_path PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rsi,rcx
 mov ebx,edx
 mov ecx,32768
 lea rdx,jna_library_path
 call GetTempPathW
 test eax,eax
 jz jnp_fail
 cmp eax,ebx
 jae jnp_fail
 lea rdi,jna_library_path
 mov ecx,eax
 sub ebx,eax
 cmp ebx,14
 jb jnp_fail
 repe cmpsw
 jne jnp_fail
 mov rcx,rdi
 mov rdx,002D0061006E006Ah
 cmp QWORD PTR [rsi],rdx
 jne jnp_fail
 mov rdx,rcx
 mov ecx,ebx
 rep movsw
 mov WORD PTR [rdi],0
 lea rcx,[rdx+8]
 cmp WORD PTR [rcx],45
 jne jnp_dir
 add rcx,2
jnp_dir:
 call jna_digits
 je jnp_fail
 lea rax,[rcx+18]
 cmp rax,rdi
 ja jnp_fail
 mov rax,0061006E006A005Ch
 cmp QWORD PTR [rcx],rax
 jne jnp_fail
 add rcx,8
 call jna_digits
 je jnp_fail
 lea rax,[rcx+8]
 cmp rax,rdi
 jne jnp_fail
 mov rax,006C006C0064002Eh
 cmp QWORD PTR [rcx],rax
 jne jnp_fail
 mov eax,1
 jmp jnp_return
jnp_fail:
 xor eax,eax
jnp_return:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
jna_path ENDP

; Called with the exclusive claim held. Keep only a read pin on success.
; No executable image mapping and no call into the extracted DLL.
jna_pin_file PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,160
 .allocstack 160
 .endprolog
 xor edi,edi
 lea rcx,jna_library_path
 mov edx,80000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],3
 mov DWORD PTR [rsp+40],00200080h
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je jpin_done
 test rax,rax
 jz jpin_done
 mov rbx,rax
 mov QWORD PTR [boom_jna_dispatch_module+8],rax
 mov rcx,rbx
 call GetFileType
 cmp eax,1
 jne jpin_done
 mov rcx,rbx
 lea rdx,[rsp+64]
 call GetFileInformationByHandle
 test eax,eax
 jz jpin_done
 test DWORD PTR [rsp+64],410h
 jnz jpin_done
 cmp DWORD PTR [rsp+96],0
 jne jpin_done
 cmp DWORD PTR [rsp+100],JNA_FILE_BYTES
 jne jpin_done
 call GetProcessHeap
 mov QWORD PTR [rsp+120],rax
 mov rcx,rax
 xor edx,edx
 mov r8d,JNA_FILE_BYTES
 call HeapAlloc
 test rax,rax
 jz jpin_done
 mov rsi,rax
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,JNA_FILE_BYTES
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call ReadFile
 test eax,eax
 jz jpin_free
 cmp DWORD PTR [rsp+56],JNA_FILE_BYTES
 jne jpin_free
 mov ecx,41h
 xor edx,edx
 xor r8d,r8d
 mov r9,rsi
 mov QWORD PTR [rsp+32],JNA_FILE_BYTES
 lea rax,[rsp+128]
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+48],32
 call BCryptHash
 test eax,eax
 js jpin_free
 lea rdx,jna_file_digest
 xor ecx,ecx
jpin_compare:
 mov rax,QWORD PTR [rdx+rcx*8]
 cmp rax,QWORD PTR [rsp+128+rcx*8]
 jne jpin_free
 inc ecx
 cmp ecx,4
 jb jpin_compare
 mov edi,1
jpin_free:
 mov rcx,QWORD PTR [rsp+120]
 xor edx,edx
 mov r8,rsi
 call HeapFree
 test eax,eax
 jnz jpin_done
 xor edi,edi
jpin_done:
 mov eax,edi
 add rsp,160
 pop rdi
 pop rsi
 pop rbx
 ret
jna_pin_file ENDP
