; Windows x64 Native.getWideString(Pointer, peer, offset).
; The Java reference determines the layout. Only the native owner can
; authorize a read, including the terminator. The report contains counts only.
.data
ALIGN 8
PUBLIC boom_jna_wide_read_report
boom_jna_wide_read_report DWORD 04452574Ah,1,64,2
jwr_completed DWORD 0
jwr_rejected DWORD 0
jwr_borrowed DWORD 0
jwr_released DWORD 0
jwr_latin DWORD 0
jwr_utf16 DWORD 0
jwr_empty DWORD 0
jwr_unterminated DWORD 0
jwr_units QWORD 0
jwr_pointer_scans DWORD 0
jwr_release_errors DWORD 0

.code
PUBLIC boom_jna_wide_read_service
boom_jna_wide_read_service PROC FRAME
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
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz jwr_zero
 cmp DWORD PTR [rbx],0
 jne jwr_zero
 cmp QWORD PTR [rbx+16],0
 jne jwr_zero
 cmp r9d,1
 jne jwr_invalid
 lea rax,boom_jna_dispatch_module
 cmp r8,rax
 jne jwr_invalid
 cmp DWORD PTR [rax],2
 jne jwr_unavailable
 cmp DWORD PTR [rax+4],10004h
 jne jwr_unavailable
 cmp QWORD PTR [rax+8],0
 je jwr_unavailable
 cmp DWORD PTR [rax+44],1
 jne jwr_unavailable
 test rdx,rdx
 jz jwr_invalid
 mov r12,[rdx]
 mov rsi,[rdx+8]
 mov r13,[rdx+16]
 test r12,r12
 jz jwr_null
 test rsi,rsi
 jz jwr_invalid
 mov rcx,[boom_heap_ptr]
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz jwr_invalid

 ; Check the exact object before loading any Java payload fields.
 mov rdx,[r12-8]
 lea rax,JWR_MEMORY
 cmp rdx,rax
 je jwr_check
 lea rax,JWR_STRING_MEMORY
 cmp rdx,rax
 je jwr_check
 lea rax,JWR_POINTER
 cmp rdx,rax
 jne jwr_unavailable
jwr_check:
 mov rcx,r12
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz jwr_invalid
 lea rdi,[rsp+32]
 xor eax,eax
 mov ecx,16
 rep stosq
 lea rax,boom_main_native_memory_owner
 mov [rsp+32],rax
 lea rax,JWR_POINTER
 cmp [r12-8],rax
 je jwr_pointer
 lea rax,JWR_MEMORY
 cmp [r12-8],rax
 jne jwr_string_memory
 cmp [r12+8],rsi
 jne jwr_invalid
 mov rax,[r12+16]
 jmp jwr_bound
jwr_string_memory:
 cmp [r12+16],rsi
 jne jwr_invalid
 mov rax,[r12+24]
jwr_bound:
 test rax,rax
 jle jwr_invalid
 cmp r13,rax
 jae jwr_invalid
 add rsi,r13
 jc jwr_invalid
 sub rax,r13
 mov r13,rax
 cmp r13,2
 jb jwr_unavailable
 jmp jwr_borrow

 ; A plain Pointer has no Java size field. Fetch each candidate unit
 ; through the owner's checked scalar reader, then lease and rescan the
 ; entire prefix. A concurrent replacement cannot extend the final scan.
jwr_pointer:
 cmp [r12],rsi
 jne jwr_invalid
 test r13,r13
 js jwr_negative
 add rsi,r13
 jc jwr_invalid
 jmp jwr_pointer_start
jwr_negative:
 add rsi,r13
 jnc jwr_invalid
jwr_pointer_start:
 lock inc jwr_pointer_scans
 xor r13d,r13d
 mov QWORD PTR [rsp+48],2
 mov DWORD PTR [rsp+96],2
 mov DWORD PTR [rsp+104],3
jwr_find_end:
 mov rax,rsi
 add rax,r13
 jc jwr_invalid
 mov [rsp+40],rax
 lea rcx,[rsp+32]
 call boom_native_memory_service
 test eax,eax
 jnz jwr_unavailable
 cmp QWORD PTR [rsp+120],2
 jne jwr_unavailable
 add r13,2
 mov eax,80000000h
 cmp r13,rax
 ja jwr_unavailable
 cmp WORD PTR [rsp+72],0
 jne jwr_find_end
 mov DWORD PTR [rsp+96],0

jwr_borrow:
 lea rcx,[rsp+32]
 mov [rcx+8],rsi
 mov [rcx+16],r13
 mov DWORD PTR [rcx+68],1
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 cmp QWORD PTR [rsp+80],0
 je jwr_unavailable
 lock inc jwr_borrowed
 xor edi,edi
 test eax,eax
 jnz jwr_release
 cmp [rsp+72],rsi
 jne jwr_release
 cmp [rsp+120],r13
 jne jwr_release
 cmp QWORD PTR [rsp+88],0
 je jwr_release

 ; r13 counts complete WCHARs. Java compact strings use one byte only
 ; when all units fit in Latin-1. Surrogates are copied without decoding.
 shr r13,1
 xor r14d,r14d
 xor r15d,r15d
jwr_scan:
 cmp r14,r13
 jae jwr_no_nul
 movzx eax,WORD PTR [rsi+r14*2]
 test eax,eax
 jz jwr_allocate
 cmp eax,255
 jbe jwr_next
 mov r15d,1
jwr_next:
 inc r14
 jmp jwr_scan
jwr_no_nul:
 lock inc jwr_unterminated
 jmp jwr_release

jwr_allocate:
 mov r13,r14
 mov ecx,r15d
 shl r13,cl
 cmp r13,7FFFFFFFh
 ja jwr_release
 mov rcx,[boom_heap_ptr]
 lea rdx,JWR_STRING
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz jwr_oom
 mov r12,rax
 mov rcx,[boom_heap_ptr]
 mov rdx,r13
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jz jwr_oom
 mov rdi,rax
 mov rcx,r14
 test r15d,r15d
 jnz jwr_copy_wide
 test rcx,rcx
 jz jwr_publish
jwr_copy_latin:
 mov dl,[rsi]
 mov [rdi],dl
 add rsi,2
 inc rdi
 dec rcx
 jnz jwr_copy_latin
 jmp jwr_publish
jwr_copy_wide:
 rep movsw
jwr_publish:
 mov [r12],rax
 mov [r12+12],r15b
 mov rdi,r12
 jmp jwr_release
jwr_oom:
 cmp DWORD PTR [rbx],0
 jne jwr_release
 mov DWORD PTR [rbx],3
jwr_release:
 lea rcx,[rsp+32]
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz jwr_release_failed
 lock inc jwr_released
 test rdi,rdi
 jz jwr_unavailable
 lock add jwr_units,r14
 test r14,r14
 jnz jwr_coder
 lock inc jwr_empty
jwr_coder:
 test r15d,r15d
 jnz jwr_wide_ok
 lock inc jwr_latin
 jmp jwr_success
jwr_wide_ok:
 lock inc jwr_utf16
jwr_success:
 lock inc jwr_completed
 mov rax,rdi
 jmp jwr_done
jwr_release_failed:
 lock inc jwr_release_errors
jwr_unavailable:
 mov eax,20
 jmp jwr_reject
jwr_invalid:
 mov eax,7
 jmp jwr_reject
jwr_null:
 mov eax,4
jwr_reject:
 lock inc jwr_rejected
 cmp DWORD PTR [rbx],0
 jne jwr_zero
 cmp QWORD PTR [rbx+16],0
 jne jwr_zero
 mov DWORD PTR [rbx],eax
jwr_zero:
 xor eax,eax
jwr_done:
 add rsp,160
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_jna_wide_read_service ENDP
