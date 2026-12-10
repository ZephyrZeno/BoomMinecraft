; CRCB32/1: original CRC32.updateBytes0(I[BII)I, Win64 Context32 ABI.
; RCX Context, RDX four Java slots, R8 immutable pool32, R9D operation=0.
; CRC arithmetic, array validation and the original entry frame are assembly.
; No allocation/callback/collection. Caller uses the existing explicit quiescent
; nonmoving heap boundary; no automatic GC may occur while this span is read.
; The byte table is immutable; each call keeps its CRC in private registers.
.code
PUBLIC boom_crc32_update_bytes_service
boom_crc32_update_bytes_service PROC FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 mov r13,r8
 test rbx,rbx
 jz crcb_zero
 cmp DWORD PTR [rbx],0
 jne crcb_zero
 cmp QWORD PTR [rbx+16],0
 jne crcb_zero
 test r12,r12
 jz crcb_bad
 test r13,r13
 jz crcb_bad
 test r9d,r9d
 jnz crcb_bad
 cmp DWORD PTR [r13],032424352h
 jne crcb_bad
 cmp DWORD PTR [r13+4],1
 jne crcb_bad
 cmp DWORD PTR [r13+8],32
 jne crcb_bad
 cmp DWORD PTR [r13+12],0
 jne crcb_bad
 cmp QWORD PTR [r13+24],0
 jne crcb_bad
 mov rcx,QWORD PTR [r13+16]
 test rcx,rcx
 jz crcb_bad
 mov rcx,QWORD PTR [rcx]
 mov rsi,QWORD PTR [r12+8]
 movsxd r8,DWORD PTR [r12+16]
 movsxd r9,DWORD PTR [r12+24]
 mov rdi,r9
 mov rdx,rsi
 lea rax,[rsp+40]
 mov QWORD PTR [rsp+32],rax
 call boom_primitive_heap_span
 test eax,eax
 jnz crcb_bad
 ; Read the tag only after the exact live block and whole span are proven.
 cmp QWORD PTR [rsi-8],264
 jne crcb_bad
 mov rsi,QWORD PTR [rsp+40]
 mov eax,DWORD PTR [r12]
 not eax
 lea r10,crcb_byte_table
 test rdi,rdi
 jz crcb_finish
crcb_byte:
 movzx ecx,BYTE PTR [rsi]
 xor cl,al
 shr eax,8
 xor eax,DWORD PTR [r10+rcx*4]
 inc rsi
 dec rdi
 jnz crcb_byte
crcb_finish:
 not eax
 movsxd rax,eax
 jmp crcb_done
crcb_bad:
 ; Java public/wrapper Code retains its own exception checks. An impossible
 ; native ABI, shape or span is a backend error, never a fabricated Java CRC.
 mov DWORD PTR [rbx],7
crcb_zero:
 xor eax,eax
crcb_done:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_crc32_update_bytes_service ENDP
