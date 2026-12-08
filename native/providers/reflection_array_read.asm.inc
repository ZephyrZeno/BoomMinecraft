; java.lang.reflect.Array getLength/get, RARR48/1. All execution is MASM.
; RCX=Context32*, RDX=argv[array,(int index)], R8=pool*, R9D=op0 length/1 get.
; Pool48: magic0,abi4,heapCell8,map16,boxEntries24,count32=8,reserved36/40=0.
; Box entries are original normal Java valueOf(Context32*,argv[bits]) functions
; in TYPE primitive order Z/B/C/S/I/J/F/D; no host boxing or synthetic wrappers.
; GC stays disabled while native locals contain oops. Metadata is trusted/live.
option casemap:none
EXTERN boom_heap_contains:PROC
EXTERN boom_runtime_row:PROC
PUBLIC boom_provider_reflection_array_read
.const
rarr_shifts BYTE 0,0,1,1,2,3,2,3
.code
boom_provider_reflection_array_read PROC FRAME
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
 mov r15d,r9d
 test rbx,rbx
 jz rarr_zero
 cmp DWORD PTR [rbx],0
 jne rarr_zero
 cmp QWORD PTR [rbx+16],0
 jne rarr_zero
 test rsi,rsi
 jz rarr_bad
 test rdi,rdi
 jz rarr_bad
 cmp DWORD PTR [rdi],052524152h
 jne rarr_bad
 cmp DWORD PTR [rdi+4],1
 jne rarr_bad
 cmp DWORD PTR [rdi+32],8
 jne rarr_bad
 cmp DWORD PTR [rdi+36],0
 jne rarr_bad
 cmp QWORD PTR [rdi+40],0
 jne rarr_bad
 cmp r15d,1
 ja rarr_bad
 cmp QWORD PTR [rdi+16],0
 je rarr_bad
 mov rax,QWORD PTR [rdi+8]
 test rax,rax
 jz rarr_bad
 mov rcx,QWORD PTR [rax]
 test rcx,rcx
 jz rarr_bad
 mov r12,QWORD PTR [rsi]
 test r12,r12
 jz rarr_null
 mov rdx,r12
 call boom_heap_contains
 test eax,eax
 jz rarr_bad
 mov rcx,r12
 mov rdx,QWORD PTR [rdi+16]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz rarr_zero
 cmp DWORD PTR [rbx],0
 jne rarr_zero
 mov r14,rax
 mov eax,DWORD PTR [r14+20]
 test eax,eax
 jz rarr_argument
 cmp eax,2
 ja rarr_bad
 mov r10,QWORD PTR [r14+8]
 cmp DWORD PTR [r10+8],3
 jne rarr_bad
 mov r10,QWORD PTR [r10+16]
 test r10,r10
 jz rarr_bad
 cmp DWORD PTR [r10],054595045h
 jne rarr_bad
 cmp DWORD PTR [r10+4],1
 jne rarr_bad
 cmp DWORD PTR [r14+20],2
 je rarr_reference_shape
 cmp DWORD PTR [r10+8],0
 jne rarr_bad
 mov r13d,DWORD PTR [r10+12]
 cmp r13d,7
 ja rarr_bad
 lea r11,rarr_shifts
 movzx ecx,BYTE PTR [r11+r13]
 cmp DWORD PTR [r14+36],ecx
 jne rarr_bad
 mov rax,QWORD PTR [r12-16]
 shr rax,cl
 jmp rarr_length_ready
rarr_reference_shape:
 mov eax,DWORD PTR [r10+8]
 dec eax
 cmp eax,2
 ja rarr_bad
 cmp DWORD PTR [r14+36],3
 jne rarr_bad
 mov eax,DWORD PTR [r12-20]
rarr_length_ready:
 cmp rax,07FFFFFFFh
 ja rarr_bad
 test r15d,r15d
 jz rarr_done
 movsxd r15,DWORD PTR [rsi+8]
 test r15,r15
 js rarr_bounds
 cmp r15,rax
 jae rarr_bounds
 cmp DWORD PTR [r14+20],2
 je rarr_reference
 cmp r13d,0
 je rarr_boolean
 cmp r13d,1
 je rarr_byte
 cmp r13d,2
 je rarr_char
 cmp r13d,3
 je rarr_short
 cmp r13d,4
 je rarr_dword
 cmp r13d,6
 je rarr_dword
 mov rax,QWORD PTR [r12+r15*8]
 jmp rarr_box
rarr_boolean:
 movzx eax,BYTE PTR [r12+r15]
 and eax,1
 jmp rarr_box
rarr_byte:
 movsx eax,BYTE PTR [r12+r15]
 jmp rarr_box
rarr_short:
 movsx eax,WORD PTR [r12+r15*2]
 jmp rarr_box
rarr_char:
 movzx eax,WORD PTR [r12+r15*2]
 jmp rarr_box
rarr_dword:
 mov eax,DWORD PTR [r12+r15*4]
rarr_box:
 mov QWORD PTR [rsp+48],rax
 mov r10,QWORD PTR [rdi+24]
 test r10,r10
 jz rarr_missing
 mov r10,QWORD PTR [r10+r13*8]
 test r10,r10
 jz rarr_missing
 mov rcx,rbx
 lea rdx,[rsp+48]
 call r10
 cmp DWORD PTR [rbx],0
 jne rarr_zero
 cmp QWORD PTR [rbx+16],0
 jne rarr_zero
 test rax,rax
 jz rarr_bad
 jmp rarr_done
rarr_reference:
 mov rax,QWORD PTR [r12+r15*8]
 jmp rarr_done
rarr_null:
 mov DWORD PTR [rbx],4
 jmp rarr_zero
rarr_argument:
 mov DWORD PTR [rbx],18
 jmp rarr_zero
rarr_bounds:
 mov DWORD PTR [rbx],2
 jmp rarr_zero
rarr_missing:
 mov DWORD PTR [rbx],20
 jmp rarr_zero
rarr_bad:
 mov DWORD PTR [rbx],7
rarr_zero:
 xor eax,eax
rarr_done:
 add rsp,80
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_provider_reflection_array_read ENDP
END
