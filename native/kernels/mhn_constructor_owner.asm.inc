; Separate ctor admission; old REF6 owner object/bank/entry are retained.
mhci_owner_header_valid PROC PRIVATE
 xor eax,eax
 cmp DWORD PTR [rbx],04D48524Fh
 jne mhci_owner_header_done
 cmp DWORD PTR [rbx+4],1
 jne mhci_owner_header_done
 cmp DWORD PTR [rbx+8],128
 jne mhci_owner_header_done
 cmp DWORD PTR [rbx+24],4096
 jne mhci_owner_header_done
 cmp DWORD PTR [rbx+28],128
 jne mhci_owner_header_done
 lea r10,boom_mhn_method_records
 cmp QWORD PTR [rbx+32],r10
 jne mhci_owner_header_done
 lea r10,boom_mhn_resolved_method_roots
 cmp QWORD PTR [rbx+40],r10
 jne mhci_owner_header_done
 lea r10,boom_mhn_method_owner_pool
 cmp QWORD PTR [rbx+48],r10
 jne mhci_owner_header_done
 mov r11,QWORD PTR [r10+16]
 cmp QWORD PTR [rbx+56],r11
 jne mhci_owner_header_done
 mov r11,QWORD PTR [r10+48]
 cmp QWORD PTR [rbx+64],r11
 jne mhci_owner_header_done
 cmp QWORD PTR [rbx+96],r10
 jne mhci_owner_header_done
 cmp QWORD PTR [rbx+104],8192
 jne mhci_owner_header_done
 cmp QWORD PTR [rbx+112],0
 jne mhci_owner_header_done
 cmp QWORD PTR [rbx+120],0
 jne mhci_owner_header_done
 mov eax,1
mhci_owner_header_done:
 ret
mhci_owner_header_valid ENDP

PUBLIC boom_mhn_constructor_owner_intern
boom_mhn_constructor_owner_intern PROC FRAME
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
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r14,r8
 lea rax,boom_mhn_method_owner
 cmp rbx,rax
 jne mhci_intern_bad_unlocked
 test rsi,rsi
 jz mhci_intern_bad_unlocked
 cmp QWORD PTR [rsi+56],0
 jne mhci_intern_bad_unlocked
 cmp QWORD PTR [rsi+24],0
 jne mhci_intern_bad_unlocked
 cmp QWORD PTR [rsi+32],0
 je mhci_intern_bad_unlocked
 cmp QWORD PTR [rsi+40],0
 je mhci_intern_bad_unlocked
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhci_owner_header_valid
 test eax,eax
 jz mhci_intern_bad
 mov edi,2
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhci_intern_unlock
 cmp DWORD PTR [rbx+72],0
 je mhci_intern_bad
 mov r12,QWORD PTR [rbx+48]
 mov edi,5
 mov rax,QWORD PTR [rsi+48]
 cmp rax,QWORD PTR [rbx+64]
 jne mhci_intern_unlock
 mov eax,DWORD PTR [rsi]
 cmp eax,DWORD PTR [r12+104]
 jae mhci_intern_bad
 mov ecx,DWORD PTR [rsi+4]
 cmp ecx,DWORD PTR [r12+112]
 jae mhci_intern_bad
 mov r10,QWORD PTR [r12+96]
 mov edx,DWORD PTR [rsi+8]
 cmp edx,DWORD PTR [r10+rcx*8+4]
 jae mhci_intern_bad
 add edx,DWORD PTR [r10+rcx*8]
 jc mhci_intern_bad
 cmp eax,edx
 jne mhci_intern_bad
 ; Separate Constructor authority: actual RTCN Row80, never NormalMethodRow144.
 lea rax,boom_mhn_constructor_init_pool
 cmp r14,rax
 jne mhci_intern_bad
 cmp DWORD PTR [r14],04D484349h
 jne mhci_intern_bad
 cmp DWORD PTR [r14+4],1
 jne mhci_intern_bad
 cmp DWORD PTR [r14+8],96
 jne mhci_intern_bad
 mov r10,QWORD PTR [r14+24]
 test r10,r10
 jz mhci_intern_bad
 cmp DWORD PTR [r10],04E435452h
 jne mhci_intern_bad
 cmp DWORD PTR [r10+4],1
 jne mhci_intern_bad
 cmp DWORD PTR [r10+112],16
 jne mhci_intern_bad
 cmp DWORD PTR [r10+116],80
 jne mhci_intern_bad
 mov r11,QWORD PTR [rsi+16]
 sub r11,QWORD PTR [r10+40]
 jc mhci_intern_bad
 mov eax,DWORD PTR [r10+12]
 imul rax,80
 cmp r11,rax
 jae mhci_intern_bad
 mov rax,r11
 xor edx,edx
 mov ecx,80
 div rcx
 test rdx,rdx
 jnz mhci_intern_bad
 mov r10,QWORD PTR [rsi+16]
 mov eax,DWORD PTR [rsi+4]
 cmp eax,DWORD PTR [r10]
 jne mhci_intern_bad
 mov eax,DWORD PTR [rsi+8]
 cmp eax,DWORD PTR [r10+4]
 jne mhci_intern_bad
 mov ecx,DWORD PTR [r10+8]
 test ecx,0508h
 jnz mhci_intern_bad
 and ecx,01DFFh
 or ecx,07020000h
 mov r10,QWORD PTR [r14+16]
 mov r10,QWORD PTR [r10+96]
 mov edx,DWORD PTR [rsi]
 movzx edx,BYTE PTR [r10+rdx]
 cmp edx,1
 ja mhci_intern_bad
 shl edx,20
 or ecx,edx
 cmp ecx,DWORD PTR [rsi+12]
 jne mhci_intern_bad
 mov r13,-1
 xor r12d,r12d
mhci_intern_scan:
 mov r10,r12
 shl r10,7
 add r10,QWORD PTR [rbx+32]
 cmp DWORD PTR [r10],0
 je mhci_intern_free
 cmp DWORD PTR [r10],1
 je mhci_intern_temporary
 cmp DWORD PTR [r10],2
 jne mhci_intern_bad
 mov eax,DWORD PTR [r10+16]
 cmp eax,DWORD PTR [rsi]
 jne mhci_intern_next
 mov rax,QWORD PTR [r10+32]
 cmp rax,QWORD PTR [rsi+48]
 jne mhci_intern_stale
 mov eax,DWORD PTR [r10+20]
 cmp eax,DWORD PTR [rsi+4]
 jne mhci_intern_bad
 mov eax,DWORD PTR [r10+28]
 cmp eax,DWORD PTR [rsi+12]
 jne mhci_intern_bad
 mov r11,QWORD PTR [rbx+40]
 mov rax,r12
 shl rax,4
 add r11,rax
 mov rdx,QWORD PTR [rsi+32]
 cmp QWORD PTR [r11+8],rdx
 jne mhci_intern_bad
 mov rax,QWORD PTR [r11]
 test rax,rax
 jz mhci_intern_bad
 mov QWORD PTR [rsi+56],rax
 xor edi,edi
 jmp mhci_intern_unlock
mhci_intern_temporary:
 cmp DWORD PTR [r10+4],2
 jne mhci_intern_bad
 mov rax,QWORD PTR [rbx+64]
 cmp QWORD PTR [r10+32],rax
 jne mhci_intern_bad
 jmp mhci_intern_next
mhci_intern_free:
 cmp r13,-1
 jne mhci_intern_next
 xor ecx,ecx
mhci_intern_free_zero:
 cmp QWORD PTR [r10+rcx],0
 jne mhci_intern_bad
 add ecx,8
 cmp ecx,128
 jb mhci_intern_free_zero
 mov r13,r12
mhci_intern_next:
 inc r12d
 cmp r12d,4096
 jb mhci_intern_scan
 mov edi,3
 cmp r13,-1
 je mhci_intern_unlock
 mov r11,QWORD PTR [rbx+40]
 mov rax,r13
 shl rax,4
 add r11,rax
 cmp QWORD PTR [r11],0
 jne mhci_intern_bad
 cmp QWORD PTR [r11+8],0
 jne mhci_intern_bad
 mov rax,QWORD PTR [rbx+88]
 test rax,rax
 jz mhci_intern_bad
 cmp rax,-1
 je mhci_intern_bad
 inc QWORD PTR [rbx+88]
 mov r10,r13
 shl r10,7
 add r10,QWORD PTR [rbx+32]
 mov QWORD PTR [r10+8],rax
 mov eax,DWORD PTR [rsi]
 mov DWORD PTR [r10+16],eax
 mov eax,DWORD PTR [rsi+4]
 mov DWORD PTR [r10+20],eax
 mov eax,DWORD PTR [rsi+8]
 mov DWORD PTR [r10+24],eax
 mov eax,DWORD PTR [rsi+12]
 mov DWORD PTR [r10+28],eax
 mov rax,QWORD PTR [rsi+48]
 mov QWORD PTR [r10+32],rax
 mov rax,QWORD PTR [rsi+16]
 mov QWORD PTR [r10+40],rax
 mov DWORD PTR [r10+4],1
 mov eax,r13d
 shl eax,1
 mov DWORD PTR [r10+64],eax
 inc eax
 mov DWORD PTR [r10+68],eax
 mov rax,QWORD PTR [rsi+40]
 mov QWORD PTR [r11],rax
 mov QWORD PTR [rsi+56],rax
 mov rax,QWORD PTR [rsi+32]
 mov QWORD PTR [r11+8],rax
 mov DWORD PTR [r10],2
 inc DWORD PTR [rbx+76]
 xor edi,edi
 jmp mhci_intern_unlock
mhci_intern_stale:
 mov edi,5
 jmp mhci_intern_unlock
mhci_intern_bad:
 mov edi,4
mhci_intern_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhci_intern_done
mhci_intern_bad_unlocked:
 mov eax,4
mhci_intern_done:
 add rsp,40
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_constructor_owner_intern ENDP
