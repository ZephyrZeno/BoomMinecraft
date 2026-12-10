; Finite Source-qualified runtime-image query helpers. Read-only under Core SRW.
; An empty current record is not a permanent negative, a definition, or coverage.
; The caller is the exact Source-projected Core find function: RBX Context,
; RSI Core, EDI initiating loader, R12D canonical NameID; stack48/56 are private.
EXTERN boom_class_runtime_image_query_pool:BYTE
EXTERN boom_class_shared_archive_find:PROC

rimgq_source_row PROC PRIVATE
 lea r10,boom_class_runtime_image_query_pool
 cmp DWORD PTR [r10],04A525451h
 jne rimgq_source_bad
 cmp DWORD PTR [r10+4],1
 jne rimgq_source_bad
 cmp DWORD PTR [r10+8],64
 jne rimgq_source_bad
 mov eax,DWORD PTR [r10+12]
 dec eax
 cmp eax,0FFFFFh
 ja rimgq_source_bad
 cmp QWORD PTR [r10+16],rsi
 jne rimgq_source_bad
 mov rax,QWORD PTR [r10+32]
 cmp rax,QWORD PTR [rsi+24]
 jne rimgq_source_bad
 mov eax,DWORD PTR [r10+40]
 cmp eax,DWORD PTR [rsi+8]
 jne rimgq_source_bad
 mov eax,DWORD PTR [r10+44]
 cmp eax,DWORD PTR [rsi+12]
 jne rimgq_source_bad
 mov eax,DWORD PTR [r10+48]
 cmp eax,DWORD PTR [rsi+16]
 jne rimgq_source_bad
 mov r11,QWORD PTR [rsi+32]
 mov eax,DWORD PTR [r10+52]
 cmp eax,DWORD PTR [r11+88]
 jne rimgq_source_bad
 mov rax,QWORD PTR [r10+24]
 test rax,rax
 jz rimgq_source_bad
 test al,7
 jnz rimgq_source_bad
 cmp DWORD PTR [rax],04A434446h
 jne rimgq_source_bad
 cmp DWORD PTR [rax+4],1
 jne rimgq_source_bad
 cmp DWORD PTR [rax+8],64
 jne rimgq_source_bad
 cmp QWORD PTR [rax+16],rsi
 jne rimgq_source_bad
 mov rcx,QWORD PTR [rax+40]
 cmp rcx,QWORD PTR [rsi+24]
 jne rimgq_source_bad
 cmp QWORD PTR [rax+48],0
 jne rimgq_source_bad
 cmp QWORD PTR [rax+56],0
 jne rimgq_source_bad
 mov ecx,DWORD PTR [rsi+12]
 mov edx,DWORD PTR [rsi+16]
 imul rcx,rdx
 cmp rcx,01000000h
 ja rimgq_source_bad
 cmp ecx,DWORD PTR [rax+12]
 jne rimgq_source_bad
 mov rdx,QWORD PTR [rax+24]
 test rdx,rdx
 jz rimgq_source_bad
 test dl,7
 jnz rimgq_source_bad
 mov rdx,QWORD PTR [rax+32]
 test rdx,rdx
 jz rimgq_source_bad
 test dl,7
 jnz rimgq_source_bad
 mov r11,QWORD PTR [r10+56]
 test r11,r11
 jz rimgq_source_bad
 test r11b,7
 jnz rimgq_source_bad
 mov ecx,DWORD PTR [r10+12]
rimgq_source_loop:
 cmp DWORD PTR [r11],edi
 jne rimgq_source_next
 cmp DWORD PTR [r11+4],r12d
 jne rimgq_source_next
 cmp DWORD PTR [r11],1
 jne rimgq_source_bad
 cmp DWORD PTR [r11+16],1
 jne rimgq_source_bad
 cmp DWORD PTR [r11+20],0
 jne rimgq_source_bad
 cmp QWORD PTR [r11+24],0
 jne rimgq_source_bad
 mov eax,DWORD PTR [r11+8]
 cmp eax,DWORD PTR [rsi+8]
 jae rimgq_source_bad
 shl rax,4
 add rax,QWORD PTR [rsi+40]
 cmp DWORD PTR [rax],r12d
 jne rimgq_source_bad
 cmp DWORD PTR [rax+4],edi
 jne rimgq_source_bad
 cmp DWORD PTR [rax+8],1
 jne rimgq_source_bad
 cmp DWORD PTR [rax+12],0
 jne rimgq_source_bad
 mov eax,DWORD PTR [r11+8]
 imul rax,48
 mov rdx,QWORD PTR [rsi+32]
 add rax,QWORD PTR [rdx+24]
 ; Row48.D8 is the optional component CID, not this row's own CID.
 cmp DWORD PTR [rax+8],0FFFFFFFFh
 jne rimgq_source_bad
 cmp DWORD PTR [rax+16],edi
 jne rimgq_source_bad
 mov ecx,DWORD PTR [r11+12]
 cmp ecx,DWORD PTR [rdx+88]
 jae rimgq_source_bad
 cmp DWORD PTR [rax+20],ecx
 jne rimgq_source_bad
 test DWORD PTR [rax+24],2
 jnz rimgq_source_bad
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz rimgq_source_bad
 test al,7
 jnz rimgq_source_bad
 cmp DWORD PTR [rax],054595045h
 jne rimgq_source_bad
 cmp DWORD PTR [rax+4],1
 jne rimgq_source_bad
 cmp DWORD PTR [rax+8],1
 jne rimgq_source_bad
 mov rdx,QWORD PTR [rdx+128]
 test rdx,rdx
 jz rimgq_source_bad
 cmp DWORD PTR [rdx+rcx*4],edi
 jne rimgq_source_bad
 mov rax,r11
 ret
rimgq_source_next:
 add r11,32
 dec ecx
 jnz rimgq_source_loop
 xor eax,eax
 ret
rimgq_source_bad:
 mov rcx,rbx
 mov edx,7
 jmp rimgq_error
rimgq_source_row ENDP

; Caller holds the actual Core shared SRW, has validated heap/cookie binding,
; and has observed this loader/name's Core cell to be empty in that same lock.
rimgq_empty_definition PROC PRIVATE
 mov r10,QWORD PTR [rsp+64]
 mov r8,QWORD PTR [r10+32]
 cmp QWORD PTR [r8+24],0
 jne rimgq_state_bad
 mov r11,QWORD PTR [rsi+64]
 mov rax,QWORD PTR [r8+8]
 test rax,rax
 jz rimgq_state_unbound
 cmp rax,QWORD PTR [r11+8]
 jne rimgq_state_bad
 mov rax,QWORD PTR [r8+16]
 cmp rax,QWORD PTR [r11+16]
 jne rimgq_state_bad
 cmp QWORD PTR [r8],0
 je rimgq_state_bad
 jmp rimgq_state_row
rimgq_state_unbound:
 cmp QWORD PTR [r8],0
 jne rimgq_state_bad
 cmp QWORD PTR [r8+16],0
 jne rimgq_state_bad
 mov r9,QWORD PTR [r10+24]
 mov ecx,DWORD PTR [r10+12]
 shl rcx,2
rimgq_state_bank_zero:
 cmp QWORD PTR [r9],0
 jne rimgq_state_bad
 add r9,8
 dec rcx
 jnz rimgq_state_bank_zero
rimgq_state_row:
 mov eax,edi
 mov ecx,DWORD PTR [rsi+12]
 imul rax,rcx
 add rax,r12
 shl rax,5
 add rax,QWORD PTR [r10+24]
 mov rcx,QWORD PTR [rax]
 or rcx,QWORD PTR [rax+8]
 or rcx,QWORD PTR [rax+16]
 or rcx,QWORD PTR [rax+24]
 jz rimgq_state_empty
 cmp DWORD PTR [rax+20],1
 jne rimgq_state_bad
 cmp QWORD PTR [rax],0
 je rimgq_state_bad
 cmp QWORD PTR [rax+8],0
 je rimgq_state_bad
 cmp QWORD PTR [rax+24],0
 jne rimgq_state_bad
 mov r9,QWORD PTR [rsp+56]
 mov ecx,DWORD PTR [r9+8]
 cmp DWORD PTR [rax+16],ecx
 jne rimgq_state_bad
 mov edx,20
 jmp rimgq_state_error
rimgq_state_bad:
 mov edx,7
rimgq_state_error:
 mov rcx,rbx
 jmp rimgq_error
rimgq_state_empty:
 mov eax,1
 ret
rimgq_empty_definition ENDP
