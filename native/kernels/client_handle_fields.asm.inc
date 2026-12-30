; Field keys use the original (loader, declaring class, name, type) tuple.
; The UFMP table owns names, IDs, receiver maps and static relocations.
; Only a class mirror and an opaque JVM offset can reach the caller.
.code
boom_client_object_field_offset PROC
 mov r9d,2
 jmp mh_service
boom_client_object_field_offset ENDP
boom_client_static_field_offset PROC
 mov r9d,3
 jmp mh_service
boom_client_static_field_offset ENDP
boom_client_static_field_base PROC
 mov r9d,4
 jmp mh_service
boom_client_static_field_base ENDP

; ECX declaring class, RDX lookup key at mh_service offset 64.
; Returns a Field64 row, zero for not found, -1 for invalid metadata,
; or 1 for an unresolved type with this name.
mh_field_lookup PROC PRIVATE FRAME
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
 .endprolog
 mov r12d,ecx
 mov rsi,rdx
 lea rbx,boom_java_unsafe_field_pool
 cmp DWORD PTR [rbx],055464D50h
 jne mf_invalid
 cmp DWORD PTR [rbx+4],3
 jne mf_invalid
 cmp DWORD PTR [rbx+108],64
 jne mf_invalid
 cmp QWORD PTR [rbx+120],053464C44h
 jne mf_invalid
 mov rax,055464C3200000000h
 cmp QWORD PTR [rbx+112],rax
 jne mf_invalid
 lea rax,boom_java_class_pool
 cmp QWORD PTR [rbx+24],rax
 jne mf_invalid
 cmp r12d,DWORD PTR [rbx+8]
 jae mf_invalid
 mov r10,QWORD PTR [rbx+72]
 test r10,r10
 jz mf_invalid
 mov edi,DWORD PTR [r10+r12*8]
 mov r13d,DWORD PTR [r10+r12*8+4]
 add r13d,edi
 jc mf_invalid
 cmp r13d,DWORD PTR [rbx+12]
 ja mf_invalid
 xor r14d,r14d
mf_scan:
 cmp edi,r13d
 jae mf_end
 mov eax,edi
 shr eax,10
 cmp eax,DWORD PTR [rbx+92]
 jae mf_invalid
 mov r10,QWORD PTR [rbx+80]
 test r10,r10
 jz mf_invalid
 mov r10,QWORD PTR [r10+rax*8]
 test r10,r10
 jz mf_invalid
 mov eax,edi
 and eax,1023
 shl eax,6
 add r10,rax
 cmp DWORD PTR [r10+48],edi
 jne mf_invalid
 cmp DWORD PTR [r10],r12d
 jne mf_invalid
 mov r11,QWORD PTR [rbx+72]
 mov eax,edi
 sub eax,DWORD PTR [r11+r12*8]
 cmp eax,DWORD PTR [r10+4]
 jne mf_invalid
 cmp QWORD PTR [r10+56],0
 jne mf_invalid
 mov r9d,DWORD PTR [r10+20]
 test r9d,r9d
 jz mf_invalid
 cmp r9d,DWORD PTR [rsi+16]
 jne mf_next
 mov eax,DWORD PTR [r10+16]
 lea rdx,[rax+r9]
 mov ecx,DWORD PTR [rbx+88]
 cmp rdx,rcx
 ja mf_invalid
 mov r11,QWORD PTR [rbx+64]
 test r11,r11
 jz mf_invalid
 lea r11,[r11+rax*2]
 mov r8,QWORD PTR [rsi+8]
 xor ecx,ecx
mf_char:
 cmp DWORD PTR [rsi+20],0
 jne mf_wide
 movzx eax,BYTE PTR [r8+rcx]
 jmp mf_compare
mf_wide:
 movzx eax,WORD PTR [r8+rcx*2]
mf_compare:
 cmp WORD PTR [r11+rcx*2],ax
 jne mf_next
 inc ecx
 cmp ecx,r9d
 jb mf_char
 mov eax,DWORD PTR [r10+52]
 test eax,eax
 jz mf_unknown
 dec eax
 cmp eax,DWORD PTR [rbx+8]
 jae mf_invalid
 cmp eax,DWORD PTR [rsi]
 jne mf_next
 mov rax,r10
 jmp mf_done
mf_unknown:
 mov r14d,1
mf_next:
 inc edi
 jmp mf_scan
mf_end:
 mov eax,r14d
 jmp mf_done
mf_invalid:
 mov rax,-1
mf_done:
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mh_field_lookup ENDP
