; Compact STEP lookup for the client. Reuse the access map, live trace
; records and StackWalker dictionary. Build a single Method64 at R8 in
; the caller's frame, so concurrent exception readers share no scratch.
; RCX = pool, EDX = nominal method id. Only volatile registers are used.
.code
ste_find_method PROC PRIVATE
 cmp edx,STE_METHOD_CAPACITY
 jae ste_lookup_bad
 mov eax,edx
 shl rax,5
 lea r10,boom_client_access_methods
 mov r9,QWORD PTR [r10+rax]
 test r9,r9
 jz ste_lookup_bad
 mov r10,QWORD PTR [rcx+24]
 cmp DWORD PTR [r10+16],SW_ROW_COUNT
 jne ste_lookup_bad
 cmp DWORD PTR [rcx+8],SW_ROW_COUNT
 jne ste_lookup_bad
 mov rax,r9
 sub rax,QWORD PTR [r10+24]
 jc ste_lookup_bad
 test al,31
 jnz ste_lookup_bad
 shr rax,5
 cmp rax,SW_ROW_COUNT
 jae ste_lookup_bad
 mov QWORD PTR [r8+16],r9
 mov r11,QWORD PTR [rcx+56]
 lea r11,[r11+rax*8]
 imul rax,24
 lea r10,boom_client_frame_rows
 add r10,rax
 cmp DWORD PTR [r10],edx
 jne ste_lookup_bad
 mov rax,QWORD PTR [r10]
 mov QWORD PTR [r8],rax
 movzx eax,WORD PTR [r10+10]
 mov DWORD PTR [r8+8],eax
 movzx eax,WORD PTR [r10+8]
 mov DWORD PTR [r8+12],eax
 ; Begin/end word indices into packed (u16 BCI, u16 line) entries.
 mov edx,DWORD PTR [r11+4]
 mov eax,DWORD PTR [r11+12]
 cmp eax,STE_LINE_COUNT
 ja ste_lookup_bad
 sub eax,edx
 cmp eax,65535
 ja ste_lookup_bad
 mov QWORD PTR [r8+56],rax
 lea r9,boom_client_source_lines
 lea r9,[r9+rdx*4]
 mov QWORD PTR [r8+32],r9
 ; Both text pools store a length prefix and two UTF-16 units per word.
 mov edx,DWORD PTR [r10+16]
 cmp edx,SW_TEXT_WORDS
 jae ste_lookup_bad
 lea r9,boom_client_frame_text
 lea r9,[r9+rdx*4]
 mov eax,DWORD PTR [r9]
 lea ecx,[rax-1]
 cmp ecx,65534
 ja ste_lookup_bad
 mov DWORD PTR [r8+48],eax
 inc eax
 shr eax,1
 lea eax,[rax+rdx+1]
 cmp eax,SW_TEXT_WORDS
 ja ste_lookup_bad
 add r9,4
 mov QWORD PTR [r8+24],r9
 mov QWORD PTR [r8+40],0
 mov DWORD PTR [r8+52],0
 mov edx,DWORD PTR [r11]
 test edx,edx
 jz ste_lookup_done
 cmp edx,STE_FILE_WORDS
 jae ste_lookup_bad
 lea r9,boom_client_source_files
 lea r9,[r9+rdx*4]
 mov eax,DWORD PTR [r9]
 cmp eax,65535
 ja ste_lookup_bad
 mov DWORD PTR [r8+52],eax
 inc eax
 shr eax,1
 lea eax,[rax+rdx+1]
 cmp eax,STE_FILE_WORDS
 ja ste_lookup_bad
 add r9,4
 mov QWORD PTR [r8+40],r9
ste_lookup_done:
 mov rax,r8
 ret
ste_lookup_bad:
 xor eax,eax
 ret
ste_find_method ENDP
