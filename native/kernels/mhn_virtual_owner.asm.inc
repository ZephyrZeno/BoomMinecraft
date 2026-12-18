.code
; Native-only object/source validation before the old publication lock.
; Real Class reverse lookup plus original loader/module roots; no callback.
mhov_objects_valid PROC PRIVATE FRAME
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
 sub rsp,72
 .allocstack 72
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov r14,r8
 lea rax,boom_mhn_virtual_pool
 cmp r14,rax
 jne mhov_objects_no
 lea r13,boom_mhn_method_pool
 cmp DWORD PTR [r13],04D48524Dh
 jne mhov_objects_no
 cmp DWORD PTR [r13+4],1
 jne mhov_objects_no
 cmp DWORD PTR [r13+8],512
 jne mhov_objects_no
 lea r10,boom_mhn_method_owner
 cmp QWORD PTR [r13+48],r10
 jne mhov_objects_no
 lea r10,boom_mhn_method_owner_pool
 cmp QWORD PTR [r13+56],r10
 jne mhov_objects_no
 cmp DWORD PTR [r10],04D485250h
 jne mhov_objects_no
 cmp DWORD PTR [r10+4],1
 jne mhov_objects_no
 cmp DWORD PTR [r10+8],128
 jne mhov_objects_no
 mov rax,QWORD PTR [r10+16]
 cmp rax,QWORD PTR [r13+16]
 jne mhov_objects_no
 test rax,rax
 jz mhov_objects_no
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz mhov_objects_no
 mov rax,QWORD PTR [r10+72]
 cmp rax,QWORD PTR [r13+168]
 jne mhov_objects_no
 test rax,rax
 jz mhov_objects_no
 cmp DWORD PTR [rax],04F424A43h
 jne mhov_objects_no
 cmp DWORD PTR [rax+4],2
 jne mhov_objects_no
 cmp QWORD PTR [rax+8],0
 jne mhov_objects_no
 cmp QWORD PTR [rax+16],0
 jne mhov_objects_no
 mov rax,QWORD PTR [r10+80]
 cmp rax,QWORD PTR [r13+32]
 jne mhov_objects_no
 mov rax,QWORD PTR [r10+88]
 cmp rax,QWORD PTR [r13+24]
 jne mhov_objects_no
 mov rax,QWORD PTR [r10+96]
 cmp rax,QWORD PTR [r13+88]
 jne mhov_objects_no
 mov rax,QWORD PTR [r10+120]
 cmp rax,QWORD PTR [r13+64]
 jne mhov_objects_no
 mov rcx,r12
 mov rdx,QWORD PTR [rsi+40]
 call boom_heap_contains
 test eax,eax
 jz mhov_objects_no
 xor eax,eax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+48],rax
 mov QWORD PTR [rsp+56],rax
 mov rcx,QWORD PTR [rsi+40]
 mov rdx,QWORD PTR [r13+168]
 lea r8,[rsp+32]
 call boom_object_check
 test rax,rax
 jz mhov_objects_no
 lea rcx,[rsp+32]
 mov rdx,QWORD PTR [r13+32]
 mov r8,QWORD PTR [rsi+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rsp+32],0
 jne mhov_objects_no
 cmp eax,DWORD PTR [rsi+4]
 jne mhov_objects_no
 mov r8d,eax
 mov rdx,QWORD PTR [rsi+32]
 call mhov_class_source_ok
 test eax,eax
 jz mhov_objects_no
 mov eax,1
 jmp mhov_objects_done
mhov_objects_no:
 xor eax,eax
mhov_objects_done:
 add rsp,72
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhov_objects_valid ENDP

; Exact source-derived predicate from old MHRM; R13 pool, R8D class, RDX mirror.
mhov_class_source_ok PROC PRIVATE
 xor eax,eax
 cmp r8d,DWORD PTR [r13+208]
 jae mhov_cs_done
 mov r10,r8
 shl r10,6
 add r10,QWORD PTR [r13+72]
 cmp DWORD PTR [r10+44],1
 jne mhov_cs_done
 mov r11,QWORD PTR [r13+32]
 imul r9,r8,48
 add r9,QWORD PTR [r11+24]
 mov ecx,DWORD PTR [r9+16]
 cmp ecx,DWORD PTR [r10+8]
 jne mhov_cs_done
 cmp ecx,DWORD PTR [r11+84]
 jae mhov_cs_done
 mov r10,QWORD PTR [r11+56]
 mov r10,QWORD PTR [r10+rcx*8]
 test ecx,ecx
 jz mhov_cs_loader
 test r10,r10
 jz mhov_cs_done
mhov_cs_loader:
 mov ecx,DWORD PTR [r13+256]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhov_cs_done
 mov ecx,DWORD PTR [r9+20]
 cmp ecx,DWORD PTR [r11+88]
 jae mhov_cs_done
 mov r10,QWORD PTR [r11+64]
 mov r10,QWORD PTR [r10+rcx*8]
 test r10,r10
 jz mhov_cs_done
 mov ecx,DWORD PTR [r13+260]
 cmp QWORD PTR [rdx+rcx],r10
 jne mhov_cs_done
 mov eax,1
mhov_cs_done:
 ret
mhov_class_source_ok ENDP

; Original method identity. The virtual ABI still returns an immutable MHVR
; row. Interface callers supply a private Row32 in R9, never a writable
; catalog entry. Both paths validate the original Class, slot and NMTH row.
PUBLIC boom_mhn_virtual_source_query
boom_mhn_virtual_source_query PROC
 xor r9d,r9d
 jmp mhov_source_query
boom_mhn_virtual_source_query ENDP

PUBLIC boom_mhn_interface_source_query
boom_mhn_interface_source_query PROC
 test r9,r9
 jnz mhov_source_query
 xor eax,eax
 ret
boom_mhn_interface_source_query ENDP

; Leaf routine. No heap objects, Java callbacks, allocation or lock.
mhov_source_query PROC PRIVATE FRAME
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
 mov esi,edx
 mov rdi,r8
 lea rax,boom_mhn_virtual_pool
 cmp rbx,rax
 jne mhov_query_no
 cmp DWORD PTR [rbx],05256484Dh
 jne mhov_query_no
 cmp DWORD PTR [rbx+4],1
 jne mhov_query_no
 cmp DWORD PTR [rbx+8],128
 jne mhov_query_no
 lea r13,boom_mhn_method_pool
 cmp QWORD PTR [rbx+16],r13
 jne mhov_query_no
 cmp DWORD PTR [r13],04D48524Dh
 jne mhov_query_no
 cmp DWORD PTR [r13+4],1
 jne mhov_query_no
 cmp DWORD PTR [r13+8],512
 jne mhov_query_no
 lea r12,boom_mhn_method_owner_pool
 cmp QWORD PTR [r13+56],r12
 jne mhov_query_no
 cmp DWORD PTR [r12],04D485250h
 jne mhov_query_no
 cmp DWORD PTR [r12+4],1
 jne mhov_query_no
 cmp DWORD PTR [r12+8],128
 jne mhov_query_no
 mov rax,QWORD PTR [r12+120]
 cmp rax,QWORD PTR [r13+64]
 jne mhov_query_no
 cmp rax,QWORD PTR [rbx+24]
 jne mhov_query_no
 mov r14,rax
 test r14,r14
 jz mhov_query_no
 cmp DWORD PTR [r14],04E4D5448h
 jne mhov_query_no
 cmp DWORD PTR [r14+4],1
 jne mhov_query_no
 cmp DWORD PTR [r14+120],144
 jne mhov_query_no
 cmp DWORD PTR [r14+124],16
 jne mhov_query_no
 mov eax,DWORD PTR [rbx+12]
 test eax,eax
 jz mhov_query_no
 cmp esi,eax
 jae mhov_query_no
 cmp eax,DWORD PTR [r13+212]
 jne mhov_query_no
 cmp eax,DWORD PTR [r12+104]
 jne mhov_query_no
 mov rax,QWORD PTR [r12+96]
 cmp rax,QWORD PTR [r13+88]
 jne mhov_query_no
 test rax,rax
 jz mhov_query_no
 mov rax,QWORD PTR [r12+48]
 test rax,rax
 jz mhov_query_no
 cmp rax,QWORD PTR [rbx+48]
 jne mhov_query_no
 lea r10,boom_mhn_basic_signature_pool
 cmp DWORD PTR [r10],043505342h
 jne mhov_query_no
 cmp DWORD PTR [r10+4],1
 jne mhov_query_no
 cmp DWORD PTR [r10+8],128
 jne mhov_query_no
 cmp rax,QWORD PTR [r10+16]
 jne mhov_query_no
 mov rax,QWORD PTR [r10+24]
 test rax,rax
 jz mhov_query_no
 cmp rax,QWORD PTR [rbx+56]
 jne mhov_query_no
 lea rax,boom_mhn_virtual_rows
 cmp QWORD PTR [rbx+32],rax
 jne mhov_query_no
 lea rax,boom_mhn_virtual_selectors
 cmp QWORD PTR [rbx+40],rax
 jne mhov_query_no
 cmp DWORD PTR [rbx+64],32
 jne mhov_query_no
 cmp DWORD PTR [rbx+72],16
 jne mhov_query_no
 cmp DWORD PTR [rbx+92],1
 jne mhov_query_no
 mov eax,DWORD PTR [rbx+76]
 test eax,eax
 jz mhov_query_no
 cmp eax,DWORD PTR [r13+208]
 jne mhov_query_no
 cmp eax,DWORD PTR [r12+112]
 ja mhov_query_no
 cmp eax,DWORD PTR [r14+8]
 ja mhov_query_no
 mov eax,DWORD PTR [rbx+84]
 add eax,DWORD PTR [rbx+88]
 jc mhov_query_no
 cmp eax,DWORD PTR [rbx+80]
 jne mhov_query_no
 cmp eax,DWORD PTR [rbx+12]
 ja mhov_query_no
 mov eax,DWORD PTR [rbx+68]
 cmp eax,DWORD PTR [rbx+84]
 jne mhov_query_no
 mov rax,QWORD PTR [rbx+96]
 or rax,QWORD PTR [rbx+104]
 or rax,QWORD PTR [rbx+112]
 or rax,QWORD PTR [rbx+120]
 jnz mhov_query_no
 ; Exact NMTH144 membership/alignment before reading row fields.
 test rdi,rdi
 jz mhov_query_no
 mov rax,rdi
 sub rax,QWORD PTR [r14+40]
 jc mhov_query_no
 mov edx,DWORD PTR [r14+12]
 imul rdx,144
 cmp rax,rdx
 jae mhov_query_no
 xor edx,edx
 mov ecx,144
 div rcx
 test rdx,rdx
 jnz mhov_query_no
 mov r15,rax
 mov eax,DWORD PTR [rdi]
 cmp eax,DWORD PTR [rbx+76]
 jae mhov_query_no
 mov r10,rax
 shl r10,6
 add r10,QWORD PTR [r13+72]
 cmp DWORD PTR [r10+44],1
 jne mhov_query_no
 mov r11d,DWORD PTR [r10+4]
 ; Actual source slot -> original UID, not a synthetic native method ID.
 mov r10,QWORD PTR [r12+96]
 mov edx,DWORD PTR [rdi+4]
 cmp edx,DWORD PTR [r10+rax*8+4]
 jae mhov_query_no
 add edx,DWORD PTR [r10+rax*8]
 jc mhov_query_no
 cmp edx,esi
 jne mhov_query_no
 mov r12,rsi
 shl r12,5
 add r12,QWORD PTR [rbx+32]
 cmp DWORD PTR [r12],esi
 jne mhov_query_no
 cmp DWORD PTR [r12+28],0
 jne mhov_query_no
 mov eax,DWORD PTR [rdi]
 cmp DWORD PTR [r12+4],eax
 jne mhov_query_no
 mov eax,DWORD PTR [rdi+4]
 cmp DWORD PTR [r12+8],eax
 jne mhov_query_no
 test r9,r9
 jnz mhov_query_interface
 test r11d,200h
 jnz mhov_query_no
 cmp DWORD PTR [r12+24],1
 jne mhov_query_no
 mov eax,DWORD PTR [r12+12]
 mov ecx,eax
 and ecx,0F0F0000h
 cmp ecx,05010000h
 je mhov_query_virtual
 cmp ecx,07010000h
 jne mhov_query_no
 cmp QWORD PTR [r12+16],-2
 jne mhov_query_no
 mov r14d,07010000h
 jmp mhov_query_mods
mhov_query_virtual:
 mov r14d,05010000h
 mov rax,QWORD PTR [r12+16]
 test rax,rax
 js mhov_query_no
 mov ecx,DWORD PTR [rbx+68]
 cmp rax,rcx
 jae mhov_query_no
 shl rax,4
 add rax,QWORD PTR [rbx+40]
 cmp DWORD PTR [rax],esi
 jne mhov_query_no
 mov ecx,DWORD PTR [rdi]
 cmp DWORD PTR [rax+4],ecx
 jne mhov_query_no
 mov ecx,DWORD PTR [rdi+4]
 cmp DWORD PTR [rax+8],ecx
 jne mhov_query_no
 cmp DWORD PTR [rax+12],r15d
 jne mhov_query_no
 jmp mhov_query_mods
mhov_query_interface:
 ; Public methods declared directly on an interface. MHVR preserves their
 ; identity but deliberately has no ordinary class selector or direct target.
 and r11d,08610h
 cmp r11d,600h
 jne mhov_query_no
 mov rax,QWORD PTR [r12+12]
 or rax,QWORD PTR [r12+20]
 jnz mhov_query_no
 mov eax,DWORD PTR [rdi+8]
 test eax,1
 jz mhov_query_no
 test eax,0FFFFE33Eh
 jnz mhov_query_no
 ; Require the exact ordinal in the holder's available NMTH Range16.
 mov eax,DWORD PTR [rdi]
 shl rax,4
 mov r10,QWORD PTR [r14+32]
 test r10,r10
 jz mhov_query_no
 add r10,rax
 cmp QWORD PTR [r10+8],1
 jne mhov_query_no
 mov eax,r15d
 sub eax,DWORD PTR [r10]
 jc mhov_query_no
 cmp eax,DWORD PTR [r10+4]
 jae mhov_query_no
 mov eax,DWORD PTR [r10]
 add eax,DWORD PTR [r10+4]
 jc mhov_query_no
 cmp eax,DWORD PTR [r14+12]
 ja mhov_query_no
 mov r14d,09010000h
mhov_query_mods:
 mov ecx,DWORD PTR [rdi+8]
 test ecx,8
 jnz mhov_query_no
 mov eax,ecx
 and ecx,01DFFh
 cmp eax,ecx
 jne mhov_query_no
 or ecx,r14d
 mov rax,QWORD PTR [r13+96]
 test rax,rax
 jz mhov_query_no
 movzx eax,BYTE PTR [rax+rsi]
 cmp eax,1
 ja mhov_query_no
 shl eax,20
 or ecx,eax
 test r9,r9
 jnz mhov_query_project
 cmp ecx,DWORD PTR [r12+12]
 jne mhov_query_no
 mov rax,r12
 jmp mhov_query_done
mhov_query_project:
 ; An interface index is scoped to its declaring interface. The original
 ; declaration slot is stable even when the method has no Code attribute.
 mov rax,QWORD PTR [r12]
 mov QWORD PTR [r9],rax
 mov eax,DWORD PTR [r12+8]
 mov DWORD PTR [r9+8],eax
 mov DWORD PTR [r9+12],ecx
 mov QWORD PTR [r9+16],rax
 mov QWORD PTR [r9+24],1
 mov rax,r9
 jmp mhov_query_done
mhov_query_no:
 xor eax,eax
mhov_query_done:
 add rsp,32
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
mhov_source_query ENDP

; Same authority used by the publication helper. Private, no callback/lock.
mhov_authorize PROC PRIVATE FRAME
 push rsi
 .pushreg rsi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rsi,rdx
 mov rcx,r8
 mov edx,DWORD PTR [rsi]
 mov r8,QWORD PTR [rsi+16]
 cmp BYTE PTR [rsi+15],9
 jne mhov_auth_class
 lea r9,[rsp+32]
 call boom_mhn_interface_source_query
 jmp mhov_auth_row
mhov_auth_class:
 call boom_mhn_virtual_source_query
mhov_auth_row:
 test rax,rax
 jz mhov_auth_no
 mov ecx,DWORD PTR [rsi+12]
 cmp ecx,DWORD PTR [rax+12]
 jne mhov_auth_no
 mov ecx,DWORD PTR [rsi+4]
 cmp ecx,DWORD PTR [rax+4]
 jne mhov_auth_no
 mov ecx,DWORD PTR [rsi+8]
 cmp ecx,DWORD PTR [rax+8]
 jne mhov_auth_no
 mov eax,1
 jmp mhov_auth_done
mhov_auth_no:
 xor eax,eax
mhov_auth_done:
 add rsp,64
 pop rsi
 ret
mhov_authorize ENDP

; Separate source-proven virtual admission; old REF6/ctor owner entries retained.
mhov_owner_header_valid PROC PRIVATE
 xor eax,eax
 cmp DWORD PTR [rbx],04D48524Fh
 jne mhov_owner_header_done
 cmp DWORD PTR [rbx+4],1
 jne mhov_owner_header_done
 cmp DWORD PTR [rbx+8],128
 jne mhov_owner_header_done
 cmp DWORD PTR [rbx+24],4096
 jne mhov_owner_header_done
 cmp DWORD PTR [rbx+28],128
 jne mhov_owner_header_done
 lea r10,boom_mhn_method_records
 cmp QWORD PTR [rbx+32],r10
 jne mhov_owner_header_done
 lea r10,boom_mhn_resolved_method_roots
 cmp QWORD PTR [rbx+40],r10
 jne mhov_owner_header_done
 lea r10,boom_mhn_method_owner_pool
 cmp QWORD PTR [rbx+48],r10
 jne mhov_owner_header_done
 mov r11,QWORD PTR [r10+16]
 cmp QWORD PTR [rbx+56],r11
 jne mhov_owner_header_done
 mov r11,QWORD PTR [r10+48]
 cmp QWORD PTR [rbx+64],r11
 jne mhov_owner_header_done
 cmp QWORD PTR [rbx+96],r10
 jne mhov_owner_header_done
 cmp QWORD PTR [rbx+104],8192
 jne mhov_owner_header_done
 cmp QWORD PTR [rbx+112],0
 jne mhov_owner_header_done
 cmp QWORD PTR [rbx+120],0
 jne mhov_owner_header_done
 mov eax,1
mhov_owner_header_done:
 ret
mhov_owner_header_valid ENDP

PUBLIC boom_mhn_virtual_owner_intern
boom_mhn_virtual_owner_intern PROC FRAME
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
 jne mhov_intern_bad_unlocked
 test rsi,rsi
 jz mhov_intern_bad_unlocked
 cmp QWORD PTR [rsi+56],0
 jne mhov_intern_bad_unlocked
 cmp QWORD PTR [rsi+24],0
 jne mhov_intern_bad_unlocked
 cmp QWORD PTR [rsi+32],0
 je mhov_intern_bad_unlocked
 cmp QWORD PTR [rsi+40],0
 je mhov_intern_bad_unlocked
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 call mhov_objects_valid
 test eax,eax
 jz mhov_intern_bad_unlocked
 lea rcx,[rbx+16]
 call AcquireSRWLockExclusive
 call mhov_owner_header_valid
 test eax,eax
 jz mhov_intern_bad
 mov edi,2
 mov eax,DWORD PTR [rbx+12]
 dec eax
 cmp eax,1
 ja mhov_intern_unlock
 cmp DWORD PTR [rbx+72],0
 je mhov_intern_bad
 mov r12,QWORD PTR [rbx+48]
 mov edi,5
 mov rax,QWORD PTR [rsi+48]
 cmp rax,QWORD PTR [rbx+64]
 jne mhov_intern_unlock
 mov eax,DWORD PTR [rsi]
 cmp eax,DWORD PTR [r12+104]
 jae mhov_intern_bad
 mov ecx,DWORD PTR [rsi+4]
 cmp ecx,DWORD PTR [r12+112]
 jae mhov_intern_bad
 mov r10,QWORD PTR [r12+96]
 mov edx,DWORD PTR [rsi+8]
 cmp edx,DWORD PTR [r10+rcx*8+4]
 jae mhov_intern_bad
 add edx,DWORD PTR [r10+rcx*8]
 jc mhov_intern_bad
 cmp eax,edx
 jne mhov_intern_bad
 ; Independent virtual authority, not a ctor or an ordinary REF6 admission.
 mov rcx,rbx
 mov rdx,rsi
 mov r8,r14
 call mhov_authorize
 test eax,eax
 jz mhov_intern_bad
 mov r13,-1
 xor r12d,r12d
mhov_intern_scan:
 mov r10,r12
 shl r10,7
 add r10,QWORD PTR [rbx+32]
 cmp DWORD PTR [r10],0
 je mhov_intern_free
 cmp DWORD PTR [r10],1
 je mhov_intern_temporary
 cmp DWORD PTR [r10],2
 jne mhov_intern_bad
 mov eax,DWORD PTR [r10+16]
 cmp eax,DWORD PTR [rsi]
 jne mhov_intern_next
 mov rax,QWORD PTR [r10+32]
 cmp rax,QWORD PTR [rsi+48]
 jne mhov_intern_stale
 mov eax,DWORD PTR [r10+20]
 cmp eax,DWORD PTR [rsi+4]
 jne mhov_intern_bad
 mov eax,DWORD PTR [r10+28]
 cmp eax,DWORD PTR [rsi+12]
 jne mhov_intern_bad
 mov r11,QWORD PTR [rbx+40]
 mov rax,r12
 shl rax,4
 add r11,rax
 mov rdx,QWORD PTR [rsi+32]
 cmp QWORD PTR [r11+8],rdx
 jne mhov_intern_bad
 mov rax,QWORD PTR [r11]
 test rax,rax
 jz mhov_intern_bad
 mov QWORD PTR [rsi+56],rax
 xor edi,edi
 jmp mhov_intern_unlock
mhov_intern_temporary:
 cmp DWORD PTR [r10+4],2
 jne mhov_intern_bad
 mov rax,QWORD PTR [rbx+64]
 cmp QWORD PTR [r10+32],rax
 jne mhov_intern_bad
 jmp mhov_intern_next
mhov_intern_free:
 cmp r13,-1
 jne mhov_intern_next
 xor ecx,ecx
mhov_intern_free_zero:
 cmp QWORD PTR [r10+rcx],0
 jne mhov_intern_bad
 add ecx,8
 cmp ecx,128
 jb mhov_intern_free_zero
 mov r13,r12
mhov_intern_next:
 inc r12d
 cmp r12d,4096
 jb mhov_intern_scan
 mov edi,3
 cmp r13,-1
 je mhov_intern_unlock
 mov r11,QWORD PTR [rbx+40]
 mov rax,r13
 shl rax,4
 add r11,rax
 cmp QWORD PTR [r11],0
 jne mhov_intern_bad
 cmp QWORD PTR [r11+8],0
 jne mhov_intern_bad
 mov rax,QWORD PTR [rbx+88]
 test rax,rax
 jz mhov_intern_bad
 cmp rax,-1
 je mhov_intern_bad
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
 jmp mhov_intern_unlock
mhov_intern_stale:
 mov edi,5
 jmp mhov_intern_unlock
mhov_intern_bad:
 mov edi,4
mhov_intern_unlock:
 lea rcx,[rbx+16]
 call ReleaseSRWLockExclusive
 mov eax,edi
 jmp mhov_intern_done
mhov_intern_bad_unlocked:
 mov eax,4
mhov_intern_done:
 add rsp,40
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_virtual_owner_intern ENDP
