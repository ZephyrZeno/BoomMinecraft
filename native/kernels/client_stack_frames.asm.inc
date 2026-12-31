; Ordinary platform-thread StackWalker.walk. The caller has checked the live
; node, owner, flags and PC, and skipped the private StackWalker prefix.
; The Java buffer owns both StackFrameInfo and MemberName. Only the canonical
; ResolvedMethodName token is shared with the client method handle services.

; EDX is a DWORD index into the length-prefixed UTF-16 dictionary.
sw_client_string PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 cmp edx,SW_TEXT_WORDS
 jae sw_string_bad
 lea r8,boom_client_frame_text
 lea r8,[r8+rdx*4]
 mov r9d,DWORD PTR [r8]
 lea eax,[r9-1]
 cmp eax,65534
 ja sw_string_bad
 lea eax,[r9+1]
 shr eax,1
 lea eax,[rax+rdx+1]
 cmp eax,SW_TEXT_WORDS
 ja sw_string_bad
 add r8,4
 mov rcx,rbx
 lea rdx,boom_java_vm_properties_pool
 call boom_java_property_copy
 test rax,rax
 jz sw_string_done
 cmp DWORD PTR [rbx],0
 jne sw_string_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_string_zero
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 jmp sw_string_done
sw_string_bad:
 SWV2_ERROR_IF_CLEAR 7
sw_string_zero:
 xor eax,eax
sw_string_done:
 add rsp,40
 ret
sw_client_string ENDP

; RCX is the target frame, RAX the checked TracePool method row.
; Index by physical row, then compare id, owner, code length and flags.
sw_client_frame PROC PRIVATE FRAME
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,64
 .allocstack 64
 .endprolog
 mov r13,rcx
 mov r10,QWORD PTR [rsi+24]
 cmp DWORD PTR [r10+16],SW_ROW_COUNT
 jne sw_frame_bad
 mov r11,rax
 sub r11,QWORD PTR [r10+24]
 jc sw_frame_bad
 test r11b,31
 jnz sw_frame_bad
 shr r11,5
 cmp r11,SW_ROW_COUNT
 jae sw_frame_bad
 imul r11,24
 lea r15,boom_client_frame_rows
 add r15,r11
 mov edx,DWORD PTR [rax]
 cmp edx,SW_METHOD_COUNT
 jae sw_frame_bad
 cmp edx,DWORD PTR [r15]
 jne sw_frame_bad
 mov ecx,DWORD PTR [rax+20]
 cmp ecx,SW_CLASS_COUNT
 jae sw_frame_bad
 cmp ecx,DWORD PTR [r15+4]
 jne sw_frame_bad
 movzx r10d,WORD PTR [r15+8]
 cmp r10d,DWORD PTR [rax+16]
 jne sw_frame_bad
 movzx r10d,WORD PTR [r15+10]
 cmp r10d,DWORD PTR [rax+4]
 jne sw_frame_bad
 ; Check the MethodHandleNatives class slot interval before using its root.
 shl rcx,5
 lea r10,boom_client_handle_classes
 add r10,rcx
 mov eax,edx
 sub eax,DWORD PTR [r10+16]
 jc sw_frame_bad
 cmp eax,DWORD PTR [r10+20]
 jae sw_frame_bad
 lea r10,boom_client_handle_roots
 lea r10,[r10+rdx*8]
 mov QWORD PTR [rsp+56],r10
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r13
 call boom_heap_contains
 test eax,eax
 jz sw_frame_bad
 mov rcx,r13
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz sw_frame_bad
 lea rdx,boom_t@FRAME@
 cmp rax,rdx
 jne sw_frame_bad
 cmp QWORD PTR [r13-16],29
 jne sw_frame_bad
 cmp DWORD PTR [r13-20],3
 jne sw_frame_bad
 cmp BYTE PTR [r13+28],1
 ja sw_frame_bad
 cmp QWORD PTR [r13+8],0
 jne sw_frame_busy
 cmp QWORD PTR [r13+16],0
 jne sw_frame_busy
 mov r14,QWORD PTR [r13]
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz sw_frame_bad
 mov rcx,r14
 mov rdx,QWORD PTR [rsi+48]
 mov r8,rbx
 call boom_runtime_type
 test rax,rax
 jz sw_frame_bad
 lea rdx,boom_t@MEMBER@
 cmp rax,rdx
 jne sw_frame_bad
 cmp QWORD PTR [r14-16],44
 jne sw_frame_bad
 cmp DWORD PTR [r14-20],5
 jne sw_frame_bad
 xor ecx,ecx
sw_frame_empty:
 cmp QWORD PTR [r14+rcx],0
 jne sw_frame_busy
 add ecx,8
 cmp ecx,40
 jb sw_frame_empty
 cmp DWORD PTR [r14+40],0
 jne sw_frame_busy
 cmp DWORD PTR [rbx],0
 jne sw_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_frame_zero
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+32]
 mov r8d,DWORD PTR [r15+4]
 call boom_java_class_load
 test rax,rax
 jz sw_frame_bad
 cmp DWORD PTR [rbx],0
 jne sw_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_frame_zero
 mov QWORD PTR [rsp+48],rax
 mov edx,DWORD PTR [r15+16]
 call sw_client_string
 test rax,rax
 jz sw_frame_bad
 cmp DWORD PTR [rbx],0
 jne sw_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_frame_zero
 mov QWORD PTR [rsp+32],rax
 mov edx,DWORD PTR [r15+20]
 call sw_client_string
 test rax,rax
 jz sw_frame_bad
 cmp DWORD PTR [rbx],0
 jne sw_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_frame_zero
 mov QWORD PTR [rsp+40],rax
 mov rcx,QWORD PTR [rsp+56]
 mov rax,QWORD PTR [rcx]
 test rax,rax
 jnz sw_frame_commit
 lea rcx,boom_class@TOKEN@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz sw_frame_bad
 cmp DWORD PTR [rbx],0
 jne sw_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_frame_zero
 mov rcx,QWORD PTR [rsi+16]
 mov rcx,QWORD PTR [rcx]
 lea rdx,boom_layout@TOKEN@
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz sw_frame_bad
 cmp DWORD PTR [rbx],0
 jne sw_frame_zero
 cmp QWORD PTR [rbx+16],0
 jne sw_frame_zero
 mov rdx,rax
 mov rcx,QWORD PTR [rsp+56]
 xor eax,eax
 lock cmpxchg QWORD PTR [rcx],rdx
 cmovz rax,rdx
sw_frame_commit:
 ; No Java calls or allocations while updating the target. Preserve the
 ; constructor's retainClassRef, empty stack trace element and scope.
 mov rdx,QWORD PTR [rsp+48]
 mov QWORD PTR [r14],rdx
 mov rdx,QWORD PTR [rsp+32]
 mov QWORD PTR [r14+8],rdx
 mov rdx,QWORD PTR [rsp+40]
 mov QWORD PTR [r14+16],rdx
 mov QWORD PTR [r14+24],rax
 mov edx,DWORD PTR [r15+12]
 mov DWORD PTR [r14+40],edx
 mov edx,DWORD PTR [rdi+24]
 mov DWORD PTR [r13+24],edx
 mov eax,1
 jmp sw_frame_done
sw_frame_busy:
 SWV2_ERROR_IF_CLEAR 20
 jmp sw_frame_zero
sw_frame_bad:
 SWV2_ERROR_IF_CLEAR 7
sw_frame_zero:
 xor eax,eax
sw_frame_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 ret
sw_client_frame ENDP
