; MethodHandle signature-polymorphic ABI. RCX is Context32 and RDX points
; at one QWORD per argument. The site record in R8 belongs to this image.
.code
; Check the heap before inspecting an object. R8 = expected exact type ID
; or a TypeDesc pointer for a receiver which allows derived classes.
ph_typed PROC PRIVATE FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rdx
 mov QWORD PTR [rsp+40],r8
 mov DWORD PTR [rsp+48],r9d
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz ph_no
 mov rcx,QWORD PTR [rsp+32]
 lea rdx,boom_runtime_type_map
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz ph_no
 mov rdx,QWORD PTR [rsp+40]
 cmp DWORD PTR [rsp+48],0
 jne ph_receiver
 cmp DWORD PTR [rax+16],edx
 jne ph_no
 jmp ph_yes
ph_receiver:
 mov rcx,QWORD PTR [rax+8]
 call boom_type_assignable
 test eax,eax
 jz ph_no
ph_yes:
 mov rax,QWORD PTR [rsp+32]
 jmp ph_typed_done
ph_no:
 xor eax,eax
ph_typed_done:
 add rsp,56
 ret
ph_typed ENDP

ph_execute PROC PRIVATE FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz ph_stop
 cmp DWORD PTR [rbx],0
 jne ph_stop
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+32],rax
 test rsi,rsi
 jz ph_bad
 mov r12d,DWORD PTR [rdi+4]
 cmp DWORD PTR [rdi+12],1
 jne ph_linker
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz ph_null
 lea r8,boom_t@HANDLE@
 mov r9d,1
 call ph_typed
 test rax,rax
 jz ph_bad
 mov r15,rax
 mov rdx,QWORD PTR [rax+@MH_TYPE@]
 mov r8d,@MT@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz ph_bad
 mov r13,rax
 mov rdx,QWORD PTR [rax+@PARAMS@]
 mov r8d,@ARRAY@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz ph_bad
 cmp DWORD PTR [rax-20],r12d
 jne ph_mismatch
 mov r14,rax
 mov r8,QWORD PTR [r13+@RESULT@]
 xor r13d,r13d
ph_mirror:
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne ph_stop
 cmp DWORD PTR [rdi],2
 jne ph_compare
 ; invokeBasic reduces all references to L and subword types to I.
 sub eax,@BASE@
 jb ph_reference
 cmp eax,@TAGS@
 jae ph_bad
 lea rcx,ph_tags
 movzx eax,BYTE PTR [rcx+rax]
 jmp ph_compare
ph_reference:
 xor eax,eax
ph_compare:
 cmp eax,DWORD PTR [rdi+r13*4+16]
 jne ph_mismatch
 cmp r13d,r12d
 je ph_form
 mov r8,QWORD PTR [r14+r13*8]
 inc r13d
 jmp ph_mirror

ph_form:
 mov rdx,QWORD PTR [r15+@MH_FORM@]
 mov r8d,@FORM@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz ph_bad
 inc r12d
 cmp DWORD PTR [rax+@ARITY@],r12d
 jne ph_bad
 mov rdx,QWORD PTR [rax+@ENTRY@]
 test rdx,rdx
 jz ph_missing
 jmp ph_member
ph_linker:
 ; The last argument is the resolved MemberName. It is never passed as
 ; a Java parameter to the target. The wrapper reads just its own arity.
 mov rdx,QWORD PTR [rsi+r12*8]
 test rdx,rdx
 jz ph_null
ph_member:
 mov r8d,@MEMBER@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz ph_bad
 mov r15,rax
 cmp QWORD PTR [rax+@RESOLUTION@],0
 jne ph_missing
 mov ecx,DWORD PTR [rax+@FLAGS@]
 and ecx,0F0F0008h
 cmp DWORD PTR [rdi],5
 je ph_virtual_kind
 cmp DWORD PTR [rdi],6
 je ph_interface_kind
 cmp DWORD PTR [rdi],4
 je ph_special_kind
 cmp ecx,06010008h
 jne ph_missing
 jmp ph_token
ph_virtual_kind:
 cmp ecx,05010000h
 jne ph_missing
 jmp ph_token
ph_interface_kind:
 cmp ecx,09010000h
 jne ph_missing
 jmp ph_token
ph_special_kind:
 cmp ecx,07010000h
 je ph_token
 ; Only the asSpecial view may call <init>. The allocation handle itself
 ; (REF_newInvokeSpecial) cannot be passed directly to linkToSpecial.
 cmp ecx,07020000h
 jne ph_missing
ph_token:
 mov rdx,QWORD PTR [r15+@METHOD@]
 test rdx,rdx
 jz ph_missing
 mov r8d,@TOKEN@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz ph_bad
 mov r13,rax
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8,QWORD PTR [r15+@OWNER@]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne ph_stop
 cmp eax,@CLASSES@
 jae ph_bad
 mov r12d,eax
 shl rax,5
 lea rdx,boom_client_handle_classes
 add rdx,rax
 mov eax,DWORD PTR [rdx+16]
 mov ecx,DWORD PTR [rdx+20]
 add ecx,eax
 jc ph_bad
 cmp ecx,@METHODS@
 ja ph_bad
 ; Verify identity against the canonical token published by resolve.
 ; Search only the declaring class, then index the immutable address table.
 lea rdx,boom_client_handle_roots
ph_find:
 cmp eax,ecx
 jae ph_missing
 cmp QWORD PTR [rdx+rax*8],r13
 je ph_target
 inc eax
 jmp ph_find
ph_target:
 mov edx,eax
 shr edx,@SHIFT@
 lea r14,ph_pages
 mov r14,QWORD PTR [r14+rdx*8]
 test r14,r14
 jz ph_missing
 and eax,@PAGE@-1
 lea rax,[rax+rax*2]
 lea r14,[r14+rax*8]
 cmp DWORD PTR [r14+4],r12d
 jne ph_missing
 mov eax,DWORD PTR [r14]
 mov ecx,eax
 shr ecx,24
 test ecx,DWORD PTR [rdi+12]
 jz ph_missing
 ; Both the canonical token row and the MemberName must be constructors.
 mov edx,DWORD PTR [r15+@FLAGS@]
 shr edx,12
 xor edx,ecx
 test edx,20h
 jnz ph_missing
 and eax,0FFFFFFh
 cmp eax,DWORD PTR [rdi+8]
 jne ph_missing
 ; Virtual calls must use the receiver, even for concrete declarations.
 ; The immutable target row holds a Dispatch40 pointer, never a code pointer.
 test DWORD PTR [rdi+12],18h
 jnz ph_dispatch
 cmp DWORD PTR [rdi],4
 jne ph_invoke
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz ph_null
 ; A constructor handle initializes only an allocation of this exact class.
 mov r8d,r12d
 xor r9d,r9d
 test DWORD PTR [r14],20000000h
 jnz ph_special_receiver
 mov r8,QWORD PTR [r14+16]
 mov r9d,1
ph_special_receiver:
 call ph_typed
 test rax,rax
 jz ph_bad
 jmp ph_invoke
ph_dispatch:
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz ph_null
 mov r8,QWORD PTR [r14+16]
 mov r9d,1
 call ph_typed
 test rax,rax
 jz ph_bad
 ; Only public declarations are admitted by the compiler. Both receiver
 ; constraints are the exact declaring type resolved by MethodHandleNatives.
 mov rax,QWORD PTR [r14+16]
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+48],rax
 mov rcx,rbx
 mov rdx,rsi
 mov r8,QWORD PTR [r14+8]
 lea r9,[rsp+40]
 call boom_batch_virtual_invoke
 jmp ph_return
ph_invoke:
 mov rcx,rbx
 mov rdx,rsi
 call QWORD PTR [r14+8]
ph_return:
 cmp DWORD PTR [rbx],0
 jne ph_stop
 mov rcx,QWORD PTR [rsp+32]
 mov QWORD PTR [rbx+4],rcx
 jmp ph_done

ph_mismatch:
 cmp DWORD PTR [rdi],1
 jne ph_bad
 lea rcx,boom_class@WRONG@
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz ph_stop
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout@WRONG@
 mov r8,rbx
 call boom_object_new
 cmp DWORD PTR [rbx],0
 jne ph_stop
 test rax,rax
 jz ph_bad
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+40]
 call boom_m@CTOR@
 cmp DWORD PTR [rbx],0
 jne ph_stop
 mov rax,QWORD PTR [rsp+32]
 mov QWORD PTR [rbx+4],rax
 mov rcx,rbx
 mov rdx,QWORD PTR [rsp+40]
 lea r8,boom_runtime_type_map
 lea r9,boom_t@THROWABLE@
 call boom_exception_set32
 jmp ph_stop
ph_missing:
 mov eax,20
 jmp ph_error
ph_null:
 mov eax,4
 jmp ph_error
ph_bad:
 mov eax,7
ph_error:
 cmp DWORD PTR [rbx],0
 jne ph_stop
 mov DWORD PTR [rbx],eax
ph_stop:
 xor eax,eax
ph_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
ph_execute ENDP

; MethodHandle.invoke. Materialize the *nominal* MethodType, including
; loader-specific class mirrors. Only the signature is shared across threads.
; JDK asType selects the adapter for this receiver, including varargs.
; Pass a private argv to the exact path so the caller keeps its own handle.
ph_adapt PROC PRIVATE FRAME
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
 ; 32 bytes of shadow space, 255 words of Java arguments and the caller PC.
 sub rsp,2080
 .allocstack 2080
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 mov r12,r9
 test rbx,rbx
 jz ph_adapt_stop
 cmp DWORD PTR [rbx],0
 jne ph_adapt_stop
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+2072],rax
 test rsi,rsi
 jz ph_adapt_bad
 mov r13d,DWORD PTR [rdi+4]
 cmp r13d,254
 ja ph_adapt_bad
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz ph_adapt_null
 lea r8,boom_t@HANDLE@
 mov r9d,1
 call ph_typed
 test rax,rax
 jz ph_adapt_bad
 mov rax,QWORD PTR [r12]
 test rax,rax
 jnz ph_adapt_receiver
 mov rcx,rbx
 lea rdx,boom_java_class_pool
 mov r8d,DWORD PTR [rdi+16]
 call boom_java_class_load
 test rax,rax
 jz ph_adapt_bad
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rdi+20]
 mov r8d,r13d
 call boom_client_ctor_types
 test rax,rax
 jz ph_adapt_bad
 mov QWORD PTR [rsp+40],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@TYPE_FACTORY@
 cmp DWORD PTR [rbx],0
 jne ph_adapt_stop
 mov rdx,rax
 mov r8d,@MT@
 xor r9d,r9d
 call ph_typed
 test rax,rax
 jz ph_adapt_bad
 mov rdx,rax
 xor eax,eax
 lock cmpxchg QWORD PTR [r12],rdx
 cmovz rax,rdx
ph_adapt_receiver:
 mov QWORD PTR [rsp+40],rax
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [rsp+32],rax
 mov rcx,QWORD PTR [rsp+2072]
 mov QWORD PTR [rbx+4],rcx
 mov rcx,rbx
 lea rdx,[rsp+32]
 call boom_m@AS_TYPE@
 cmp DWORD PTR [rbx],0
 jne ph_adapt_stop
 test rax,rax
 jz ph_adapt_bad
 mov QWORD PTR [rsp+32],rax
 test r13d,r13d
 jz ph_adapt_exact
ph_adapt_copy:
 mov rdx,QWORD PTR [rsi+r13*8]
 mov QWORD PTR [rsp+r13*8+32],rdx
 dec r13d
 jnz ph_adapt_copy
ph_adapt_exact:
 mov rcx,QWORD PTR [rsp+2072]
 mov QWORD PTR [rbx+4],rcx
 mov rcx,rbx
 lea rdx,[rsp+32]
 mov r8,rdi
 call ph_execute
 jmp ph_adapt_done
ph_adapt_null:
 mov eax,4
 jmp ph_adapt_error
ph_adapt_bad:
 mov eax,7
ph_adapt_error:
 cmp DWORD PTR [rbx],0
 jne ph_adapt_stop
 mov DWORD PTR [rbx],eax
ph_adapt_stop:
 xor eax,eax
ph_adapt_done:
 add rsp,2080
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
ph_adapt ENDP
