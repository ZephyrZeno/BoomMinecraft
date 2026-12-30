; Per type: low 16 bits for Reflection.getClassAccessFlags,
; high 16 bits for Class.getModifiers (including InnerClasses access).
.code
boom_client_class_flags PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 test rcx,rcx
 jz cf_zero
 cmp DWORD PTR [rcx],0
 jne cf_zero
 cmp QWORD PTR [rcx+16],0
 jne cf_zero
 test rdx,rdx
 jz cf_bad
 cmp r9d,1
 ja cf_bad
 mov QWORD PTR [rsp+32],rcx
 mov DWORD PTR [rsp+40],r9d
 mov r8,QWORD PTR [rdx]
 lea rdx,boom_java_class_pool
 call boom_java_class_typeid
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne cf_zero
 cmp eax,@CAPACITY@
 jae cf_bad
 lea rdx,boom_client_reflection_flags
 mov eax,DWORD PTR [rdx+rax*4]
 cmp DWORD PTR [rsp+40],0
 jne cf_modifiers
 and eax,0FFFFh
 jmp cf_end
cf_modifiers:
 shr eax,16
 jmp cf_end
cf_bad:
 mov DWORD PTR [rcx],7
cf_zero:
 xor eax,eax
cf_end:
 add rsp,56
 ret
boom_client_class_flags ENDP
