; Development fail-stop for source-bound original constructor Code not selected.
; RCX = Context32, EDX = original method UID. No Java body is executed.
; Preserve an earlier error/Throwable, call depth and the opaque VM-plan field.
.code
PUBLIC boom_unselected_original_constructor_stop
boom_unselected_original_constructor_stop PROC
 test rcx,rcx
 jz uocs_return
 cmp DWORD PTR [rcx],0
 jne uocs_return
 cmp QWORD PTR [rcx+16],0
 jne uocs_return
 mov DWORD PTR [rcx+4],0
 mov DWORD PTR [rcx+8],edx
 mov DWORD PTR [rcx],20
uocs_return:
 xor eax,eax
 ret
boom_unselected_original_constructor_stop ENDP
