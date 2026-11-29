; Controlled normal-heap objects for native resolver tests.
; These are fixture constructors, not implementations of original Java Code.
option casemap:none
EXTERN boom_object_new:PROC
EXTERN boom_typed_multi_new:PROC
EXTERN boom_mhn_method_pool:BYTE
.data
ALIGN 8
PUBLIC fixture_method_type_layout
fixture_method_type_layout DWORD 04F424A43h,2
 QWORD 16
 DWORD 2,2
.code
PUBLIC fixture_new_symbolic_member
; argv {heap,holder,name,MethodType,resolution,flags}.
fixture_new_symbolic_member PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rcx,QWORD PTR [rsi]
 lea rax,boom_mhn_method_pool
 mov rdx,QWORD PTR [rax+120]
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_symbolic_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax],rdx
 mov rdx,QWORD PTR [rsi+16]
 mov QWORD PTR [rax+8],rdx
 mov rdx,QWORD PTR [rsi+24]
 mov QWORD PTR [rax+16],rdx
 mov rdx,QWORD PTR [rsi+32]
 mov QWORD PTR [rax+32],rdx
 mov edx,DWORD PTR [rsi+40]
 mov DWORD PTR [rax+40],edx
fixture_symbolic_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_new_symbolic_member ENDP

PUBLIC fixture_new_method_type
; argv {heap,returnClass,parameterClassPointer,count,ClassArrayType}.
fixture_new_method_type PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rax,QWORD PTR [rsi+24]
 mov QWORD PTR [rsp+40],rax
 mov QWORD PTR [rsp+32],rbx
 mov rcx,QWORD PTR [rsi]
 lea rdx,[rsp+40]
 mov r8,QWORD PTR [rsi+32]
 mov r9d,1
 call boom_typed_multi_new
 test rax,rax
 jz fixture_method_type_done
 mov rdi,rax
 xor ecx,ecx
 mov rdx,QWORD PTR [rsi+16]
fixture_method_type_parameters:
 cmp rcx,QWORD PTR [rsi+24]
 jae fixture_method_type_allocate
 mov rax,QWORD PTR [rdx+rcx*8]
 mov QWORD PTR [rdi+rcx*8],rax
 inc ecx
 jmp fixture_method_type_parameters
fixture_method_type_allocate:
 ; No automatic collection runs in this explicit/quiescent fixture.
 mov rcx,QWORD PTR [rsi]
 lea rdx,fixture_method_type_layout
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz fixture_method_type_done
 mov rdx,QWORD PTR [rsi+8]
 mov QWORD PTR [rax],rdx
 mov QWORD PTR [rax+8],rdi
fixture_method_type_done:
 add rsp,64
 pop rdi
 pop rsi
 pop rbx
 ret
fixture_new_method_type ENDP
END
