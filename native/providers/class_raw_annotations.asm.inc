; Class.getRawAnnotations, exact class-level RuntimeVisibleAnnotations bytes.
; RANN64/1: magic0 ABI4 bytes8 typecap12 rows16 JCLS24 heapcell32
; blob40 blobBytes48 rowBytes56 reserved60. Row16: state0 length4 offset8.
; state1=qualified absent (also primitive/array), state2=present incl zero bytes.
; state0=unqualified: fail closed. No class initialization or annotation parsing.
; (Context32 RCX,argv{canonical Class} RDX,pool R8,operation0 R9D)->byte[]/null.
; Every present attribute gets a fresh managed byte[]; CP indexes are unchanged.
; Allocation uses the existing nonmoving heap, without an automatic GC retry.
EXTERN boom_java_class_typeid:PROC
EXTERN boom_array_new:PROC
PUBLIC boom_class_raw_annotations_service
.code
boom_class_raw_annotations_service PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz rann_zero
 cmp DWORD PTR [rbx],0
 jne rann_zero
 cmp QWORD PTR [rbx+16],0
 jne rann_zero
 test rsi,rsi
 jz rann_bad
 test r9d,r9d
 jnz rann_bad
 test rdi,rdi
 jz rann_bad
 test dil,7
 jnz rann_bad
 cmp DWORD PTR [rdi],04E4E4152h
 jne rann_bad
 cmp DWORD PTR [rdi+4],1
 jne rann_bad
 cmp DWORD PTR [rdi+8],64
 jne rann_bad
 cmp DWORD PTR [rdi+56],16
 jne rann_bad
 cmp DWORD PTR [rdi+60],0
 jne rann_bad
 cmp QWORD PTR [rdi+16],0
 je rann_bad
 mov rdx,QWORD PTR [rdi+24]
 test rdx,rdx
 jz rann_bad
 cmp DWORD PTR [rdx],04A434C53h
 jne rann_bad
 cmp DWORD PTR [rdx+4],1
 jne rann_bad
 mov eax,DWORD PTR [rdi+12]
 test eax,eax
 jz rann_bad
 cmp eax,DWORD PTR [rdx+12]
 jne rann_bad
 mov rax,QWORD PTR [rdi+32]
 test rax,rax
 jz rann_bad
 cmp rax,QWORD PTR [rdx+48]
 jne rann_bad
 mov r8,QWORD PTR [rsi]
 mov rcx,rbx
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne rann_zero
 cmp QWORD PTR [rbx+16],0
 jne rann_zero
 cmp eax,DWORD PTR [rdi+12]
 jae rann_bad
 shl rax,4
 add rax,QWORD PTR [rdi+16]
 cmp DWORD PTR [rax],1
 je rann_absent
 cmp DWORD PTR [rax],2
 jne rann_bad
 mov r13d,DWORD PTR [rax+4]
 test r13d,r13d
 js rann_bad
 mov rsi,QWORD PTR [rax+8]
 mov rdx,rsi
 add rdx,r13
 jc rann_bad
 cmp rdx,QWORD PTR [rdi+48]
 ja rann_bad
 mov rax,QWORD PTR [rdi+40]
 test rax,rax
 jz rann_bad
 add rsi,rax
 jc rann_bad
 mov rax,QWORD PTR [rdi+32]
 mov r12,QWORD PTR [rax]
 test r12,r12
 jz rann_bad
 mov rcx,r12
 mov edx,r13d
 mov r8d,8
 mov r9,rbx
 call boom_array_new
 cmp DWORD PTR [rbx],0
 jne rann_zero
 cmp QWORD PTR [rbx+16],0
 jne rann_zero
 test rax,rax
 jz rann_bad
 ; No allocating calls between creation and publication of this primitive array.
 mov r12,rax
 mov rdi,rax
 mov ecx,r13d
 rep movsb
 mov rax,r12
 jmp rann_done
rann_absent:
 cmp DWORD PTR [rax+4],0
 jne rann_bad
 cmp QWORD PTR [rax+8],0
 jne rann_bad
 jmp rann_zero
rann_bad:
 mov DWORD PTR [rbx],7
rann_zero:
 xor eax,eax
rann_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_raw_annotations_service ENDP
