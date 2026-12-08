; Class.getInterfaces0: ordered DIRECT interfaces, fresh canonical Class[].
; CIFC80/1: magic0 ABI4 bytes8 typecap12 rows16 JCLS24 heapcell32
; Class[]TYPE40 interfaceIDs48 idCount56 rowBytes60 Class[]ID64 reserved68/72.
; Row16 state0 count4 startIndex8: state1 qualified; state0 unsupported, not empty.
; Context32 RCX,argv{canonical Class} RDX,pool R8,operation0 R9D -> Class[]/null.
; Source directory handles array Cloneable/Serializable and primitive empty rows.
; No represented class initialization. Heap/Class services are nonmoving and
; have no automatic collection; no allocating callbacks or persistent cache.
EXTERN boom_java_class_typeid:PROC
EXTERN boom_java_class_load:PROC
EXTERN boom_typed_multi_new:PROC
PUBLIC boom_class_interfaces_service
.code
boom_class_interfaces_service PROC FRAME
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
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz cifc_zero
 cmp DWORD PTR [rbx],0
 jne cifc_zero
 cmp QWORD PTR [rbx+16],0
 jne cifc_zero
 test rsi,rsi
 jz cifc_bad
 test r9d,r9d
 jnz cifc_bad
 test rdi,rdi
 jz cifc_bad
 test dil,7
 jnz cifc_bad
 cmp DWORD PTR [rdi],043464943h
 jne cifc_bad
 cmp DWORD PTR [rdi+4],1
 jne cifc_bad
 cmp DWORD PTR [rdi+8],80
 jne cifc_bad
 cmp DWORD PTR [rdi+60],16
 jne cifc_bad
 cmp DWORD PTR [rdi+68],0
 jne cifc_bad
 cmp QWORD PTR [rdi+72],0
 jne cifc_bad
 cmp QWORD PTR [rdi+16],0
 je cifc_bad
 cmp QWORD PTR [rdi+48],0
 je cifc_bad
 mov rdx,QWORD PTR [rdi+24]
 test rdx,rdx
 jz cifc_bad
 cmp DWORD PTR [rdx],04A434C53h
 jne cifc_bad
 cmp DWORD PTR [rdx+4],1
 jne cifc_bad
 mov eax,DWORD PTR [rdi+12]
 test eax,eax
 jz cifc_bad
 cmp eax,DWORD PTR [rdx+12]
 jne cifc_bad
 mov rax,QWORD PTR [rdi+32]
 test rax,rax
 jz cifc_bad
 cmp rax,QWORD PTR [rdx+48]
 jne cifc_bad
 mov r8,QWORD PTR [rsi]
 mov rcx,rbx
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne cifc_zero
 cmp QWORD PTR [rbx+16],0
 jne cifc_zero
 cmp eax,DWORD PTR [rdi+12]
 jae cifc_bad
 shl rax,4
 add rax,QWORD PTR [rdi+16]
 cmp DWORD PTR [rax],0
 je cifc_unavailable
 cmp DWORD PTR [rax],1
 jne cifc_bad
 mov r14d,DWORD PTR [rax+4]
 cmp r14d,65535
 ja cifc_bad
 mov rsi,QWORD PTR [rax+8]
 mov rdx,rsi
 add rdx,r14
 jc cifc_bad
 mov ecx,DWORD PTR [rdi+56]
 cmp rdx,rcx
 ja cifc_bad
 shl rsi,2
 add rsi,QWORD PTR [rdi+48]
 jc cifc_bad
 ; Require the canonical Class[] descriptor and its canonical Class component.
 mov rdx,QWORD PTR [rdi+24]
 mov eax,DWORD PTR [rdi+64]
 cmp eax,DWORD PTR [rdx+12]
 jae cifc_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cifc_bad
 cmp rax,QWORD PTR [rdi+40]
 jne cifc_bad
 cmp DWORD PTR [rax],054595045h
 jne cifc_bad
 cmp DWORD PTR [rax+4],1
 jne cifc_bad
 cmp DWORD PTR [rax+8],3
 jne cifc_bad
 mov r10,QWORD PTR [rax+16]
 mov eax,DWORD PTR [rdx+108]
 cmp eax,DWORD PTR [rdx+12]
 jae cifc_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 cmp r10,QWORD PTR [rax]
 jne cifc_bad
 test r10,r10
 jz cifc_bad
 cmp DWORD PTR [r10+8],1
 jne cifc_bad
 xor r15d,r15d
cifc_validate_interfaces:
 cmp r15d,r14d
 jae cifc_allocate
 mov eax,DWORD PTR [rsi+r15*4]
 cmp eax,DWORD PTR [rdi+12]
 jae cifc_bad
 imul rax,48
 add rax,QWORD PTR [rdx+24]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz cifc_bad
 cmp DWORD PTR [rax],054595045h
 jne cifc_bad
 cmp DWORD PTR [rax+4],1
 jne cifc_bad
 cmp DWORD PTR [rax+8],2
 jne cifc_bad
 inc r15d
 jmp cifc_validate_interfaces
cifc_allocate:
 mov rax,QWORD PTR [rdi+32]
 mov r12,QWORD PTR [rax]
 mov QWORD PTR [rsp+40],r14
 mov QWORD PTR [rsp+32],rbx
 mov rcx,r12
 lea rdx,[rsp+40]
 mov r8,QWORD PTR [rdi+40]
 mov r9d,1
 call boom_typed_multi_new
 cmp DWORD PTR [rbx],0
 jne cifc_zero
 cmp QWORD PTR [rbx+16],0
 jne cifc_zero
 test rax,rax
 jz cifc_bad
 mov r13,rax
 xor r15d,r15d
cifc_fill:
 cmp r15d,r14d
 jae cifc_success
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+24]
 mov r8d,DWORD PTR [rsi+r15*4]
 call boom_java_class_load
 cmp DWORD PTR [rbx],0
 jne cifc_zero
 cmp QWORD PTR [rbx+16],0
 jne cifc_zero
 test rax,rax
 jz cifc_bad
 mov QWORD PTR [r13+r15*8],rax
 inc r15d
 jmp cifc_fill
cifc_success:
 mov rax,r13
 jmp cifc_done
cifc_unavailable:
 mov DWORD PTR [rbx],20
 jmp cifc_zero
cifc_bad:
 mov DWORD PTR [rbx],7
cifc_zero:
 xor eax,eax
cifc_done:
 add rsp,48
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_interfaces_service ENDP
