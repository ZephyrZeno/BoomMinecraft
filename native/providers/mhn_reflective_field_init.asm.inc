; MHFI128/1. Field metadata only: no holder clinit, Java callback or allocation.
; Normal Field Row96 plus current UFMP Field64, never a synthetic method/RMN.
; Method/Constructor/null paths retain the old reflective callback unchanged.
.code
PUBLIC boom_mhn_accessible_init_external
boom_mhn_accessible_init_external PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 test rbx,rbx
 jz mfhi_route_return
 cmp DWORD PTR [rbx],0
 jne mfhi_route_return
 cmp QWORD PTR [rbx+16],0
 jne mfhi_route_return
 test rsi,rsi
 jz mfhi_route_old
 cmp QWORD PTR [rsi],0
 je mfhi_route_old
 mov rdx,QWORD PTR [rsi+8]
 test rdx,rdx
 jz mfhi_route_old
 mov rcx,QWORD PTR [boom_heap_ptr]
 test rcx,rcx
 jz mfhi_route_old
 call boom_heap_contains
 test eax,eax
 jz mfhi_route_old
 mov rdx,QWORD PTR [rsi+8]
 mov rax,QWORD PTR [boom_mhn_reflective_field_init_pool+32]
 cmp QWORD PTR [rdx-8],rax
 jne mfhi_route_old
 mov rcx,rbx
 mov rdx,rsi
 lea r8,boom_mhn_reflective_field_init_pool
 add rsp,40
 pop rsi
 pop rbx
 jmp boom_mhn_reflective_field_init_service
mfhi_route_old:
 mov rcx,rbx
 mov rdx,rsi
 add rsp,40
 pop rsi
 pop rbx
 jmp boom_mhn_reflective_init_external
mfhi_route_return:
 xor eax,eax
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_mhn_accessible_init_external ENDP

PUBLIC boom_mhn_reflective_field_init_service
boom_mhn_reflective_field_init_service PROC FRAME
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
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 test rbx,rbx
 jz mfhi_return
 cmp DWORD PTR [rbx],0
 jne mfhi_return
 cmp QWORD PTR [rbx+16],0
 jne mfhi_return
 test rsi,rsi
 jz mfhi_bad
 lea rax,boom_mhn_reflective_field_init_pool
 cmp rdi,rax
 jne mfhi_bad
 cmp DWORD PTR [rdi],04946484Dh
 jne mfhi_bad
 cmp DWORD PTR [rdi+4],1
 jne mfhi_bad
 cmp DWORD PTR [rdi+8],128
 jne mfhi_bad
 cmp DWORD PTR [rdi+12],0
 jne mfhi_bad
 lea rax,boom_mhn_field_pool
 cmp QWORD PTR [rdi+16],rax
 jne mfhi_bad
 lea rax,boom_normal_field_pool
 cmp QWORD PTR [rdi+24],rax
 jne mfhi_bad
 cmp QWORD PTR [rdi+40],0
 jne mfhi_bad
 cmp DWORD PTR [rdi+80],050DFh
 jne mfhi_bad
 cmp DWORD PTR [rdi+84],040000h
 jne mfhi_bad
 cmp DWORD PTR [rdi+88],0200000h
 jne mfhi_bad
 cmp DWORD PTR [rdi+92],0
 jne mfhi_bad
 cmp QWORD PTR [rdi+120],0
 jne mfhi_bad
 mov r13,QWORD PTR [rdi+16]
 call mhf_pool_valid
 test eax,eax
 jz mfhi_bad
 mov eax,DWORD PTR [rdi+96]
 cmp DWORD PTR [r13+192],eax
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+100]
 cmp DWORD PTR [r13+204],eax
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+104]
 cmp DWORD PTR [r13+212],eax
 jne mfhi_bad
 mov r10,QWORD PTR [r13+64]
 mov eax,DWORD PTR [rdi+108]
 cmp QWORD PTR [r10+8],rax
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+112]
 cmp DWORD PTR [r10+16],eax
 jne mfhi_bad
 ; Existing checked helper binds the actual heap, JCLS, RTYP and UFMP pools.
 mov r10,QWORD PTR [rdi+24]
 cmp DWORD PTR [r10],04E464C44h
 jne mfhi_bad
 cmp DWORD PTR [r10+4],1
 jne mfhi_bad
 mov eax,DWORD PTR [r10+8]
 test eax,eax
 jz mfhi_bad
 mov r11,QWORD PTR [r13+32]
 cmp eax,DWORD PTR [r11+12]
 ja mfhi_bad
 mov eax,DWORD PTR [r10+12]
 test eax,eax
 jz mfhi_bad
 mov r11,QWORD PTR [r13+40]
 cmp eax,DWORD PTR [r11+12]
 ja mfhi_bad
 mov rax,QWORD PTR [r13+32]
 cmp QWORD PTR [r10+16],rax
 jne mfhi_bad
 mov rax,QWORD PTR [r13+16]
 cmp QWORD PTR [r10+24],rax
 jne mfhi_bad
 cmp QWORD PTR [r10+32],0
 je mfhi_bad
 cmp QWORD PTR [r10+40],0
 je mfhi_bad
 cmp DWORD PTR [r10+120],96
 jne mfhi_bad
 cmp DWORD PTR [r10+124],16
 jne mfhi_bad
 mov r11,QWORD PTR [rdi+32]
 test r11,r11
 jz mfhi_bad
 cmp QWORD PTR [r10+48],r11
 jne mfhi_bad
 cmp DWORD PTR [r11],04F424A43h
 jne mfhi_bad
 cmp DWORD PTR [r11+4],2
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+68]
 cmp QWORD PTR [r11+8],rax
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+72]
 cmp DWORD PTR [r11+16],eax
 jne mfhi_bad
 shl eax,3
 mov DWORD PTR [rsp+32],eax
 mov ecx,DWORD PTR [rdi+48]
 test cl,7
 jnz mfhi_bad
 add rcx,8
 cmp rcx,rax
 ja mfhi_bad
 mov ecx,DWORD PTR [rdi+60]
 test cl,7
 jnz mfhi_bad
 add rcx,8
 cmp rcx,rax
 ja mfhi_bad
 mov ecx,DWORD PTR [rdi+52]
 cmp ecx,eax
 jb mfhi_bad
 add rcx,4
 mov edx,DWORD PTR [rdi+68]
 cmp rcx,rdx
 ja mfhi_bad
 mov ecx,DWORD PTR [rdi+56]
 cmp ecx,eax
 jb mfhi_bad
 add rcx,4
 cmp rcx,rdx
 ja mfhi_bad
 mov ecx,DWORD PTR [rdi+64]
 cmp ecx,eax
 jb mfhi_bad
 cmp ecx,edx
 jae mfhi_bad
 mov r14,QWORD PTR [rsi]
 mov r15,QWORD PTR [rsi+8]
 test r14,r14
 jz mfhi_bad
 test r15,r15
 jz mfhi_bad
 mov rdx,r14
 mov r8,QWORD PTR [r13+64]
 call mhf_check_object
 test rax,rax
 jz mfhi_return
 mov rdx,r15
 mov r8,QWORD PTR [rdi+32]
 call mhf_check_object
 test rax,rax
 jz mfhi_return
 mov ecx,DWORD PTR [rdi+48]
 mov r8,QWORD PTR [r15+rcx]
 mov QWORD PTR [rsp+56],r8
 test r8,r8
 jz mfhi_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mfhi_return
 cmp QWORD PTR [rbx+16],0
 jne mfhi_return
 mov DWORD PTR [rsp+36],eax
 mov r10,QWORD PTR [rdi+24]
 cmp eax,DWORD PTR [r10+8]
 jae mfhi_unavailable
 shl rax,4
 add rax,QWORD PTR [r10+32]
 cmp DWORD PTR [rax+8],1
 jne mfhi_unavailable
 cmp DWORD PTR [rax+12],0
 jne mfhi_bad
 mov ecx,DWORD PTR [rdi+52]
 mov ecx,DWORD PTR [r15+rcx]
 cmp ecx,DWORD PTR [rax+4]
 jae mfhi_bad
 mov edx,DWORD PTR [rax]
 mov r11d,DWORD PTR [rax+4]
 add r11,rdx
 mov eax,DWORD PTR [r10+12]
 cmp r11,rax
 ja mfhi_bad
 add rcx,rdx
 imul rcx,96
 add rcx,QWORD PTR [r10+40]
 mov QWORD PTR [rsp+40],rcx
 mov eax,DWORD PTR [rsp+36]
 cmp DWORD PTR [rcx],eax
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+52]
 mov eax,DWORD PTR [r15+rax]
 cmp DWORD PTR [rcx+4],eax
 jne mfhi_bad
 cmp DWORD PTR [rcx+28],0
 jne mfhi_unavailable
 cmp DWORD PTR [rcx+80],1
 ja mfhi_bad
 cmp QWORD PTR [rcx+88],0
 jne mfhi_bad
 mov edx,DWORD PTR [rdi+56]
 mov edx,DWORD PTR [r15+rdx]
 cmp edx,DWORD PTR [rcx+8]
 jne mfhi_bad
 mov eax,DWORD PTR [rdi+64]
 movzx eax,BYTE PTR [r15+rax]
 cmp eax,DWORD PTR [rcx+80]
 jne mfhi_bad
 mov ecx,DWORD PTR [rcx+84]
 mov r13,QWORD PTR [r13+40]
 call mfhi_record
 mov r13,QWORD PTR [rdi+16]
 test rax,rax
 jz mfhi_bad
 mov QWORD PTR [rsp+48],rax
 mov edx,DWORD PTR [rsp+36]
 cmp DWORD PTR [rax],edx
 jne mfhi_bad
 mov ecx,DWORD PTR [rdi+52]
 mov ecx,DWORD PTR [r15+rcx]
 cmp DWORD PTR [rax+4],ecx
 jne mfhi_bad
 mov ecx,DWORD PTR [rax+8]
 and ecx,050DFh
 mov r10,QWORD PTR [rsp+40]
 cmp ecx,DWORD PTR [r10+8]
 jne mfhi_bad
 mov ecx,DWORD PTR [rdi+60]
 mov r8,QWORD PTR [r15+rcx]
 test r8,r8
 jz mfhi_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [r13+32]
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne mfhi_return
 cmp QWORD PTR [rbx+16],0
 jne mfhi_return
 mov r10,QWORD PTR [rsp+40]
 cmp eax,DWORD PTR [r10+12]
 jne mfhi_bad
 ; Validation completes before any MemberName publication. No callback,
 ; allocation, RMN lease, holder initialization or persistent root is needed.
 mov eax,DWORD PTR [r10+8]
 or eax,040000h
 mov edx,1
 test eax,8
 jz mfhi_refkind
 inc edx
mfhi_refkind:
 shl edx,24
 or eax,edx
 cmp DWORD PTR [r10+80],0
 je mfhi_publish
 or eax,0200000h
mfhi_publish:
 mov ecx,DWORD PTR [r13+192]
 mov rdx,QWORD PTR [rsp+56]
 mov QWORD PTR [r14+rcx],rdx
 mov ecx,DWORD PTR [r13+204]
 mov QWORD PTR [r14+rcx],0
 mov ecx,DWORD PTR [r13+212]
 mov DWORD PTR [r14+rcx],eax
 jmp mfhi_return
mfhi_bad:
 mov DWORD PTR [rbx],7
 jmp mfhi_return
mfhi_unavailable:
 mov DWORD PTR [rbx],20
mfhi_return:
 xor eax,eax
 add rsp,96
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_mhn_reflective_field_init_service ENDP
