PUBLIC boom_class_shared_archive_dependency
boom_class_shared_archive_dependency PROC FRAME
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov r12,rdx
 lea rsi,boom_class_shared_archive_pool
 mov DWORD PTR [rsp+32],r8d
 mov DWORD PTR [rsp+36],r9d
 mov QWORD PTR [rsp+40],0
 mov DWORD PTR [rsp+48],0
 test rbx,rbx
 jz csad_find_done
 cmp DWORD PTR [rbx],0
 jne csad_find_done
 cmp QWORD PTR [rbx+16],0
 jne csad_find_done
 test r12,r12
 jz csad_find_bad
 call csar_pool_valid
 test eax,eax
 jz csad_find_bad
 mov eax,DWORD PTR [rsp+32]
 cmp eax,DWORD PTR [r12+8]
 jae csad_find_bad
 mov eax,DWORD PTR [rsp+36]
 test eax,eax
 jz csad_find_bad
 cmp eax,3
 jae csad_find_bad
 cmp eax,DWORD PTR [r12+16]
 jae csad_find_bad
 mov r10,QWORD PTR [r12+32]
 mov r10,QWORD PTR [r10+56]
 cmp QWORD PTR [r10+rax*8],0
 je csad_find_gap
 call GetCurrentThreadId
 test eax,eax
 jz csad_find_bad
 mov edi,eax
 xor eax,eax
 lock cmpxchg DWORD PTR [csar_control],edi
 jz csad_find_owned
 cmp eax,edi
 jne csad_find_gap
 jmp csad_find_bound
csad_find_owned:
 mov DWORD PTR [rsp+48],1
 cmp DWORD PTR [csar_control+4],0
 jne csad_find_bad
csad_find_bound:
 mov rax,QWORD PTR [r12+64]
 mov rdx,QWORD PTR [rax+8]
 mov r8,QWORD PTR [rax+16]
 test rdx,rdx
 jz csad_find_gap
 test r8,r8
 jz csad_find_gap
 mov r9,QWORD PTR [rsi+32]
 cmp QWORD PTR [csar_control+8],0
 jne csad_find_existing_lifetime
 cmp QWORD PTR [csar_control+16],0
 jne csad_find_bad
 cmp QWORD PTR [csar_control+24],0
 jne csad_find_bad
 mov QWORD PTR [csar_control+8],rdx
 mov QWORD PTR [csar_control+16],r8
 mov QWORD PTR [csar_control+24],r9
 jmp csad_find_acquire
csad_find_existing_lifetime:
 cmp QWORD PTR [csar_control+8],rdx
 jne csad_find_bad
 cmp QWORD PTR [csar_control+16],r8
 jne csad_find_bad
 cmp QWORD PTR [csar_control+24],r9
 jne csad_find_bad
csad_find_acquire:
 lock inc QWORD PTR [boom_class_shared_archive_status+16]
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,DWORD PTR [rsp+36]
 call csar_dependency
 mov QWORD PTR [rsp+40],rax
 jmp csad_find_done
csad_find_bad:
 mov edx,7
 jmp csad_find_error
csad_find_gap:
 mov edx,20
csad_find_error:
 mov rcx,rbx
 call csar_error
csad_find_done:
 cmp DWORD PTR [rsp+48],0
 je csad_find_return
 cmp DWORD PTR [csar_control+4],0
 jne csad_find_owner_depth_bad
 mov DWORD PTR [csar_control],0
 jmp csad_find_return
csad_find_owner_depth_bad:
 mov rcx,rbx
 mov edx,7
 call csar_error
csad_find_return:
 mov rax,QWORD PTR [rsp+40]
 test rbx,rbx
 jz csad_find_epilog
 cmp DWORD PTR [rbx],0
 jne csad_find_failed
 cmp QWORD PTR [rbx+16],0
 je csad_find_epilog
csad_find_failed:
 xor eax,eax
csad_find_epilog:
 add rsp,64
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_shared_archive_dependency ENDP
