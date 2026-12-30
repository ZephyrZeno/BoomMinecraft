; The client never maps or dumps a CDS archive. Operations 1..4 use the
; existing no-archive queries. Operation 0 must resolve the Java Class
; through the client class pool, whose handles differ from VM mirrors.
.const
ALIGN 8
PUBLIC boom_java_cds_profile
boom_java_cds_profile DWORD 043445350h,1,0,0
 QWORD OFFSET boom_java_class_pool,0
.code
boom_client_cds_init PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 test rcx,rcx
 jz cds_init_done
 cmp DWORD PTR [rcx],0
 jne cds_init_done
 test r9d,r9d
 jnz cds_init_bad
 test rdx,rdx
 jz cds_init_bad
 lea rax,boom_java_cds_profile
 cmp r8,rax
 jne cds_init_bad
 cmp QWORD PTR [r8+8],0
 jne cds_init_bad
 mov rax,QWORD PTR [rdx]
 mov rdx,QWORD PTR [r8+16]
 mov r8,rax
 call boom_java_class_typeid
 jmp cds_init_done
cds_init_bad:
 mov DWORD PTR [rcx],7
cds_init_done:
 xor eax,eax
 add rsp,40
 ret
boom_client_cds_init ENDP

; Nonmoving client heap. Both native methods see the same live reference.
; System.identityHashCode(null) is zero. An instance call needs a receiver.
.code
boom_client_identity PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 test rcx,rcx
 jz hash_done
 cmp DWORD PTR [rcx],0
 jne hash_done
 cmp r9d,1
 ja hash_bad
 test rdx,rdx
 jz hash_bad
 mov rax,QWORD PTR [rdx]
 test rax,rax
 jnz hash_typed
 test r9d,r9d
 jnz hash_done
 mov DWORD PTR [rcx],4
 jmp hash_done
hash_typed:
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rax
 mov rdx,r8
 mov r8,rcx
 mov rcx,rax
 call boom_runtime_type
 mov rcx,QWORD PTR [rsp+32]
 cmp DWORD PTR [rcx],0
 jne hash_done
 test rax,rax
 jz hash_bad
 mov rdx,QWORD PTR [rsp+40]
 call boom_identity_hash
 add rsp,56
 ret
hash_bad:
 mov DWORD PTR [rcx],7
hash_done:
 xor eax,eax
 add rsp,56
 ret
boom_client_identity ENDP
