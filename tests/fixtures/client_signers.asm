; The four single-byte values stand for distinct DER buffers. Constructor
; callbacks check their position, the CertPath and the absent timestamp.
.data
boom_heap_ptr DQ 0
boom_java_vm_properties_pool DQ 0
boom_class1 DQ 1
boom_class2 DQ 2
boom_class3 DQ 3
boom_class4 DQ 4
boom_class5 DQ 5
boom_layout1 DQ 0
boom_layout2 DQ 0
boom_layout3 DQ 0
boom_layout4 DQ 0
boom_layout5 DQ 0
boom_t6 DQ 0
boom_t7 DQ 0
boom_t8 DQ 0
test_ctx DQ 4 DUP(0)
test_chain DQ 4
 DQ 1,test_der
 DQ 1,test_der+1
 DQ 1,test_der+2
 DQ 1,test_der+3
test_source DQ test_uri
 DD 1,2
 DQ test_chain
test_uri WORD 65
test_der BYTE 11,22,33,44
cert_bytes BYTE 0
ALIGN 8
cert_objects DQ 4 DUP(0)
cert_array DQ 4 DUP(0)
signer_array DQ 0
seen DWORD 0
attempts DWORD 0
inject DWORD 0

.code
boom_java_property_copy PROC
 mov rax,r8
 ret
boom_java_property_copy ENDP
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_object_new PROC
 mov rax,rdx
 lea r10,boom_layout3
 cmp rdx,r10
 jne allocated
 mov r10d,seen
 lea rax,cert_objects
 lea rax,[rax+r10*8]
allocated:
 ret
boom_object_new ENDP
boom_typed_multi_new PROC
 lea r10,boom_t7
 cmp r8,r10
 jne single_element
 cmp QWORD PTR [rdx],4
 jne array_error
 lea rax,cert_array
 ret
single_element:
 cmp QWORD PTR [rdx],1
 jne array_error
 lea r10,boom_t6
 cmp r8,r10
 lea rax,cert_bytes
 je array_done
 lea r10,boom_t8
 cmp r8,r10
 jne array_error
 lea rax,signer_array
array_done:
 ret
array_error:
 xor eax,eax
 ret
boom_typed_multi_new ENDP

boom_m1 PROC
 ret
boom_m1 ENDP
boom_m2 PROC
 lea rax,test_uri
 ret
boom_m2 ENDP
; CodeSource(URL, CodeSigner[])
boom_m3 PROC
 inc attempts
 mov rax,QWORD PTR [rdx+16]
 cmp QWORD PTR [test_source+16],0
 jne signed_source
 test rax,rax
 jnz signer_invalid
 ret
signed_source:
 lea r10,signer_array
 cmp rax,r10
 jne signer_invalid
 lea r10,boom_layout5
 cmp QWORD PTR [rax],r10
 jne signer_invalid
 ret
boom_m3 ENDP
boom_m4 PROC
 lea rax,boom_layout2
 ret
boom_m4 ENDP

; X509CertImpl(byte[])
boom_m5 PROC
 mov eax,seen
 cmp eax,4
 jae signer_invalid
 mov r10,QWORD PTR [rdx+8]
 lea r11,test_der
 mov r11b,BYTE PTR [r11+rax]
 cmp BYTE PTR [r10],r11b
 jne signer_invalid
 inc seen
 mov eax,seen
 cmp eax,inject
 jne cert_done
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],1234
cert_done:
 ret
boom_m5 ENDP
; X509CertPath(List)
boom_m6 PROC
 lea rax,cert_array
 cmp QWORD PTR [rdx+8],rax
 jne signer_invalid
 ret
boom_m6 ENDP
; CodeSigner(CertPath, Timestamp)
boom_m7 PROC
 lea rax,boom_layout4
 cmp QWORD PTR [rdx+8],rax
 jne signer_invalid
 cmp QWORD PTR [rdx+16],0
 jne signer_invalid
 ret
boom_m7 ENDP
; Arrays.asList
boom_m8 PROC
 cmp seen,4
 jne signer_invalid
 lea rax,cert_array
 cmp QWORD PTR [rdx],rax
 jne signer_invalid
 lea r10,cert_objects
 xor r11d,r11d
verify_order:
 cmp QWORD PTR [rax+r11*8],r10
 jne signer_invalid
 add r10,8
 inc r11d
 cmp r11d,4
 jb verify_order
 ret
boom_m8 ENDP
signer_invalid:
 mov DWORD PTR [rcx],99
 xor eax,eax
 ret

try_source MACRO status,certs,created
 inc ebx
 mov seen,0
 mov attempts,0
 mov DWORD PTR [test_ctx],0
 mov QWORD PTR [test_ctx+16],0
 lea rcx,test_ctx
 lea rdx,test_source
 lea r8,test_uri
 call cd_from_source
 cmp DWORD PTR [test_ctx],status
 jne failed
 cmp seen,certs
 jne failed
 cmp attempts,created
 jne failed
 test rax,rax
 IF status EQ 0
  jz failed
 ELSE
  jnz failed
 ENDIF
ENDM

verify_signers PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 xor ebx,ebx
 mov QWORD PTR [test_chain],3
 try_source 7,0,0
 mov QWORD PTR [test_chain],4
 mov inject,3
 try_source 16,3,0
 cmp QWORD PTR [test_ctx+16],1234
 jne failed
 mov inject,0
 try_source 0,4,1
 mov QWORD PTR [test_source+16],0
 try_source 0,0,1
 xor ebx,ebx
failed:
 mov eax,ebx
 add rsp,32
 pop rbx
 ret
verify_signers ENDP
END
