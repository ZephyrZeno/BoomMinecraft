boom_dev_record_request PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rbp
 .pushreg rbp
 push rdi
 .pushreg rdi
 sub rsp,408
 .allocstack 408
 .endprolog
 mov rbp,r9
 mov rdi,rdx
 cmp r8d,4925
 jne rq_done
 cmp QWORD PTR [rdi+64],10
 jne rq_done
 cmp QWORD PTR [rdi+56],1
 jne rq_done
 mov rax,QWORD PTR [rdi]
 or rax,QWORD PTR [rdi+48]
 or rax,QWORD PTR [rdi+32]
 jnz rq_done
 cmp QWORD PTR [rdi+16],0
 je rq_done
 cmp QWORD PTR [rdi+72],0
 je rq_done
 mov rsi,QWORD PTR [rdx+24]
 mov rax,QWORD PTR [rsi-16]
 mov QWORD PTR [rsp+152],rax
 mov r9,QWORD PTR [rdx+32]
 cmp r9,rax
 ja rq_done
 mov QWORD PTR [rsp+96],r9
 sub rax,r9
 add rsi,r9
 mov r10,QWORD PTR [rdx+40]
 cmp r10,rax
 ja rq_done
 cmp r10,10
 jb rq_done
 cmp r10,65536
 ja rq_done
 cmp DWORD PTR [rsi],0BEBAFECAh
 jne rq_done
 mov QWORD PTR [rsp+104],r10
 mov DWORD PTR [rsp+64],031515242h
 mov DWORD PTR [rsp+68],2
 mov DWORD PTR [rsp+72],256
 mov DWORD PTR [rsp+76],r8d
 mov rax,QWORD PTR [rcx]
 mov QWORD PTR [rsp+80],rax
 mov rax,QWORD PTR [rcx+8]
 mov QWORD PTR [rsp+88],rax
 mov rax,QWORD PTR [rdx+56]
 mov QWORD PTR [rsp+112],rax
 mov rax,QWORD PTR [rdx+64]
 mov QWORD PTR [rsp+120],rax
 xor eax,eax
 cmp QWORD PTR [rcx+16],0
 setne al
 mov DWORD PTR [rsp+148],eax
 xor eax,eax
 cmp QWORD PTR [rdx+0],0
 setne al
 mov DWORD PTR [rsp+128],eax
 xor eax,eax
 cmp QWORD PTR [rdx+8],0
 setne al
 mov DWORD PTR [rsp+132],eax
 xor eax,eax
 cmp QWORD PTR [rdx+16],0
 setne al
 mov DWORD PTR [rsp+136],eax
 xor eax,eax
 cmp QWORD PTR [rdx+48],0
 setne al
 mov DWORD PTR [rsp+140],eax
 xor eax,eax
 cmp QWORD PTR [rdx+72],0
 setne al
 mov DWORD PTR [rsp+144],eax

 ; Verify the original lookup mirror, loader and module against JCLS.
 mov r11,QWORD PTR [rbp+32]
 mov r10,QWORD PTR [r11+16]
 mov rax,QWORD PTR [r10+4925*8]
 test rax,rax
 jz rq_done
 cmp rax,QWORD PTR [rdi+8]
 jne rq_done
 mov r10,QWORD PTR [r11+56]
 cmp QWORD PTR [r10],0
 jne rq_done
 mov ecx,DWORD PTR [rbp+132]
 cmp QWORD PTR [rax+rcx],0
 jne rq_done
 mov r10,QWORD PTR [r11+64]
 mov r10,QWORD PTR [r10]
 test r10,r10
 jz rq_done
 mov ecx,DWORD PTR [rbp+136]
 cmp QWORD PTR [rax+rcx],r10
 jne rq_done
 mov r10,QWORD PTR [r11+24]
 mov eax,DWORD PTR [r10+4925*48+24]
 mov DWORD PTR [rsp+252],eax
 cmp eax,1
 jne rq_done
 xor eax,eax
rq_copy_args:
 mov r10,QWORD PTR [rdi+rax]
 mov QWORD PTR [rsp+160+rax],r10
 add eax,8
 cmp eax,80
 jb rq_copy_args
 xor eax,eax
rq_init:
 mov QWORD PTR [rsp+256+rax],0
 add eax,8
 cmp eax,96
 jb rq_init
 ; Use a separate local validation context. The original Context is not passed.
 mov rax,QWORD PTR [rbp+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,QWORD PTR [rdi+72]
 call boom_heap_contains
 test eax,eax
 jz rq_done
 mov rcx,QWORD PTR [rdi+72]
 mov rdx,QWORD PTR [rbp+24]
 lea r8,[rsp+320]
 call boom_runtime_row
 test rax,rax
 jz rq_done
 mov eax,DWORD PTR [rax+16]
 mov DWORD PTR [rsp+240],eax
 cmp eax,4925
 jne rq_done
 mov rax,QWORD PTR [rbp+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,QWORD PTR [rdi+16]
 call boom_heap_contains
 test eax,eax
 jz rq_done
 mov rcx,QWORD PTR [rdi+16]
 mov rdx,QWORD PTR [rbp+104]
 lea r8,[rsp+320]
 call boom_object_check
 test rax,rax
 jz rq_done
 mov r10,QWORD PTR [rbp+80]
 mov r11,QWORD PTR [rdi+16]
 mov ecx,DWORD PTR [r10+268]
 cmp rcx,QWORD PTR [r11-16]
 jae rq_done
 movzx eax,BYTE PTR [r11+rcx]
 cmp eax,1
 ja rq_done
 mov DWORD PTR [rsp+244],eax
 mov ecx,DWORD PTR [r10+264]
 lea rax,[rcx+8]
 cmp rax,QWORD PTR [r11-16]
 ja rq_done
 mov rdi,QWORD PTR [r11+rcx]
 mov rax,QWORD PTR [rbp+16]
 mov rcx,QWORD PTR [rax]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz rq_done
 mov rcx,rdi
 mov rdx,QWORD PTR [rbp+24]
 lea r8,[rsp+320]
 call boom_runtime_row
 test rax,rax
 jz rq_done
 mov ecx,DWORD PTR [rbp+160]
 cmp DWORD PTR [rax+16],ecx
 jne rq_done
 cmp DWORD PTR [rax+20],1
 jne rq_done
 cmp DWORD PTR [rax+36],0
 jne rq_done
 cmp DWORD PTR [rsp+320],0
 jne rq_done
 mov r10,QWORD PTR [rdi-16]
 test r10,r10
 jz rq_done
 cmp r10,64
 ja rq_done
 mov DWORD PTR [rsp+248],r10d
 xor eax,eax
rq_copy_name:
 mov dl,BYTE PTR [rdi+rax]
 mov BYTE PTR [rsp+256+rax],dl
 inc eax
 cmp eax,r10d
 jb rq_copy_name
; CLASS_REQUEST_FILENAME
 lea rcx,[rsp+352]
 mov edx,040000000h
 xor r8d,r8d
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je rq_done
 mov rbx,rax
 mov rcx,rax
 lea rdx,[rsp+64]
 mov r8d,256
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz rq_close
 cmp DWORD PTR [rsp+56],256
 jne rq_close
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,DWORD PTR [rsp+104]
 lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
rq_close:
 mov rcx,rbx
 call CloseHandle
rq_done:
 add rsp,408
 pop rdi
 pop rbp
 pop rsi
 pop rbx
 ret
boom_dev_record_request ENDP
