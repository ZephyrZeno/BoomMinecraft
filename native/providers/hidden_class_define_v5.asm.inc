; HDCP256/5: captured instance lambda policy; no generated Java Code.
.code
; RCX HDCP5,RDX Policy64 -> EAX1/0; immutable native metadata only.
hcd5_policy_valid PROC PRIVATE
 cmp QWORD PTR [rdx+56],0
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+52],2
 jne hcd5_policy_no
 mov eax,DWORD PTR [rdx+20]
 dec eax
 cmp eax,2
 ja hcd5_policy_no
 mov r8,QWORD PTR [rcx+32]
 mov eax,DWORD PTR [rdx+4]
 cmp eax,DWORD PTR [r8+12]
 jae hcd5_policy_no
 imul rax,48
 add rax,QWORD PTR [r8+24]
 mov r9d,DWORD PTR [rdx+8]
 cmp r9d,DWORD PTR [r8+84]
 jae hcd5_policy_no
 cmp DWORD PTR [rax+16],r9d
 jne hcd5_policy_no
 mov r9d,DWORD PTR [rdx+12]
 cmp r9d,DWORD PTR [r8+88]
 jae hcd5_policy_no
 cmp DWORD PTR [rax+20],r9d
 jne hcd5_policy_no
 cmp DWORD PTR [rdx],1
 je hcd5_policy_LF
 cmp DWORD PTR [rdx],2
 je hcd5_policy_app
 cmp DWORD PTR [rdx],3
 jne hcd5_policy_no
hcd5_policy_app:
 test DWORD PTR [rax+24],2
 jnz hcd5_policy_no
 cmp DWORD PTR [rdx+8],0
 je hcd5_policy_no
 cmp DWORD PTR [rdx+12],0
 je hcd5_policy_no
 cmp DWORD PTR [rdx],3
 je hcd5_policy_captured
 cmp DWORD PTR [rdx+16],3
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+20],2
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+24],2
 jne hcd5_policy_no
 mov eax,DWORD PTR [r8+108]
 cmp DWORD PTR [rdx+28],eax
 jne hcd5_policy_no
 jmp hcd5_policy_app_storage
hcd5_policy_captured:
 cmp DWORD PTR [rdx+16],7
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+20],2
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+24],3
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+28],0
 jne hcd5_policy_no
hcd5_policy_app_storage:
 cmp QWORD PTR [rdx+32],0
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+40],2
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+44],1
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+48],0
 jne hcd5_policy_no
 mov eax,1
 ret
hcd5_policy_LF:
 mov eax,DWORD PTR [rcx+156]
 cmp DWORD PTR [rdx+4],eax
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+28],eax
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+8],0
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+12],0
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+16],10
 jne hcd5_policy_no
 mov eax,DWORD PTR [rcx+164]
 cmp DWORD PTR [rdx+20],eax
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+24],1
 jne hcd5_policy_no
 mov rax,QWORD PTR [rcx+88]
 cmp QWORD PTR [rdx+32],rax
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+40],3
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+44],0
 jne hcd5_policy_no
 cmp DWORD PTR [rdx+48],1
 jne hcd5_policy_no
 mov eax,1
 ret
hcd5_policy_no:
 xor eax,eax
 ret
hcd5_policy_valid ENDP

; HDCP256 / Slot64 / Bank128 / Record128. Native metadata contains no raw oop.
; The source-proven expanded normal JCLS owns canonical Class roots.
; Flags are unchanged. This profile does not unload Classes before VM close.
.code

; Pure native pool join. RCX immutable pool -> RAX actual heap or0.
hcd5_pool_valid PROC PRIVATE
 lea rax,boom_hidden_class_pool
 cmp rcx,rax
 jne hcd5_pv_no
 cmp DWORD PTR [rcx],050434448h
 jne hcd5_pv_no
 cmp DWORD PTR [rcx+4],5
 jne hcd5_pv_no
 cmp DWORD PTR [rcx+8],256
 jne hcd5_pv_no
 mov eax,DWORD PTR [rcx+12]
 dec eax
 cmp eax,4095
 ja hcd5_pv_no
 mov edx,16
hcd5_pv_ptrs:
 cmp QWORD PTR [rcx+rdx],0
 je hcd5_pv_no
 add edx,8
 cmp edx,112
 jb hcd5_pv_ptrs
 lea rax,boom_hidden_class_slots
 cmp QWORD PTR [rcx+64],rax
 jne hcd5_pv_no
 lea rax,boom_hidden_class_bank
 cmp QWORD PTR [rcx+72],rax
 jne hcd5_pv_no
 cmp QWORD PTR [rcx+112],0
 je hcd5_pv_no
 cmp QWORD PTR [rcx+120],0
 je hcd5_pv_no
 cmp DWORD PTR [rcx+148],1
 jne hcd5_pv_no
 cmp DWORD PTR [rcx+152],10
 jne hcd5_pv_no
 mov eax,DWORD PTR [rcx+164]
 test eax,eax
 jz hcd5_pv_no
 test eax,0FFFFFFFCh
 jnz hcd5_pv_no
 cmp DWORD PTR [rcx+172],64
 jne hcd5_pv_no
 cmp DWORD PTR [rcx+188],128
 jne hcd5_pv_no
 cmp QWORD PTR [rcx+176],0
 je hcd5_pv_no
 mov eax,DWORD PTR [rcx+184]
 dec eax
 cmp eax,65534
 ja hcd5_pv_no
 cmp QWORD PTR [rcx+56],0
 je hcd5_pv_no
 cmp QWORD PTR [rcx+56],1048576
 ja hcd5_pv_no
 cmp DWORD PTR [rcx+4],1
 je hcd5_pv_legacy_reserved
 cmp QWORD PTR [rcx+192],0
 je hcd5_pv_no
 cmp DWORD PTR [rcx+204],32
 jne hcd5_pv_no
 mov eax,DWORD PTR [rcx+200]
 dec eax
 cmp eax,63
 ja hcd5_pv_no
 inc eax
 cmp eax,DWORD PTR [rcx+12]
 ja hcd5_pv_no
 mov r10,QWORD PTR [rcx+192]
 xor r8d,r8d
 xor r9d,r9d
hcd5_pv_templates:
 cmp QWORD PTR [r10],0
 je hcd5_pv_no
 cmp QWORD PTR [r10+8],0
 je hcd5_pv_no
 cmp QWORD PTR [r10+8],1048576
 ja hcd5_pv_no
 cmp DWORD PTR [r10+16],r9d
 jne hcd5_pv_no
 mov eax,DWORD PTR [r10+20]
 test eax,eax
 jz hcd5_pv_no
 add r8d,eax
 jc hcd5_pv_no
 cmp r8d,DWORD PTR [rcx+12]
 ja hcd5_pv_no
 cmp DWORD PTR [rcx+4],3
 jae hcd5_pv_template_name
 cmp QWORD PTR [r10+24],0
 jne hcd5_pv_no
 jmp hcd5_pv_template_next
hcd5_pv_template_name:
 mov rax,QWORD PTR [r10+24]
 test rax,rax
 jz hcd5_pv_no
 cmp QWORD PTR [rax],0
 je hcd5_pv_no
 mov edx,DWORD PTR [rax+8]
 dec edx
 cmp edx,65534
 ja hcd5_pv_no
 cmp DWORD PTR [rax+12],0
 jne hcd5_pv_no
hcd5_pv_template_next:
 add r10,32
 inc r9d
 cmp r9d,DWORD PTR [rcx+200]
 jb hcd5_pv_templates
 cmp r8d,DWORD PTR [rcx+12]
 jne hcd5_pv_no
 mov r10,QWORD PTR [rcx+192]
 mov rax,QWORD PTR [r10]
 cmp QWORD PTR [rcx+48],rax
 jne hcd5_pv_no
 mov rax,QWORD PTR [r10+8]
 cmp QWORD PTR [rcx+56],rax
 jne hcd5_pv_no
 cmp DWORD PTR [rcx+4],3
 jb hcd5_pv_template0_complete
 mov rax,QWORD PTR [r10+24]
 mov rdx,QWORD PTR [rax]
 cmp rdx,QWORD PTR [rcx+176]
 jne hcd5_pv_no
 mov edx,DWORD PTR [rax+8]
 cmp edx,DWORD PTR [rcx+184]
 jne hcd5_pv_no
hcd5_pv_template0_complete:
 cmp QWORD PTR [rcx+208],0
 je hcd5_pv_no
 mov eax,DWORD PTR [rcx+200]
 cmp DWORD PTR [rcx+216],eax
 jne hcd5_pv_no
 cmp DWORD PTR [rcx+220],64
 jne hcd5_pv_no
 cmp QWORD PTR [rcx+224],0
 je hcd5_pv_no
 mov edx,232
 jmp hcd5_pv_reserved
hcd5_pv_legacy_reserved:
 mov edx,192
hcd5_pv_reserved:
 cmp QWORD PTR [rcx+rdx],0
 jne hcd5_pv_no
 add edx,8
 cmp edx,256
 jb hcd5_pv_reserved
 mov r8,QWORD PTR [rcx+32]
 cmp DWORD PTR [r8],04A434C53h
 jne hcd5_pv_no
 cmp DWORD PTR [r8+4],1
 jne hcd5_pv_no
 mov eax,DWORD PTR [rcx+168]
 add eax,DWORD PTR [rcx+12]
 jc hcd5_pv_no
 cmp DWORD PTR [r8+12],eax
 jne hcd5_pv_no
 cmp eax,0100000h
 ja hcd5_pv_no
 mov eax,DWORD PTR [rcx+156]
 cmp eax,DWORD PTR [r8+12]
 jae hcd5_pv_no
 imul rax,48
 add rax,QWORD PTR [r8+24]
 mov rdx,QWORD PTR [rcx+40]
 cmp QWORD PTR [rax],rdx
 jne hcd5_pv_no
 cmp DWORD PTR [rax+16],0
 jne hcd5_pv_no
 cmp DWORD PTR [rax+20],0
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+96]
 cmp QWORD PTR [r8+32],rdx
 jne hcd5_pv_no
 cmp DWORD PTR [rdx],04F424A43h
 jne hcd5_pv_no
 cmp DWORD PTR [rdx+4],2
 jne hcd5_pv_no
 mov eax,DWORD PTR [rdx+16]
 shl rax,3
 cmp rax,QWORD PTR [rdx+8]
 ja hcd5_pv_no
 mov r10d,128
hcd5_pv_fields:
 mov r11d,DWORD PTR [rcx+r10]
 test r11b,7
 jnz hcd5_pv_no
 add r11,8
 cmp r11,rax
 ja hcd5_pv_no
 add r10d,4
 cmp r10d,144
 jb hcd5_pv_fields
 mov eax,DWORD PTR [rcx+128]
 cmp eax,DWORD PTR [rcx+132]
 je hcd5_pv_no
 cmp eax,DWORD PTR [rcx+136]
 je hcd5_pv_no
 cmp eax,DWORD PTR [rcx+140]
 je hcd5_pv_no
 mov eax,DWORD PTR [rcx+132]
 cmp eax,DWORD PTR [rcx+136]
 je hcd5_pv_no
 cmp eax,DWORD PTR [rcx+140]
 je hcd5_pv_no
 mov eax,DWORD PTR [rcx+136]
 cmp eax,DWORD PTR [rcx+140]
 je hcd5_pv_no
 mov eax,DWORD PTR [rcx+132]
 cmp DWORD PTR [r8+96],eax
 jne hcd5_pv_no
 mov eax,DWORD PTR [rcx+136]
 cmp DWORD PTR [r8+100],eax
 jne hcd5_pv_no
 mov r9,QWORD PTR [rcx+80]
 cmp DWORD PTR [r9],04D48524Dh
 jne hcd5_pv_no
 cmp DWORD PTR [r9+4],1
 jne hcd5_pv_no
 cmp DWORD PTR [r9+8],512
 jne hcd5_pv_no
 mov rax,QWORD PTR [rcx+16]
 cmp QWORD PTR [r9+16],rax
 jne hcd5_pv_no
 cmp QWORD PTR [r8+48],rax
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+24]
 cmp QWORD PTR [r9+24],rdx
 jne hcd5_pv_no
 cmp QWORD PTR [r8+40],rdx
 jne hcd5_pv_no
 cmp QWORD PTR [r9+32],r8
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+104]
 cmp QWORD PTR [r9+136],rdx
 jne hcd5_pv_no
 mov r10,QWORD PTR [r9+56]
 test r10,r10
 jz hcd5_pv_no
 cmp DWORD PTR [r10],04D485250h
 jne hcd5_pv_no
 cmp DWORD PTR [r10+4],1
 jne hcd5_pv_no
 cmp QWORD PTR [r10+16],rax
 jne hcd5_pv_no
 cmp QWORD PTR [r10+80],r8
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+24]
 cmp QWORD PTR [r10+88],rdx
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+112]
 cmp QWORD PTR [r10+48],rdx
 jne hcd5_pv_no
 ; The shared PD query must be from this exact heap/type/Class namespace.
 mov r10,QWORD PTR [rcx+224]
 cmp DWORD PTR [r10],044504C43h
 jne hcd5_pv_no
 cmp DWORD PTR [r10+4],1
 jne hcd5_pv_no
 cmp DWORD PTR [r10+8],64
 jne hcd5_pv_no
 cmp DWORD PTR [r10+12],0
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+32]
 cmp QWORD PTR [r10+16],rdx
 jne hcd5_pv_no
 mov r11,QWORD PTR [r10+24]
 test r11,r11
 jz hcd5_pv_no
 cmp DWORD PTR [r11],050434341h
 jne hcd5_pv_no
 cmp DWORD PTR [r11+4],3
 jne hcd5_pv_no
 cmp QWORD PTR [r11+32],rdx
 jne hcd5_pv_no
 mov edx,DWORD PTR [rdx+12]
 cmp DWORD PTR [r11+116],edx
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+16]
 cmp QWORD PTR [r11+16],rdx
 jne hcd5_pv_no
 mov rdx,QWORD PTR [rcx+24]
 cmp QWORD PTR [r11+24],rdx
 jne hcd5_pv_no
 mov edx,32
hcd5_pv_CLPD_reserved:
 cmp QWORD PTR [r10+rdx],0
 jne hcd5_pv_no
 add edx,8
 cmp edx,64
 jb hcd5_pv_CLPD_reserved
 mov rax,QWORD PTR [rcx+16]
 mov rax,QWORD PTR [rax]
 test rax,rax
 jz hcd5_pv_no
 cmp DWORD PTR [rax],048454150h
 jne hcd5_pv_no
 cmp DWORD PTR [rax+4],1
 jne hcd5_pv_no
 ret
hcd5_pv_no:
 xor eax,eax
 ret
hcd5_pool_valid ENDP

; RCX pool,RDX Slot64,R8D ordinal ->EAX1/0. No callback/lock/oop reads.
hcd5_slot_valid PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r8d
 mov eax,DWORD PTR [rdx+4]
 cmp eax,DWORD PTR [rcx+216]
 jae hcd5_sv_no
 shl rax,6
 add rax,QWORD PTR [rcx+208]
 mov rbp,rax
 mov rdx,rax
 call hcd5_policy_valid
 test eax,eax
 jz hcd5_sv_no
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,edi
 mov eax,DWORD PTR [rcx+168]
 add eax,r8d
 jc hcd5_sv_no
 cmp DWORD PTR [rdx],eax
 jne hcd5_sv_no
 cmp DWORD PTR [rcx+4],1
 jne hcd5_sv_v2
 cmp DWORD PTR [rdx+4],0
 jne hcd5_sv_no
 jmp hcd5_sv_template_ok
hcd5_sv_v2:
 mov r9d,DWORD PTR [rdx+4]
 cmp r9d,DWORD PTR [rcx+200]
 jae hcd5_sv_no
hcd5_sv_template_ok:
 mov r9,QWORD PTR [rcx+32]
 cmp eax,DWORD PTR [r9+12]
 jae hcd5_sv_no
 imul r10,rax,48
 add r10,QWORD PTR [r9+24]
 mov r11,QWORD PTR [rdx+16]
 test r11,r11
 jz hcd5_sv_no
 cmp QWORD PTR [r10],r11
 jne hcd5_sv_no
 cmp DWORD PTR [r11],054595045h
 jne hcd5_sv_no
 cmp DWORD PTR [r11+4],1
 jne hcd5_sv_no
 cmp DWORD PTR [r11+8],1
 jne hcd5_sv_no
 mov r11d,DWORD PTR [rbp+8]
 cmp DWORD PTR [r10+16],r11d
 jne hcd5_sv_no
 mov r11d,DWORD PTR [rbp+12]
 cmp DWORD PTR [r10+20],r11d
 jne hcd5_sv_no
 mov r11d,DWORD PTR [rbp+40]
 cmp DWORD PTR [r10+24],r11d
 jne hcd5_sv_no
 test DWORD PTR [r10+24],2
 jz hcd5_sv_no
 mov r10,QWORD PTR [rdx+8]
 test r10,r10
 jz hcd5_sv_no
 cmp DWORD PTR [r10],0434C4153h
 jne hcd5_sv_no
 cmp DWORD PTR [r10+4],2
 jne hcd5_sv_no
 cmp DWORD PTR [r10+24],eax
 jne hcd5_sv_no
 cmp QWORD PTR [r10+16],0
 jne hcd5_sv_initializer_ok
 cmp DWORD PTR [rbp+44],1
 jne hcd5_sv_no
hcd5_sv_initializer_ok:
 cmp QWORD PTR [r10+16],0
 je hcd5_sv_nowork
 cmp QWORD PTR [r10+56],0
 je hcd5_sv_no
hcd5_sv_nowork:
 mov r9,QWORD PTR [r9+16]
 lea r9,[r9+rax*8]
 cmp QWORD PTR [rdx+24],r9
 jne hcd5_sv_no
 mov r9d,DWORD PTR [rbp+48]
 cmp QWORD PTR [rdx+40],r9
 jne hcd5_sv_no
 cmp QWORD PTR [rdx+40],0
 je hcd5_sv_methods
 cmp QWORD PTR [rdx+32],0
 je hcd5_sv_no
hcd5_sv_methods:
 mov r9d,DWORD PTR [rbp+52]
 cmp DWORD PTR [rdx+52],r9d
 jne hcd5_sv_no
 cmp QWORD PTR [rdx+56],0
 je hcd5_sv_no
 mov eax,1
 jmp hcd5_sv_done
hcd5_sv_no:
 xor eax,eax
hcd5_sv_done:
 add rsp,40
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
hcd5_slot_valid ENDP

hcd5_open PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rsi,rcx
 call hcd5_pool_valid
 test rax,rax
 jz hcd5_open_bad
 mov rbx,QWORD PTR [rsi+72]
hcd5_open_retry:
 mov eax,DWORD PTR [rbx+12]
 cmp eax,2
 je hcd5_open_same
 cmp eax,1
 je hcd5_open_wait
 test eax,eax
 jnz hcd5_open_busy
 mov edx,1
 lock cmpxchg DWORD PTR [rbx+12],edx
 jne hcd5_open_retry
 cmp QWORD PTR [rbx],0
 jne hcd5_open_failed
 cmp DWORD PTR [rbx+8],0
 jne hcd5_open_failed
 mov ecx,16
hcd5_open_zero_bank:
 cmp QWORD PTR [rbx+rcx],0
 jne hcd5_open_failed
 add ecx,8
 cmp ecx,128
 jb hcd5_open_zero_bank
 lea rdx,boom_hidden_class_records
 mov ecx,DWORD PTR [rsi+12]
 shl rcx,4
 xor eax,eax
hcd5_open_zero_records:
 cmp QWORD PTR [rdx+rax*8],0
 jne hcd5_open_failed
 inc rax
 cmp rax,rcx
 jb hcd5_open_zero_records
 xor edi,edi
hcd5_open_slots:
 mov rcx,rsi
 mov eax,edi
 shl rax,6
 mov rdx,QWORD PTR [rsi+64]
 add rdx,rax
 mov r8d,edi
 call hcd5_slot_valid
 test eax,eax
 jz hcd5_open_failed
 mov eax,edi
 shl rax,6
 add rax,QWORD PTR [rsi+64]
 mov rax,QWORD PTR [rax+24]
 cmp QWORD PTR [rax],0
 jne hcd5_open_failed
 inc edi
 cmp edi,DWORD PTR [rsi+12]
 jb hcd5_open_slots
 cmp DWORD PTR [rsi+4],1
 je hcd5_open_publish_header
 xor edi,edi
hcd5_open_template_counts:
 mov r10,QWORD PTR [rsi+64]
 mov edx,DWORD PTR [rsi+12]
 xor r8d,r8d
hcd5_open_count_slots:
 cmp DWORD PTR [r10+4],edi
 jne hcd5_open_count_next
 inc r8d
hcd5_open_count_next:
 add r10,64
 dec edx
 jnz hcd5_open_count_slots
 mov eax,edi
 shl rax,5
 add rax,QWORD PTR [rsi+192]
 cmp DWORD PTR [rax+20],r8d
 jne hcd5_open_failed
 inc edi
 cmp edi,DWORD PTR [rsi+200]
 jb hcd5_open_template_counts
hcd5_open_publish_header:
 mov DWORD PTR [rbx],04B424448h
 mov eax,DWORD PTR [rsi+4]
 mov DWORD PTR [rbx+4],eax
 mov DWORD PTR [rbx+8],128
 mov QWORD PTR [rbx+16],rsi
 mov eax,DWORD PTR [rsi+12]
 mov DWORD PTR [rbx+36],eax
 lea rax,boom_hidden_class_records
 mov QWORD PTR [rbx+40],rax
 mov rax,QWORD PTR [rsi+112]
 mov QWORD PTR [rbx+56],rax
 mov rax,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rax]
 mov QWORD PTR [rbx+64],rax
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+16]
 mov QWORD PTR [rbx+72],rax
 mov DWORD PTR [rbx+88],1
 mov eax,2
 xchg DWORD PTR [rbx+12],eax
 xor eax,eax
 jmp hcd5_open_done
hcd5_open_same:
 cmp DWORD PTR [rbx],04B424448h
 jne hcd5_open_bad
 mov eax,DWORD PTR [rsi+4]
 cmp DWORD PTR [rbx+4],eax
 jne hcd5_open_bad
 cmp DWORD PTR [rbx+8],128
 jne hcd5_open_bad
 cmp QWORD PTR [rbx+16],rsi
 jne hcd5_open_bad
 mov rax,QWORD PTR [rsi+112]
 cmp QWORD PTR [rbx+56],rax
 jne hcd5_open_bad
 mov rax,QWORD PTR [rsi+16]
 mov rax,QWORD PTR [rax]
 cmp QWORD PTR [rbx+64],rax
 jne hcd5_open_bad
 mov eax,DWORD PTR [rsi+12]
 cmp DWORD PTR [rbx+36],eax
 jne hcd5_open_bad
 cmp QWORD PTR [rbx+48],rax
 ja hcd5_open_bad
 lea rax,boom_hidden_class_records
 cmp QWORD PTR [rbx+40],rax
 jne hcd5_open_bad
 mov rax,QWORD PTR [rsi+32]
 mov rax,QWORD PTR [rax+16]
 cmp QWORD PTR [rbx+72],rax
 jne hcd5_open_bad
 cmp DWORD PTR [rbx+88],1
 jne hcd5_open_bad
 cmp DWORD PTR [rbx+92],0
 jne hcd5_open_bad
 mov ecx,96
hcd5_open_same_reserved:
 cmp QWORD PTR [rbx+rcx],0
 jne hcd5_open_bad
 add ecx,8
 cmp ecx,128
 jb hcd5_open_same_reserved
 xor eax,eax
 jmp hcd5_open_done
hcd5_open_wait:
 pause
 jmp hcd5_open_retry
hcd5_open_failed:
 mov eax,5
 xchg DWORD PTR [rbx+12],eax
hcd5_open_bad:
 mov eax,7
 jmp hcd5_open_done
hcd5_open_busy:
 mov eax,170
hcd5_open_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
hcd5_open ENDP

hcd5_close PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rax,boom_hidden_class_pool
 cmp rcx,rax
 jne hcd5_close_bad
 mov rbx,QWORD PTR [rcx+72]
 lea rax,boom_hidden_class_bank
 cmp rbx,rax
 jne hcd5_close_bad
 lea rcx,[rbx+24]
 call AcquireSRWLockExclusive
 cmp DWORD PTR [rbx+12],4
 je hcd5_close_ok
 cmp DWORD PTR [rbx+12],2
 jne hcd5_close_busy
 cmp DWORD PTR [rbx+32],0
 jne hcd5_close_busy
 mov DWORD PTR [rbx+12],4
hcd5_close_ok:
 lea rcx,[rbx+24]
 call ReleaseSRWLockExclusive
 xor eax,eax
 jmp hcd5_close_done
hcd5_close_busy:
 lea rcx,[rbx+24]
 call ReleaseSRWLockExclusive
 mov eax,170
 jmp hcd5_close_done
hcd5_close_bad:
 mov eax,7
hcd5_close_done:
 add rsp,32
 pop rbx
 ret
hcd5_close ENDP

; Normal String comparison, including original C fixClassname '.' -> '/'.
; RCX Context,RDX pool,R8 String/null -> EAX1/0; no allocation/callback.
hcd5_name_equal PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rbp,rdx
 mov rsi,r8
 test rsi,rsi
 jz hcd5_name_yes
 mov r13,QWORD PTR [rbp+80]
 mov rax,QWORD PTR [rbp+16]
 mov r12,QWORD PTR [rax]
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz hcd5_name_no
 mov rcx,rsi
 mov rdx,QWORD PTR [rbp+104]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz hcd5_name_no
 mov ecx,DWORD PTR [r13+268]
 movzx eax,BYTE PTR [rsi+rcx]
 cmp eax,1
 ja hcd5_name_no
 mov DWORD PTR [rsp+32],eax
 mov ecx,DWORD PTR [r13+264]
 mov r14,QWORD PTR [rsi+rcx]
 mov rcx,r12
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz hcd5_name_no
 mov rcx,r14
 mov rdx,QWORD PTR [rbp+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz hcd5_name_no
 mov ecx,DWORD PTR [rbp+160]
 cmp DWORD PTR [rax+16],ecx
 jne hcd5_name_no
 cmp DWORD PTR [rax+20],1
 jne hcd5_name_no
 cmp DWORD PTR [rax+36],0
 jne hcd5_name_no
 mov eax,DWORD PTR [rbp+184]
 mov ecx,DWORD PTR [rsp+32]
 shl rax,cl
 cmp QWORD PTR [r14-16],rax
 jne hcd5_name_no
 mov rdi,QWORD PTR [rbp+176]
 xor esi,esi
hcd5_name_loop:
 cmp DWORD PTR [rsp+32],0
 jne hcd5_name_wide
 movzx eax,BYTE PTR [r14+rsi]
 jmp hcd5_name_char
hcd5_name_wide:
 movzx eax,WORD PTR [r14+rsi*2]
hcd5_name_char:
 cmp eax,46
 jne hcd5_name_compare
 mov eax,47
hcd5_name_compare:
 cmp ax,WORD PTR [rdi+rsi*2]
 jne hcd5_name_no
 inc esi
 cmp esi,DWORD PTR [rbp+184]
 jb hcd5_name_loop
hcd5_name_yes:
 mov eax,1
 jmp hcd5_name_done
hcd5_name_no:
 xor eax,eax
hcd5_name_done:
 add rsp,64
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
hcd5_name_equal ENDP

; ABI3: R9 points to the exact matched template NameSpan16.
hcd5_name_span_equal PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,64
 .allocstack 64
 .endprolog
 mov rbx,rcx
 mov rbp,rdx
 mov QWORD PTR [rsp+40],r9
 mov rsi,r8
 test rsi,rsi
 jz hcd5_name_span_yes
 mov r13,QWORD PTR [rbp+80]
 mov rax,QWORD PTR [rbp+16]
 mov r12,QWORD PTR [rax]
 mov rcx,r12
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz hcd5_name_span_no
 mov rcx,rsi
 mov rdx,QWORD PTR [rbp+104]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz hcd5_name_span_no
 mov ecx,DWORD PTR [r13+268]
 movzx eax,BYTE PTR [rsi+rcx]
 cmp eax,1
 ja hcd5_name_span_no
 mov DWORD PTR [rsp+32],eax
 mov ecx,DWORD PTR [r13+264]
 mov r14,QWORD PTR [rsi+rcx]
 mov rcx,r12
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz hcd5_name_span_no
 mov rcx,r14
 mov rdx,QWORD PTR [rbp+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz hcd5_name_span_no
 mov ecx,DWORD PTR [rbp+160]
 cmp DWORD PTR [rax+16],ecx
 jne hcd5_name_span_no
 cmp DWORD PTR [rax+20],1
 jne hcd5_name_span_no
 cmp DWORD PTR [rax+36],0
 jne hcd5_name_span_no
 mov r10,QWORD PTR [rsp+40]
 mov eax,DWORD PTR [r10+8]
 mov ecx,DWORD PTR [rsp+32]
 shl rax,cl
 cmp QWORD PTR [r14-16],rax
 jne hcd5_name_span_no
 mov rdi,QWORD PTR [r10]
 xor esi,esi
hcd5_name_span_loop:
 cmp DWORD PTR [rsp+32],0
 jne hcd5_name_span_wide
 movzx eax,BYTE PTR [r14+rsi]
 jmp hcd5_name_span_char
hcd5_name_span_wide:
 movzx eax,WORD PTR [r14+rsi*2]
hcd5_name_span_char:
 cmp eax,46
 jne hcd5_name_span_compare
 mov eax,47
hcd5_name_span_compare:
 cmp ax,WORD PTR [rdi+rsi*2]
 jne hcd5_name_span_no
 inc esi
 cmp esi,DWORD PTR [r10+8]
 jb hcd5_name_span_loop
hcd5_name_span_yes:
 mov eax,1
 jmp hcd5_name_span_done
hcd5_name_span_no:
 xor eax,eax
hcd5_name_span_done:
 add rsp,64
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
hcd5_name_span_equal ENDP

hcd5_define0 PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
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
 sub rsp,280
 .allocstack 280
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov rdi,r8
 xor eax,eax
 mov QWORD PTR [rsp+32],rax
 mov QWORD PTR [rsp+52],rax
 mov QWORD PTR [rsp+60],rax
 mov DWORD PTR [rsp+68],eax
 mov DWORD PTR [rsp+132],eax
 test rbx,rbx
 jz hcd5_return_zero
 cmp DWORD PTR [rbx],0
 jne hcd5_return_zero
 cmp QWORD PTR [rbx+16],0
 jne hcd5_return_zero
 mov rax,QWORD PTR [rbx+4]
 mov QWORD PTR [rsp+40],rax
 mov eax,DWORD PTR [rbx+12]
 mov DWORD PTR [rsp+48],eax
 test rsi,rsi
 jz hcd5_bad
 mov rcx,rdi
 call hcd5_pool_valid
 test rax,rax
 jz hcd5_bad
 mov r12,rax
 mov r13,QWORD PTR [rdi+80]
 cmp QWORD PTR [rsi+24],0
 je hcd5_null
 mov rcx,QWORD PTR [rsi+56]
 cmp rcx,1
 ja hcd5_bad
 mov DWORD PTR [rsp+128],ecx
 mov rax,QWORD PTR [rsi]
 mov QWORD PTR [rsp+256],rax
 mov rax,QWORD PTR [rsi+48]
 mov QWORD PTR [rsp+248],rax
 mov r14,QWORD PTR [rsi+8]
 mov QWORD PTR [rsp+96],r14
 test r14,r14
 jz hcd5_unsupported
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 mov r8,r14
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
 mov DWORD PTR [rsp+264],eax
 mov r8,QWORD PTR [rsi+16]
 mov QWORD PTR [rsp+120],r8
 cmp DWORD PTR [rdi+4],3
 jae hcd5_name_deferred
 mov rcx,rbx
 mov rdx,rdi
 call hcd5_name_equal
 test eax,eax
 jz hcd5_unsupported
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
hcd5_name_deferred:
 mov rbp,QWORD PTR [rsi+24]
 mov QWORD PTR [rsp+104],rbp
 test rbp,rbp
 jz hcd5_null
 mov rcx,r12
 mov rdx,rbp
 call boom_heap_contains
 test eax,eax
 jz hcd5_bad
 mov rcx,rbp
 mov rdx,QWORD PTR [rdi+24]
 mov r8,rbx
 call boom_runtime_row
 test rax,rax
 jz hcd5_finally
 mov ecx,DWORD PTR [rdi+160]
 cmp DWORD PTR [rax+16],ecx
 jne hcd5_bad
 cmp DWORD PTR [rax+20],1
 jne hcd5_bad
 cmp DWORD PTR [rax+36],0
 jne hcd5_bad
 movsxd rcx,DWORD PTR [rsi+32]
 movsxd rdx,DWORD PTR [rsi+40]
 test rcx,rcx
 js hcd5_bounds
 test rdx,rdx
 js hcd5_bounds
 mov rax,rcx
 add rax,rdx
 jc hcd5_bounds
 cmp rax,QWORD PTR [rbp-16]
 ja hcd5_bounds
 add rbp,rcx
 cmp DWORD PTR [rdi+4],1
 je hcd5_bytes_legacy
 mov QWORD PTR [rsp+136],rdx
 xor r8d,r8d
hcd5_bytes_template:
 mov DWORD PTR [rsp+132],r8d
 mov eax,r8d
 shl rax,5
 add rax,QWORD PTR [rdi+192]
 mov rdx,QWORD PTR [rsp+136]
 cmp QWORD PTR [rax+8],rdx
 jne hcd5_bytes_next_template
 mov r14,QWORD PTR [rax]
 xor ecx,ecx
hcd5_bytes_v2_compare:
 mov al,BYTE PTR [rbp+rcx]
 cmp al,BYTE PTR [r14+rcx]
 jne hcd5_bytes_next_template
 inc rcx
 cmp rcx,rdx
 jb hcd5_bytes_v2_compare
 mov DWORD PTR [rsp+132],r8d
 jmp hcd5_bytes_matched
hcd5_bytes_next_template:
 mov r8d,DWORD PTR [rsp+132]
 inc r8d
 cmp r8d,DWORD PTR [rdi+200]
 jb hcd5_bytes_template
 jmp hcd5_unsupported
hcd5_bytes_legacy:
 cmp rdx,QWORD PTR [rdi+56]
 jne hcd5_unsupported
 mov r14,QWORD PTR [rdi+48]
 xor ecx,ecx
hcd5_bytes_compare:
 mov al,BYTE PTR [rbp+rcx]
 cmp al,BYTE PTR [r14+rcx]
 jne hcd5_unsupported
 inc rcx
 cmp rcx,QWORD PTR [rdi+56]
 jb hcd5_bytes_compare
hcd5_bytes_matched:
 mov eax,DWORD PTR [rsp+132]
 shl rax,6
 add rax,QWORD PTR [rdi+208]
 mov QWORD PTR [rsp+240],rax
 mov rdx,rax
 mov rcx,rdi
 call hcd5_policy_valid
 test eax,eax
 jz hcd5_bad
 mov r10,QWORD PTR [rsp+240]
 cmp DWORD PTR [r10],1
 je hcd5_policy_name_ready
 cmp QWORD PTR [rsp+120],0
 je hcd5_bytes_next_template
hcd5_policy_name_ready:
 cmp DWORD PTR [rdi+4],3
 jb hcd5_matched_name_valid
 mov eax,DWORD PTR [rsp+132]
 shl rax,5
 add rax,QWORD PTR [rdi+192]
 mov r9,QWORD PTR [rax+24]
 mov rcx,rbx
 mov rdx,rdi
 mov r8,QWORD PTR [rsp+120]
 call hcd5_name_span_equal
 test eax,eax
 jz hcd5_bytes_next_template
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
hcd5_matched_name_valid:
 mov r10,QWORD PTR [rsp+240]
 mov eax,DWORD PTR [rsp+264]
 cmp eax,DWORD PTR [r10+4]
 jne hcd5_bytes_next_template
 mov eax,DWORD PTR [rsi+64]
 cmp eax,DWORD PTR [r10+16]
 jne hcd5_bytes_next_template
 mov eax,DWORD PTR [r10+20]
 mov ecx,DWORD PTR [rsp+128]
 bt eax,ecx
 jnc hcd5_bytes_next_template
 mov r11,QWORD PTR [rdi+32]
 mov r14,QWORD PTR [rsp+96]
 mov eax,DWORD PTR [r10+8]
 mov rdx,QWORD PTR [r11+56]
 mov rdx,QWORD PTR [rdx+rax*8]
 cmp rdx,QWORD PTR [rsp+256]
 jne hcd5_bytes_next_template
 mov ecx,DWORD PTR [rdi+132]
 cmp QWORD PTR [r14+rcx],rdx
 jne hcd5_bytes_next_template
 cmp DWORD PTR [r10],1
 jne hcd5_policy_loader_nonnull
 test rdx,rdx
 jnz hcd5_bytes_next_template
 jmp hcd5_policy_loader_ready
hcd5_policy_loader_nonnull:
 test rdx,rdx
 jz hcd5_bytes_next_template
hcd5_policy_loader_ready:
 mov eax,DWORD PTR [r10+12]
 mov rdx,QWORD PTR [r11+64]
 mov rdx,QWORD PTR [rdx+rax*8]
 test rdx,rdx
 jz hcd5_bad
 mov ecx,DWORD PTR [rdi+136]
 cmp QWORD PTR [r14+rcx],rdx
 jne hcd5_bytes_next_template
 cmp DWORD PTR [r10],1
 jne hcd5_query_lookup_domain
 cmp QWORD PTR [rsp+248],0
 jne hcd5_bytes_next_template
 jmp hcd5_lookup_domain_ready
hcd5_query_lookup_domain:
 mov rcx,rbx
 lea rdx,[rsp+96]
 mov r8,QWORD PTR [rdi+224]
 xor r9d,r9d
 call boom_class_protection_domain_service
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
 cmp QWORD PTR [rbx+16],0
 jne hcd5_finally
 test rax,rax
 jz hcd5_bytes_next_template
 cmp rax,QWORD PTR [rsp+248]
 jne hcd5_bytes_next_template
hcd5_lookup_domain_ready:
 mov r10,QWORD PTR [rsp+240]
 mov r14,QWORD PTR [rsi+72]
 mov QWORD PTR [rsp+112],r14
 cmp DWORD PTR [r10+24],3
 je hcd5_null_classdata
 cmp DWORD PTR [r10+24],2
 jne hcd5_typed_classdata
 cmp r14,QWORD PTR [rsp+96]
 jne hcd5_bytes_next_template
 jmp hcd5_input_ready
hcd5_null_classdata:
 test r14,r14
 jnz hcd5_bytes_next_template
 jmp hcd5_input_ready
hcd5_typed_classdata:
 test r14,r14
 jz hcd5_input_ready
 mov rcx,r12
 mov rdx,r14
 call boom_heap_contains
 test eax,eax
 jz hcd5_bad
 mov r10,QWORD PTR [rsp+240]
 mov rcx,r14
 mov rdx,QWORD PTR [r10+32]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz hcd5_finally
hcd5_input_ready:
 mov rcx,rdi
 call hcd5_open
 test eax,eax
 jz hcd5_enter
 cmp eax,170
 je hcd5_unsupported
 jmp hcd5_bad
hcd5_enter:
 mov rbp,QWORD PTR [rdi+72]
 lea rcx,[rbp+24]
 call AcquireSRWLockExclusive
 cmp DWORD PTR [rbp+12],2
 jne hcd5_enter_busy
 cmp DWORD PTR [rbp+32],07FFFFFFEh
 jae hcd5_enter_busy
 inc DWORD PTR [rbp+32]
 mov DWORD PTR [rsp+52],1
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_enter
 test eax,eax
 jnz hcd5_unsupported
 mov DWORD PTR [rsp+56],1
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+144]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz hcd5_unsupported
 mov DWORD PTR [rsp+60],1
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+144]
 mov r8,QWORD PTR [rsp+96]
 mov r9,QWORD PTR [rsp+120]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz hcd5_unsupported
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+176]
 call boom_mhn_method_scratch_acquire
 test eax,eax
 jnz hcd5_unsupported
 mov DWORD PTR [rsp+64],1
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+176]
 mov r8,QWORD PTR [rsp+104]
 mov r9,QWORD PTR [rsp+112]
 call boom_mhn_method_scratch_set
 test eax,eax
 jnz hcd5_unsupported
 lea rcx,[rbp+24]
 call AcquireSRWLockExclusive
 mov rax,QWORD PTR [rbp+48]
 cmp eax,DWORD PTR [rbp+36]
 jae hcd5_reserve_full
 xor r8d,r8d
hcd5_reserve_scan:
 cmp r8d,DWORD PTR [rdi+12]
 jae hcd5_reserve_full
 mov eax,r8d
 shl rax,7
 add rax,QWORD PTR [rbp+40]
 cmp DWORD PTR [rax],0
 jne hcd5_reserve_scan_next
 mov eax,r8d
 shl rax,6
 add rax,QWORD PTR [rdi+64]
 mov edx,DWORD PTR [rsp+132]
 cmp DWORD PTR [rax+4],edx
 je hcd5_reserve_scan_found
hcd5_reserve_scan_next:
 inc r8d
 jmp hcd5_reserve_scan
hcd5_reserve_scan_found:
 mov QWORD PTR [rsp+72],r8
 mov QWORD PTR [rsp+80],rax
 mov rcx,rdi
 mov rdx,rax
 call hcd5_slot_valid
 test eax,eax
 jz hcd5_reserve_bad
 mov rax,QWORD PTR [rsp+80]
 mov rax,QWORD PTR [rax+24]
 cmp QWORD PTR [rax],0
 jne hcd5_reserve_bad
 mov rax,QWORD PTR [rsp+72]
 shl rax,7
 add rax,QWORD PTR [rbp+40]
 mov QWORD PTR [rsp+88],rax
 mov r15,rax
 mov ecx,16
 xor edx,edx
hcd5_reserve_zero:
 cmp QWORD PTR [r15+rdx],0
 jne hcd5_reserve_bad
 add edx,8
 loop hcd5_reserve_zero
 mov DWORD PTR [r15],1
 mov eax,DWORD PTR [rsp+72]
 mov DWORD PTR [r15+8],eax
 mov rax,QWORD PTR [rbp+48]
 inc rax
 mov QWORD PTR [r15+16],rax
 mov eax,DWORD PTR [rsp+132]
 mov DWORD PTR [r15+48],eax
 mov r14,QWORD PTR [rsp+80]
 mov eax,DWORD PTR [r14]
 mov DWORD PTR [r15+12],eax
 mov QWORD PTR [r15+24],r14
 mov rax,QWORD PTR [r14+24]
 mov QWORD PTR [r15+32],rax
 mov rax,QWORD PTR [rdi+112]
 mov QWORD PTR [r15+40],rax
 inc QWORD PTR [rbp+48]
 mov DWORD PTR [rsp+68],1
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 mov r8d,DWORD PTR [r14]
 call boom_java_class_load
 test rax,rax
 jz hcd5_finally
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
 cmp QWORD PTR [rbx+16],0
 jne hcd5_finally
 mov QWORD PTR [rsp+32],rax
 mov rcx,rax
 mov rdx,QWORD PTR [rdi+96]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz hcd5_finally
 mov r10,QWORD PTR [r14+24]
 cmp QWORD PTR [r10],rax
 jne hcd5_bad
 mov rcx,rbx
 mov rdx,QWORD PTR [rdi+32]
 mov r8,rax
 call boom_java_class_typeid
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
 cmp eax,DWORD PTR [r14]
 jne hcd5_bad
 mov rax,QWORD PTR [rsp+32]
 mov ecx,DWORD PTR [rdi+128]
 mov rdx,QWORD PTR [rsp+112]
 mov QWORD PTR [rax+rcx],rdx
 mov DWORD PTR [r15],2
 cmp DWORD PTR [rsp+128],0
 je hcd5_success
 mov DWORD PTR [r15],3
 mov rcx,QWORD PTR [r14+8]
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz hcd5_finally
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
 cmp QWORD PTR [rbx+16],0
 jne hcd5_finally
hcd5_success:
 mov DWORD PTR [r15],4
 lock inc DWORD PTR [rbp+80]
 mov DWORD PTR [rsp+68],0
 mov rax,QWORD PTR [rsp+40]
 mov QWORD PTR [rbx+4],rax
 mov eax,DWORD PTR [rsp+48]
 mov DWORD PTR [rbx+12],eax
 jmp hcd5_finally
hcd5_enter_busy:
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 jmp hcd5_unsupported
hcd5_reserve_full:
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 jmp hcd5_unsupported
hcd5_reserve_bad:
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 jmp hcd5_bad
hcd5_null:
 mov eax,4
 jmp hcd5_set_error
hcd5_bounds:
 mov eax,5
 jmp hcd5_set_error
hcd5_bad:
 mov eax,7
 jmp hcd5_set_error
hcd5_unsupported:
 mov eax,20
hcd5_set_error:
 cmp DWORD PTR [rbx],0
 jne hcd5_finally
 cmp QWORD PTR [rbx+16],0
 jne hcd5_finally
 mov DWORD PTR [rbx],eax
hcd5_finally:
 cmp DWORD PTR [rsp+68],1
 jne hcd5_release_second
 mov rax,QWORD PTR [rsp+88]
 mov DWORD PTR [rax],5
 mov edx,DWORD PTR [rbx]
 mov DWORD PTR [rax+4],edx
 mov rbp,QWORD PTR [rdi+72]
 lock inc DWORD PTR [rbp+84]
hcd5_release_second:
 cmp DWORD PTR [rsp+64],0
 je hcd5_release_first
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+176]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz hcd5_release_first
 call hcd5_cleanup_error
hcd5_release_first:
 cmp DWORD PTR [rsp+60],0
 je hcd5_leave_owner
 mov rcx,QWORD PTR [r13+48]
 lea rdx,[rsp+144]
 call boom_mhn_method_scratch_release
 test eax,eax
 jz hcd5_leave_owner
 call hcd5_cleanup_error
hcd5_leave_owner:
 cmp DWORD PTR [rsp+56],0
 je hcd5_leave_bank
 mov rcx,QWORD PTR [r13+48]
 call boom_mhn_method_owner_leave
 test eax,eax
 jz hcd5_leave_bank
 call hcd5_cleanup_error
hcd5_leave_bank:
 cmp DWORD PTR [rsp+52],0
 je hcd5_return_value
 mov rbp,QWORD PTR [rdi+72]
 lea rcx,[rbp+24]
 call AcquireSRWLockExclusive
 cmp DWORD PTR [rbp+32],0
 je hcd5_leave_corrupt
 dec DWORD PTR [rbp+32]
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 jmp hcd5_return_value
hcd5_leave_corrupt:
 lea rcx,[rbp+24]
 call ReleaseSRWLockExclusive
 call hcd5_cleanup_error
hcd5_return_value:
 cmp DWORD PTR [rbx],0
 jne hcd5_return_zero
 cmp QWORD PTR [rbx+16],0
 jne hcd5_return_zero
 mov rax,QWORD PTR [rsp+32]
 jmp hcd5_done
hcd5_return_zero:
 xor eax,eax
hcd5_done:
 add rsp,280
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
hcd5_define0 ENDP

; RBX preserved by callers; no import/callback/shadow requirement.
hcd5_cleanup_error PROC PRIVATE
 cmp DWORD PTR [rbx],0
 jne hcd5_cleanup_done
 cmp QWORD PTR [rbx+16],0
 jne hcd5_cleanup_done
 mov DWORD PTR [rbx],20
hcd5_cleanup_done:
 ret
hcd5_cleanup_error ENDP

; ABI1/2/3/4 remain the exact private original delegate.
PUBLIC boom_hidden_class_open
boom_hidden_class_open PROC
 lea rax,boom_hidden_class_pool
 cmp rcx,rax
 jne hcl4_export_open
 cmp DWORD PTR [rcx+4],5
 je hcd5_open
 jmp hcl4_export_open
boom_hidden_class_open ENDP
PUBLIC boom_hidden_class_close
boom_hidden_class_close PROC
 lea rax,boom_hidden_class_pool
 cmp rcx,rax
 jne hcl4_export_close
 cmp DWORD PTR [rcx+4],5
 je hcd5_close
 jmp hcl4_export_close
boom_hidden_class_close ENDP
PUBLIC boom_hidden_class_define0
boom_hidden_class_define0 PROC
 lea rax,boom_hidden_class_pool
 cmp r8,rax
 jne hcl4_export_define0
 cmp DWORD PTR [r8+4],5
 je hcd5_define0
 jmp hcl4_export_define0
boom_hidden_class_define0 ENDP
