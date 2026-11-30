; Native WGL core owner, ABI1. All mutable state belongs to fixed Owner512.
; Win32 Owner192 is embedded at320 and supplied by the unchanged Win32 owner.
EXTERN boom_win32_window_owner_init:PROC
EXTERN boom_win32_window_owner_open:PROC
EXTERN boom_win32_window_owner_pump:PROC
EXTERN boom_win32_window_owner_close:PROC
EXTERN GetCurrentThreadId:PROC
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
EXTERN GetWindowLongPtrW:PROC
EXTERN SetWindowLongPtrW:PROC
EXTERN GetDC:PROC
EXTERN ReleaseDC:PROC
EXTERN ChoosePixelFormat:PROC
EXTERN DescribePixelFormat:PROC
EXTERN GetPixelFormat:PROC
EXTERN SetPixelFormat:PROC
EXTERN SwapBuffers:PROC
EXTERN wglGetCurrentContext:PROC
EXTERN wglGetCurrentDC:PROC
EXTERN wglCreateContext:PROC
EXTERN wglMakeCurrent:PROC
EXTERN wglDeleteContext:PROC
EXTERN wglGetProcAddress:PROC
EXTERN glGetIntegerv:PROC
EXTERN glGetError:PROC
EXTERN glGetString:PROC
EXTERN glDrawBuffer:PROC
EXTERN glReadBuffer:PROC
EXTERN glDisable:PROC
EXTERN glColorMask:PROC
EXTERN glClearColor:PROC
EXTERN glClear:PROC
EXTERN glPixelStorei:PROC
EXTERN glFinish:PROC
EXTERN glReadPixels:PROC
PUBLIC boom_wgl_context_owner_init
PUBLIC boom_wgl_context_owner_open
PUBLIC boom_wgl_context_owner_clear_read
PUBLIC boom_wgl_context_owner_swap
PUBLIC boom_wgl_context_owner_pump
PUBLIC boom_wgl_context_owner_close

.const
bgl_ext_query BYTE 'wglGetExtensionsStringARB',0
bgl_create_query BYTE 'wglCreateContextAttribsARB',0
bgl_extension_string BYTE 'WGL_ARB_extensions_string',0
bgl_extension_create BYTE 'WGL_ARB_create_context',0
bgl_extension_profile BYTE 'WGL_ARB_create_context_profile',0
ALIGN 4
bgl_inv255 DWORD 03B808081h

.code

bgl_check PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov eax,87
 test rcx,rcx
 jz bgl_check_done
 test cl,7
 jnz bgl_check_done
 mov eax,13
 cmp DWORD PTR [rbx],04F4C4757h
 jne bgl_check_done
 cmp DWORD PTR [rbx+4],1
 jne bgl_check_done
 cmp DWORD PTR [rbx+8],512
 jne bgl_check_done
 cmp QWORD PTR [rbx+48],rbx
 jne bgl_check_done
 cmp DWORD PTR [rbx+12],5
 ja bgl_check_done
 cmp DWORD PTR [rbx+44],0
 jne bgl_check_done
 cmp QWORD PTR [rbx+184],0
 jne bgl_check_done
 cmp DWORD PTR [rbx+212],0
 jne bgl_check_done
 mov ecx,216
bgl_check_reserved:
 cmp QWORD PTR [rbx+rcx],0
 jne bgl_check_done
 add ecx,8
 cmp ecx,320
 jb bgl_check_reserved
 lea rax,[rbx+320]
 cmp QWORD PTR [rbx+448],rax
 mov eax,13
 jne bgl_check_done
 cmp DWORD PTR [rbx+320],04F574E57h
 jne bgl_check_done
 cmp DWORD PTR [rbx+324],1
 jne bgl_check_done
 cmp DWORD PTR [rbx+328],192
 jne bgl_check_done
 mov eax,DWORD PTR [rbx+16]
 cmp eax,DWORD PTR [rbx+336]
 mov eax,13
 jne bgl_check_done
 call GetCurrentThreadId
 cmp eax,DWORD PTR [rbx+16]
 mov eax,1444
 jne bgl_check_done
 xor eax,eax
bgl_check_done:
 add rsp,32
 pop rbx
 ret
bgl_check ENDP

; Native span RCX/RDX must not overlap the entire enclosing Owner512 R8.
bgl_disjoint PROC PRIVATE
 mov rax,rcx
 add rax,rdx
 jc bgl_overlap
 lea r9,[r8+512]
 cmp r9,r8
 jb bgl_overlap
 cmp rax,r8
 jbe bgl_span_ok
 cmp rcx,r9
 jb bgl_overlap
bgl_span_ok:
 xor eax,eax
 ret
bgl_overlap:
 mov eax,87
 ret
bgl_disjoint ENDP

; Exact bounded extension token, RCX string,RDX token,R8D length.
bgl_has_extension PROC PRIVATE
 test rcx,rcx
 jz bgl_extension_no
 xor r9d,r9d
bgl_extension_start:
 cmp r9d,16384
 jae bgl_extension_no
 mov al,BYTE PTR [rcx+r9]
 test al,al
 jz bgl_extension_no
 cmp al,32
 je bgl_extension_next
 xor r10d,r10d
bgl_extension_compare:
 cmp r10d,r8d
 jae bgl_extension_tail
 lea r11,[r9+r10]
 cmp r11d,16384
 jae bgl_extension_no
 mov al,BYTE PTR [rcx+r11]
 cmp al,BYTE PTR [rdx+r10]
 jne bgl_extension_skip
 inc r10d
 jmp bgl_extension_compare
bgl_extension_tail:
 lea r11,[r9+r8]
 cmp r11d,16384
 jae bgl_extension_no
 mov al,BYTE PTR [rcx+r11]
 test al,al
 jz bgl_extension_yes
 cmp al,32
 je bgl_extension_yes
bgl_extension_skip:
 cmp r9d,16384
 jae bgl_extension_no
 mov al,BYTE PTR [rcx+r9]
 test al,al
 jz bgl_extension_no
 cmp al,32
 je bgl_extension_next
 inc r9d
 jmp bgl_extension_skip
bgl_extension_next:
 inc r9d
 jmp bgl_extension_start
bgl_extension_yes:
 mov eax,1
 ret
bgl_extension_no:
 xor eax,eax
 ret
bgl_has_extension ENDP

bgl_os_error PROC PRIVATE FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call GetLastError
 test eax,eax
 jnz bgl_os_error_done
 mov eax,31
bgl_os_error_done:
 add rsp,40
 ret
bgl_os_error ENDP

; Expected current pair must still hold after any synchronous OS callback.
bgl_expected_current PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 call wglGetCurrentContext
 cmp rax,rbx
 jne bgl_expected_busy
 call wglGetCurrentDC
 cmp rax,rsi
 jne bgl_expected_busy
 xor eax,eax
 jmp bgl_expected_done
bgl_expected_busy:
 mov eax,170
bgl_expected_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
bgl_expected_current ENDP

boom_wgl_context_owner_init PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov eax,87
 test rcx,rcx
 jz bgl_init_done
 test cl,7
 jnz bgl_init_done
 xor edx,edx
bgl_init_scan:
 cmp QWORD PTR [rbx+rdx*8],0
 jne bgl_init_done
 inc edx
 cmp edx,64
 jb bgl_init_scan
 lea rcx,[rbx+320]
 call boom_win32_window_owner_init
 test eax,eax
 jnz bgl_init_done
 call GetCurrentThreadId
 mov DWORD PTR [rbx+16],eax
 mov DWORD PTR [rbx],04F4C4757h
 mov DWORD PTR [rbx+4],1
 mov DWORD PTR [rbx+8],512
 mov QWORD PTR [rbx+48],rbx
 xor eax,eax
bgl_init_done:
 add rsp,32
 pop rbx
 ret
boom_wgl_context_owner_init ENDP

; Internal cleanup retains every handle until the corresponding OS release
; succeeds. A foreign current context is never unbound or replaced.
bgl_cleanup PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov DWORD PTR [rbx+36],0
 mov DWORD PTR [rbx+124],0
 mov DWORD PTR [rbx+28],16
 call wglGetCurrentContext
 test rax,rax
 jz bgl_cleanup_core
 cmp rax,QWORD PTR [rbx+72]
 je bgl_cleanup_unbind
 cmp rax,QWORD PTR [rbx+64]
 je bgl_cleanup_unbind
 mov eax,170
 jmp bgl_cleanup_fail
bgl_cleanup_unbind:
 mov DWORD PTR [rbx+28],16
 call wglGetCurrentDC
 cmp rax,QWORD PTR [rbx+56]
 jne bgl_cleanup_foreign
 xor ecx,ecx
 xor edx,edx
 call wglMakeCurrent
 test eax,eax
 jz bgl_cleanup_os_fail
bgl_cleanup_core:
 mov rcx,QWORD PTR [rbx+72]
 test rcx,rcx
 jz bgl_cleanup_boot
 mov DWORD PTR [rbx+28],17
 call wglDeleteContext
 test eax,eax
 jz bgl_cleanup_os_fail
 mov QWORD PTR [rbx+72],0
bgl_cleanup_boot:
 mov rcx,QWORD PTR [rbx+64]
 test rcx,rcx
 jz bgl_cleanup_dc
 mov DWORD PTR [rbx+28],18
 call wglDeleteContext
 test eax,eax
 jz bgl_cleanup_os_fail
 mov QWORD PTR [rbx+64],0
bgl_cleanup_dc:
 mov rdx,QWORD PTR [rbx+56]
 test rdx,rdx
 jz bgl_cleanup_window
 mov DWORD PTR [rbx+28],19
 mov rcx,QWORD PTR [rbx+128]
 call ReleaseDC
 test eax,eax
 jz bgl_cleanup_os_fail
 mov QWORD PTR [rbx+56],0
bgl_cleanup_window:
 mov DWORD PTR [rbx+28],20
 lea rcx,[rbx+320]
 call boom_win32_window_owner_close
 mov edx,eax
 mov rax,QWORD PTR [rbx+352]
 mov QWORD PTR [rbx+128],rax
 mov eax,edx
 test eax,eax
 jnz bgl_cleanup_fail
 mov QWORD PTR [rbx+80],0
 mov QWORD PTR [rbx+136],0
 mov QWORD PTR [rbx+144],0
 mov QWORD PTR [rbx+152],0
 mov DWORD PTR [rbx+12],4
 mov DWORD PTR [rbx+24],0
 xor eax,eax
 jmp bgl_cleanup_done
bgl_cleanup_foreign:
 mov eax,170
 jmp bgl_cleanup_fail
bgl_cleanup_os_fail:
 call bgl_os_error
bgl_cleanup_fail:
 mov DWORD PTR [rbx+36],eax
 mov DWORD PTR [rbx+24],eax
 mov edx,DWORD PTR [rbx+28]
 mov DWORD PTR [rbx+124],edx
 mov DWORD PTR [rbx+12],5
bgl_cleanup_done:
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
bgl_cleanup ENDP

boom_wgl_context_owner_open PROC FRAME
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
 sub rsp,256
 .allocstack 256
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 call bgl_check
 test eax,eax
 jnz bgl_open_done
 mov eax,170
 cmp DWORD PTR [rbx+20],0
 jne bgl_open_done
 mov eax,5023
 mov ecx,DWORD PTR [rbx+12]
 test ecx,ecx
 jz bgl_open_config
 cmp ecx,4
 jne bgl_open_done
bgl_open_config:
 mov eax,87
 test rsi,rsi
 jz bgl_open_done
 test sil,7
 jnz bgl_open_done
 mov rcx,rsi
 mov edx,96
 mov r8,rbx
 call bgl_disjoint
 test eax,eax
 jnz bgl_open_done
 mov eax,87
 cmp DWORD PTR [rsi],046434757h
 jne bgl_open_done
 cmp DWORD PTR [rsi+4],1
 jne bgl_open_done
 cmp DWORD PTR [rsi+8],96
 jne bgl_open_done
 cmp DWORD PTR [rsi+12],0
 jne bgl_open_done
 cmp QWORD PTR [rsi+56],0
 jne bgl_open_done
 cmp QWORD PTR [rsi+64],0
 jne bgl_open_done
 cmp QWORD PTR [rsi+72],0
 jne bgl_open_done
 cmp QWORD PTR [rsi+80],0
 jne bgl_open_done
 cmp QWORD PTR [rsi+88],0
 jne bgl_open_done
 mov ecx,DWORD PTR [rsi+24]
 cmp ecx,3
 jb bgl_open_done
 cmp ecx,9
 ja bgl_open_done
 mov edx,DWORD PTR [rsi+28]
 cmp edx,9
 ja bgl_open_done
 cmp ecx,3
 jne bgl_open_version_ok
 cmp edx,2
 jb bgl_open_done
bgl_open_version_ok:
 cmp DWORD PTR [rsi+32],1
 jne bgl_open_done
 mov edx,DWORD PTR [rsi+36]
 mov ecx,edx
 and ecx,0FFFFFFFCh
 jnz bgl_open_done
 test edx,2
 jz bgl_open_done
 cmp DWORD PTR [rsi+40],24
 jne bgl_open_done
 cmp DWORD PTR [rsi+44],8
 jne bgl_open_done
 cmp DWORD PTR [rsi+48],24
 jne bgl_open_done
 cmp DWORD PTR [rsi+52],8
 jne bgl_open_done
 mov rdi,QWORD PTR [rsi+16]
 test rdi,rdi
 jz bgl_open_done
 test dil,7
 jnz bgl_open_done
 mov rcx,rdi
 mov edx,64
 mov r8,rbx
 call bgl_disjoint
 test eax,eax
 jnz bgl_open_done
 mov eax,87
 cmp DWORD PTR [rdi+28],64
 jb bgl_open_done
 cmp DWORD PTR [rdi+44],64
 jb bgl_open_done
 mov ecx,DWORD PTR [rdi+24]
 cmp ecx,255
 ja bgl_open_done
 mov rcx,QWORD PTR [rdi+16]
 test rcx,rcx
 jz bgl_open_done
 mov edx,DWORD PTR [rdi+24]
 lea edx,[rdx*2+2]
 mov r8,rbx
 call bgl_disjoint
 test eax,eax
 jnz bgl_open_done
 mov eax,87
 cmp DWORD PTR [rdi+40],255
 ja bgl_open_done
 mov rcx,QWORD PTR [rdi+32]
 test rcx,rcx
 jz bgl_open_done
 mov edx,DWORD PTR [rdi+40]
 lea edx,[rdx*2+2]
 mov r8,rbx
 call bgl_disjoint
 test eax,eax
 jnz bgl_open_done
 call wglGetCurrentContext
 test rax,rax
 jnz bgl_open_busy
 call wglGetCurrentDC
 test rax,rax
 jnz bgl_open_busy
 ; Closed inner owners may be reinitialized only after all old resources left.
 cmp DWORD PTR [rbx+12],4
 jne bgl_open_begin
 lea rdx,[rbx+320]
 xor eax,eax
 mov ecx,24
bgl_open_inner_zero:
 dec ecx
 mov QWORD PTR [rdx+rcx*8],rax
 jnz bgl_open_inner_zero
 lea rcx,[rbx+320]
 call boom_win32_window_owner_init
 test eax,eax
 jnz bgl_open_done
bgl_open_begin:
 mov DWORD PTR [rbx+20],1
 mov DWORD PTR [rbx+12],1
 mov QWORD PTR [rbx+24],0
 mov QWORD PTR [rbx+32],0
 mov QWORD PTR [rbx+40],0
 mov QWORD PTR [rbx+56],0
 mov QWORD PTR [rbx+64],0
 mov QWORD PTR [rbx+72],0
 mov QWORD PTR [rbx+80],0
 mov QWORD PTR [rbx+88],0
 mov QWORD PTR [rbx+96],0
 mov rax,QWORD PTR [rsi+24]
 mov QWORD PTR [rbx+104],rax
 mov rax,QWORD PTR [rsi+32]
 mov QWORD PTR [rbx+112],rax
 mov QWORD PTR [rbx+120],0
 mov QWORD PTR [rbx+128],0
 mov QWORD PTR [rbx+136],0
 mov QWORD PTR [rbx+144],0
 mov QWORD PTR [rbx+152],0
 mov QWORD PTR [rbx+160],0
 mov QWORD PTR [rbx+168],0
 mov QWORD PTR [rbx+176],0
 mov QWORD PTR [rbx+192],0
 mov QWORD PTR [rbx+200],0
 mov QWORD PTR [rbx+208],0
 mov DWORD PTR [rbx+28],1
 lea rcx,[rbx+320]
 mov rdx,rdi
 call boom_win32_window_owner_open
 mov edx,eax
 mov rax,QWORD PTR [rbx+352]
 mov QWORD PTR [rbx+128],rax
 mov eax,edx
 test eax,eax
 jnz bgl_open_fail
 mov DWORD PTR [rbx+28],2
 mov rcx,QWORD PTR [rbx+128]
 mov edx,-16
 call GetWindowLongPtrW
 or eax,06000000h
 mov r8d,eax
 mov rcx,QWORD PTR [rbx+128]
 mov edx,-16
 call SetWindowLongPtrW
 test rax,rax
 jz bgl_open_os_fail
 mov DWORD PTR [rbx+28],3
 mov rcx,QWORD PTR [rbx+128]
 call GetDC
 test rax,rax
 jz bgl_open_os_fail
 mov QWORD PTR [rbx+56],rax
 mov r12,rax
 mov rcx,rax
 call GetPixelFormat
 test eax,eax
 jnz bgl_open_bad
 xor eax,eax
 mov QWORD PTR [rsp+64],rax
 mov QWORD PTR [rsp+72],rax
 mov QWORD PTR [rsp+80],rax
 mov QWORD PTR [rsp+88],rax
 mov QWORD PTR [rsp+96],rax
 mov DWORD PTR [rsp+64],00010028h
 mov DWORD PTR [rsp+68],025h
 mov BYTE PTR [rsp+73],24
 mov BYTE PTR [rsp+80],8
 mov BYTE PTR [rsp+87],24
 mov BYTE PTR [rsp+88],8
 mov DWORD PTR [rbx+28],4
 mov rcx,r12
 lea rdx,[rsp+64]
 call ChoosePixelFormat
 test eax,eax
 jz bgl_open_os_fail
 mov DWORD PTR [rbx+40],eax
 mov DWORD PTR [rbx+28],5
 mov rcx,r12
 mov edx,eax
 mov r8d,40
 lea r9,[rsp+112]
 call DescribePixelFormat
 test eax,eax
 jz bgl_open_os_fail
 cmp DWORD PTR [rsp+112],00010028h
 jne bgl_open_bad
 mov eax,DWORD PTR [rsp+116]
 mov DWORD PTR [rbx+208],eax
 test eax,01C2h
 jnz bgl_open_unsupported
 and eax,025h
 cmp eax,025h
 jne bgl_open_unsupported
 cmp BYTE PTR [rsp+120],0
 jne bgl_open_unsupported
 cmp BYTE PTR [rsp+122],8
 jb bgl_open_unsupported
 cmp BYTE PTR [rsp+124],8
 jb bgl_open_unsupported
 cmp BYTE PTR [rsp+126],8
 jb bgl_open_unsupported
 cmp BYTE PTR [rsp+128],8
 jb bgl_open_unsupported
 cmp BYTE PTR [rsp+135],24
 jb bgl_open_unsupported
 cmp BYTE PTR [rsp+136],8
 jb bgl_open_unsupported
 cmp BYTE PTR [rsp+138],0
 jne bgl_open_unsupported
 movzx eax,BYTE PTR [rsp+121]
 mov DWORD PTR [rbx+192],eax
 movzx eax,BYTE PTR [rsp+128]
 mov DWORD PTR [rbx+196],eax
 movzx eax,BYTE PTR [rsp+135]
 mov DWORD PTR [rbx+200],eax
 movzx eax,BYTE PTR [rsp+136]
 mov DWORD PTR [rbx+204],eax
 mov DWORD PTR [rbx+28],6
 mov rcx,r12
 mov edx,DWORD PTR [rbx+40]
 lea r8,[rsp+112]
 call SetPixelFormat
 test eax,eax
 jz bgl_open_os_fail
 mov DWORD PTR [rbx+28],7
 mov rcx,r12
 call wglCreateContext
 test rax,rax
 jz bgl_open_os_fail
 mov QWORD PTR [rbx+64],rax
 mov DWORD PTR [rbx+28],8
 xor ecx,ecx
 xor edx,edx
 call bgl_expected_current
 test eax,eax
 jnz bgl_open_fail
 mov rdx,QWORD PTR [rbx+64]
 mov rcx,r12
 call wglMakeCurrent
 test eax,eax
 jz bgl_open_os_fail
 mov DWORD PTR [rbx+28],9
 lea rcx,bgl_ext_query
 call wglGetProcAddress
 cmp rax,3
 jbe bgl_open_missing
 cmp rax,-1
 je bgl_open_missing
 mov rcx,r12
 call rax
 test rax,rax
 jz bgl_open_missing
 mov r13,rax
 mov rcx,r13
 lea rdx,bgl_extension_string
 mov r8d,25
 call bgl_has_extension
 test eax,eax
 jz bgl_open_unsupported
 mov rcx,r13
 lea rdx,bgl_extension_create
 mov r8d,22
 call bgl_has_extension
 test eax,eax
 jz bgl_open_unsupported
 mov rcx,r13
 lea rdx,bgl_extension_profile
 mov r8d,30
 call bgl_has_extension
 test eax,eax
 jz bgl_open_unsupported
 lea rcx,bgl_create_query
 call wglGetProcAddress
 cmp rax,3
 jbe bgl_open_missing
 cmp rax,-1
 je bgl_open_missing
 mov QWORD PTR [rbx+80],rax
 mov DWORD PTR [rsp+160],02091h
 mov eax,DWORD PTR [rbx+104]
 mov DWORD PTR [rsp+164],eax
 mov DWORD PTR [rsp+168],02092h
 mov eax,DWORD PTR [rbx+108]
 mov DWORD PTR [rsp+172],eax
 mov DWORD PTR [rsp+176],02094h
 mov eax,DWORD PTR [rbx+116]
 mov DWORD PTR [rsp+180],eax
 mov DWORD PTR [rsp+184],09126h
 mov eax,DWORD PTR [rbx+112]
 mov DWORD PTR [rsp+188],eax
 mov DWORD PTR [rsp+192],0
 mov DWORD PTR [rbx+28],10
 mov rcx,r12
 xor edx,edx
 lea r8,[rsp+160]
 call QWORD PTR [rbx+80]
 test rax,rax
 jz bgl_open_os_fail
 cmp rax,QWORD PTR [rbx+64]
 je bgl_open_bad
 mov QWORD PTR [rbx+72],rax
 mov rcx,QWORD PTR [rbx+64]
 mov rdx,r12
 call bgl_expected_current
 test eax,eax
 jnz bgl_open_fail
 xor ecx,ecx
 xor edx,edx
 call wglMakeCurrent
 test eax,eax
 jz bgl_open_os_fail
 mov DWORD PTR [rbx+28],11
 mov rcx,QWORD PTR [rbx+64]
 call wglDeleteContext
 test eax,eax
 jz bgl_open_os_fail
 mov QWORD PTR [rbx+64],0
 mov DWORD PTR [rbx+28],12
 xor ecx,ecx
 xor edx,edx
 call bgl_expected_current
 test eax,eax
 jnz bgl_open_fail
 mov rcx,r12
 mov rdx,QWORD PTR [rbx+72]
 call wglMakeCurrent
 test eax,eax
 jz bgl_open_os_fail
 mov DWORD PTR [rbx+28],13
 mov ecx,0821Bh
 lea rdx,[rbx+88]
 call glGetIntegerv
 mov ecx,0821Ch
 lea rdx,[rbx+92]
 call glGetIntegerv
 mov ecx,09126h
 lea rdx,[rbx+96]
 call glGetIntegerv
 mov ecx,0821Eh
 lea rdx,[rbx+100]
 call glGetIntegerv
 call glGetError
 mov DWORD PTR [rbx+180],eax
 test eax,eax
 jnz bgl_open_unsupported
 mov eax,DWORD PTR [rbx+88]
 cmp eax,DWORD PTR [rbx+104]
 jb bgl_open_unsupported
 ja bgl_open_actual_version
 mov eax,DWORD PTR [rbx+92]
 cmp eax,DWORD PTR [rbx+108]
 jb bgl_open_unsupported
bgl_open_actual_version:
 cmp DWORD PTR [rbx+96],1
 jne bgl_open_unsupported
 test DWORD PTR [rbx+100],1
 jz bgl_open_unsupported
 test DWORD PTR [rbx+116],1
 jz bgl_open_strings
 test DWORD PTR [rbx+100],2
 jz bgl_open_unsupported
bgl_open_strings:
 mov ecx,01F00h
 call glGetString
 test rax,rax
 jz bgl_open_unsupported
 mov QWORD PTR [rbx+136],rax
 mov ecx,01F01h
 call glGetString
 test rax,rax
 jz bgl_open_unsupported
 mov QWORD PTR [rbx+144],rax
 mov ecx,01F02h
 call glGetString
 test rax,rax
 jz bgl_open_unsupported
 mov QWORD PTR [rbx+152],rax
 mov DWORD PTR [rbx+12],2
 mov DWORD PTR [rbx+20],0
 mov DWORD PTR [rbx+24],0
 xor eax,eax
 jmp bgl_open_done
bgl_open_busy:
 mov eax,170
 jmp bgl_open_done
bgl_open_bad:
 mov eax,13
 jmp bgl_open_fail
bgl_open_missing:
 mov eax,127
 jmp bgl_open_fail
bgl_open_unsupported:
 mov eax,50
 jmp bgl_open_fail
bgl_open_os_fail:
 call bgl_os_error
bgl_open_fail:
 mov DWORD PTR [rbx+32],eax
 mov edx,DWORD PTR [rbx+28]
 mov DWORD PTR [rbx+120],edx
 mov DWORD PTR [rbx+12],3
 mov rcx,rbx
 call bgl_cleanup
 mov DWORD PTR [rbx+20],0
 mov eax,DWORD PTR [rbx+32]
bgl_open_done:
 add rsp,256
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_wgl_context_owner_open ENDP

; Ready checks are read-only and do not rebind a caller's current context.
bgl_ready PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call bgl_check
 test eax,eax
 jnz bgl_ready_done
 mov eax,170
 cmp DWORD PTR [rbx+20],0
 jne bgl_ready_done
 mov eax,5023
 cmp DWORD PTR [rbx+12],2
 jne bgl_ready_done
 call wglGetCurrentContext
 cmp rax,QWORD PTR [rbx+72]
 mov eax,170
 jne bgl_ready_done
 cmp QWORD PTR [rbx+72],0
 je bgl_ready_done
 call wglGetCurrentDC
 cmp rax,QWORD PTR [rbx+56]
 mov eax,170
 jne bgl_ready_done
 xor eax,eax
bgl_ready_done:
 add rsp,32
 pop rbx
 ret
bgl_ready ENDP

boom_wgl_context_owner_clear_read PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,96
 .allocstack 96
 .endprolog
 mov rbx,rcx
 mov edi,edx
 mov rsi,r8
 call bgl_ready
 test eax,eax
 jnz bgl_clear_done
 mov eax,87
 test rsi,rsi
 jz bgl_clear_done
 test sil,7
 jnz bgl_clear_done
 mov rcx,rsi
 mov edx,8
 mov r8,rbx
 call bgl_disjoint
 test eax,eax
 jnz bgl_clear_done
 mov DWORD PTR [rbx+20],1
 mov DWORD PTR [rbx+28],14
 call glGetError
 mov DWORD PTR [rbx+180],eax
 test eax,eax
 jnz bgl_clear_error
 ; The fixed-size CPU readback requires the default framebuffer and no PBO.
 mov ecx,088EDh
 lea rdx,[rsp+68]
 call glGetIntegerv
 cmp DWORD PTR [rsp+68],0
 jne bgl_clear_busy
 mov ecx,08CAAh
 lea rdx,[rsp+68]
 call glGetIntegerv
 cmp DWORD PTR [rsp+68],0
 jne bgl_clear_busy
 mov ecx,08CA6h
 lea rdx,[rsp+68]
 call glGetIntegerv
 cmp DWORD PTR [rsp+68],0
 jne bgl_clear_busy
 mov ecx,0405h
 call glDrawBuffer
 mov ecx,0405h
 call glReadBuffer
 mov ecx,0BD0h
 call glDisable
 mov ecx,08DB9h
 call glDisable
 mov ecx,0C11h
 call glDisable
 mov ecx,1
 mov edx,1
 mov r8d,1
 mov r9d,1
 call glColorMask
 mov eax,edi
 and eax,255
 cvtsi2ss xmm0,eax
 mulss xmm0,DWORD PTR [bgl_inv255]
 mov eax,edi
 shr eax,8
 and eax,255
 cvtsi2ss xmm1,eax
 mulss xmm1,DWORD PTR [bgl_inv255]
 mov eax,edi
 shr eax,16
 and eax,255
 cvtsi2ss xmm2,eax
 mulss xmm2,DWORD PTR [bgl_inv255]
 mov eax,edi
 shr eax,24
 cvtsi2ss xmm3,eax
 mulss xmm3,DWORD PTR [bgl_inv255]
 call glClearColor
 mov ecx,04000h
 call glClear
 mov ecx,0D02h
 xor edx,edx
 call glPixelStorei
 mov ecx,0D03h
 xor edx,edx
 call glPixelStorei
 mov ecx,0D04h
 xor edx,edx
 call glPixelStorei
 mov ecx,0D05h
 mov edx,1
 call glPixelStorei
 call glFinish
 xor ecx,ecx
 xor edx,edx
 mov r8d,1
 mov r9d,1
 mov QWORD PTR [rsp+32],01908h
 mov QWORD PTR [rsp+40],01401h
 lea rax,[rsp+64]
 mov QWORD PTR [rsp+48],rax
 call glReadPixels
 call glGetError
 mov DWORD PTR [rbx+180],eax
 test eax,eax
 jnz bgl_clear_error
 mov eax,DWORD PTR [rsp+64]
 mov DWORD PTR [rsi],eax
 mov DWORD PTR [rsi+4],0
 mov DWORD PTR [rbx+176],eax
 inc QWORD PTR [rbx+168]
 mov DWORD PTR [rbx+24],0
 xor eax,eax
 jmp bgl_clear_leave
bgl_clear_error:
 mov eax,13
 jmp bgl_clear_record_error
bgl_clear_busy:
 mov eax,170
bgl_clear_record_error:
 mov DWORD PTR [rbx+24],eax
bgl_clear_leave:
 mov DWORD PTR [rbx+20],0
bgl_clear_done:
 add rsp,96
 pop rdi
 pop rsi
 pop rbx
 ret
boom_wgl_context_owner_clear_read ENDP

boom_wgl_context_owner_swap PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call bgl_ready
 test eax,eax
 jnz bgl_swap_done
 mov DWORD PTR [rbx+20],1
 mov DWORD PTR [rbx+28],15
 mov rcx,QWORD PTR [rbx+56]
 call SwapBuffers
 test eax,eax
 jz bgl_swap_error
 inc QWORD PTR [rbx+160]
 xor eax,eax
 jmp bgl_swap_leave
bgl_swap_error:
 call bgl_os_error
bgl_swap_leave:
 mov DWORD PTR [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bgl_swap_done:
 add rsp,32
 pop rbx
 ret
boom_wgl_context_owner_swap ENDP

boom_wgl_context_owner_pump PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov esi,edx
 call bgl_ready
 test eax,eax
 jnz bgl_pump_done
 mov DWORD PTR [rbx+20],1
 mov DWORD PTR [rbx+28],21
 lea rcx,[rbx+320]
 mov edx,esi
 call boom_win32_window_owner_pump
 mov DWORD PTR [rbx+24],eax
 mov DWORD PTR [rbx+20],0
bgl_pump_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_wgl_context_owner_pump ENDP

boom_wgl_context_owner_close PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 call bgl_check
 test eax,eax
 jnz bgl_close_done
 mov eax,170
 cmp DWORD PTR [rbx+20],0
 jne bgl_close_done
 cmp DWORD PTR [rbx+12],4
 je bgl_close_already
 mov DWORD PTR [rbx+20],1
 mov DWORD PTR [rbx+12],3
 mov rcx,rbx
 call bgl_cleanup
 mov DWORD PTR [rbx+20],0
 jmp bgl_close_done
bgl_close_already:
 xor eax,eax
bgl_close_done:
 add rsp,32
 pop rbx
 ret
boom_wgl_context_owner_close ENDP
