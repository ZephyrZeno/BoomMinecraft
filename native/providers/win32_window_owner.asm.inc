; Native-only hidden HWND owner, ABI1. No Java oops or callbacks.
; Caller keeps Owner192 and this module alive until close succeeds.
EXTERN GetCurrentThreadId:PROC
EXTERN GetModuleHandleExW:PROC
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
EXTERN RegisterClassExW:PROC
EXTERN UnregisterClassW:PROC
EXTERN CreateWindowExW:PROC
EXTERN DestroyWindow:PROC
EXTERN GetWindowLongPtrW:PROC
EXTERN SetWindowLongPtrW:PROC
EXTERN DefWindowProcW:PROC
EXTERN PeekMessageW:PROC
EXTERN DispatchMessageW:PROC
EXTERN PostMessageW:PROC
EXTERN PostQuitMessage:PROC
PUBLIC boom_win32_window_owner_init
PUBLIC boom_win32_window_owner_open
PUBLIC boom_win32_window_owner_pump
PUBLIC boom_win32_window_owner_post
PUBLIC boom_win32_window_owner_close
PUBLIC boom_win32_window_proc

.code

; Validates native header/identity and thread without changing the owner.
bww_check PROC PRIVATE FRAME
    push rbx
    .pushreg rbx
    sub rsp,32
    .allocstack 32
    .endprolog
    mov rbx,rcx
    mov eax,87
    test rcx,rcx
    jz bww_check_done
    test cl,7
    jnz bww_check_done
    mov eax,13
    cmp DWORD PTR [rbx],04F574E57h
    jne bww_check_done
    cmp DWORD PTR [rbx+4],1
    jne bww_check_done
    cmp DWORD PTR [rbx+8],192
    jne bww_check_done
    cmp QWORD PTR [rbx+128],rbx
    jne bww_check_done
    cmp DWORD PTR [rbx+12],5
    ja bww_check_done
    cmp DWORD PTR [rbx+140],0
    jne bww_check_done
    cmp QWORD PTR [rbx+144],0
    jne bww_check_done
    cmp QWORD PTR [rbx+152],0
    jne bww_check_done
    cmp QWORD PTR [rbx+160],0
    jne bww_check_done
    cmp QWORD PTR [rbx+168],0
    jne bww_check_done
    cmp QWORD PTR [rbx+176],0
    jne bww_check_done
    cmp QWORD PTR [rbx+184],0
    jne bww_check_done
    call GetCurrentThreadId
    cmp eax,DWORD PTR [rbx+16]
    mov eax,1444
    jne bww_check_done
    xor eax,eax
bww_check_done:
    add rsp,32
    pop rbx
    ret
bww_check ENDP

boom_win32_window_owner_init PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp,32
    .allocstack 32
    .endprolog
    mov rbx,rcx
    mov eax,87
    test rcx,rcx
    jz bww_init_done
    test cl,7
    jnz bww_init_done
    xor edx,edx
bww_init_scan:
    cmp QWORD PTR [rbx+rdx*8],0
    jne bww_init_done
    inc edx
    cmp edx,24
    jb bww_init_scan
    call GetCurrentThreadId
    mov DWORD PTR [rbx+16],eax
    mov DWORD PTR [rbx],04F574E57h
    mov DWORD PTR [rbx+4],1
    mov DWORD PTR [rbx+8],192
    mov QWORD PTR [rbx+128],rbx
    xor eax,eax
bww_init_done:
    add rsp,32
    pop rbx
    ret
boom_win32_window_owner_init ENDP

; RCX=start,RDX=bytes,R8=Owner192. Carry/overlap reject. No memory access.
bww_disjoint PROC PRIVATE
    mov rax,rcx
    add rax,rdx
    jc bww_overlap
    lea r9,[r8+192]
    cmp r9,r8
    jb bww_overlap
    cmp rax,r8
    jbe bww_disjoint_ok
    cmp rcx,r9
    jb bww_overlap
bww_disjoint_ok:
    xor eax,eax
    ret
bww_overlap:
    mov eax,87
    ret
bww_disjoint ENDP

boom_win32_window_owner_open PROC FRAME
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
    sub rsp,192
    .allocstack 192
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    call bww_check
    test eax,eax
    jnz bww_open_done
    mov eax,170
    cmp DWORD PTR [rbx+20],0
    jne bww_open_done
    cmp DWORD PTR [rbx+136],0
    jne bww_open_done
    mov eax,5023
    cmp DWORD PTR [rbx+12],0
    jne bww_open_done
    mov eax,87
    test rsi,rsi
    jz bww_open_done
    test sil,7
    jnz bww_open_done
    mov rcx,rsi
    mov edx,64
    mov r8,rbx
    call bww_disjoint
    test eax,eax
    jnz bww_open_done
    mov eax,87
    cmp DWORD PTR [rsi],046435757h
    jne bww_open_done
    cmp DWORD PTR [rsi+4],1
    jne bww_open_done
    cmp DWORD PTR [rsi+8],64
    jne bww_open_done
    cmp DWORD PTR [rsi+12],0
    jne bww_open_done
    cmp QWORD PTR [rsi+48],0
    jne bww_open_done
    cmp QWORD PTR [rsi+56],0
    jne bww_open_done
    mov r12d,DWORD PTR [rsi+28]
    mov r13d,DWORD PTR [rsi+44]
    test r12d,r12d
    jz bww_open_done
    cmp r12d,4096
    ja bww_open_done
    test r13d,r13d
    jz bww_open_done
    cmp r13d,4096
    ja bww_open_done
    mov rdi,QWORD PTR [rsi+16]
    test rdi,rdi
    jz bww_open_done
    test dil,1
    jnz bww_open_done
    mov edx,DWORD PTR [rsi+24]
    test edx,edx
    jz bww_open_done
    cmp edx,255
    ja bww_open_done
    lea edx,[rdx*2+2]
    mov rcx,rdi
    mov r8,rbx
    call bww_disjoint
    test eax,eax
    jnz bww_open_done
    mov eax,87
    mov ecx,DWORD PTR [rsi+24]
    cmp WORD PTR [rdi+rcx*2],0
    jne bww_open_done
    xor edx,edx
bww_name_scan:
    cmp WORD PTR [rdi+rdx*2],0
    je bww_open_done
    inc edx
    cmp edx,ecx
    jb bww_name_scan
    mov rcx,QWORD PTR [rsi+32]
    test rcx,rcx
    jz bww_open_done
    test cl,1
    jnz bww_open_done
    mov edx,DWORD PTR [rsi+40]
    cmp edx,255
    ja bww_open_done
    lea edx,[rdx*2+2]
    mov r8,rbx
    call bww_disjoint
    test eax,eax
    jnz bww_open_done
    mov eax,87
    mov rcx,QWORD PTR [rsi+32]
    mov edx,DWORD PTR [rsi+40]
    cmp WORD PTR [rcx+rdx*2],0
    jne bww_open_done
    mov QWORD PTR [rsp+176],rcx
    xor r8d,r8d
bww_title_scan:
    cmp r8d,edx
    jae bww_config_ok
    cmp WORD PTR [rcx+r8*2],0
    je bww_open_done
    inc r8d
    jmp bww_title_scan
bww_config_ok:
    mov DWORD PTR [rbx+20],1
    mov DWORD PTR [rbx+12],1
    mov ecx,6
    lea rdx,boom_win32_window_proc
    lea r8,[rbx+40]
    call GetModuleHandleExW
    test eax,eax
    jz bww_open_os_error
    xor eax,eax
    mov ecx,10
bww_class_zero:
    dec ecx
    mov QWORD PTR [rsp+96+rcx*8],rax
    jnz bww_class_zero
    mov DWORD PTR [rsp+96],80
    lea rax,boom_win32_window_proc
    mov QWORD PTR [rsp+104],rax
    mov rax,QWORD PTR [rbx+40]
    mov QWORD PTR [rsp+120],rax
    mov QWORD PTR [rsp+160],rdi
    lea rcx,[rsp+96]
    call RegisterClassExW
    test ax,ax
    jz bww_open_os_error
    movzx eax,ax
    mov DWORD PTR [rbx+24],eax
    xor ecx,ecx
    call SetLastError
    mov ecx,08000080h
    mov edx,DWORD PTR [rbx+24]
    mov r8,QWORD PTR [rsp+176]
    mov r9d,00CF0000h
    mov QWORD PTR [rsp+32],0
    mov QWORD PTR [rsp+40],0
    mov QWORD PTR [rsp+48],r12
    mov QWORD PTR [rsp+56],r13
    mov QWORD PTR [rsp+64],0
    mov QWORD PTR [rsp+72],0
    mov rax,QWORD PTR [rbx+40]
    mov QWORD PTR [rsp+80],rax
    mov QWORD PTR [rsp+88],rbx
    call CreateWindowExW
    test rax,rax
    jz bww_open_os_error
    cmp rax,QWORD PTR [rbx+32]
    jne bww_open_identity_error
    mov DWORD PTR [rbx+12],2
    mov DWORD PTR [rbx+20],0
    mov DWORD PTR [rbx+28],0
    xor eax,eax
    jmp bww_open_done
bww_open_identity_error:
    mov QWORD PTR [rbx+32],rax
    mov eax,13
    jmp bww_open_error
bww_open_os_error:
    call GetLastError
    test eax,eax
    jnz bww_open_error
    mov eax,31
bww_open_error:
    mov DWORD PTR [rbx+28],eax
    mov DWORD PTR [rbx+48],eax
    mov DWORD PTR [rbx+12],3
    mov rcx,rbx
    call bww_cleanup
    mov DWORD PTR [rbx+20],0
    mov eax,DWORD PTR [rbx+48]
bww_open_done:
    add rsp,192
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
boom_win32_window_owner_open ENDP

; Internal, same owner thread, caller already owns api_active.
bww_cleanup PROC PRIVATE FRAME
    push rbx
    .pushreg rbx
    sub rsp,32
    .allocstack 32
    .endprolog
    mov rbx,rcx
    mov DWORD PTR [rbx+52],0
    mov rcx,QWORD PTR [rbx+32]
    test rcx,rcx
    jz bww_unregister
    call DestroyWindow
    test eax,eax
    jz bww_cleanup_os_error
    inc QWORD PTR [rbx+80]
    mov QWORD PTR [rbx+32],0
bww_unregister:
    mov ecx,DWORD PTR [rbx+24]
    test ecx,ecx
    jz bww_cleanup_closed
    mov rdx,QWORD PTR [rbx+40]
    call UnregisterClassW
    test eax,eax
    jz bww_cleanup_os_error
    mov DWORD PTR [rbx+24],0
bww_cleanup_closed:
    mov QWORD PTR [rbx+40],0
    mov DWORD PTR [rbx+12],4
    xor eax,eax
    jmp bww_cleanup_done
bww_cleanup_os_error:
    call GetLastError
    test eax,eax
    jnz bww_cleanup_failure
    mov eax,31
bww_cleanup_failure:
    mov DWORD PTR [rbx+52],eax
    mov DWORD PTR [rbx+12],5
bww_cleanup_done:
    add rsp,32
    pop rbx
    ret
bww_cleanup ENDP

boom_win32_window_owner_close PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp,32
    .allocstack 32
    .endprolog
    mov rbx,rcx
    call bww_check
    test eax,eax
    jnz bww_close_done
    mov eax,170
    cmp DWORD PTR [rbx+20],0
    jne bww_close_done
    cmp DWORD PTR [rbx+136],0
    jne bww_close_done
    xor eax,eax
    cmp DWORD PTR [rbx+12],4
    je bww_close_done
    mov eax,5023
    cmp DWORD PTR [rbx+12],1
    je bww_close_done
    cmp DWORD PTR [rbx+12],3
    je bww_close_done
    mov DWORD PTR [rbx+20],1
    mov DWORD PTR [rbx+12],3
    mov rcx,rbx
    call bww_cleanup
    mov DWORD PTR [rbx+28],eax
    mov DWORD PTR [rbx+20],0
bww_close_done:
    add rsp,32
    pop rbx
    ret
boom_win32_window_owner_close ENDP

boom_win32_window_owner_post PROC FRAME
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
    mov rsi,rdx
    mov rdi,r8
    call bww_check
    test eax,eax
    jnz bww_post_done
    mov eax,170
    cmp DWORD PTR [rbx+20],0
    jne bww_post_done
    cmp DWORD PTR [rbx+136],0
    jne bww_post_done
    mov eax,5023
    cmp DWORD PTR [rbx+12],2
    jne bww_post_done
    cmp QWORD PTR [rbx+32],0
    je bww_post_done
    mov DWORD PTR [rbx+20],1
    mov rcx,QWORD PTR [rbx+32]
    mov edx,08001h
    mov r8,rsi
    mov r9,rdi
    call PostMessageW
    test eax,eax
    jz bww_post_error
    xor eax,eax
    jmp bww_post_release
bww_post_error:
    call GetLastError
    test eax,eax
    jnz bww_post_release
    mov eax,31
bww_post_release:
    mov DWORD PTR [rbx+28],eax
    mov DWORD PTR [rbx+20],0
bww_post_done:
    add rsp,32
    pop rdi
    pop rsi
    pop rbx
    ret
boom_win32_window_owner_post ENDP

boom_win32_window_owner_pump PROC FRAME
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
    mov esi,edx
    call bww_check
    test eax,eax
    jnz bww_pump_done
    mov eax,170
    cmp DWORD PTR [rbx+20],0
    jne bww_pump_done
    cmp DWORD PTR [rbx+136],0
    jne bww_pump_done
    mov eax,5023
    cmp DWORD PTR [rbx+12],2
    jne bww_pump_done
    cmp QWORD PTR [rbx+32],0
    je bww_pump_done
    mov eax,87
    test esi,esi
    jz bww_pump_done
    cmp esi,256
    ja bww_pump_done
    mov DWORD PTR [rbx+20],1
    mov DWORD PTR [rbx+124],0
    mov DWORD PTR [rbx+60],0
bww_pump_loop:
    lea rcx,[rsp+48]
    mov rdx,QWORD PTR [rbx+32]
    xor r8d,r8d
    xor r9d,r9d
    mov DWORD PTR [rsp+32],0
    call PeekMessageW
    test eax,eax
    jz bww_pump_ok
    cmp DWORD PTR [rsp+56],012h
    je bww_pump_quit_seen
    mov edi,DWORD PTR [rsp+56]
    lea rcx,[rsp+48]
    mov rdx,QWORD PTR [rbx+32]
    mov r8d,edi
    mov r9d,edi
    mov DWORD PTR [rsp+32],1
    call PeekMessageW
    test eax,eax
    jz bww_pump_loop
    cmp DWORD PTR [rsp+56],012h
    je bww_pump_restore_quit
    mov rax,QWORD PTR [rbx+32]
    cmp QWORD PTR [rsp+48],rax
    jne bww_pump_invalid_message
    lea rcx,[rsp+48]
    call DispatchMessageW
    inc DWORD PTR [rbx+124]
    dec esi
    jnz bww_pump_loop
bww_pump_ok:
    xor eax,eax
    jmp bww_pump_release
bww_pump_restore_quit:
    mov ecx,DWORD PTR [rsp+64]
    call PostQuitMessage
bww_pump_quit_seen:
    mov DWORD PTR [rbx+60],1
    jmp bww_pump_ok
bww_pump_invalid_message:
    mov eax,13
bww_pump_release:
    mov DWORD PTR [rbx+28],eax
    mov DWORD PTR [rbx+20],0
bww_pump_done:
    add rsp,96
    pop rdi
    pop rsi
    pop rbx
    ret
boom_win32_window_owner_pump ENDP

boom_win32_window_proc PROC FRAME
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
    sub rsp,48
    .allocstack 48
    .endprolog
    mov rbx,rcx
    mov r13d,edx
    mov rdi,r8
    mov r12,r9
    cmp edx,081h
    je bww_wnd_create
    mov edx,-21
    call GetWindowLongPtrW
    mov rsi,rax
    test rax,rax
    jz bww_wnd_default_unowned
    mov rcx,rsi
    call bww_check
    test eax,eax
    jnz bww_wnd_default_unowned
    cmp QWORD PTR [rsi+32],rbx
    jne bww_wnd_default_unowned
    inc DWORD PTR [rsi+136]
    inc QWORD PTR [rsi+88]
    mov DWORD PTR [rsi+120],r13d
    cmp r13d,08001h
    je bww_wnd_user
    cmp r13d,010h
    je bww_wnd_close_request
    cmp r13d,082h
    je bww_wnd_destroy
bww_wnd_default_owned:
    mov rcx,rbx
    mov edx,r13d
    mov r8,rdi
    mov r9,r12
    call DefWindowProcW
    dec DWORD PTR [rsi+136]
    jmp bww_wnd_done
bww_wnd_user:
    inc QWORD PTR [rsi+96]
    mov QWORD PTR [rsi+104],rdi
    mov QWORD PTR [rsi+112],r12
    xor eax,eax
    dec DWORD PTR [rsi+136]
    jmp bww_wnd_done
bww_wnd_close_request:
    mov DWORD PTR [rsi+56],1
    xor eax,eax
    dec DWORD PTR [rsi+136]
    jmp bww_wnd_done
bww_wnd_destroy:
    mov rcx,rbx
    mov edx,-21
    xor r8d,r8d
    call SetWindowLongPtrW
    mov QWORD PTR [rsi+32],0
    inc QWORD PTR [rsi+72]
    jmp bww_wnd_default_owned
bww_wnd_create:
    test r12,r12
    jz bww_wnd_reject
    mov rsi,QWORD PTR [r12]
    mov rcx,rsi
    call bww_check
    test eax,eax
    jnz bww_wnd_reject
    cmp DWORD PTR [rsi+12],1
    jne bww_wnd_reject
    cmp DWORD PTR [rsi+20],1
    jne bww_wnd_reject
    cmp QWORD PTR [rsi+32],0
    jne bww_wnd_reject
    xor ecx,ecx
    call SetLastError
    mov rcx,rbx
    mov edx,-21
    mov r8,rsi
    call SetWindowLongPtrW
    test rax,rax
    jnz bww_wnd_reject
    call GetLastError
    test eax,eax
    jnz bww_wnd_reject
    mov QWORD PTR [rsi+32],rbx
    inc QWORD PTR [rsi+64]
    mov eax,1
    jmp bww_wnd_done
bww_wnd_reject:
    xor eax,eax
    jmp bww_wnd_done
bww_wnd_default_unowned:
    mov rcx,rbx
    mov edx,r13d
    mov r8,rdi
    mov r9,r12
    call DefWindowProcW
bww_wnd_done:
    add rsp,48
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
boom_win32_window_proc ENDP
