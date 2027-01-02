; Windows java.base sun.nio.ch. The original IOUtil and FileDispatcherImpl
; initializers store the returned limits in their own static fields.
; Context32 RCX, Frame8 argv RDX, descriptor registration R8, operation R9D.
; Only the immutable descriptor table address is retained. No heap roots.
.data
ALIGN 8
PUBLIC boom_file_channel_pool
boom_file_channel_pool QWORD 0
.code
PUBLIC boom_file_channel_service
boom_file_channel_service PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,80
 .allocstack 80
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r9d
 test rbx,rbx
 jz fch_zero
 cmp DWORD PTR [rbx],0
 jne fch_zero
 cmp QWORD PTR [rbx+16],0
 jne fch_zero
 lea rax,boom_file_channel_pool
 cmp r8,rax
 jne fch_bad
 cmp edi,6
 ja fch_bad
 test edi,edi
 jnz fch_registered
 ; IOUtil.initIDs resolves both int fd and long handle. The class initializer
 ; registers their layout through the same descriptor pool as java.io.
 lea rcx,FCH_FD_CLASS
 mov rdx,rbx
 call boom_class_ensure32
 cmp DWORD PTR [rbx],0
 jne fch_zero
 cmp QWORD PTR [rbx+16],0
 jne fch_zero
 test eax,eax
 jnz fch_bad
 call fir_registration
 test eax,eax
 jz fch_bad
 ; fir_registration returns the validated table in RDX on success.
 xor eax,eax
 lock cmpxchg QWORD PTR [boom_file_channel_pool],rdx
 je fch_zero
 cmp rax,rdx
 jne fch_bad
 jmp fch_zero
fch_registered:
 cmp QWORD PTR [boom_file_channel_pool],0
 je fch_unregistered
 cmp edi,1
 je fch_iov_max
 cmp edi,2
 je fch_writev_max
 cmp edi,3
 je fch_granularity
 cmp edi,4
 je fch_transfer_max
 ; The descriptor setter must never write a HANDLE or the append flag.
 test rsi,rsi
 jz fch_bad
 call fir_registration
 test eax,eax
 jz fch_bad
 cmp QWORD PTR [boom_file_channel_pool],rdx
 jne fch_bad
 mov rdx,QWORD PTR [rsi]
 test rdx,rdx
 jz fch_null
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_contains
 test eax,eax
 jz fch_bad
 mov rcx,QWORD PTR [rsi]
 lea rdx,FIR_FD_LAYOUT
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz fch_zero
 cmp edi,5
 je fch_get
 mov ecx,DWORD PTR [rsi+8]
 mov DWORD PTR [rax+FIR_FD_INT],ecx
 jmp fch_zero
fch_get:
 mov eax,DWORD PTR [rax+FIR_FD_INT]
 jmp fch_done
fch_null:
 mov rcx,rbx
 lea rdx,boom_provider_file_input_pool
 mov r8d,2
 xor r9d,r9d
 call fir_throw
 jmp fch_zero
fch_iov_max:
 mov eax,16
 jmp fch_done
fch_writev_max:
 mov rax,07FFFFFFFFFFFFFFFh
 jmp fch_done
fch_granularity:
 ; x64 SYSTEM_INFO.dwAllocationGranularity is at byte 40, not dwPageSize.
 lea rcx,[rsp+32]
 call GetSystemInfo
 movsxd rax,DWORD PTR [rsp+72]
 test rax,rax
 jle fch_bad
 jmp fch_done
fch_transfer_max:
 ; Windows TransmitFile limit used by FileDispatcherImpl.
 mov eax,07FFFFFFEh
 jmp fch_done
fch_unregistered:
 mov DWORD PTR [rbx],20
 jmp fch_zero
fch_bad:
 mov DWORD PTR [rbx],7
fch_zero:
 xor eax,eax
fch_done:
 add rsp,80
 pop rdi
 pop rsi
 pop rbx
 ret
boom_file_channel_service ENDP
