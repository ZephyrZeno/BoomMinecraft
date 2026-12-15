; Exercise the actual native store and allocation owner with a small,
; controlled char[] provider. Production uses the original String.toCharArray.
option casemap:none
EXTERN ExitProcess:PROC
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
ctx BYTE 32 DUP(0)
args QWORD 1,0,0,0
boom_jna_dispatch_module DWORD 2,10004h
 QWORD 1
 BYTE 28 DUP(0)
 DWORD 1
boom_heap_ptr QWORD 1
JWS_STRING_LAYOUT QWORD 1
sample QWORD 0
ALIGN 8
refs DWORD 0
payload_bytes QWORD 12
payload_tag QWORD 261
chars WORD 0041h,04E2Dh,0D83Dh,0DE00h,0,00DFh

.code
boom_heap_contains PROC
 lea rax,sample
 cmp rdx,rax
 je valid_ref
 lea rax,chars
 cmp rdx,rax
 jne invalid_ref
valid_ref:
 mov eax,1
 ret
invalid_ref:
 xor eax,eax
 ret
boom_heap_contains ENDP
boom_object_check PROC
 lea rax,sample
 cmp rcx,rax
 jne wrong_object
 lea rax,JWS_STRING_LAYOUT
 cmp rdx,rax
 je checked_object
wrong_object:
 xor eax,eax
checked_object:
 ret
boom_object_check ENDP
JWS_STRING_CHARS PROC
 lea rax,sample
 cmp [rdx],rax
 jne invalid_arg
 lea rax,chars
 ret
invalid_arg:
 xor eax,eax
 ret
JWS_STRING_CHARS ENDP
include native_memory_owner64.asm.inc
include jna_wide_store.asm.inc

STORE_WIDE MACRO expected
 lea rcx,ctx
 lea rdx,args
 lea r8,boom_jna_dispatch_module
 mov r9d,1
 call boom_jna_wide_store_service
 cmp DWORD PTR [ctx],expected
 jne failed
 mov DWORD PTR [ctx],0
ENDM

.code
PUBLIC check_wide
check_wide PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 lea rcx,boom_main_native_memory_owner
 mov edx,128
 mov r8d,16
 mov r9d,4096
 call boom_native_memory_init
 test eax,eax
 jnz failed
 lea rcx,job
 lea rax,boom_main_native_memory_owner
 mov [rcx],rax
 mov QWORD PTR [rcx+16],16
 call boom_native_memory_service
 test eax,eax
 jnz failed
 mov rbx,QWORD PTR [job+40]
 test rbx,rbx
 jz failed
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+8],-1
 mov QWORD PTR [args+8],rbx
 mov QWORD PTR [args+16],1
 lea rax,sample
 mov QWORD PTR [args+24],rax
 ; Unaligned output with a surrogate pair, embedded NUL and guard bytes.
 STORE_WIDE 0
 cmp BYTE PTR [rbx],0FFh
 jne failed
 mov rax,0DE00D83D4E2D0041h
 cmp [rbx+1],rax
 jne failed
 cmp DWORD PTR [rbx+9],00DF0000h
 jne failed
 cmp WORD PTR [rbx+13],0
 jne failed
 cmp BYTE PTR [rbx+15],0FFh
 jne failed

 ; Exact-end span using a negative offset.
 lea rax,[rbx+10]
 mov QWORD PTR [args+8],rax
 mov QWORD PTR [args+16],-8
 STORE_WIDE 0
 cmp WORD PTR [rbx+2],41h
 jne failed
 cmp WORD PTR [rbx+14],0
 jne failed
 ; Empty string still writes two bytes.
 mov QWORD PTR [args+16],4
 mov payload_bytes,0
 mov DWORD PTR [rbx+12],-1
 STORE_WIDE 0
 cmp DWORD PTR [rbx+12],0FFFFh
 jne failed
 mov payload_bytes,12

 ; A span one byte short must not write a prefix.
 mov QWORD PTR [rbx],-1
 mov QWORD PTR [rbx+8],-1
 mov QWORD PTR [args+8],rbx
 mov QWORD PTR [args+16],3
 STORE_WIDE 20
 mov QWORD PTR [args+16],0
 mov payload_bytes,11
 STORE_WIDE 7
 mov payload_bytes,12
 mov payload_tag,264
 STORE_WIDE 7
 mov payload_tag,261
 mov QWORD PTR [args+24],0
 STORE_WIDE 4
 lea rax,sample
 mov QWORD PTR [args+24],rax
 mov QWORD PTR [ctx+16],1
 STORE_WIDE 0
 mov QWORD PTR [ctx+16],0
 mov QWORD PTR [args+8],-1
 mov QWORD PTR [args+16],1
 STORE_WIDE 7
 mov QWORD PTR [args+8],1
 mov QWORD PTR [args+16],-2
 STORE_WIDE 7
 mov QWORD PTR [args+8],rbx
 mov QWORD PTR [args+16],0

 ; A live reader rejects a conflicting writer.
 lea rcx,job
 mov [rcx+8],rbx
 mov DWORD PTR [rcx+68],1
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 test eax,eax
 jnz failed
 STORE_WIDE 20
 lea rcx,job
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz failed
 cmp QWORD PTR [rbx],-1
 jne failed
 cmp QWORD PTR [rbx+8],-1
 jne failed
 lea rcx,job
 mov [rcx+8],rbx
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
 STORE_WIDE 20
 cmp jws_completed,3
 jne failed
 cmp jws_borrowed,3
 jne failed
 cmp jws_released,3
 jne failed
 cmp jws_bytes,30
 jne failed
 cmp jws_rejected,8
 jne failed
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,1
 call ExitProcess
check_wide ENDP
END
