; Run the reader with the runtime's real heap, packed objects and memory owner.
option casemap:none
EXTERN ExitProcess:PROC
EXTERN boom_heap_create:PROC
EXTERN boom_heap_destroy:PROC
EXTERN boom_heap_alloc:PROC
EXTERN boom_heap_contains:PROC
EXTERN boom_object_new:PROC
EXTERN boom_object_check:PROC
.data
ALIGN 16
boom_main_native_memory_owner BYTE 128 DUP(0)
job BYTE 128 DUP(0)
ctx BYTE 32 DUP(0)
args QWORD 0,0,0
boom_jna_dispatch_module DWORD 2,10004h
 QWORD 1
 BYTE 28 DUP(0)
 DWORD 1
boom_heap_ptr QWORD 0
JWR_MEMORY DWORD 04F424A43h,2
 QWORD 24
 DWORD 1,3
JWR_STRING_MEMORY DWORD 04F424A43h,2
 QWORD 32
 DWORD 2,4
JWR_POINTER DWORD 04F424A43h,2
 QWORD 8
 DWORD 0,1
JWR_STRING DWORD 04F424A43h,2
 QWORD 14
 DWORD 1,4
stage DWORD 1
.code
include native_memory_owner64.asm.inc
include jna_wide_read.asm.inc

NEW_RECEIVER MACRO layout
 mov rcx,boom_heap_ptr
 lea rdx,layout
 lea r8,ctx
 call boom_object_new
 test rax,rax
 jz failed
 mov QWORD PTR [args],rax
ENDM

READ_WIDE MACRO expected
 inc stage
 lea rcx,ctx
 lea rdx,args
 lea r8,boom_jna_dispatch_module
 mov r9d,1
 call boom_jna_wide_read_service
 cmp DWORD PTR [ctx],expected
 jne failed
 mov DWORD PTR [ctx],0
 IF expected NE 0
  test rax,rax
  jnz failed
 ENDIF
ENDM

CHECK_STRING MACRO coder,bytes
 READ_WIDE 0
 test rax,rax
 jz failed
 lea rdx,JWR_STRING
 cmp [rax-8],rdx
 jne failed
 cmp BYTE PTR [rax+12],coder
 jne failed
 cmp DWORD PTR [rax+8],0
 jne failed
 cmp BYTE PTR [rax+13],0
 jne failed
 mov rax,[rax]
 test rax,rax
 jz failed
 cmp QWORD PTR [rax-16],bytes
 jne failed
 cmp QWORD PTR [rax-8],264
 jne failed
ENDM

.code
PUBLIC check_wide
check_wide PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov ecx,65536
 call boom_heap_create
 test rax,rax
 jz failed
 mov boom_heap_ptr,rax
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
 mov QWORD PTR [args+8],rbx
 NEW_RECEIVER JWR_MEMORY
 mov [rax+8],rbx
 mov QWORD PTR [rax+16],16
 ; Embedded zero, Latin-1 upper bound and the empty string.
 mov QWORD PTR [rbx],0
 mov DWORD PTR [rbx],00FF0041h
 mov WORD PTR [rbx+6],04E2Dh
 CHECK_STRING 0,2
 cmp WORD PTR [rax],0FF41h
 jne failed
 mov QWORD PTR [args+16],4
 CHECK_STRING 0,0
 ; Unaligned UTF-16, including a surrogate pair.
 mov rax,0DE00D83D4E2D0041h
 mov [rbx+1],rax
 mov WORD PTR [rbx+9],0
 mov QWORD PTR [args+16],1
 CHECK_STRING 1,8
 mov rdx,0DE00D83D4E2D0041h
 cmp [rax],rdx
 jne failed
 ; A partial terminator may not reach beyond the Java bound.
 mov rax,QWORD PTR [args]
 mov QWORD PTR [rax+16],10
 READ_WIDE 20
 mov QWORD PTR [args+16],9
 READ_WIDE 20
 mov QWORD PTR [args+16],-1
 READ_WIDE 7
 mov QWORD PTR [args+16],0
 inc QWORD PTR [args+8]
 READ_WIDE 7
 dec QWORD PTR [args+8]
 NEW_RECEIVER JWR_STRING_MEMORY
 mov [rax+16],rbx
 mov QWORD PTR [rax+24],16
 mov QWORD PTR [args+16],7
 CHECK_STRING 1,2
 cmp WORD PTR [rax],0DE00h
 jne failed
 ; Pointer without a Java capacity. Resolve the whole prefix through
 ; checked reads, then copy under a single read lease.
 NEW_RECEIVER JWR_POINTER
 lea rdx,[rbx+9]
 mov [rax],rdx
 mov QWORD PTR [args+8],rdx
 mov QWORD PTR [args+16],-8
 CHECK_STRING 1,8
 mov rdx,0DE00D83D4E2D0041h
 cmp [rax],rdx
 jne failed
 mov WORD PTR [rbx+14],-1
 mov QWORD PTR [args+16],5
 READ_WIDE 20
 mov QWORD PTR [args+16],0
 mov QWORD PTR [args+8],rbx
 NEW_RECEIVER JWR_MEMORY
 mov [rax+8],rbx
 mov QWORD PTR [rax+16],16
 ; Reject an overlapping writer, and later the same freed address.
 lea rcx,job
 mov [rcx+8],rbx
 mov DWORD PTR [rcx+68],2
 mov DWORD PTR [rcx+72],8
 call boom_native_memory_service
 test eax,eax
 jnz failed
 READ_WIDE 20
 lea rcx,job
 mov DWORD PTR [rcx+68],0
 mov DWORD PTR [rcx+72],9
 call boom_native_memory_service
 test eax,eax
 jnz failed
 lea rcx,job
 mov [rcx+8],rbx
 mov QWORD PTR [rcx+16],0
 mov DWORD PTR [rcx+72],2
 call boom_native_memory_service
 test eax,eax
 jnz failed
 READ_WIDE 20
 mov QWORD PTR [args],0
 READ_WIDE 4
 inc stage
 cmp jwr_completed,5
 jne failed
 cmp jwr_rejected,8
 jne failed
 cmp jwr_latin,2
 jne failed
 cmp jwr_utf16,3
 jne failed
 cmp jwr_empty,1
 jne failed
 cmp jwr_unterminated,1
 jne failed
 cmp jwr_borrowed,6
 jne failed
 cmp jwr_released,6
 jne failed
 cmp jwr_units,11
 jne failed
 cmp jwr_pointer_scans,2
 jne failed
 cmp jwr_release_errors,0
 jne failed
 lea rcx,boom_main_native_memory_owner
 call boom_native_memory_close
 test eax,eax
 jnz failed
 mov rcx,boom_heap_ptr
 call boom_heap_destroy
 test eax,eax
 jz failed
 xor ecx,ecx
 call ExitProcess
failed:
 mov ecx,stage
 call ExitProcess
check_wide ENDP
END
