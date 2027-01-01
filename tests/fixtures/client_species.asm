; Class A and [LA; are linked together, but neither may be found by name
; until the named class has actually been defined.
EXTERN ExitProcess:PROC
.data
ALIGN 8
ctx DWORD 8 DUP(0)
heap QWORD 1
class_rows BYTE 192 DUP(0)
classes DWORD 04A434C53h,1,0,4
 QWORD 0,OFFSET class_rows,0,0,OFFSET heap
 BYTE 52 DUP(0)
 DWORD 1
strings DWORD 04A534C50h,1
 BYTE 40 DUP(0)
 DWORD 0,8
boot DWORD 04A434254h,1,2,0
 QWORD OFFSET classes,OFFSET strings
names WORD 65,91,76,65,59
ALIGN 8
gates DWORD 4 DUP(0)
rows DWORD 0,1,65,2,1,0
 QWORD 3
 DWORD 1,4,2786091,3,3,0
 QWORD 3
pool DWORD 04A43464Eh,3,4,2
 QWORD OFFSET classes,OFFSET strings,OFFSET boot,OFFSET rows
 QWORD OFFSET init_map,OFFSET heap
 DWORD 0,8,1,0
 QWORD OFFSET names
 DWORD 5,32,16,1,1,1
 QWORD OFFSET unexpected,OFFSET gates
init_map QWORD 4 DUP(0)
 QWORD OFFSET state_a,0,0,0
state_a DWORD 0434C4153h,2,0,0,0,0,2,0
mirror QWORD 4 DUP(0)
 QWORD 0,1,264
a_name BYTE "A"
ALIGN 8
 QWORD 0,4,264
array_name BYTE "[LA;"
ALIGN 8
 QWORD 16,0
str_a QWORD OFFSET a_name,0
 QWORD 16,0
str_array QWORD OFFSET array_name,0
args QWORD 4 DUP(0)
loads DWORD 0
ensures DWORD 0
case_id DWORD 0
.code
boom_heap_contains PROC
 mov eax,1
 ret
boom_heap_contains ENDP
boom_object_check PROC
 mov rax,rcx
 ret
boom_object_check ENDP
boom_java_class_load PROC
 inc loads
 lea rax,mirror
 lea rax,[rax+r8*8]
 ret
boom_java_class_load ENDP
boom_class_ensure32 PROC
 inc ensures
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_runtime_instanceof LABEL NEAR
boom_java_class_typeid LABEL NEAR
unexpected PROC
 mov DWORD PTR [ctx],7
 xor eax,eax
 ret
unexpected ENDP

; Expected class ID 0 indicates that no mirror may be returned.
query MACRO target,operation,expected,status
 inc case_id
 mov DWORD PTR [ctx],0
 lea rax,target
 mov QWORD PTR [args],rax
 lea rcx,ctx
 lea rdx,args
 lea r8,pool
 mov r9d,operation
 call boom_java_class_lookup
 cmp DWORD PTR [ctx],status
 jne bad_result
 IF expected EQ 0
  test rax,rax
  jnz bad_result
 ELSE
  lea rdx,[mirror+8*expected]
  cmp rax,rdx
  jne bad_result
 ENDIF
ENDM

PUBLIC verify_species
verify_species PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 query str_a,1,0,0
 query str_array,1,0,0
 query str_a,0,0,16
 query str_array,0,0,16
 cmp loads,0
 jne bad_result
 mov DWORD PTR [gates+8],1
 query str_a,1,2,0
 query str_array,1,3,0
 cmp ensures,0
 jne bad_result
 mov QWORD PTR [args+8],1
 query str_array,0,3,0
 cmp ensures,0
 jne bad_result
 query str_a,0,2,0
 cmp ensures,1
 jne bad_result
 mov DWORD PTR [gates+8],2
 query str_a,1,0,7
 mov DWORD PTR [gates+8],1
 mov QWORD PTR [rows+24],5
 query str_a,1,0,7
 mov QWORD PTR [rows+24],2
 query str_a,1,0,7
 mov QWORD PTR [rows+24],3
 mov QWORD PTR [pool+120],0
 query str_a,1,0,7
 mov DWORD PTR [pool+4],2
 query str_a,1,0,7
 mov QWORD PTR [rows+24],0
 query str_a,1,2,0
 mov DWORD PTR [pool+4],1
 mov QWORD PTR [pool+112],0
 query str_a,1,2,0
 cmp loads,6
 jne bad_result
 xor ecx,ecx
 call ExitProcess
bad_result:
 mov ecx,case_id
 call ExitProcess
verify_species ENDP
@LOOKUP@
