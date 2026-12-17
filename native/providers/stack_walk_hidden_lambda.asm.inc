; Class-only StackWalker, after checking TracePool bounds, row alignment,
; reserved fields and flag range. RAX is MethodRow*, R11D its physical index.
; A generated frame may reach the existing hidden-frame filter only when
; it matches the source-bound table. Every successful path still validates
; the declaring type, original PC and frame shape in sw_node.
 test DWORD PTR [rax+4],128
 jnz sw_node_unsupported
 test DWORD PTR [rax+4],4
 jz sw_node_validate_type
 test DWORD PTR [rax+4],16
 jz sw_node_unsupported
 mov edx,r11d
 sub edx,SW_LAMBDA_ROW
 cmp edx,SW_LAMBDA_COUNT
 jae sw_node_unsupported
 lea r11d,[rdx+SW_LAMBDA_FIRST]
 cmp DWORD PTR [rax],r11d
 jne sw_node_bad
 lea r10,boom_stack_walk_lambda_frames
 mov r11d,DWORD PTR [r10+rdx*8]
 cmp DWORD PTR [rax+20],r11d
 jne sw_node_bad
 movzx r11d,WORD PTR [r10+rdx*8+4]
 cmp DWORD PTR [rax+16],r11d
 jne sw_node_bad
 movzx r11d,WORD PTR [r10+rdx*8+6]
 cmp DWORD PTR [rax+4],r11d
 jne sw_node_unsupported
 and r11d,0FFFFFFFEh
 cmp r11d,20
 jne sw_node_unsupported
sw_node_validate_type:
