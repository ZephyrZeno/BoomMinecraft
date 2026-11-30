; Controlled native-test fault delegates. NEVER a delivery runtime input.
; Actual Vulkan calls still use the production dispatch and real GPU resources.
option casemap:none
PUBLIC boom_vulkan_fixture_configure
PUBLIC boom_vulkan_fixture_wait
PUBLIC boom_vulkan_fixture_map_lost
PUBLIC boom_vulkan_fixture_bind
PUBLIC boom_vulkan_fixture_present_host_OOM
PUBLIC boom_vulkan_fixture_present_device_OOM
.data
fixture_real_wait QWORD 0
fixture_wait_ordinal DWORD 0
fixture_wait_count DWORD 0
fixture_bind_budget DWORD 0
.code
; RCX real vkWaitForFences, EDX fail-on-call ordinal (0 disables), R8D bind budget.
boom_vulkan_fixture_configure PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov fixture_real_wait,rcx
 mov fixture_wait_ordinal,edx
 mov fixture_wait_count,0
 mov fixture_bind_budget,r8d
 add rsp,40
 ret
boom_vulkan_fixture_configure ENDP
boom_vulkan_fixture_wait PROC
 inc fixture_wait_count
 mov eax,fixture_wait_count
 cmp eax,fixture_wait_ordinal
 je fixture_wait_timeout
 jmp QWORD PTR fixture_real_wait
fixture_wait_timeout:
 mov eax,2
 ret
boom_vulkan_fixture_wait ENDP
; Only used after a real completed submit. Simulates a lost result, not real loss.
boom_vulkan_fixture_map_lost PROC
 mov eax,-4
 ret
boom_vulkan_fixture_map_lost ENDP
; Explicitly un-enqueued present results. Actual preceding rendering is complete.
boom_vulkan_fixture_present_host_OOM PROC
 mov eax,-1
 ret
boom_vulkan_fixture_present_host_OOM ENDP
boom_vulkan_fixture_present_device_OOM PROC
 mov eax,-2
 ret
boom_vulkan_fixture_present_device_OOM ENDP
; Isolated partial-open variant replaces EXACTLY ONE call to vkBindImageMemory.
; RBX is the original kernel's owner at this source-bound call. All other calls,
; image allocation/destruction and memory frees remain real production ASM.
boom_vulkan_fixture_bind PROC
 cmp fixture_bind_budget,0
 je fixture_bind_real
 dec fixture_bind_budget
 mov eax,-2
 ret
fixture_bind_real:
 jmp QWORD PTR [rbx+1280+296]
boom_vulkan_fixture_bind ENDP
END
