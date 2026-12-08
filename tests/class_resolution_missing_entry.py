"""Post-game-call ASM fixture for the real bridge and original Java callbacks.

Qualification=1 is explicit fixture-only metadata for testing the construction
contract. It is never a production loader-profile proof or a game admission.
All constructor, synchronization, allocation and exception publication work
uses the actual image/runtime; no callback, heap or Java field is substituted.
"""


def need(value, message):
    if not value: raise ValueError(message)


def project_entry(previous):
    marker = ' call boom_vm_call_game_main\n test eax,eax\n'
    hook = (' call boom_vm_call_game_main\n mov QWORD PTR [boom_missing_fixture_main_result],rax\n'
            ' call boom_missing_fixture\n mov rax,QWORD PTR [boom_missing_fixture_main_result]\n test eax,eax\n')
    imports = 'EXTERN boom_missing_fixture_main_result:QWORD\nEXTERN boom_missing_fixture:PROC\n'
    need(previous.count(marker) == previous.count('option casemap:none\n') == 1, 'Actual entry call boundary differs')
    text = previous.replace('option casemap:none\n', 'option casemap:none\n' + imports, 1).replace(marker, hook, 1)
    need(text.replace(hook, marker, 1).replace(imports, '', 1) == previous, 'Whole entry Source inverse')
    return text, dict(verified=True, complete_Source_inverse=True, previous_game_call_retained=True,
                      return_value_preserved=True, original_Main_Context_writes=False,
                      separate_fixture_Context=True, before=marker, after=hook, imports=imports)


def assembly(plan, callbacks):
    need(plan['schema'] == 'original_replay_missing_Class_bindings_v1' and plan['verified']
         and plan['closed_source_profile_qualified'] == 0 and not plan['production_profile_bound'],
         'Unqualified original binding plan required')
    need(len(plan['rows48']) == 3 and len(plan['shims']) == 8 and plan['actual_original_call_sites'] == 12,
         'Exact 12-call original replay fixture scope')
    for key in ['CNFE_String', 'NCDFE_String', 'Throwable_initCause', 'Throwable_getCause', 'Throwable_getMessage']:
        need(isinstance(callbacks[key]['method_id'], int), 'Original normal callback UID required')
    need(callbacks['Throwable_initCause']['access'] == 0x21, 'Original synchronized normal entry required')
    cases = []
    for shim in plan['shims']:
        for site in shim['original_sites']:
            cases.append(dict(UID=site['UID'], PC=site['PC'], row=shim['row'], loader=2,
                              entry=shim['label'], pool='qualified', pending=0, force_null_opaque=False,
                              before_kind=0, expected_kind=16, positive=True))
    cases.sort(key=lambda r: (r['UID'], r['PC']))
    null = dict(cases[0], force_null_opaque=True)
    cases.append(null)
    for name, kind, pool, pending, loader, before_kind in [
        ('existing_kind', 9, 'null', 0, 2, 9),
        ('high_only_pending', 0, 'null', 0x100000000, 2, 0),
        ('unqualified_profile', 20, 'profile0', 0, 2, 0),
        ('unqualified_row', 20, 'row0', 0, 2, 0),
        ('unknown_loader', 20, 'qualified', 0, 3, 0),
        ('wrong_epoch', 20, 'epoch', 0, 2, 0),
        ('out_of_bounds_name', 7, 'bounds', 0, 2, 0),
        ('unbound_heap', 20, 'heap0', 0, 2, 0),
    ]:
        cases.append(dict(UID=cases[0]['UID'], PC=cases[0]['PC'], row=0, loader=loader,
                          entry='boom_class_resolution_missing', pool=pool, pending=pending,
                          force_null_opaque=False, before_kind=before_kind, expected_kind=kind,
                          positive=False, negative_case=name))
    size = 128 + len(cases) * 448
    symbols = ['boom_vm_entry_context', 'boom_heap_ptr', 'boom_java_platform_properties_pool',
               'boom_class4680', 'boom_class4499', 'boom_layout4499', 'boom_class4583', 'boom_layout4583',
               'boom_runtime_type_map', 'boom_t4737']
    procs = ['boom_class_resolution_missing', 'boom_heap_contains', 'boom_object_check',
             'CreateFileW', 'WriteFile', 'CloseHandle',
             'boom_m' + str(callbacks['Throwable_getCause']['method_id']),
             'boom_m' + str(callbacks['Throwable_getMessage']['method_id'])]
    procs += [shim['label'] for shim in plan['shims']]
    text = 'option casemap:none\n' + ''.join('EXTERN ' + s + ':BYTE\n' for s in symbols)
    text += ''.join('EXTERN ' + s + ':PROC\n' for s in procs)
    text += ''.join('EXTERN boom_m' + str(callbacks[key]['method_id']) + ':PROC\n'
                    for key in ['CNFE_String', 'NCDFE_String', 'Throwable_initCause'])
    text += '''.data?
ALIGN 8
PUBLIC boom_missing_fixture_main_result
boom_missing_fixture_main_result QWORD ?
missing_fixture_context QWORD 4 DUP(?)
missing_fixture_read_context QWORD 4 DUP(?)
missing_fixture_argv QWORD 2 DUP(?)
'''
    text += f'missing_fixture_report BYTE {size} DUP(?)\n.const\nALIGN 8\n'
    text += 'missing_fixture_digest BYTE 32 DUP(1)\n'
    text += 'missing_fixture_units LABEL WORD\n'
    for at in range(0, len(plan['UTF16_units']), 16):
        text += ' WORD ' + ','.join(map(str, plan['UTF16_units'][at:at+16])) + '\n'
    for variant in ['qualified', 'row0', 'epoch', 'bounds']:
        text += f'ALIGN 8\nmissing_fixture_rows_{variant} LABEL BYTE\n'
        for i, row in enumerate(plan['rows48']):
            offset = len(plan['UTF16_units']) + 1 if variant == 'bounds' and i == 0 else row['internal_offset']
            qualification = 0 if variant == 'row0' and i == 0 else 1
            epoch = 2 if variant == 'epoch' and i == 0 else 1
            text += (f' DWORD {offset},{row["internal_length"]},{row["binary_offset"]},{row["binary_length"]}\n'
                     f' DWORD 2,{qualification}\n QWORD {epoch},OFFSET missing_fixture_digest,0\n')
    for variant in ['qualified', 'profile0', 'row0', 'epoch', 'bounds', 'heap0']:
        label = 'boom_class_resolution_missing_pool' if variant == 'qualified' else 'missing_fixture_pool_' + variant
        text += 'ALIGN 8\n' + ('PUBLIC ' + label + '\n' if variant == 'qualified' else '')
        text += label + f' DWORD 04D434C52h,1,192,{len(plan["rows48"])}\n QWORD 1\n'
        text += ' QWORD ' + ('0' if variant == 'heap0' else 'OFFSET boom_heap_ptr') + '\n'
        text += ' QWORD OFFSET boom_java_platform_properties_pool,OFFSET boom_class4680\n'
        text += f' QWORD OFFSET boom_class4499,OFFSET boom_layout4499,OFFSET boom_m{callbacks["CNFE_String"]["method_id"]}\n'
        text += f' QWORD OFFSET boom_class4583,OFFSET boom_layout4583,OFFSET boom_m{callbacks["NCDFE_String"]["method_id"]}\n'
        text += f' QWORD OFFSET boom_m{callbacks["Throwable_initCause"]["method_id"]},OFFSET boom_runtime_type_map,OFFSET boom_t4737\n'
        rows = variant if variant in ['row0', 'epoch', 'bounds'] else 'qualified'
        text += f' QWORD OFFSET missing_fixture_rows_{rows},OFFSET missing_fixture_units\n'
        text += f' DWORD {len(plan["UTF16_units"])},{0 if variant == "profile0" else 1}\n'
        text += ' QWORD OFFSET missing_fixture_digest\n QWORD 5 DUP(0)\n'
    text += 'ALIGN 8\nmissing_fixture_cases LABEL BYTE\n'
    for case in cases:
        pool = '0' if case['pool'] == 'null' else ('OFFSET boom_class_resolution_missing_pool' if case['pool'] == 'qualified'
                                                      else 'OFFSET missing_fixture_pool_' + case['pool'])
        text += f' DWORD {case["UID"]},{case["PC"]},{case["row"]},{case["loader"]}\n'
        text += f' QWORD OFFSET {case["entry"]},{pool},{case["pending"]},{int(case["force_null_opaque"])}\n'
        text += f' DWORD {case["before_kind"]},{case["expected_kind"]},{int(case["positive"])},0\n'
    text += 'missing_fixture_filename WORD ' + ','.join(str(ord(c)) for c in 'missing-class-construction.bin') + ',0\n'
    text += '''.code
; Read-only source String observation. Offsets come from the actual JSPL pool.
; RCX=oop, RDX=out WORD[64], R8=separate clean Context32; RAX=unit count.
missing_fixture_read_string PROC FRAME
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
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rdi,rcx
 mov rsi,rdx
 mov rbx,r8
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mf_string_bad
 lea r12,boom_java_platform_properties_pool
 mov r12,QWORD PTR [r12+24]
 mov rcx,rdi
 mov rdx,QWORD PTR [r12+40]
 mov r8,rbx
 call boom_object_check
 test rax,rax
 jz mf_string_zero
 mov eax,DWORD PTR [r12+52]
 movzx r13d,BYTE PTR [rdi+rax]
 cmp r13d,1
 ja mf_string_bad
 mov eax,DWORD PTR [r12+48]
 mov rdi,QWORD PTR [rdi+rax]
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rdi
 call boom_heap_contains
 test eax,eax
 jz mf_string_bad
 cmp QWORD PTR [rdi-8],264
 jne mf_string_bad
 cmp DWORD PTR [rdi-20],0
 jne mf_string_bad
 mov rax,QWORD PTR [rdi-16]
 cmp rax,128
 ja mf_string_bad
 test r13d,r13d
 jz mf_string_len
 test al,1
 jnz mf_string_bad
 shr eax,1
mf_string_len:
 cmp eax,64
 ja mf_string_bad
 xor edx,edx
mf_string_copy:
 cmp edx,eax
 jae mf_string_done
 test r13d,r13d
 jnz mf_string_word
 movzx ecx,BYTE PTR [rdi+rdx]
 jmp mf_string_store
mf_string_word:
 movzx ecx,WORD PTR [rdi+rdx*2]
mf_string_store:
 mov WORD PTR [rsi+rdx*2],cx
 inc edx
 jmp mf_string_copy
mf_string_bad:
 mov DWORD PTR [rbx],7
mf_string_zero:
 xor eax,eax
mf_string_done:
 add rsp,32
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
missing_fixture_read_string ENDP
PUBLIC boom_missing_fixture
boom_missing_fixture PROC FRAME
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
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,64
 .allocstack 64
 .endprolog
 lea rbx,missing_fixture_report
 mov DWORD PTR [rbx],046434C52h
 mov DWORD PTR [rbx+4],1
'''
    text += f' mov DWORD PTR [rbx+8],{size}\n mov DWORD PTR [rbx+12],{len(cases)}\n'
    text += ''' mov DWORD PTR [rbx+80],1
 lea r10,boom_vm_entry_context
 xor ecx,ecx
mf_main_before:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+16],rax
 add ecx,8
 cmp ecx,32
 jb mf_main_before
 xor r12d,r12d
 lea r13,missing_fixture_cases
 lea r14,[rbx+128]
mf_case:
 mov DWORD PTR [r14],r12d
 mov eax,DWORD PTR [r13+8]
 mov DWORD PTR [r14+4],eax
 mov eax,DWORD PTR [r13+12]
 mov DWORD PTR [r14+8],eax
 mov eax,DWORD PTR [r13+52]
 mov DWORD PTR [r14+12],eax
 lea rsi,missing_fixture_context
 mov eax,DWORD PTR [r13+48]
 mov DWORD PTR [rsi],eax
 mov eax,DWORD PTR [r13+4]
 mov DWORD PTR [rsi+4],eax
 mov eax,DWORD PTR [r13]
 mov DWORD PTR [rsi+8],eax
 ; This is a true top-level Java entry, not a fabricated nested trace lease.
 mov DWORD PTR [rsi+12],0
 mov rax,QWORD PTR [r13+32]
 mov QWORD PTR [rsi+16],rax
 mov rax,QWORD PTR [boom_vm_entry_context+24]
 cmp QWORD PTR [r13+40],0
 je mf_opaque_ready
 xor eax,eax
mf_opaque_ready:
 mov QWORD PTR [rsi+24],rax
 xor ecx,ecx
mf_before:
 mov rax,QWORD PTR [rsi+rcx]
 mov QWORD PTR [r14+rcx+16],rax
 add ecx,8
 cmp ecx,32
 jb mf_before
 mov rcx,rsi
 mov rdx,QWORD PTR [r13+24]
 mov r8d,DWORD PTR [r13+8]
 mov r9d,DWORD PTR [r13+12]
 call QWORD PTR [r13+16]
 mov QWORD PTR [r14+80],rax
 xor ecx,ecx
mf_after:
 mov rax,QWORD PTR [rsi+rcx]
 mov QWORD PTR [r14+rcx+48],rax
 add ecx,8
 cmp ecx,32
 jb mf_after
 cmp DWORD PTR [rsi],16
 jne mf_next
 mov r15,QWORD PTR [rsi+16]
 test r15,r15
 jz mf_next
 lea rdi,missing_fixture_read_context
 xor eax,eax
 mov QWORD PTR [rdi],rax
 mov QWORD PTR [rdi+8],rax
 mov QWORD PTR [rdi+16],rax
 mov rax,QWORD PTR [boom_vm_entry_context+24]
 mov QWORD PTR [rdi+24],rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mf_read_done
 mov rax,QWORD PTR [r15-8]
 mov QWORD PTR [r14+88],rax
 mov rcx,r15
 lea rdx,boom_layout4583
 mov r8,rdi
 call boom_object_check
 test rax,rax
 jz mf_read_done
 mov QWORD PTR [missing_fixture_argv],r15
 mov rcx,rdi
 lea rdx,missing_fixture_argv
'''
    text += f' call boom_m{callbacks["Throwable_getCause"]["method_id"]}\n'
    text += ''' cmp DWORD PTR [rdi],0
 jne mf_read_done
 cmp QWORD PTR [rdi+16],0
 jne mf_read_done
 mov QWORD PTR [r14+96],rax
 mov r15,rax
 test r15,r15
 jz mf_read_done
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,r15
 call boom_heap_contains
 test eax,eax
 jz mf_read_done
 mov rax,QWORD PTR [r15-8]
 mov QWORD PTR [r14+104],rax
 mov rcx,r15
 lea rdx,boom_layout4499
 mov r8,rdi
 call boom_object_check
 test rax,rax
 jz mf_read_done
 mov rax,QWORD PTR [rsi+16]
 mov QWORD PTR [missing_fixture_argv],rax
 mov rcx,rdi
 lea rdx,missing_fixture_argv
'''
    text += f' call boom_m{callbacks["Throwable_getMessage"]["method_id"]}\n'
    text += ''' cmp DWORD PTR [rdi],0
 jne mf_read_done
 cmp QWORD PTR [rdi+16],0
 jne mf_read_done
 mov rcx,rax
 lea rdx,[r14+160]
 mov r8,rdi
 call missing_fixture_read_string
 mov DWORD PTR [r14+144],eax
 cmp DWORD PTR [rdi],0
 jne mf_read_done
 mov QWORD PTR [missing_fixture_argv],r15
 mov rcx,rdi
 lea rdx,missing_fixture_argv
'''
    text += f' call boom_m{callbacks["Throwable_getMessage"]["method_id"]}\n'
    text += ''' cmp DWORD PTR [rdi],0
 jne mf_read_done
 cmp QWORD PTR [rdi+16],0
 jne mf_read_done
 mov rcx,rax
 lea rdx,[r14+288]
 mov r8,rdi
 call missing_fixture_read_string
 mov DWORD PTR [r14+148],eax
mf_read_done:
 xor ecx,ecx
mf_read_context:
 mov rax,QWORD PTR [rdi+rcx]
 mov QWORD PTR [r14+rcx+112],rax
 add ecx,8
 cmp ecx,32
 jb mf_read_context
mf_next:
 add r13,64
 add r14,448
 inc r12d
'''
    text += f' cmp r12d,{len(cases)}\n jb mf_case\n'
    text += ''' lea r10,boom_vm_entry_context
 xor ecx,ecx
mf_main_after:
 mov rax,QWORD PTR [r10+rcx]
 mov QWORD PTR [rbx+rcx+48],rax
 add ecx,8
 cmp ecx,32
 jb mf_main_after
 lea rcx,missing_fixture_filename
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov DWORD PTR [rsp+32],1
 mov DWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je mf_done
 mov rsi,rax
 mov rcx,rax
 mov rdx,rbx
'''
    text += f' mov r8d,{size}\n'
    text += ''' lea r9,[rsp+56]
 mov QWORD PTR [rsp+32],0
 call WriteFile
 mov rcx,rsi
 call CloseHandle
mf_done:
 add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_missing_fixture ENDP
END
'''
    return text, dict(schema=1, cases=cases, report_bytes=size, row_bytes=448, header_bytes=128,
                      qualification_is_test_fixture_only=True, production_profile_bound=False,
                      original_callback_UIDs={k: v['method_id'] for k, v in callbacks.items()})
