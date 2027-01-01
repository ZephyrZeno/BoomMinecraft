"""Extend the current normal Module provider without inventing Java objects.

The caller must seal the original provider/Class-pool source and current graph.
Static module/package keys remain unchanged. Reserved dynamic module roots are
part of the canonical JCLS span; registry entries publish only after validation.
"""
import re


def replace(text,before,after,edits):
    if text.count(before)!=1:raise ValueError('Unique module source boundary required: '+before[:70])
    edits.append(dict(before=before,after=after));return text.replace(before,after)


def restore(text,proof):
    for edit in reversed(proof['edits']):
        if text.count(edit['after'])!=1:raise ValueError('Unique inverse module source boundary required')
        text=text.replace(edit['after'],edit['before'])
    return text


def class_pool(previous,static_count,capacity=128):
    if type(static_count)is not int or not 0<static_count<capacity<=128:raise ValueError('Bounded module capacity required')
    rows=re.findall(r'(?m)^ DWORD (\d+),(\d+),'+str(static_count)+r',1$',previous)
    if len(rows)!=1:raise ValueError('Current JCLS module header required')
    mask,loaders=map(int,rows[0]);edits=[];text=previous
    text=replace(text,f' DWORD {mask},{loaders},{static_count},1\n',f' DWORD {mask},{loaders},{capacity},1\n',edits)
    match=re.search(r'(?m)^boom_java_class_root_count QWORD (\d+)$',text)
    if not match:raise ValueError('Current contiguous JCLS root count required')
    roots=int(match[1]);text=replace(text,match[0],f'boom_java_class_root_count QWORD {roots+capacity-static_count}',edits)
    start=text.index('boom_java_class_module_loaders LABEL DWORD\n');end=start+len('boom_java_class_module_loaders LABEL DWORD\n')
    for _ in range(static_count):
        m=re.match(r' DWORD (\d+)\n',text[end:])
        if not m or int(m[1])>=loaders:raise ValueError('Exact original module-loader prefix required')
        end+=len(m[0])
    old=text[start:end];new='.data\nALIGN 8\n'+old+f' DWORD {capacity-static_count} DUP(0FFFFFFFFh)\n.const\n'
    text=replace(text,old,new,edits)
    text=replace(text,f'boom_java_class_module_roots QWORD {static_count} DUP(?)',f'boom_java_class_module_roots QWORD {capacity} DUP(?)',edits)
    proof=dict(verified=True,edits=edits,static_module_prefix=static_count,module_capacity=capacity,added_root_cells=capacity-static_count,old_root_count=roots,new_root_count=roots+capacity-static_count,original_JCLS_ABI=1,old_type_loader_module_IDs_unchanged=True,source_only=True)
    if restore(text,proof)!=previous:raise ValueError('Whole Class-pool source inverse differs')
    return text,proof


def provider(previous,kernel,static_count,static_packages):
    if not 0<static_count<128 or static_packages<0:raise ValueError('Explicit original module/package prefix required')
    for literal in(f'JMD_COUNT TEXTEQU <{static_count}>',f'JMD_PACKAGE_COUNT TEXTEQU <{static_packages}>'):
        if previous.count(literal)!=1:raise ValueError('Exact current provider aliases required')
    edits=[];text=previous
    text=replace(text,'boom_module_definitions_rows BYTE JMD_COUNT*64 DUP(?)','boom_module_definitions_rows BYTE 128*64 DUP(?)',edits)
    text=replace(text,'boom_module_definitions_package_states BYTE JMD_PACKAGE_COUNT*32 DUP(?)','boom_module_definitions_package_states BYTE (JMD_PACKAGE_COUNT+(128-JMD_COUNT)*64)*32 DUP(?)',edits)
    if 'IFDEF BOOM_DYNAMIC_MODULES' in text:
        # Current assembly shares the same routing with the automatic client.
        guards=(
            ' cmp DWORD PTR [rax+88],128\nELSE\n cmp DWORD PTR [rax+88],JMD_COUNT\nENDIF\n jne jmd_service_bad',
            ' jae jdy_define_call\nELSE\n jae jmd_service_gap',
            ' jne jdy_define_call\nELSE\n jne jmd_service_gap',
            ' call boom_dynamic_modules_define\n',' call jdy_lookup\n',' call jdy_package\n',
            'jmd_missing_static_name:\n',
        )
        if any(text.count(item)!=1 for item in guards) or 'BOOM_DYNAMIC_MODULES EQU' in text:
            raise ValueError('Incomplete or already active dynamic module routing')
        alias=f'JMD_COUNT TEXTEQU <{static_count}>'
        text=replace(text,alias,'BOOM_DYNAMIC_MODULES EQU 1\n'+alias,edits)
    else:
        text=_legacy_routes(text,edits)
    if not text.rstrip().endswith('END'):raise ValueError('Complete provider compilation unit required')
    tail=text[text.rfind('\nEND'):];text=replace(text,tail,'\n'+kernel+'\nEND\n',edits)
    proof=dict(verified=True,edits=edits,static_module_count=static_count,static_package_count=static_packages,dynamic_module_first=static_count,module_capacity=128,dynamic_packages_per_module=64,canonical_JCLS_Module_roots=True,original_static_error_and_binding_paths_retained=True,source_only=True)
    if restore(text,proof)!=previous:raise ValueError('Whole provider source inverse differs')
    return text,proof


def _legacy_routes(text,edits):
    """Retain replay of sealed provider sources built before the assembly switch."""
    text=replace(text,' cmp DWORD PTR [rax+88],JMD_COUNT\n jne jmd_service_bad\n',' cmp DWORD PTR [rax+88],128\n jne jmd_service_bad\n',edits)
    text=replace(text,'jmd_define_find:\n cmp r15d,JMD_COUNT\n jae jmd_service_gap\n','jmd_define_find:\n cmp r15d,JMD_COUNT\n jae jdy_define_call\n',edits)
    text=replace(text,'jmd_define_loader_ready:\n mov rdx,QWORD PTR [rsp+72]\n cmp eax,DWORD PTR [rdx+12]\n jne jmd_service_gap\n','jmd_define_loader_ready:\n mov rdx,QWORD PTR [rsp+72]\n cmp eax,DWORD PTR [rdx+12]\n jne jdy_define_call\n',edits)
    hook='''jdy_define_call:
 mov rcx,rbx
 mov rdx,r12
 mov r8,rsi
 call boom_dynamic_modules_define
 mov rdi,rdx
 test rdi,rdi
 jz jmd_service_done
 mov rcx,QWORD PTR [rdi]
 mov QWORD PTR [rsp+80],rcx
 cmp DWORD PTR [rbx],0
 jne jmd_service_done
 cmp QWORD PTR [rbx+16],0
 jne jmd_service_done
 cmp eax,-1
 je jmd_service_done
 cmp eax,-2
 je jdy_define_error_text
 mov DWORD PTR [rsp+136],eax
 jmp jmd_service_error
jdy_define_error_text:
 mov eax,DWORD PTR [rdi+16]
 mov DWORD PTR [rsp+140],eax
 lea r8,[rdi+83008]
 mov r9d,DWORD PTR [rdi+20]
 jmp jmd_service_make_error
'''
    text=replace(text,'jmd_define_found:\n',hook+'jmd_define_found:\n',edits)
    text=replace(text,'jmd_lookup_loader_unnamed:\n','jmd_lookup_loader_unnamed:\n mov rcx,rdi\n call jdy_lookup\n test eax,eax\n jns jmd_lookup_done\n cmp DWORD PTR [rbx],0\n jne jmd_lookup_no\n',edits)
    text=replace(text,' mov rdi,rcx\n mov eax,edx\n shl rax,5\n add rax,QWORD PTR [rsi+32]\n',' mov rdi,rcx\n cmp edx,JMD_COUNT\n jb jdy_static_package\n call jdy_package\n jmp jdy_package_return\njdy_static_package:\n mov eax,edx\n shl rax,5\n add rax,QWORD PTR [rsi+32]\n',edits)
    text=replace(text,'jmd_package_no:\n mov eax,-1\njmd_package_done:\n','jmd_package_no:\n mov eax,-1\njmd_package_done:\njdy_package_return:\n',edits)
    return text


def capacity_consumer(previous,kind):
    """Retain static lookup/unnamed identities while admitting reserved roots."""
    edits=[]
    if kind=='builtin_lookup':
        before=' mov eax,DWORD PTR [r10+96]\n cmp eax,DWORD PTR [r9+88]\n jne jfn_lcfg_bad\n'
        after=' mov eax,DWORD PTR [r10+96]\n cmp eax,DWORD PTR [r9+88]\n ja jfn_lcfg_bad\n cmp DWORD PTR [r9+88],128\n ja jfn_lcfg_bad\n'
    elif kind=='boot_unnamed':
        before=' cmp DWORD PTR [rdi+88],BUN_MODULES\n jne bun_bad\n'
        after=' cmp DWORD PTR [rdi+88],BUN_MODULES\n jb bun_bad\n cmp DWORD PTR [rdi+88],128\n ja bun_bad\n'
    else:raise ValueError('Explicit current module-capacity consumer required')
    text=replace(previous,before,after,edits);proof=dict(verified=True,edits=edits,consumer=kind,static_keys_and_IDs_unchanged=True,module_capacity_max=128,source_only=True)
    if restore(text,proof)!=previous:raise ValueError('Whole capacity consumer inverse differs')
    return text,proof
