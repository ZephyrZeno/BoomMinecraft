"""Acquire real supertypes through the already qualified original-JAR engine.

The new entry derives its owner/lifetime envelope from the actual archive
query. It calls the existing dependency operation, including E1 verification
and genuine delegated E2 publication, without exposing an incomplete miss as a
Java negative result. Its callers still owe current Source/COFF/PE admission.
"""
import hashlib
import re


ENTRY='boom_class_shared_archive_dependency'


def need(condition,message):
    if not condition:raise ValueError(message)


def derive_entry(previous):
    original='boom_class_shared_archive_find'
    matches=re.findall(r'(?m)^PUBLIC '+original+r'\n'+original+r' PROC FRAME\n.*?^'+original+r' ENDP\n',previous,re.S)
    need(len(matches)==1,'One complete current original archive entry required')
    before=matches[0]
    lookup=(' mov rcx,rbx\n mov rdx,r12\n mov r8d,DWORD PTR [rsp+32]\n'
        ' mov r9d,DWORD PTR [rsp+36]\n call boom_class_loading_probe\n'
        ' cmp DWORD PTR [rbx],0\n jne csar_find_done\n cmp QWORD PTR [rbx+16],0\n'
        ' jne csar_find_done\n test rax,rax\n jz csar_find_qualification\n'
        ' mov QWORD PTR [rsp+40],rax\n lock inc QWORD PTR [boom_class_shared_archive_status+32]\n'
        ' jmp csar_find_done\ncsar_find_qualification:\n mov rdx,rsi\n'
        ' mov r8d,DWORD PTR [rsp+32]\n mov r9d,DWORD PTR [rsp+36]\n'
        ' call csar_row_lookup\n test rax,rax\n jz csar_find_gap\n mov r13,rax\n')
    validate=(' mov eax,DWORD PTR [rsp+32]\n cmp eax,DWORD PTR [r12+8]\n jae csar_find_bad\n'
        ' mov eax,DWORD PTR [rsp+36]\n test eax,eax\n jz csar_find_bad\n'
        ' cmp eax,3\n jae csar_find_bad\n cmp eax,DWORD PTR [r12+16]\n jae csar_find_bad\n'
        ' mov r10,QWORD PTR [r12+32]\n mov r10,QWORD PTR [r10+56]\n'
        ' cmp QWORD PTR [r10+rax*8],0\n je csar_find_gap\n')
    acquire=' mov rcx,rbx\n mov rdx,rsi\n mov r8,r13\n call csar_acquire_row\n'
    dependency=(' mov rcx,rbx\n mov rdx,rsi\n mov r8d,DWORD PTR [rsp+32]\n'
        ' mov r9d,DWORD PTR [rsp+36]\n call csar_dependency\n')
    edits=[(lookup,validate),(acquire,dependency)]
    text=before
    for left,right in edits:
        need(text.count(left)==1,'Exact existing archive lookup/acquisition seam required')
        text=text.replace(left,right,1)
    for guard in (' call csar_pool_valid\n',' lock cmpxchg DWORD PTR [csar_control],edi\n',
        ' cmp QWORD PTR [csar_control+8],rdx\n',' cmp QWORD PTR [csar_control+16],r8\n',
        ' cmp QWORD PTR [csar_control+24],r9\n',' cmp DWORD PTR [csar_control+4],0\n',
        ' mov DWORD PTR [csar_control],0\n'):
        need(text.count(guard)==before.count(guard)>0,'Original owner/lifetime and cleanup checks required')
    text=text.replace(original,ENTRY).replace('csar_find_','csad_find_')
    restored=text.replace(ENTRY,original).replace('csad_find_','csar_find_')
    for left,right in reversed(edits):
        need(restored.count(right)==1,'Exact dependency entry inverse required');restored=restored.replace(right,left,1)
    need(restored==before,'Complete original archive owner/Frame/return envelope inverse required')
    return text,dict(verified=True,original_entry=before,edits=[dict(before=a,after=b)for a,b in edits],
        original_owner_heap_cookie_epoch_and_cleanup_retained=True,original_Frame_and_Context_guards_retained=True,
        original_dependency_operation_called=True,Class_initialization_added=False,coverage_granted=False)


def project_archive(previous,fragment):
    need(previous.endswith('END\n')and ENTRY not in previous,'Current unextended archive unit required')
    derived,proof=derive_entry(previous)
    need(fragment==derived,'Explicit ASM entry must equal the reversible current-source derivation')
    addition='\n'+fragment+'\n';text=previous.removesuffix('END\n')+addition+'END\n'
    need(text.replace(addition,'',1)==previous,'Whole old archive unit must remain exact')
    proof.update(previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),addition=addition,
        previous_PROCs_and_registered_root_banks_unchanged=True,new_mutable_state=False,new_oop_roots=0)
    return text,proof


def project_definition(previous):
    need(ENTRY not in previous,'Current definition unit must not already import dependency acquisition')
    matches=list(re.finditer(r'(?m)^cdb_dependencies_and_module PROC PRIVATE FRAME\n.*?^cdb_dependencies_and_module ENDP\n',previous,re.S))
    need(len(matches)==1,'Actual committed-parent validation procedure required');body=matches[0][0]
    before=(' mov r8d,DWORD PTR [rdx+4]\n mov r9d,DWORD PTR [rdx]\n'
        ' mov rdx,rax\n mov rcx,rbx\n call boom_class_loading_find\n')
    after=(' mov r8d,DWORD PTR [rdx+4]\n mov r9d,DWORD PTR [rdx]\n'
        ' mov rdx,rax\n mov rcx,rbx\n cmp DWORD PTR [rdi+8],0\n'
        ' je cdb_d_original_bootstrap_lookup\n mov r8d,DWORD PTR [rsp+40]\n'
        ' mov r9d,DWORD PTR [rdi+8]\n call '+ENTRY+'\n jmp cdb_d_dependency_return\n'
        'cdb_d_original_bootstrap_lookup:\n call boom_class_loading_find\n'
        'cdb_d_dependency_return:\n')
    need(body.count(before)==1,'One source-CID/current-definer dependency lookup boundary required')
    changed=body.replace(before,after,1);declaration='EXTERN '+ENTRY+':PROC\n'
    text=declaration+previous[:matches[0].start()]+changed+previous[matches[0].end():]
    need(text.removeprefix(declaration).replace(changed,body,1)==previous,'Complete current definition service inverse required')
    return text,dict(verified=True,previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),extern_prefix=declaration,
        before=before,after=after,only_changed_PROC='cdb_dependencies_and_module',
        bootstrap_lookup_unchanged=True,nonnull_dependency_uses_current_child_defining_loader=True,
        post_call_Context_and_canonical_Class_checks_unchanged=True,definition_reserve_commit_abort_and_PD_callbacks_unchanged=True,
        Class_or_ledger_state_seeded=False,coverage_granted=False,full_game_ready=False)
