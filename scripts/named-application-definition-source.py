"""Qualify nonnull built-in-loader named definitions without execution policy4.

The common verifier preserves all raw Code/PC/handler obligations. This profile
additionally binds the real clean native request, canonical loader, dynamic
Module/package, and its actual NULL PD argument. Native reserve/commit and the
original Java ClassLoader.addClass callback remain mandatory runtime work.
"""
import hashlib
import importlib.util
from pathlib import Path

spec=importlib.util.spec_from_file_location('application_structure_common',
    Path(__file__).with_name('named-structure-definition-source.py'))
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
need=S.need


def qualify(record,template,emission,raw,capture,module):
    lid=record['class_mirror']['loader'];mid=record['class_mirror']['module']
    need(type(lid)is int and lid in(1,2)and type(mid)is int and 65<=mid<128,
         'Known nonnull built-in loader and dynamic Module required')
    need(capture['verified']is True and capture['Context_kind']==0 and capture['pending_clear']is True and
         capture['Context_or_Java_or_code_writes']is False and capture['ClassLoader_NULL']is False and
         capture['bootstrap_loader_key']==lid and capture['actual_loader_root_matches']==[lid]and
         capture['class_name']['text']==record['defined_name']and
         capture['expected_Classfile']['digest']['sha256']==hashlib.sha256(raw).hexdigest(),
         'Exact clean native Class/loader/byte request required')
    need(capture['ProtectionDomain']['oop']==capture['argv'][5]==0 and
         capture['argv'][0]==capture['ClassLoader_object']['oop']==module['loader_oop']!=0 and
         module['module_id']==mid and module['loader_id']==lid and module['canonical_Module']!=0 and
         module['publication_observed_in_clean_request']is True,
         'Actual native NULL PD and canonical nonnull loader/module binding required')
    observed=[m for m in capture['published_dynamic_Modules']if m['module_id']==mid and
              m['loader_id']==lid and m['Module']['oop']==module['canonical_Module']and
              m['loader_oop']==module['loader_oop']and m['actual_loader_matches_request']is True]
    need(len(observed)==1 and observed[0]['name']['text']==module['name']and
         module['packages']==[p['name']for p in observed[0]['packages']]and
         record['raw_class_name'].rpartition('/')[0]in module['packages'],
         'Same actual dynamic Module and declared runtime-package ownership required')
    provenance=template['provenance'];definition=emission['definition']
    need(S.N.LOADERS.get(provenance['loader'])==lid and definition['loader']==provenance['loader']and
         definition['runtime_type_id']==record['type_id']and
         provenance['module']==str(mid)+':'+module['name'],
         'Compiler definition must retain the observed loader/module domain')
    result=S.qualify(record,template,emission,raw,expected_loader=lid,policy=7)
    result.update(native_NULL_PD_required=True,actual_canonical_Module=module['canonical_Module'],
        original_ClassLoader_addClass_callback_required=True,bootstrap_only_policy6_not_reused=True,
        module_package=record['raw_class_name'].rpartition('/')[0])
    return result


def qualify_bootstrap(record,template,emission,raw,capture,module):
    """Policy6 using a canonical bootstrap Module seen in the clean request."""
    need(record['class_mirror']['loader']==0 and type(module['module_id'])is int and
         65<=module['module_id']<128 and record['class_mirror']['module']==module['module_id'],
         'Explicit bootstrap generated-Class and dynamic Module domain required')
    need(capture['verified']is True and capture['Context_kind']==0 and capture['pending_clear']is True and
         capture['Context_or_Java_or_code_writes']is False and capture['bootstrap_loader_key']==0 and
         capture['class_name']['text']==record['defined_name']and
         capture['expected_Classfile']['digest']['sha256']==hashlib.sha256(raw).hexdigest()and
         capture['ProtectionDomain']['oop']==capture['argv'][5]==0,
         'Exact clean bootstrap name/bytes and native NULL PD request required')
    S.N.qualify_clean_module(capture,module,loader=0,raw_class_name=record['raw_class_name'])
    provenance=template['provenance'];definition=emission['definition']
    need(provenance['loader']==definition['loader']=='bootstrap'and
         definition['runtime_type_id']==record['type_id']and
         provenance['module']==str(module['module_id'])+':'+module['name'],
         'Compiler definition must retain the actual bootstrap Module domain')
    result=S.qualify(record,template,emission,raw,expected_loader=0,policy=6)
    result.update(native_NULL_PD_required=True,actual_canonical_Module=module['canonical_Module'],
        actual_clean_bootstrap_Module_required=True,application_policy7_not_used=True,
        original_bootstrap_definition_transaction_required=True,
        module_package=record['raw_class_name'].rpartition('/')[0])
    return result


def project(previous,fragment):
    """Reversible extension of the current policy6 service, not its base copy."""
    need(previous.endswith('END\n')and 'cdb_bind_generated_bootstrap_null PROC PRIVATE FRAME\n'in previous and
         'cdbpd_pool_valid PROC'in previous,'Actual owned bootstrap-domain service required')
    need('PUBLIC 'not in fragment and fragment.count('cdb_bind_generated_application_null PROC PRIVATE FRAME\n')==1 and
         not any(line.strip()=='END'for line in fragment.splitlines()),'One private application-domain fragment required')
    edits=[
        (' cmp DWORD PTR [r12+16],1\n jne cdb_bad\n test r13d,r13d\n',
         ' cmp DWORD PTR [r12+16],7\n je cdb_native_application_policy\n cmp DWORD PTR [r12+16],1\n jne cdb_bad\ncdb_native_application_policy:\n test r13d,r13d\n'),
        (' cmp DWORD PTR [r12+16],6\n jne cdb_t_PD_ready\n',
         ' cmp DWORD PTR [r12+16],7\n jne cdb_t_original_generated_PD\n mov rcx,rsi\n mov rdx,r12\n lea r8,[rsp+32]\n mov r9,rdi\n call cdb_bind_generated_application_null\n test eax,eax\n jz cdb_t_PD_ready\n cmp eax,20\n je cdb_t_gap\n jmp cdb_t_bad\ncdb_t_original_generated_PD:\n cmp DWORD PTR [r12+16],6\n jne cdb_t_PD_ready\n'),
        (' test r15,r15\n jz cdb_t_native_boot_PD\n test rax,rax\n jz cdb_t_gap\n',
         ' test r15,r15\n jz cdb_t_native_boot_PD\n cmp DWORD PTR [r12+16],7\n je cdb_t_application_explicit_PD\n test rax,rax\n jz cdb_t_gap\ncdb_t_application_explicit_PD:\n'),
    ]
    text=previous
    for before,after in edits:
        need(text.count(before)==1,'Exact current native application definition seam required');text=text.replace(before,after,1)
    # Nonnull definitions use the original committed-parent check. They never
    # dispatch application classes through the bootstrap-only acquire path.
    callback=' mov rcx,rbx\n lea rdx,[rsp+128]\n call QWORD PTR [rsi+104]\n'
    need(text.count(callback)==previous.count(callback)==1,'Original Java addClass callback must remain exact')
    addition='\n'+fragment+'\n';text=text.removesuffix('END\n')+addition+'END\n'
    proof=dict(verified=True,previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(),
        projected_SHA256=hashlib.sha256(text.encode()).hexdigest(),edits=[dict(before=a,after=b)for a,b in edits],addition=addition,
        original_addClass_callback_preserved=True,original_committed_parent_checks_preserved=True,
        bootstrap_acquire_not_used_for_application_types=True,generic_Access_binder_and_PD_reader_unchanged=True,
        owned_token_and_actual_NULL_PD_required=True,execution_policy4_granted=False,state_seeded=False)
    need(restore(text,proof)==previous,'Complete previous policy6 service inverse required')
    return text,proof


def restore(text,proof):
    need(text.count(proof['addition'])==1,'Unique private application publisher required')
    result=text.replace(proof['addition'],'',1)
    for edit in reversed(proof['edits']):
        need(result.count(edit['after'])==1,'Exact application policy inverse required');result=result.replace(edit['after'],edit['before'],1)
    need(hashlib.sha256(result.encode()).hexdigest()==proof['previous_SHA256'],'Previous whole definition service differs')
    return result
