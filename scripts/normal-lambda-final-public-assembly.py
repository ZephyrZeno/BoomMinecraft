"""Narrow original REF5 final-class devirtualization to its public normal entry.

Only a locked original public ACC_FINAL class and original public ordinary
instance declaration qualify. No existing virtual gate is asserted. Casts,
normal Java entry, source PCs and Context kind/pending propagation are retained.
"""
import copy
import hashlib
import importlib.util
import inspect
from pathlib import Path
import sys

ROOT=next(p for p in Path(__file__).resolve().parents if(p/'Cargo.toml').is_file())
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module;spec.loader.exec_module(module);return module
PUBLIC=load('final_public_original_instance_renderer',ROOT/'scripts/normal-lambda-instance-assembly.py')
SOURCE=load('final_public_original_shared_Source',ROOT/'scripts/normal-lambda-shared-cp-source.py')
check=PUBLIC.check
PROJECTIONS=[]


def eligible(class_access,member_access,kind,interface):
    check(kind==5 and interface is False,'Only original REF5 noninterface invocation')
    check(class_access&1 and class_access&16 and not class_access&(0x200|0x400),'Original public concrete final class required')
    check(member_access&1 and not member_access&(8|2|4|0x100|0x400),'Original public ordinary concrete nonnative instance method required')


def binding(g,sources,actual_owner):
    plan=g['contract'];SOURCE.verify_contract(sources,plan);member=plan['implementation_member']
    cls=sources.classes[member['class_id']];blob=SOURCE.S.original_class(sources.summary,cls);raw=SOURCE.I.Source(blob)
    check(hashlib.sha256(blob).hexdigest()==cls['origin']['sha256']==member['class_sha256'],'Locked original target Class')
    check(raw.name==cls['name']==member['owner']and raw.access==cls['access']and not cls['origin'].get('generated'),'Original target declaration realm')
    eligible(raw.access,member['access'],plan['implementation']['reference_kind'],plan['implementation']['interface'])
    ordinal=cls['method_ids'].index(member['method']);method=raw.methods[ordinal];code=raw.code(method)
    check((method['name'],method['descriptor'],method['access'])==(member['name'],member['descriptor'],member['access'])and
        code is not None and hashlib.sha256(code['bytes']).hexdigest()==member['code_sha256'],'Original selected method Code/access')
    check(plan['ordinary_target']['CallerSensitive']is False and plan['ordinary_target']['signature_polymorphic']is False and
        plan['ordinary_target']['class_sha256']==member['class_sha256'],'No caller binding or polymorphic adaptation shortcut')
    check(actual_owner['verified']and actual_owner['UID']==member['method']and
        actual_owner['raw_original_Code_SHA256']==member['code_sha256']and actual_owner['original_Code_selected']and
        actual_owner['original_Class']==cls['origin'],'Actual admitted normal Java Code owner required')
    entry='boom_m'+str(member['method'])
    symbols=[r for r in actual_owner['actual_COFF_symbols']if r['name']==entry]
    check(len(symbols)==1 and symbols[0]['kind']==32 and symbols[0]['section_flags']&0x20000000,'Actual original public entry, never its body')
    return dict(rule='locked_original_public_final_REF5_normal_entry_v1',label=entry,
        class_id=cls['id'],class_access=raw.access,class_name=raw.name,Class_SHA256=hashlib.sha256(blob).hexdigest(),
        target_UID=member['method'],target_Code_SHA256=member['code_sha256'],original_loader=cls['origin']['loader'],
        original_source_id=cls['origin']['source_id'],original_module_access=copy.deepcopy(plan['module_access']),
        actual_owner=copy.deepcopy(actual_owner),normal_entry_not_body=True,no_existing_dispatch_site_claimed=True,
        no_override_exists_in_valid_final_Class_domain=True,
        invalidation='Any changed Class/Code/hash, loader/module/type identity, transformation or nonfinal/unknown realm rejects and requires Source regeneration',
        nonfinal_or_unknown_realm_supported=False)


def check_binding(g,sources,value):
    check(value==binding(g,sources,value['actual_owner']),'Complete final-source binding changed')
    check(value['label']=='boom_m'+str(g['contract']['implementation_member']['method'])and not value['label'].endswith('_body'),
        'Call the original normal public method entry')


def pending_edits(sam,method_id,excluded):
    edits=[]
    before=f' cmp DWORD PTR [rbx],0\n jne lambda_m{method_id}_exit\n'
    after=before+f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method_id}_exit\n'
    check(sam.count(before)==1,'One SAM pre-trace Context gate')
    edits.append((sam.index(before),before,after,'SAM_entry_pending'))
    before=f' call boom_object_check\n test rax,rax\n jz lambda_m{method_id}_throw\n'
    after=before+f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method_id}_throw\n'
    check(sam.count(before)==1,'One SAM checked receiver gate')
    edits.append((sam.index(before),before,after,'SAM_checked_receiver_pending'))
    before=f' cmp DWORD PTR [rbx],0\n jne lambda_m{method_id}_throw\n'
    after=before+f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method_id}_throw\n'
    at=0
    while True:
        at=sam.find(before,at)
        if at<0:break
        if not(excluded[0]<=at<excluded[1]):edits.append((at,before,after,'SAM_cast_pending'))
        at+=len(before)
    return edits


def validate_SAM(text,method_id,entry):
    start=text.index(f'boom_m{method_id}_body PROC FRAME\n');end=text.index(f'boom_m{method_id}_body ENDP\n',start)
    sam=text[start:end]
    entry_gate=(f' cmp DWORD PTR [rbx],0\n jne lambda_m{method_id}_exit\n'
        f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method_id}_exit\n')
    check(sam.count(entry_gate)==1 and sam.index(entry_gate)<sam.index(' inc DWORD PTR [rbx+12]'),'SAM rejects pending before Trace/depth/PC mutation')
    cast_gate=(f' cmp DWORD PTR [rbx],0\n jne lambda_m{method_id}_throw\n'
        f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method_id}_throw\n')
    for name in ('boom_runtime_cast',entry):
        at=0
        while True:
            at=sam.find(' call '+name+'\n',at)
            if at<0:break
            following=at+len(' call '+name+'\n')
            check(sam[following:].startswith(cast_gate),'Context kind and pending gate after '+name)
            at=following
    checked=(f' call boom_object_check\n test rax,rax\n jz lambda_m{method_id}_throw\n'
        f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{method_id}_throw\n')
    check(checked in sam,'Checked receiver cannot continue with pending-only exception')
    check(f' cmp QWORD PTR [rsp+64],0\n jne lambda_m{method_id}_final_receiver_nonnull\n mov DWORD PTR [rbx],4\n'in sam,
        'Actual receiver null creates NPE kind4 before normal entry')
    check('call '+entry+'_body'not in sam,'No direct original body invocation')
    return dict(SAM_entry_pending_before_mutation=True,typed_receiver_pending_guard=True,
        all_cast_and_target_call_kind_pending_guards=True,normal_entry_not_body=True)


_before=inspect.getsource(PUBLIC.body);_after=_before;_edits=[]
def project(before,after):
    global _after
    check(_after.count(before)==1,'Exact final-public renderer Source seam')
    at=_after.index(before);_after=_after[:at]+after+_after[at+len(before):];_edits.append(dict(offset=at,before=before,after=after))
project('def body(g, sources, binding):','def final_class_body(g, sources, binding):')
project("    check(kind in (5, 9) and binding and binding['site']['opcode'] == {5: 182, 9: 185}[kind],\n          'An exact original ordinary instance dispatch binding is required')\n",
        "    check_binding(g,sources,binding)\n")
project("    check(binding['site']['resolved_method'] == plan['implementation_member']['method'] and\n          binding['site']['descriptor'] == plan['implementation']['descriptor'],\n          'Dispatch binding and original instance member differ')\n",
        "    check(binding['target_UID']==plan['implementation_member']['method'] and binding['normal_entry_not_body'],\n          'Final binding and original normal method entry differ')\n")
old="""    after = f''' mov rcx,rbx
 lea rdx,[rsp+64]
 call {binding['label']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
'''
"""
new="""    after = f''' cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
 cmp QWORD PTR [rbx+16],0
 jne lambda_m{method_id}_throw
 cmp QWORD PTR [rsp+64],0
 jne lambda_m{method_id}_final_receiver_nonnull
 mov DWORD PTR [rbx],4
 jmp lambda_m{method_id}_throw
lambda_m{method_id}_final_receiver_nonnull:
 mov rcx,rbx
 lea rdx,[rsp+64]
 call {binding['label']}
 cmp DWORD PTR [rbx],0
 jne lambda_m{method_id}_throw
 cmp QWORD PTR [rbx+16],0
 jne lambda_m{method_id}_throw
'''
"""
project(old,new)
project("'ordinary_instance_dispatch'","'final_class_original_public_entry'")
project("    edits.sort(key=lambda item: item[0])\n",
    "    edits += pending_edits(sam,method_id,(sam.index(before),sam.index(before)+len(before)))\n    edits.sort(key=lambda item: item[0])\n")
inverse=_after
for edit in reversed(_edits):
    at=edit['offset'];check(inverse[at:at+len(edit['after'])]==edit['after'],'Exact final-public Source inverse seam')
    inverse=inverse[:at]+edit['before']+inverse[at+len(edit['after']):]
check(inverse==_before,'Whole unchanged public body inverse outside explicit final-binding/call/null/pending seams')
PROJECTIONS.append(dict(original_function_Source=_before,projected_function_Source=_after,edits=_edits,
    complete_original_function_inverse=True,original_module=str(Path(PUBLIC.__file__).resolve())))
scope=dict(PUBLIC.__dict__,check_binding=check_binding,pending_edits=pending_edits);exec(compile(_after,str(Path(__file__).resolve()),'exec'),scope)
_render=scope['final_class_body']


def body(g,sources,value):
    check_binding(g,sources,value);text,proof=_render(g,sources,value)
    guardproof=validate_SAM(text,g['methods'][2]['id'],value['label'])
    proof.update(rule=value['rule'],final_Class_source_binding=value,no_existing_dispatch_site_claimed=True,
        calls_original_public_entry=value['label'],receiver_checkcast_preserved=True,
        receiver_null_guard_at_actual_invocation_PC=True,kind_and_pending_preserved=True,SAM_guard_proof=guardproof,
        declaring_target_initializer_removed=True,original_business_method_body_not_reimplemented=True)
    return text,proof
