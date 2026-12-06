"""Lower private REF5 Class programs through original normal Java envelopes.

The maintained private-interface lowerer supplies the independent16-cell stack,
480-byte Frame and full Context32 cleanup. Only the actual invokevirtual operand
decoder changes. No receiver override table or target-owner initializer is used.
"""
import hashlib
import importlib.util
from pathlib import Path
import re
import types
ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('private_instance_assembly_contract','normal-lambda-private-instance-cohort-source.py')
R = load('private_instance_assembly_semantics','normal-lambda-private-instance-cohort-runtime-source.py')
BASE = load('private_instance_preserved_lowerer','normal-lambda-private-interface-assembly.py')
check = F.require
FRAME_BYTES,STACK_BASE,STACK_CELLS = BASE.FRAME_BYTES,BASE.STACK_BASE,BASE.STACK_CELLS


def normalize_result(descriptor):
    return '' if F.C.reference(descriptor) or descriptor == 'V' else BASE.Q.BASE.normalize_result(descriptor)


lower,LOWER_SOURCE_INVERSE = F.H.project(BASE.lower,[
    ('elif opcode==185:', 'elif opcode==182:'),
    ("operand=op['operand']['Interface'];member=raw.member(operand['constant']);target=p['implementation_member']",
     "operand=op['operand']['Constant'];member=raw.member(operand);target=p['implementation_member']"),
    ("operand['count']==argc and argc<=16 and len(stack)==argc", 'argc<=16 and len(stack)==argc'),
    ('PC=pc,opcode=185,original_member=target', 'PC=pc,opcode=182,original_member=target'),
    ("if stack:text+=f' mov rax,{cell(0)}\\n mov QWORD PTR [rsp+320],rax\\n';stack=[]",
     "if stack:text+=f' mov rax,{cell(0)}\\n'+normalize_result(p['sam_result'])+' mov QWORD PTR [rsp+320],rax\\n';stack=[]"),
],dict(F=F,normalize_result=normalize_result))
_body,BODY_SOURCE_INVERSE = F.H.project(BASE.body,[
    ('private_REF9_preserved=True','private_REF5_preserved=True')],
    dict(F=F,V=types.SimpleNamespace(semantics=R.semantics),lower=lower))


def binding(sources,plan,selection,available_symbols):
    F.verify_contract(sources,plan)
    check(isinstance(available_symbols,set),'Explicit available original symbols required')
    member = plan['implementation_member']
    owner = sources.classes[member['class_id']]
    ordinary = F.private_target(sources,sources.classes[plan['host']['class_id']],owner,member)
    check(ordinary == plan['ordinary_target'] and not plan['invocation']['virtual_override_selection_required']
          and plan['invocation']['exact_original_normal_member_entry_required']
          and not plan['invocation']['declaring_owner_initialization_requested']
          and not plan['invocation']['direct_declared_Java_body_required'], 'Exact non-overridable private normal invocation required')
    uid = member['method']
    expected = dict(class_id=member['class_id'],name=member['name'],descriptor=member['descriptor'],
                    source_sha256=member['class_sha256'],code_sha256=member['code_sha256'])
    entry = 'boom_m'+str(uid)
    check(selection['selected_methods'].get(str(uid)) == expected and entry in available_symbols
          and all(re.fullmatch('[0-9a-f]{64}',selection['selected_function_sha256'].get(name,''))
                  for name in (entry,entry+'_body')), 'Exact selected original private normal entry and body required')
    return dict(kind='source-own-private-normal-entry',label=entry,original_member=member,
                non_overridable=True,normal_entry_not_body=True,declaring_owner_initialized=False,
                reference_kind=5,opcode=182,transformation_or_loader_replacement_requires_revalidation=True)


def body(g,sources,*,selection,available_symbols):
    route = binding(sources,g['contract'],selection,available_symbols)
    text,proof = _body(g,sources)
    check(proof['original_calls'][0]['original_member'] == route['original_member']
          and proof['original_calls'][0]['opcode'] == 182, 'Lowered actual invocation must match selected private declaration')
    return text,dict(proof,capability='own-private-REF5-reference-full-Context32-v1',invocation_binding=route,
        invocation_decoder_Source_inverse=LOWER_SOURCE_INVERSE,body_Source_inverse=BODY_SOURCE_INVERSE,
        original_Java_method_body_supplied=False,actual_runtime_or_machine_admission=False)
