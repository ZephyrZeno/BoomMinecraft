"""Private REF5 records, independent Class checks and canonical mirror identity."""
import importlib.util
import json
from pathlib import Path
import re
import types
ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('private_instance_runtime_contract', 'normal-lambda-private-instance-cohort-source.py')
BASE = load('private_instance_runtime_metadata', 'normal-lambda-reference-constructor-runtime-source.py')
C,B,V,MIRROR = F.C,BASE.B,BASE.V,BASE.MIRROR
require,clone = F.require,F.clone


def semantics(blob, plan, record=None):
    member,host,access = plan['implementation_member'],plan['host'],plan['private_access']
    lookup,impl,invocation = access['lookup_host'],plan['implementation'],plan['invocation']
    require(host['class_id'] == lookup['id'] == member['class_id']
            and host['name'] == lookup['name'] == member['owner'] == impl['owner']
            and host['origin'] == lookup['origin'] == access['declaring_Class']
            and member['class_sha256'] == host['origin']['sha256']
            and member['loader'] == host['origin']['loader'] and member['source_id'] == host['origin']['source_id']
            and not lookup['access'] & 0x200 and not host['origin'].get('generated'),
            'Exact original private lookup/Class/loader/member identity required')
    require(all(member[k] == impl[k] for k in ('owner','name','descriptor'))
            and member['access'] & 7 == 2 and not member['access'] & (8 | 0x100 | 0x400)
            and re.fullmatch('[0-9a-f]{64}',member.get('code_sha256') or '')
            and access['target_method'] == member['method'] and access['hidden_nestmate'] is True
            and access['STRONG'] is True and access['raw_NestHost_invented'] is False,
            'Private concrete declaration and original hidden nestmate authority required')
    require(invocation['reference_kind'] == 5 and invocation['opcode'] == 182
            and invocation['exact_original_normal_member_entry_required'] is True
            and invocation['virtual_override_selection_required'] is False
            and invocation['declaring_owner_initialization_requested'] is False
            and invocation['direct_declared_Java_body_required'] is False,
            'Exact private normal Java envelope without owner initialization or overrides required')
    require(plan['rule'] == F.RULE and plan['implementation']['reference_kind'] == 5
            and plan['implementation']['interface'] is False
            and plan['private_access']['private_method_non_overridable'] is True
            and plan['private_access']['handle_normalization_required'] is False,
            'Original private REF5 declaration and unchanged invocation required')
    return V.semantics(blob,plan,record)


def record_semantics(record, blob):
    require(record['origin']['generated']['generator'] == F.RULE,
            'Exact versioned private-instance generator required')
    return semantics(blob,record['contract'],record)


record = clone(MIRROR.record,S=types.SimpleNamespace(record=F.record))
_normal_record = clone(BASE._normal_record,F=F,record_semantics=record_semantics)


def validator(authority):
    return clone(_normal_record,mirror_authority=authority)


def normal_record(g,blob,cid,uid,fid,*,mirror_authority=None):
    return validator(mirror_authority)(g,blob,cid,uid,fid)


def namespace(*args):
    summary = json.loads(MIRROR.A.checked(args[5]['base']['batch_summary']).read_bytes())
    result = clone(B.namespace,normal_record=validator(summary['class_literals']['index']))(*args)
    return dict(result,new_capture_fields=result['new_reference_fields'],new_scalar_fields=0)


def project_units(summary,*args,**kwargs):
    return clone(B.project_units,normal_record=validator(summary['class_literals']['index']))(summary,*args,**kwargs)


def render(records,sources,failure_symbol,selection,available_symbols):
    assembler = load('private_instance_runtime_assembly', 'normal-lambda-private-instance-cohort-assembly.py')
    def body(g,inputs):
        return assembler.body(g,inputs,selection=selection,available_symbols=available_symbols)
    renderer,inverse = F.H.project(BASE.OLD.R.S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']),'Exact original private REF5 contract required')")],
        dict(F=F,ASM=types.SimpleNamespace(body=body)))
    return dict(renderer(records,sources,failure_symbol),renderer_Source_inverse=inverse,
                real_runtime_graph_admitted=False)


_members = clone(BASE._members,PROFILE=types.SimpleNamespace(domain=lambda p:p['rule'] == F.RULE),
                 V=types.SimpleNamespace(C=C,I=C.I,semantics=semantics))


def members(sources,records,ns,assemblies,type_ids,nestmate_proof):
    cid,uid,fid = (ns['old_'+k] for k in ('type_capacity','method_capacity','field_capacity'))
    for g in records:
        F.verify_contract(sources,g['contract'])
        normal_record(g,B.checked(g['class_file']).read_bytes(),cid,uid,fid,
                      mirror_authority=sources.summary['class_literals']['index'])
        cid += 1
        uid += 3
        fid += len(g['layout']['fields'])
    require((cid,uid,fid) == tuple(ns[k] for k in ('type_capacity','method_capacity','field_capacity')),
            'Complete private instance member tail required')
    return _members(records,ns,assemblies,type_ids,nestmate_proof,reference_captures=True)


failure_storage = BASE.failure_storage
