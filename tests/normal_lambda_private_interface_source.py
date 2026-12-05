"""Replay real private-interface source, Class semantics and capture layout.

Malformed cases keep the original inputs immutable. These checks certify the
new compiler profile, not original method execution or complete game startup.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    R=load('private_interface_test_runtime','normal-lambda-private-interface-runtime-source.py')
    A=load('private_interface_test_assembly','normal-lambda-private-interface-assembly.py');F=R.F
    source=json.loads(args.source.read_bytes());ns=json.loads(Path(source['namespace']['path']).read_bytes());old=json.loads(Path(source['old_namespace']['path']).read_bytes())
    prefix=json.loads(Path(ns['base_prefix']['path']).read_bytes());records=ns['new_normal_additions'];passed=[];rejected=[]
    inputs=[artifact(__file__),artifact(args.source),source['namespace'],source['old_namespace'],ns['base_prefix']]
    inputs +=[artifact(m.__file__)for m in(R,F,F.PUBLIC,F.H,R.V,R.B,R.S,A,A.T,A.Q)]
    def refuse(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for g in records:
            p=g['contract'];assert F.verify_contract(sources,p);passed.append('complete_original_site_replay')
            blob=Path(g['class_file']['path']).read_bytes();assert R.V.semantics(blob,p,g)['invocation_opcode']==185
            inputs.append(g['class_file']);passed.append('independent_Class_and_private_invokeinterface')
            R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],g['layout']['fields'][0]['id']);passed.append('normal_record_and_reference_prefix')
            text,proof=A.body(g,sources)
            assert proof==source['assembly_proofs']['backend_proofs'][records.index(g)]
            assert proof['operand_stack']['base']>=352 and proof['operand_stack']['base']+8*proof['operand_stack']['cells']==proof['frame_bytes']
            passed.append('actual_SAM_lowering_and_disjoint_native_Frame')
            for name,change in[
                ('changed_original_Code',lambda q:q['source_instruction'].update(code_sha256='0'*64)),
                ('changed_original_host',lambda q:q['host']['origin'].update(sha256='0'*64)),
                ('nonprivate_target',lambda q:q['implementation_member'].update(access=1)),
                ('noninterface_reference_tag',lambda q:q['implementation'].update(interface=False)),
                ('public_REF5_substitution',lambda q:q['implementation'].update(reference_kind=5)),
                ('capture_order',lambda q:q.update(captures=list(reversed(q['captures'])))),
                ('invented_nest_attribute',lambda q:q['private_access'].update(raw_NestHost_invented=True)),
                ('receiver_override_selection',lambda q:q['invocation'].update(virtual_override_selection_required=True)),
                ('owner_initialization',lambda q:q['invocation'].update(declaring_owner_initialization_requested=True))]:
                q=copy.deepcopy(p);change(q);refuse(name,lambda q=q:F.verify_contract(sources,q))
            # Independently reject altered invokeinterface count, even without
            # a recorded Code digest to fail first.
            raw=R.V.I.Source(blob);code=raw.code(raw.methods[2])['bytes'];call=next(o for o in F.C.I.stream(code)if o['opcode']==185)
            offset=blob.find(code);assert offset>=0 and blob.find(code,offset+1)<0
            changed=bytearray(blob);changed[offset+call['pc']+3]^=1
            refuse('actual_interface_count',lambda:R.V.semantics(bytes(changed),p))
            for name,change in[
                ('omitted_GC_reference',lambda q:q['layout'].update(reference_prefix=1)),
                ('capture_field_offset',lambda q:q['layout']['fields'][1].update(offset=0)),
                ('capture_field_tail_ID',lambda q:q['layout']['fields'][1].update(id=0)),
                ('generator_identity',lambda q:q['origin']['generated'].update(generator='unqualified'))]:
                q=copy.deepcopy(g);change(q)
                refuse(name,lambda q=q:R.normal_record(q,blob,g['type_id'],g['methods'][0]['id'],g['layout']['fields'][0]['id']))
            discovery=F.discover(sources,prefix,old,p['host']['class_id'],p['source_instruction']['method'],p['constant'])
            assert discovery['contracts']==[r['contract']for r in records]and discovery['requests']==source['requests'];passed.append('whole_original_host_discovery')
            refuse('already_provided_factory',lambda:F.discover(sources,prefix,ns,p['host']['class_id'],p['source_instruction']['method'],p['constant']))
            refuse('boolean_host_ID',lambda:F.discover(sources,prefix,old,True,p['source_instruction']['method'],p['constant']))
            refuse('unchanged_public_profile_rejects_private',lambda:F.PUBLIC.site(sources,sources.classes[p['host']['class_id']],p['constant']))
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code']==Path(source['code_assembly']['path']).read_text(encoding='utf8')
        assert rendered['failure_storage']==Path(source['failure_storage_assembly']['path']).read_text(encoding='utf8')
        passed.append('complete_actual_Code_and_failure_bank_replay')
        inputs +=[source['code_assembly'],source['failure_storage_assembly']]
        if args.members:
            member_ref=artifact(args.members);member=json.loads(args.members.read_bytes());expected=json.loads(Path(member['model']['path']).read_bytes())
            metadata=json.loads(Path(source['metadata']['path']).read_bytes());units={u['role']:u for u in metadata['units']}
            roles={'NMTH':'normal-Methods-capacity','MHRM':'mhn-method-pool-and-original-services','MHCT':'mhn-call-target-directory'}
            assemblies={kind:Path(units[role]['assembly']['path']).read_text(encoding='utf8')for kind,role in roles.items()}
            nest=json.loads(Path(member['nestmate_proof']['path']).read_bytes());types=member['original_descriptor_types']
            actual=R.members(sources,records,ns,assemblies,types,nest);assert actual==expected
            assert len(actual['NMTH_rows'])==len(actual['MHCT_rows'])==2*len(records)and len(actual['capture_field_facts'])==2
            passed.append('actual_member_catalogue_and_callback_isolation')
            bad_nest=dict(nest,NESTMATE=False)
            refuse('members_require_original_nestmate',lambda:R.members(sources,records,ns,assemblies,types,bad_nest))
            bad_ns=dict(ns,field_capacity=ns['field_capacity']+1)
            refuse('members_require_complete_field_tail',lambda:R.members(sources,records,bad_ns,assemblies,types,nest))
            inputs +=[member_ref,member['model'],member['nestmate_proof'],source['metadata'],artifact(R.M.__file__)]
            inputs +=[units[role]['assembly']for role in roles.values()]
    for ref in inputs:assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,passed=passed,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),rejected=len(rejected),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--members',type=Path)
    run(parser.parse_args())
