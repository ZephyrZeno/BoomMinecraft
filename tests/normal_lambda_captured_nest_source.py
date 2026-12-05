"""Replay captured private-nest contracts, Class programs, ASM and refusals."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    R=load('captured_nest_source_test_API',ROOT/'scripts/normal-lambda-captured-nest-runtime-source.py')
    A=load('captured_nest_source_test_ASM',ROOT/'scripts/normal-lambda-captured-nest-assembly.py');F=R.F
    original=load('captured_nest_source_test_original',ROOT/'scripts/original-source-delta.py');inputs=[]
    def pin(ref):
        path=original.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    source=read(artifact(args.source));ns=read(source['namespace']);prior=read(source['old_namespace']);prefix=read(ns['base_prefix'])
    selection=read(source['new_original_Source']);records=ns['new_normal_additions'];passed=[];rejected=[]
    for module in(R,F,F.H,F.C,R.B,R.S,R.V,A,A.P,A.STATIC):pin(artifact(module.__file__))
    pin(artifact(__file__))
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));private=[];static=[]
        for g in records:
            p=g['contract'];assert F.verify_contract(sources,p)and p==F.H.site(sources,sources.classes[p['host']['class_id']],p['constant'])
            blob=pin(g['class_file']).read_bytes();R.record_semantics(g,blob)
            R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],g['layout']['fields'][0]['id']if g['layout']['fields']else ns['old_field_capacity'])
            assert F.generated_class(p)==F.H.generated_class(p)==blob
            text,proof=A.body(g,sources);assert proof==source['assembly_proofs']['backend_proofs'][records.index(g)]
            if p['rule']==F.C.RULE:
                static.append(g);assert(text,proof)==A.STATIC.body(g,sources)
            else:
                private.append(g);assert proof['frame_bytes']==480 and proof['operand_stack']==dict(base=352,cells=16,argv_separate=True,trace_cast_and_cleanup_separate=True)
                assert proof['original_REF5_preserved']and proof['first_failure_preserved_over_trace_cleanup']and not proof['virtual_override_selection_required']
                assert len(proof['original_calls'])==1 and proof['original_calls'][0]['opcode']==182 and proof['original_calls'][0]['private_non_overridable']
                assert proof['maximum_operand_stack_cells']<=16 and 'boom_batch_virtual_invoke'not in text
        assert private and static
        passed+=['original_contracts_and_unchanged_existing_rules','independent_Class_and_record_semantics','static_ASM_byte_delegation_and_private_operand_Frame']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code'].encode()==pin(source['code_assembly']).read_bytes()and rendered['failure_storage'].encode()==pin(source['failure_storage_assembly']).read_bytes()
        passed.append('whole_Code_and_failure_bank_replay')
        hosts={g['contract']['host']['class_id']for g in records}
        with zipfile.ZipFile(pin(sources.summary['class_literals']['index']))as archive:
            mirrors={r['type_id']:r for line in archive.open('types.jsonl')if(r:=json.loads(line))['type_id']in hosts}
        paths={g['type_id']:Path(g['class_file']['path'])for g in records};requests=[tuple(r)for r in source['requests']];before=copy.deepcopy(prior)
        proposal=R.propose(sources,prior,selection,list(reversed(requests)),mirrors,lambda cid,p:paths[cid])
        assert proposal['records']==records and prior==before
        passed.append('deterministic_mixed_proposal_and_immutable_parent')
        p=private[-1]['contract']
        for name,change in[
            ('changed_original_PC',lambda q:q['source_instruction'].update(pc=999999)),
            ('changed_original_Code',lambda q:q['source_instruction'].update(code_sha256='0'*64)),
            ('changed_private_declaration',lambda q:q['implementation_member'].update(access=1)),
            ('changed_original_target',lambda q:q['implementation_member'].update(method=1)),
            ('changed_original_nest',lambda q:q['module_access']['original_nest_host'].update(class_id=0)),
            ('lost_hidden_nestmate',lambda q:q['module_access'].update(hidden_NESTMATE_required=False)),
            ('virtual_override_requested',lambda q:q['invocation'].update(virtual_override_selection_required=True)),
            ('static_initialization_requested',lambda q:q['invocation'].update(declaring_owner_initialization_requested=True)),
            ('interface_handle_substitution',lambda q:q['implementation'].update(reference_kind=9))]:
            q=copy.deepcopy(p);change(q);reject(name,lambda q=q:F.verify_contract(sources,q))
        g=private[-1];blob=pin(g['class_file']).read_bytes();raw=F.C.I.Source(blob);code=raw.code(raw.methods[2])['bytes'];start=blob.find(code)
        op=next(o for o in F.C.I.stream(code)if o['opcode']==182);damaged=bytearray(blob);damaged[start+op['pc']]=184
        reject('actual_static_opcode_substitution',lambda:R.V.semantics(bytes(damaged),p))
        q=copy.deepcopy(g);q['layout']['fields'][0]['offset']=8
        reject('capture_GC_prefix_offset',lambda:R.normal_record(q,blob,q['type_id'],q['methods'][0]['id'],q['layout']['fields'][0]['id']))
        missing=copy.deepcopy(selection);del missing['selected_function_sha256']['boom_m'+str(p['implementation_member']['method'])+'_body']
        reject('unselected_private_implementation_Code',lambda:R.propose(sources,prior,missing,requests,mirrors,lambda cid,p:paths[cid]))
        reject('duplicate_original_site',lambda:R.propose(sources,prior,selection,requests+requests[:1],mirrors,lambda cid,p:paths[cid]))
        reject('root_symbol_injection',lambda:R.render(records,sources,'boom_roots\nEND'))
        passed.append('original_access_nest_Code_Class_and_storage_refusals')
    for ref in inputs:original.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    value=dict(verified=True,passed=passed,rejected=rejected,private_sites=len(private),static_sites=len(static),inputs=inputs,
        inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),rejected=len(rejected),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
