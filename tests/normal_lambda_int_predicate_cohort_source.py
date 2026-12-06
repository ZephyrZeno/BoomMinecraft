"""Check all actual predicate Class programs, scalar layouts and origin refusals."""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
R=load('int_predicate_Source_tests_runtime',ROOT/'scripts/normal-lambda-int-predicate-cohort-runtime-source.py')
A=load('int_predicate_Source_tests_IO',ROOT/'scripts/original-source-delta.py')
F=R.F

def run(args):
    source_ref=A.artifact(args.source);phase=json.loads(A.checked(source_ref).read_bytes())
    ns_ref=phase['namespace'];ns=json.loads(A.checked(ns_ref).read_bytes());discovery_ref=phase['discovery'];d=json.loads(A.checked(discovery_ref).read_bytes())
    prefix=json.loads(A.checked(ns['base_prefix']).read_bytes());old=json.loads(A.checked(ns['old_namespace']).read_bytes())
    records=ns['new_normal_additions'];assert len(records)==len(d['contracts'])==50
    assert ns['all_normal_additions'][:len(old['all_normal_additions'])]==old['all_normal_additions']
    assert ns['all_slots']==old['all_slots']and ns['templates']==old['templates']
    assert(ns['new_reference_fields'],ns['new_scalar_fields'],ns['method_capacity']-old['method_capacity'])==(2,5,150)
    rejected=[];samples=[];inputs=[source_ref,ns_ref,discovery_ref,ns['old_namespace'],ns['base_prefix']]
    def reject(label,action):
        try:action()
        except(ValueError,AssertionError,KeyError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for i,g in enumerate(records):
            p=g['contract'];cid=old['type_capacity']+i;uid=old['method_capacity']+3*i
            fid=old['field_capacity']+sum(len(r['layout']['fields'])for r in records[:i])
            blob=A.checked(g['class_file']).read_bytes();inputs.append(g['class_file'])
            assert p==d['contracts'][i]and F.verify_contract(sources,p)
            R.normal_record(g,blob,cid,uid,fid,mirror_authority=sources.summary['class_literals']['index'])
            assert R.EV.semantics(blob,p,g)and F.E.generated_class(p)==blob
            original=sources.raw(sources.classes[p['host']['class_id']]);occurrences=[]
            for mid,member in zip(sources.classes[p['host']['class_id']]['method_ids'],original.methods):
                code=original.code(member)
                if code:
                    occurrences +=[dict(method=mid,name=member['name'],descriptor=member['descriptor'],pc=op['pc'],code_sha256=hashlib.sha256(code['bytes']).hexdigest())for op in F.I.stream(code['bytes'])if op['opcode']==186 and op['operand']['Constant']==p['constant']]
            assert p['source_instructions']==occurrences
            F.verify_instruction_origin(sources,p,g['origin']['generated'])
            raw=F.I.Source(blob);sam=raw.methods[2];ops=list(F.I.stream(raw.code(sam)['bytes']))
            assert sam['descriptor']=='(I)Z'and ops[-1]['opcode']==172
            assert [(f['descriptor'],f['storage_bytes'],f['reference'])for f in g['layout']['fields']]==[(t,8 if F.reference(t) else 4,F.reference(t))for t in p['captures']]
            samples.append(dict(type_id=cid,original_sites=len(occurrences),captures=p['captures'],SAM_Code_SHA256=g['methods'][2]['code_sha256']))
        g=records[0];plan=g['contract'];blob=A.checked(g['class_file']).read_bytes()
        for label,change in[
            ('changed implementation UID',lambda p:p['implementation_member'].update(method=p['implementation_member']['method']+1)),
            ('changed implementation Code',lambda p:p['implementation_member'].update(code_sha256='0'*64)),
            ('changed original host digest',lambda p:p['host']['origin'].update(sha256='0'*64)),
            ('wrong REF kind',lambda p:p['implementation'].update(reference_kind=5)),
            ('widened SAM argument',lambda p:p.update(sam_arguments=['J'])),
            ('wrong result descriptor',lambda p:p.update(sam_result='I')),
            ('CallerSensitive claim',lambda p:p['ordinary_target'].update(CallerSensitive=True)),
            ('changed original PC',lambda p:p['source_instructions'][0].update(pc=p['source_instructions'][0]['pc']+1))]:
            bad=copy.deepcopy(plan);change(bad);reject(label,lambda bad=bad:F.verify_contract(sources,bad))
        shared=next(r for r in records if len(F.instructions(r['contract']))>1)
        bad=copy.deepcopy(shared['contract']);bad['source_instructions'].pop();reject('omitted shared caller',lambda:F.verify_contract(sources,bad))
        bad=copy.deepcopy(shared['contract']);bad['source_instructions'].append(copy.deepcopy(bad['source_instructions'][0]));reject('duplicate shared caller',lambda:F.instructions(bad))
        for label,change in[
            ('wrong type tail',lambda r:r.update(type_id=r['type_id']+1)),
            ('wrong GC prefix',lambda r:r['layout'].update(reference_prefix=r['layout']['reference_prefix']+1)),
            ('wrong method Code receipt',lambda r:r['methods'][2].update(code_sha256='0'*64)),
            ('wrong generated origin',lambda r:r['origin']['generated'].update(host_sha256='0'*64)),
            ('wrong host module mirror',lambda r:r['class_mirror'].update(module=r['class_mirror']['module']+1))]:
            bad=copy.deepcopy(g);change(bad)
            reject(label,lambda bad=bad:R.normal_record(bad,blob,g['type_id'],g['methods'][0]['id'],old['field_capacity'],mirror_authority=sources.summary['class_literals']['index']))
        scalar=next(r for r in records if any(not f['reference']for f in r['layout']['fields']));bad=copy.deepcopy(scalar)
        next(f for f in bad['layout']['fields']if not f['reference'])['storage_bytes']=8
        scalar_blob=A.checked(scalar['class_file']).read_bytes()
        reject('int field widened to eight bytes',lambda:R.normal_record(bad,scalar_blob,scalar['type_id'],scalar['methods'][0]['id'],scalar['layout']['fields'][0]['id'],mirror_authority=sources.summary['class_literals']['index']))
        raw=F.I.Source(blob);code=raw.code(raw.methods[2])['bytes'];at=blob.rfind(code);assert at>=0 and blob[at+len(code)-1]==172
        wrong_return=blob[:at+len(code)-1]+bytes([176])+blob[at+len(code):]
        reject('reference return in boolean SAM',lambda:R.EV.semantics(wrong_return,plan))
    inputs +=[A.artifact(module.__file__)for module in(R,F,F.E,F.H,F.X,F.RECORD,R.BASE,R.MIRROR,R.EV)]+[A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,source=source_ref,namespace=ns_ref,records=len(records),shared_sites=sum(row['original_sites']>1 for row in samples),reference_fields=2,int_fields=5,independent_Class_and_original_occurrences=samples,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,records=len(records),shared=proof['shared_sites'],refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
