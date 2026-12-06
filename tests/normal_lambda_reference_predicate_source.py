"""Verify actual reference predicates, shared callers and interface clinit origins."""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
R=load('reference_predicate_Source_tests_runtime',ROOT/'scripts/normal-lambda-reference-predicate-runtime-source.py')
A=load('reference_predicate_Source_tests_IO',ROOT/'scripts/original-source-delta.py')
F=R.F

def run(args):
    source_ref=A.artifact(args.source);phase=json.loads(A.checked(source_ref).read_bytes())
    ns=json.loads(A.checked(phase['namespace']).read_bytes());old=json.loads(A.checked(ns['old_namespace']).read_bytes())
    discovery=json.loads(A.checked(phase['discovery']).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes())
    records=ns['new_normal_additions'];assert len(records)==len(discovery['contracts'])>0
    assert ns['all_normal_additions']==old['all_normal_additions']+records and ns['all_slots']==old['all_slots']and ns['templates']==old['templates']
    assert ns['method_capacity']-old['method_capacity']==3*len(records)and ns['new_scalar_fields']==0
    rejected=[];facts=[];inputs=[source_ref,phase['namespace'],phase['discovery'],ns['old_namespace'],ns['base_prefix']]
    def reject(label,action):
        try:action()
        except(ValueError,AssertionError,KeyError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        fid=old['field_capacity']
        for index,g in enumerate(records):
            plan=g['contract'];assert plan==discovery['contracts'][index]and F.verify_contract(sources,plan)
            blob=A.checked(g['class_file']).read_bytes();inputs.append(g['class_file'])
            R.normal_record(g,blob,old['type_capacity']+index,old['method_capacity']+3*index,fid,mirror_authority=sources.summary['class_literals']['index'])
            assert R.EV.semantics(blob,plan,g)and F.generated_class(plan)==blob
            assert all(field['reference']and field['storage_bytes']==8 for field in g['layout']['fields'])
            initializers=[]
            for cid in sorted({plan['interface']['class_id']}|set(sources.types[plan['interface']['class_id']]['ancestors'])):
                cls=sources.classes[cid];raw=sources.raw(cls)
                initializers +=[cid for method in raw.methods if method['name']=='<clinit>']
            assert plan['required_interface_initializers']==initializers
            original=sources.raw(sources.classes[plan['host']['class_id']]);occurrences=[]
            for uid,member in zip(sources.classes[plan['host']['class_id']]['method_ids'],original.methods):
                code=original.code(member)
                if code:
                    occurrences +=[dict(method=uid,name=member['name'],descriptor=member['descriptor'],pc=op['pc'],code_sha256=hashlib.sha256(code['bytes']).hexdigest())for op in F.I.stream(code['bytes'])if op['opcode']==186 and op['operand']['Constant']==plan['constant']]
            assert F.instructions(plan)==occurrences;F.verify_instruction_origin(sources,plan,g['origin']['generated'])
            facts.append(dict(type_id=g['type_id'],capture_fields=len(g['layout']['fields']),callers=len(occurrences),interface_initializers=initializers,clinit_callers=[row for row in occurrences if row['name']=='<clinit>']))
            fid+=len(g['layout']['fields'])
        assert fid==ns['field_capacity']
        g=records[0];plan=g['contract']
        for label,change in[
            ('changed implementation Code',lambda p:p['implementation_member'].update(code_sha256='0'*64)),
            ('changed original host',lambda p:p['host']['origin'].update(sha256='0'*64)),
            ('wrong REF kind',lambda p:p['implementation'].update(reference_kind=5)),
            ('integer SAM argument',lambda p:p.update(sam_arguments=['I'])),
            ('wrong boolean return',lambda p:p.update(sam_result='I')),
            ('changed source PC',lambda p:p['source_instructions'][0].update(pc=p['source_instructions'][0]['pc']+1)),
            ('forged interface initialization',lambda p:p.update(required_interface_initializers=[0]))]:
            bad=copy.deepcopy(plan);change(bad);reject(label,lambda bad=bad:F.verify_contract(sources,bad))
        actual,= [r for r in records if r['contract']['host']['class_id']==22251 and r['contract']['constant']==179]
        assert actual['contract']['required_interface_initializers']==[22251]
        bad=copy.deepcopy(actual['contract']);bad['required_interface_initializers']=[]
        reject('required original interface clinit omitted',lambda:F.verify_contract(sources,bad))
        blob=A.checked(actual['class_file']).read_bytes();raw=F.I.Source(blob);code=raw.code(raw.methods[2])['bytes'];at=blob.rfind(code);assert at>=0 and code[-1]==172
        changed=blob[:at+len(code)-1]+bytes([176])+blob[at+len(code):]
        reject('reference return in boolean SAM',lambda:R.EV.semantics(changed,actual['contract']))
    inputs +=[A.artifact(module.__file__)for module in(R,F,F.E,F.OLD,F.H,F.X,R.OLD,R.BASE,R.MIRROR,R.EV,A)]+[A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,source=source_ref,namespace=phase['namespace'],records=len(records),facts=facts,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,all_old_ids_and_Class_bytes_exact=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,records=len(records),refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
