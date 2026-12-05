"""Replay original constructor/unboxing eligibility and independent Class semantics."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    R=load('constructor_source_test_runtime',ROOT/'scripts/normal-lambda-unboxing-constructor-runtime-source.py')
    A=load('constructor_source_test_assembly',ROOT/'scripts/normal-lambda-unboxing-constructor-assembly.py');F=R.F
    source=json.loads(args.source.read_bytes());ns=json.loads(Path(source['namespace']['path']).read_bytes());prefix=json.loads(Path(ns['base_prefix']['path']).read_bytes())
    records=ns['new_normal_additions'];inputs=[artifact(__file__),artifact(args.source),source['namespace'],ns['base_prefix'],source['code_assembly'],source['failure_storage_assembly']]
    inputs +=[artifact(m.__file__)for m in(R,F,A,F.BASE,R.OLD,R.B,R.S,R.V,A.P,A.OLD)]
    passed=[];rejected=[]
    def refuse(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        discovered=F.discover(sources,sources.classes[22233],184383,1288)
        assert discovered['contracts']==[g['contract']for g in records]and[p['constant']for p in discovered['contracts']]==[1288,1298,1307]
        passed.append('complete_original_method_cohort')
        for g in records:
            p=g['contract'];assert F.verify_contract(sources,p);blob=Path(g['class_file']['path']).read_bytes();inputs.append(g['class_file'])
            R.semantics(blob,p,g);R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],ns['old_field_capacity'])
            assert A.body(g,sources)[1]==source['assembly_proofs']['backend_proofs'][records.index(g)]
            if p['rule']!=F.RULE:assert p==F.BASE.site(sources,sources.classes[22233],p['constant'])
        passed +=['original_contracts_and_old_rule_delegation','independent_Class_and_record_semantics','actual_ASM_body_and_Frame_replay']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code']==Path(source['code_assembly']['path']).read_text(encoding='utf8')and rendered['failure_storage']==Path(source['failure_storage_assembly']['path']).read_text(encoding='utf8')
        passed.append('complete_code_and_failure_bank_replay')
        g=records[-1];p=g['contract'];assert p['constructor_adapters'][0]['unbox']['method']==41894
        for name,change in[
            ('changed_constructor_Class',lambda q:q['implementation_member'].update(class_sha256='0'*64)),
            ('changed_original_Code',lambda q:q['source_instruction'].update(code_sha256='0'*64)),
            ('private_constructor',lambda q:q['implementation_member'].update(access=2)),
            ('nonconstructor_handle',lambda q:q['implementation'].update(reference_kind=5)),
            ('primitive_widening',lambda q:q['constructor_adapters'][0].update(declared='D')),
            ('changed_unbox_member',lambda q:q['constructor_adapters'][0]['unbox'].update(method=1)),
            ('changed_unbox_access',lambda q:q['constructor_adapters'][0]['unbox'].update(access=0x101)),
            ('lost_owner_initialization',lambda q:q['invocation'].update(declaring_owner_initialization_requested=False)),
            ('void_constructor_result_used',lambda q:q['invocation'].update(result_source='void_constructor_RAX'))]:
            q=copy.deepcopy(p);change(q);refuse(name,lambda q=q:F.verify_contract(sources,q))
        refuse('old_reference_constructor_rule_stays_strict',lambda:F.BASE.site(sources,sources.classes[22233],1307))
        refuse('wrong_boxed_numeric_type',lambda:F.constructor_arguments(sources,'vanilla-application',['Ljava/lang/Double;'],['F']))
        refuse('value_argv_overflow',lambda:F.constructor_arguments(sources,'vanilla-application',['Ljava/lang/Float;']*16,['F']*16))
        raw=F.C.I.Source(Path(g['class_file']['path']).read_bytes());code=raw.code(raw.methods[2])['bytes'];blob=Path(g['class_file']['path']).read_bytes()
        cast=next(o for o in F.C.I.stream(code)if o['opcode']==182);offset=blob.find(code);assert offset>=0 and blob.find(code,offset+1)<0
        damaged=bytearray(blob);damaged[offset+cast['pc']]=184
        refuse('actual_unboxing_opcode',lambda:R.semantics(bytes(damaged),p))
        q=copy.deepcopy(g);q['methods'][2]['code_sha256']='0'*64
        refuse('recorded_generated_Code',lambda:R.semantics(blob,p,q))
    for ref in inputs:assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,passed=passed,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),rejected=len(rejected),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
