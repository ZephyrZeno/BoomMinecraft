"""Replay complete initializer contracts, independent Class programs and JVM oracle."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    s=importlib.util.spec_from_file_location('initializer_Source_test',ROOT/'scripts/normal-lambda-initializer-source.py');F=importlib.util.module_from_spec(s);s.loader.exec_module(F)
    A=F.C.module('original-source-delta');inputs={}
    def checked(ref):
        p=A.checked(ref);r=artifact(p);inputs[r['path'].casefold()]=r;return p
    def read(ref):return json.loads(checked(ref).read_bytes())
    proof=read(artifact(args.source));ns=read(proof['namespace']);prefix=read(ns['base_prefix']);plans={r['contract']['constant']:r for r in proof['sites']};rejected=[]
    for module in (F,F.C,F.PUBLIC,F.MODULE,F.PACKAGE,F.PUBLIC.S,F.C.I):checked(artifact(module.__file__))
    checked(artifact(__file__))
    def reject(name,operation):
        try:operation()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));host=sources.classes[22233]
        actual=F.discover(sources,host,184397,1407);assert actual==proof['method']and len(plans)==len(actual['contracts'])==40
        counts={}
        for row in proof['sites']:
            plan=row['contract'];F.verify_contract(sources,plan);before=copy.deepcopy(plan);blob=F.generated_class(plan);assert plan==before and blob==checked(row['Class']).read_bytes()
            raw=F.C.I.Source(blob);assert not raw.fields and not raw.attrs and raw.name==plan['generated_name']and len(raw.methods)==3
            sam=next(m for m in raw.methods if m['name']==plan['sam_name']);ops=list(F.C.I.stream(raw.code(sam)['bytes']));assert ops==row['actual_SAM_operations']
            counts[plan['rule']]=counts.get(plan['rule'],0)+1
            if plan['rule']==F.CTOR_RULE:
                assert plan['invocation']['opcode']==183 and plan['invocation']['allocation_opcode']==187
                assert plan['invocation']['receiver_source']=='new_original_target_object' and plan['invocation']['declaring_owner_initialization_requested']
                assert plan['invocation']['result_source']=='allocated_object_not_void_constructor_result'
                assert [o['opcode']for o in ops]==[187,89,25,192,183,176]
                assert raw.class_name(ops[0]['operand']['Constant'])==plan['implementation']['owner']
                assert raw.member(ops[4]['operand']['Constant'])=={k:plan['implementation'][k]for k in ('owner','name','descriptor','interface')}
                assert raw.class_name(ops[3]['operand']['Constant'])==plan['instantiated_arguments'][0][1:-1]
            if plan['rule']==F.SCALAR_RULE:
                adapter=plan['scalar_adapter'];assert [o['opcode']for o in ops]==([25,192,182,184,184,176]if adapter['box']else[25,192,182,184,176])
                targets=[raw.member(o['operand']['Constant'])for o in ops if o['opcode']in (182,184)]
                expected=[adapter['unbox'],plan['implementation']]+([adapter['box']]if adapter['box']else[])
                assert targets==[dict(owner=m['owner'],name=m['name'],descriptor=m['descriptor'],interface=False)for m in expected]
            if plan['rule']==F.PRIVATE_NEST_RULE:
                assert [o['opcode']for o in ops]==[25,192,182,176]and plan['module_access']['hidden_NESTMATE_required']and plan['module_access']['private_non_overridable']
                assert plan['invocation']['exact_original_normal_member_entry_required'] and not plan['invocation']['virtual_override_selection_required']
        assert counts[F.CTOR_RULE]==2 and counts[F.SCALAR_RULE]==2 and counts[F.PRIVATE_NEST_RULE]==1
        reject('absent_original_trigger',lambda:F.discover(sources,host,184397,9999999))
        def altered(cp,change):
            p=copy.deepcopy(plans[cp]['contract']);change(p);return p
        reject('changed_original_PC',lambda:F.verify_contract(sources,altered(1407,lambda p:p['source_instruction'].update(pc=0))))
        reject('changed_original_constructor',lambda:F.verify_contract(sources,altered(1446,lambda p:p['implementation'].update(descriptor='()V'))))
        reject('changed_original_unbox',lambda:F.verify_contract(sources,altered(1489,lambda p:p['scalar_adapter']['unbox'].update(code_sha256='0'*64))))
        reject('changed_original_box',lambda:F.verify_contract(sources,altered(1489,lambda p:p['scalar_adapter']['box'].update(owner='java/lang/Long'))))
        reject('changed_original_nest',lambda:F.verify_contract(sources,altered(1582,lambda p:p['module_access']['original_nest_host'].update(class_id=0))))
        class Alter:
            def __init__(self,*,raw_id=None,drop=None,lookup_name=None,access=None):self.raw_id,self.drop,self.lookup_name,self.access=raw_id,drop,lookup_name,access
            def __getattr__(self,name):return getattr(sources,name)
            def raw(self,cls):
                raw=sources.raw(cls)
                if cls['id']==self.raw_id:
                    raw=copy.copy(raw);raw.attrs=[r for r in raw.attrs if r[0]!=self.drop]
                return raw
            def lookup(self,loader,name):
                cls=sources.lookup(loader,name)
                if cls is not None and name==self.lookup_name:cls=dict(cls,access=self.access(cls['access']))
                return cls
        reject('missing_original_NestHost',lambda:F.site(Alter(raw_id=22243,drop='NestHost'),host,1582))
        reject('missing_reciprocal_NestMembers',lambda:F.site(Alter(raw_id=22233,drop='NestMembers'),host,1582))
        reject('nonfinal_unbox_wrapper',lambda:F.site(Alter(lookup_name='java/lang/Byte',access=lambda a:a&~16),host,1489))
        reject('abstract_constructor_class',lambda:F.site(Alter(lookup_name='org/joml/Quaternionf',access=lambda a:a|1024),host,1446))
    reference=read(artifact(args.reference));assert reference['development_JVM_only']and not reference['game_Runtime']and reference['exit_code']==0
    for ref in reference['inputs']:checked(ref)
    text=checked(reference['stdout']).read_text(encoding='utf8');assert 'INITIALIZER_CLASS_REFERENCE_PASS sites=40 checks=240'in text
    assert checked(reference['stderr']).read_bytes()==b''
    for name in ('java.exe','javac.exe'):checked(artifact(Path('D:/Dev/Java/jdk-21/bin')/name))
    checked(artifact(Path(reference['command'][2].split(';')[0])/'boom/reference/InitializerLambdaReference.class'))
    for ref in inputs.values():assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    value=dict(verified=True,sites=40,rule_counts=counts,passed=['complete_original_method_and_all_CP_sites','unchanged_delegated_reference_Class_bytes',
        'exact_reference_constructor_Class_programs','exact_wrapper_unbox_target_box_Class_programs','original_reciprocal_private_nest',
        'independent_JVM_hidden_Class_factories_and_240_reference_checks'],rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,
        Source_and_development_JVM_only=True,generated_numeric_identities_allocated=False,ASM_or_game_Runtime_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(value,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,passed=len(value['passed']),rejected=len(rejected))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--reference',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
