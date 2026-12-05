"""Replay original record contracts and reject altered getters/Code/profile."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def run(args):
    F=load('record_test_original_source','normal-record-source.py');B=load('record_test_original_backend','normal-record-assembly.py');A=F.A;inputs=[]
    def pin(ref):
        path=A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    source=read(A.artifact(args.source));plans=read(source['contracts'])['contracts'];ns=read(source['namespace']);prefix=read(ns['base_prefix']);selection=read(source['source_closure']);passed=[];rejected=[]
    for path in(__file__,F.__file__,B.__file__,F.C.__file__,F.C.I.__file__,B.V.__file__):pin(A.artifact(path))
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for p in plans:
            assert F.verify_contract(sources,p);raw=sources.raw(sources.classes[p['host']['class_id']])
            for f in p['components']:
                getter=raw.symbol(f['getter_constant'])['Handle'];assert getter['reference_kind']==1 and getter['owner']==raw.name
                assert (getter['name'],getter['descriptor'])==(f['name'],f['descriptor'])
                assert f['mapping']['reference']and f['mapping']['storage_bytes']==8
            for op in p['source_instructions']:
                assert str(op['method'])in selection['selected_methods']
                m=next(m for uid,m in zip(sources.classes[p['host']['class_id']]['method_ids'],raw.methods)if uid==op['method'])
                matches=[o for o in F.C.I.stream(raw.code(m)['bytes'])if o['pc']==op['pc']]
                assert len(matches)==1 and matches[0]['opcode']==186 and matches[0]['operand']['Constant']==p['constant']
            assert p['component_order']==('reverse'if p['name']=='equals'else'forward')and not p['field_accessors_invoked']
            assert str(p['reference_targets'][p['name']]['method'])in selection['selected_methods']
        assert {p['name']for p in plans}=={'toString','hashCode','equals'}
        passed+=['all_original_Record_getters_and_Code_occurrences','selected_original_reference_targets_and_locked_JDK_profile','distinct_component_display_and_field_identity']
        rendered=B.render(sources,plans);assert rendered['assembly'].encode()==pin(source['assembly']).read_bytes()
        assert rendered['imports']==source['imports']and rendered['exports']==source['exports']and rendered['backend_proofs']==source['backend_proofs']
        assert not any(n.rsplit('_',1)[-1]in('zero','done','bad','null','true','false')for n in rendered['imports'])
        passed.append('whole_ASM_and_function_data_import_replay')
        for name,mutate in[
            ('lost_original_occurrence',lambda q:q['source_instructions'].clear()),('wrong_PC',lambda q:q['source_instructions'][0].update(pc=999999)),
            ('wrong_Code_digest',lambda q:q['source_instructions'][0].update(code_sha256='0'*64)),('getter_order',lambda q:q['components'].reverse()),
            ('wrong_field_ID',lambda q:q['components'][0].update(field_id=1)),('accessor_substitution',lambda q:q['components'][0]['getter'].update(reference_kind=5)),
            ('reference_width',lambda q:q['components'][0]['mapping'].update(storage_bytes=4)),('GC_reference_flag',lambda q:q['components'][0]['mapping'].update(reference=False)),
            ('display_names',lambda q:q['display_names_utf16'].__setitem__(0,[120])),('display_recipe',lambda q:q['recipe_utf16'].append(120)),
            ('different_JDK_strategy',lambda q:q['locked_strategy']['makeToString'].update(code_sha256='0'*64)),
            ('original_body_execution_claim',lambda q:q.update(original_ObjectMethods_Java_body_executed=True))]:
            q=copy.deepcopy(plans[0]);mutate(q);reject(name,lambda q=q:F.verify_contract(sources,q))
        raw=sources.raw(sources.classes[plans[0]['host']['class_id']]);attribute=next(body for name,body in raw.attrs if name=='Record')
        for name,attrs in [('missing_Record',[(n,b)for n,b in raw.attrs if n!='Record']),('duplicate_Record',raw.attrs+[('Record',attribute)]),
            ('trailing_Record_bytes',[(n,b+b'\0'if n=='Record'else b)for n,b in raw.attrs])]:
            q=copy.copy(raw);q.attrs=attrs;reject(name,lambda q=q:F.components(q))
        q=copy.deepcopy(plans[0]);q['binding_label']+='\nEND';reject('symbol_injection',lambda:B.body(q,sources.summary['string_literals']['source_layout']))
        passed.append('source_identity_layout_strategy_and_symbol_refusals')
    for ref in source['inputs']:pin(ref)
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,passed=passed,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),rejected=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
