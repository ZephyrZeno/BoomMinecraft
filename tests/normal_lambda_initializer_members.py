"""Independent member inventory checks and original-source replay for initializer Classes."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def run(args):
    spec=importlib.util.spec_from_file_location('initializer_member_tests',ROOT/'scripts/normal-lambda-initializer-members-source.py')
    T=importlib.util.module_from_spec(spec);spec.loader.exec_module(T);A=T.R.F.C.module('original-source-delta');inputs={};rejected=[]
    def artifact(path):
        path=Path(path).resolve()
        with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
        return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
    def pin(ref):
        path=A.checked(ref);actual=artifact(path);inputs[actual['path'].casefold()]=actual;return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    proof=read(artifact(args.members));ns=read(proof['namespace']);prefix=read(ns['base_prefix']);model=read(proof['model']);nest=read(proof['nestmate_proof'])
    records=ns['new_normal_additions'];bindings=proof['original_descriptor_types'];kinds={'NMTH':'normal-Methods-capacity','MHRM':'mhn-method-pool-and-original-services','MHCT':'mhn-call-target-directory'}
    units={u['role']:u for u in proof['units']};assemblies={kind:pin(units[role]['original_assembly']).read_text(encoding='utf8')for kind,role in kinds.items()}
    for module in (T,T.R,T.R.F,T.M,T.M.M,T.M.V,T.R.V,T.R.B):pin(artifact(module.__file__))
    pin(artifact(__file__))
    def reject(name,operation):
        try:operation()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected member admission: '+name)
    with T.R.F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=T.R.F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        assert T.model(sources,records,ns,assemblies,bindings,nest)==model
        assert len(records)==40 and len(model['members'])==120 and len(model['NMTH_rows'])==len(model['MHCT_rows'])==80
        assert model['constructors_excluded_from_NMTH_and_MHCT']and len(model['nest_facts'])==40 and model['captured_interface_holders']==[g['contract']['interface']['class_id']for g in records]
        normal={(row['owner'],row['slot']):row for row in model['NMTH_rows']};targets={row['UID']:row for row in model['MHCT_rows']}
        nests={row['type_id']:row for row in model['nest_facts']};classes={row['type_id']:row for row in model['ClassRows64']}
        for g in records:
            raw=T.R.F.C.I.Source(pin(g['class_file']).read_bytes());cid=g['type_id'];row=classes[cid]
            assert not raw.fields and not raw.attrs and row['first_method_uid']==g['methods'][0]['id']and row['declared_method_count']==3
            assert row['ClassRows64'][0]==g['object_constructor']['class_id']and row['ClassRows64'][1]==raw.access
            assert nests[cid]['lookup_host']==g['contract']['host']['class_id']and nests[cid]['effective_nest']==nests[cid]['original_host_ClassRows64'][4]
            for slot,(method,decl)in enumerate(zip(g['methods'],raw.methods)):
                if slot==0:
                    assert method['id']not in targets and(cid,slot)not in normal and decl['name']=='<init>'
                    continue
                entry=targets[method['id']];member=normal[cid,slot]
                assert entry==dict(UID=method['id'],holder=cid,modifiers=decl['access'],state=1,entry='boom_m'+str(method['id']),pending=None)
                args_,result=T.M.R.descriptor_types(decl['descriptor'])
                assert member['name']==decl['name']and member['modifiers']==decl['access']and member['parameters']==[bindings[d]for d in args_]and member['return_type']==bindings[result]
        rendered,inverses=T.M.M.append_assemblies(model,assemblies)
        for kind,role in kinds.items():
            assert rendered[kind]==pin(units[role]['assembly']).read_text(encoding='utf8')
            assert inverses[kind]==read(units[role]['source_inverse'])
        def changed(mutation):
            values=copy.deepcopy(records);mutation(values);return values
        for name,mutation in [
            ('unexpected_capture',lambda r:r[0]['contract'].update(captures=['Ljava/lang/Object;'])),
            ('wrong_original_implementation',lambda r:r[0]['contract']['implementation_member'].update(method=1)),
            ('wrong_tail_class',lambda r:r[0].update(type_id=0)),
            ('wrong_tail_method',lambda r:r[0]['methods'][2].update(id=1)),
            ('altered_generated_Code',lambda r:r[0]['methods'][2].update(code_sha256='0'*64)),
            ('wrong_origin_rule',lambda r:r[0]['origin']['generated'].update(generator='foreign')),
        ]:reject(name,lambda mutation=mutation:T.model(sources,changed(mutation),ns,assemblies,bindings,nest))
        bad=copy.deepcopy(ns);bad['field_capacity']+=1
        reject('unaccounted_field_tail',lambda:T.model(sources,records,bad,assemblies,bindings,nest))
        badnest=dict(nest,NESTMATE=False)
        reject('no_original_nestmate_authority',lambda:T.model(sources,records,ns,assemblies,bindings,badnest))
    for ref in inputs.values():assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,classes=40,declared_methods=120,normal_reflection_methods=80,normal_target_entries=80,constructors_separate=True,
        raw_nesting_attributes_invented=False,complete_original_Source_and_member_model_replayed=True,three_complete_member_assemblies_equal=True,
        rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,Native_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,classes=40,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--members',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
