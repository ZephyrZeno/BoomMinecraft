"""Replay original handler tables, malformed-boundary refusals and compiled input."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def run(args):
    spec=importlib.util.spec_from_file_location('original_handler_tests',ROOT/'scripts/original-handler-data-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
    inputs={};rejected=[]
    def artifact(path):
        path=Path(path).resolve()
        with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
        return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
    def pin(ref):
        path=F.A.checked(ref);actual=artifact(path);inputs[actual['path'].casefold()]=actual;return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    proof=read(artifact(args.source));original=read(proof['Source']);current=read(original['new_source']);delta=original['source_delta'];ns=read(proof['namespace']);prefix=read(ns['base_prefix'])
    for module in (F,F.A,F.B,F.C,F.C.I):pin(artifact(module.__file__))
    pin(artifact(__file__))
    def reject(name,operation):
        try:operation()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected handler admission: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        actual=F.project(sources,current,delta,original['code_projection']);assert actual.pop('assembly')==pin(proof['assembly']).read_text(encoding='utf8')
        assert all(proof[k]==v for k,v in actual.items())and len(actual['methods'])==2
        wanted=delta['source_map_additions']['selected_handler_data_sha256'];uid=next(iter(wanted));row=current['selected_methods'][uid];cls=sources.classes[row['class_id']]
        raw=sources.raw(cls);method=next(m for mid,m in zip(cls['method_ids'],raw.methods)if str(mid)==uid);body=raw.code(method)
        assert body['handlers']and uid in original['code_projection']['methods']
        class Alter:
            def __init__(self,mutation):self.mutation=mutation
            def __getattr__(self,name):return getattr(sources,name)
            def raw(self,owner):
                base=sources.raw(owner)
                if owner['id']!=cls['id']:return base
                proxy=copy.copy(base)
                def code(declaration):
                    value=base.code(declaration)
                    if declaration['name']==method['name']and declaration['descriptor']==method['descriptor']:
                        value=copy.deepcopy(value);self.mutation(value)
                    return value
                proxy.code=code;return proxy
        reject('handler_target_outside_Code',lambda:F.project(Alter(lambda c:c['handlers'][0].update(target=len(c['bytes'])+1)),current,delta,original['code_projection']))
        reject('handler_empty_range',lambda:F.project(Alter(lambda c:c['handlers'][0].update(end=c['handlers'][0]['start'])),current,delta,original['code_projection']))
        reject('catch_type_not_Throwable',lambda:F.project(Alter(lambda c:c['handlers'][0].update(catch_type='java/lang/Object')),current,delta,original['code_projection']))
        changed=copy.deepcopy(delta);changed['source_map_additions']['selected_handler_data_sha256'][uid]='0'*64
        reject('wrong_selected_handler_digest',lambda:F.project(sources,current,changed,original['code_projection']))
        changed=copy.deepcopy(current);changed['selected_methods'][uid]['code_sha256']='0'*64
        reject('wrong_original_Code',lambda:F.project(sources,changed,delta,original['code_projection']))
        changed=copy.deepcopy(original['code_projection']);changed['methods'][uid]['original_Class']['sha256']='0'*64
        reject('wrong_original_Class_projection',lambda:F.project(sources,current,delta,changed))
    compiled=read(artifact(args.compiled));unit=compiled['units'][0]
    assert unit['role']=='initializer-original-handler-data'and unit['complete_COFF_equal']and pin(unit['assembly']).read_bytes()==pin(proof['assembly']).read_bytes()
    pin(unit['object']);pin(unit['canonical_object'])
    for ref in actual['inputs']:pin(ref)
    for ref in inputs.values():assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,original_methods=2,original_exception_ranges_and_catch_order_preserved=True,actual_compiled_Source_equal=True,rejected=rejected,
        inputs=list(inputs.values()),inputs_before_after_equal=True,Source_and_COFF_only=True,Native_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,methods=2,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
