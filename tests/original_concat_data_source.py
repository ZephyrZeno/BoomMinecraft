"""Verify original concat recipes, conversion order and exact cached data selection."""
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
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    spec=importlib.util.spec_from_file_location('concat_data_test_api',ROOT/'scripts/original-concat-data-source.py')
    api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api);inputs={}
    def checked(ref):
        path=api.A.checked(ref);normalized=artifact(path);inputs[normalized['path'].casefold()]=normalized;return path
    def read(ref):return json.loads(checked(ref).read_bytes())
    proof=read(artifact(args.source));selected=read(proof['new_source']);delta=proof['source_delta']
    metadata=read(artifact(args.data));ns=read(metadata['namespace']);prefix=read(ns['base_prefix'])
    for module in(api,api.A,api.B,api.C,api.V):checked(artifact(module.__file__))
    checked(artifact(__file__));rejected=[]
    with api.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=api.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        result=api.project(sources,selected,delta)
        assert result['assembly'].encode()==checked(metadata['assembly']).read_bytes()
        assert result['exports']==metadata['exports']and result['imports']==metadata['imports']and result['original_callers']==metadata['original_callers']
        for ref in result['inputs']:checked(ref)
        assert result['sites']and set(result['sites'])==set(delta['source_map_additions']['selected_String_concat_sites'])
        assert result['exports']==[site+'_pool'for site in result['sites']]and not result['writable_data']and not result['Code_emitted']
        label=result['sites'][0]
        def reject(name,operation):
            current=copy.deepcopy(selected);change=copy.deepcopy(delta);operation(current,change)
            try:api.project(sources,current,change)
            except ValueError:rejected.append(name);return
            raise AssertionError('Unexpected acceptance: '+name)
        def alter(current,change,key,value):
            current['selected_String_concat_sites'][label][key]=value
            change['source_map_additions']['selected_String_concat_sites'][label][key]=value
        reject('unchecked_delta',lambda c,d:d.update(verified_unchanged_prefix_and_explicit_additions=False))
        reject('missing_new_site',lambda c,d:d['source_map_additions']['selected_String_concat_sites'].clear())
        reject('wrong_original_Class',lambda c,d:alter(c,d,'class_sha256','0'*64))
        reject('wrong_original_callers',lambda c,d:alter(c,d,'caller_methods',[-1]))
        reject('wrong_selected_caller_holder',lambda c,d:c['selected_methods'][str(result['original_callers'][0]['UID'])].update(class_id=-1))
        reject('wrong_original_descriptor',lambda c,d:alter(c,d,'descriptor','()Ljava/lang/String;'))
        reject('boolean_data_unit',lambda c,d:alter(c,d,'assembly_unit',True))
        def wrong_source(c,d):
            source=copy.deepcopy(c['selected_String_concat_sites'][label]['source']);source['name']='makeConcat';alter(c,d,'source',source)
        reject('changed_bootstrap_constants',wrong_source)
        def wrong_parts(c,d):
            plan=copy.deepcopy(c['selected_String_concat_sites'][label]['plan']);plan['parts'].reverse();alter(c,d,'plan',plan)
        reject('changed_original_literal_argument_order',wrong_parts)
        def wrong_conversion(c,d):
            plan=copy.deepcopy(c['selected_String_concat_sites'][label]['plan'])
            if plan['conversions']:plan['conversions'][0]['argument']+=1
            else:plan['conversions'].append(dict(argument=0,method=-1))
            alter(c,d,'plan',plan)
        reject('changed_original_conversion_plan',wrong_conversion)
        reject('wrong_cached_data_digest',lambda c,d:d['source_map_additions']['selected_concat_data_sha256'].update({label:'0'*64}))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    for ref in inputs.values():assert artifact(ref['path'])==ref
    receipt=dict(verified=True,sites=len(result['sites']),passed=['original_Class_Code_and_instruction_replay','original_bootstrap_and_String_conversions','full_cached_readonly_data_and_exports'],
        rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,passed=3,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    run(p.parse_args())
