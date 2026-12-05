"""Replay the current entire virtual directory and reject mismatched identities."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=load('virtual_test_source',ROOT/'scripts/method-handle-virtual-dispatch-source.py')
A=load('virtual_test_artifacts',ROOT/'scripts/original-source-delta.py')
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def run(args):
    inputs=[];accepted=[];rejected=[]
    def read(ref):
        ref=artifact(ref)if isinstance(ref,Path)else ref;A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    def reject(name,body):
        try:body()
        except(ValueError,AssertionError):rejected.append(name)
        else:raise AssertionError('Accepted invalid directory: '+name)
    source=read(args.source);ns=read(source['namespace']);model=read(source['directory_model']);inventory=read(model['actual_dispatch_inventory']);vm=read(model['actual_virtual_source']);owner=model['actual_source_owner'];text=A.checked(owner['assembly']).read_text(encoding='utf8');symbols=set(re.findall(r'^(boom_batch_vtable\d+) DWORD ',text,re.M))
    regenerated=S.directory_model(inventory['ordinary_tables'],vm,ns,table_symbols=symbols);assert all(model[k]==value for k,value in regenerated.items());accepted.append('all current declared UID/selector/table joins replay')
    current_table_ids=set(inventory['current_table_ids'])
    with zipfile.ZipFile(A.checked(inventory['base_dispatch_index']))as archive:
        rows={r['id']:r for line in archive.open('tables.jsonl')if(r:=json.loads(line))['id']in current_table_ids}
    assert len(rows)==len(inventory['current_table_ids'])and all(not rows[r['table_id']]['interface']and rows[r['table_id']]['resolved_method']==r['method_uid']for r in model['rows']);accepted.append('all original table IDs bind original resolved declarations')
    assert S.render()==A.checked(source['units'][0]['assembly']).read_text();assert S.directory_assembly(model)==A.checked(source['units'][2]['assembly']).read_text();accepted.append('complete typed Code and all read-only directory/thunk Source replay')
    previous=read(source['old_resolver_model']);current=read(source['resolver_model']);assert S.resolver_model(previous)==current and S.resolver_assembly(current)==A.checked(source['units'][1]['assembly']).read_text();accepted.append('only actual virtual handler changes in resolver ROM')
    owner_before=A.checked(source['units'][3]['original_assembly']).read_text();owner_after,inv=S.owner_assembly(owner_before);assert owner_after==A.checked(source['units'][3]['assembly']).read_text()and inv['whole_previous_Source_inverse'];accepted.append('owner geometry, roots and full old source inverse')
    pool_before=A.checked(source['units'][4]['original_assembly']).read_text();pool_after,inv=S.owner_pool_assembly(pool_before);assert pool_after==A.checked(source['units'][4]['assembly']).read_text()and inv['whole_previous_Source_inverse'];accepted.append('independent MHIP2 publication handler and all previous pool source inverse')
    for key,value in [('table_symbol','foreign_table'),('entry','foreign_entry'),('method_uid',True),('logical_selector',-1),('flags',0x06010001),('holder',model['type_capacity'])]:
        changed=copy.deepcopy(model);changed['rows'][0][key]=value;reject(key,lambda value=changed:S.directory_assembly(value))
    changed=copy.deepcopy(model);changed['rows'].append(changed['rows'][0]);reject('duplicate UID',lambda:S.directory_assembly(changed))
    changed=copy.deepcopy(model);changed['rows'].reverse();reject('unordered UID',lambda:S.directory_assembly(changed))
    changed=copy.deepcopy(ns);changed['method_capacity']-=1;reject('namespace capacity',lambda:S.directory_model(inventory['ordinary_tables'],vm,changed,table_symbols=symbols))
    reject('missing actual tables',lambda:S.directory_model(inventory['ordinary_tables'],vm,ns,table_symbols=set()))
    first=next(t for t in inventory['ordinary_tables']if t['id']==model['rows'][0]['table_id']);reject('ambiguous declaration table',lambda:S.directory_model([first,first],vm,ns,table_symbols=symbols))
    bad=copy.deepcopy(previous);bad['rows'][0]['original_declaration_uid']+=1;reject('invented Code0 UID',lambda:S.resolver_model(bad))
    reject('foreign owner provenance UID',lambda:S.owner_pool_assembly(pool_before.replace(' DWORD 1,46747\n',' DWORD 1,46748\n')))
    reject('already registered owner virtual handler',lambda:S.owner_pool_assembly(pool_after))
    reject('wrong owner layout ABI',lambda:S.owner_pool_assembly(pool_before.replace('05049484Dh,2,192,','05049484Dh,1,192,')))
    for path in(__file__,S.__file__,S.B.__file__,S.R.__file__,S.V.__file__,S.B.SHAPE,S.B.KERNEL):inputs.append(artifact(path))
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);result=dict(verified=True,source=artifact(args.source),accepted=accepted,rejected=rejected,complete_directory_rows=len(model['rows']),inputs=inputs,Native_or_JVM_or_Game_executed=False,full_game_ready=False);path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,accepted=len(accepted),rejected=len(rejected),virtual_declarations=len(model['rows']),verification=artifact(path))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
