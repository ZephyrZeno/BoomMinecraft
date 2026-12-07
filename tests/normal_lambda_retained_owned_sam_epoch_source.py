"""Check an append that adds no receivers to existing compiler-owned tables.

Full current receiver selection is supplied by the separately executed compiler.
This gate preserves every old table/byte and independently checks each new Class
against all declarations. It does not require this cohort to invent callerless
Function receivers or claim new compiler-owned SAM coverage.
"""
from pathlib import Path
import argparse,importlib.util,json,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
T=load('retained_SAM_epoch_Class_reader',ROOT/'scripts/instance-handle-dispatch-source.py');A=T.A
def read(r):return json.loads(A.checked(r).read_bytes())
def run(args):
    sr=A.artifact(args.source);source=read(sr);nsref=source['namespace'];ns=read(nsref);prefix=read(ns['base_prefix']);tr=A.artifact(args.tables);current=read(tr);oldref=A.artifact(args.previous_tables);old=read(oldref);rr=A.artifact(args.replay);replay=read(rr);records=ns['new_normal_additions'];out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir()
    assert replay['verified']and replay['output']==tr and replay['namespace']==nsref and replay['assembly_unchanged']and current['complete_receiver_inventory']and not current['receiver_pruning']
    def check(proof):
        assert proof['verified']and proof['namespace']==nsref and proof['tables']==old['tables']and A.checked(proof['assembly']).read_bytes()==A.checked(old['assembly']).read_bytes()==T.render(proof['tables']).encode()
    check(current);facts=[]
    with T.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=T.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));image=T.Image(sources,nsref)
        for g in records:
            applicable=[]
            for table in current['tables']:
                m=table['member'];new=[row for row in table['rows']if row['receiver']==g['type_id']]
                if m['class_id']in image.ancestors(g['type_id']):
                    expected=image.select(g['type_id'],m);assert new==[expected];applicable.append(m['uid'])
                else:assert not new
            assert not applicable,'This gate only preserves tables untouched by the new cohort';facts.append(dict(type_id=g['type_id'],ancestors=sorted(image.ancestors(g['type_id'])),applicable_existing_declarations=applicable))
        inputs=[sr,nsref,tr,oldref,rr,current['assembly'],old['assembly'],*image.inputs,*current['inputs'],A.artifact(__file__),A.artifact(T.__file__)]
    rejected=[]
    def refuse(name,mutate):
        p=copy.deepcopy(current);mutate(p)
        try:check(p)
        except(AssertionError,ValueError):rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    refuse('stale namespace',lambda p:p['namespace']['digest'].update(sha256='0'*64));refuse('table omitted',lambda p:p['tables'].pop());index=next(i for i,t in enumerate(current['tables'])if t['rows']);refuse('retained row pruned',lambda p:p['tables'][index]['rows'].pop());refuse('retained target changed',lambda p:p['tables'][index]['rows'][0].update(target=0));refuse('invented new receiver',lambda p:p['tables'][index]['rows'].append(dict(receiver=records[0]['type_id'],target=records[0]['methods'][2]['id'],error=0)))
    for r in inputs:A.checked(r)
    path=out/'verification.json';value=dict(verified=True,Source=sr,tables=tr,previous_tables=oldref,full_current_compiler_replay=rr,existing_tables=len(current['tables']),existing_rows=sum(len(t['rows'])for t in current['tables']),all_existing_tables_and_Source_exact=True,new_candidate_checks=facts,new_compiler_owned_receivers=0,rejected=rejected,full_current_selection_executed_by_compiler_not_relabelled_Python=True,inputs=inputs,inputs_before_after_equal=True,original_game_executed=False,full_game_ready=False);path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,receipt=A.artifact(path),tables=len(current['tables']),refusals=len(rejected))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in('source','tables','previous-tables','replay','output'):p.add_argument('--'+n,type=Path,required=True)
    run(p.parse_args())
