"""Replay current hidden query/STE/root producers and reject damaged inputs."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('hidden_integration_artifacts',Path('scripts/original-source-delta.py'))
Q=load('hidden_integration_queries',Path('scripts/hidden-class-queries-source.py'));S=load('hidden_integration_STE',Path('scripts/hidden-generated-stack-trace-source.py'));R=load('hidden_integration_roots',Path('scripts/native-strong-root-bank-source.py'))

def run(args):
    H=args.work.resolve();assert H.is_relative_to(ROOT/'.boom');read=lambda ref:json.loads(A.checked(ref).read_bytes())
    nsref=A.artifact(args.namespace);ns=read(nsref);owned_ref=A.artifact(args.owners);owned=read(owned_ref);units={u['role']:u for u in owned['units']};query_ref=A.artifact(H/'queries-source-a/verification.json');query=read(query_ref);ste_ref=A.artifact(H/'STE-source-a/verification.json');ste=read(ste_ref);root_ref=A.artifact(H/'roots-source-a/verification.json');root=read(root_ref);machine_ref=A.artifact(args.metadata_machine);machine=read(machine_ref);trace,=[u for u in machine['units']if u['role']=='contiguous-frames']
    plans,model=Q.project_units(ns,units);assert len(plans)==5
    for plan,selected in zip(plans,query['units']):assert plan['role']==selected['role']and plan['text'].encode()==A.checked(selected['assembly']).read_bytes()
    plan,records=S.project(ns,units['StackTraceElement-original-frame-ROM'],trace);assert plan['text'].encode()==A.checked(ste['units'][0]['assembly']).read_bytes()and records==read(ste['records'])and len(records)==16
    old_entry=A.checked(units['hidden-definition-entry']['assembly']).read_text(encoding='utf8');root_model=read(root['model']);text,inverse=R.project(old_entry,root_model,95);assert text.encode()==A.checked(root['units'][0]['assembly']).read_bytes()and R.restore(text,inverse)==old_entry and inverse==read(root['inverse'])
    rejected=[]
    def reject(label,fn):
        try:fn()
        except(ValueError,KeyError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    reject('query cohort truncated',lambda:Q.project_units(dict(ns,slots=ns['slots'][:-1]),units))
    bad=copy.deepcopy(ns['slots'][0]);bad['class_mirror']['module']=66
    reject('query domain changed',lambda:Q.project_units(dict(ns,slots=[bad]+ns['slots'][1:]),units))
    bad=copy.deepcopy(ns['slots'][0]);bad['runtime_class_name']='java.lang.invoke.Other'
    reject('query hidden name changed',lambda:Q.project_units(dict(ns,slots=[bad]+ns['slots'][1:]),units))
    bad=copy.deepcopy(ns['slots'][0]);bad['methods'][0]['code_sha256']='0'*64
    reject('STE Code source changed',lambda:S.project(dict(ns,slots=[bad]+ns['slots'][1:]),units['StackTraceElement-original-frame-ROM'],trace))
    bad=copy.deepcopy(ns['slots'][0]);bad['methods'][0]['frame_flags']^=8
    reject('STE original hidden bit changed',lambda:S.project(dict(ns,slots=[bad]+ns['slots'][1:]),units['StackTraceElement-original-frame-ROM'],trace))
    for key,value in[('schema','generated_original_String_literals_v1'),('root_cells',15),('bytes',120),('initial_zero',False),('physical_QWORD_span_verified',False),('roots_registered',True)]:
        reject('root '+key,lambda key=key,value=value:R.project(old_entry,dict(root_model,**{key:value}),95))
    for label,mutate in[('root kind changed',lambda m:m['cells'][0].update(kind='integer')),('root physical order changed',lambda m:m['cells'][0].update(offset_cells=1))]:
        bad=copy.deepcopy(root_model);mutate(bad);reject(label,lambda bad=bad:R.project(old_entry,bad,95))
    reject('wrong full snapshot span count',lambda:R.project(old_entry,root_model,94))
    support_ref=A.artifact(args.code_machine);support_machine=read(support_ref);unit=support_machine['units'][1];names=[r['symbol']for r in root_model['cells']]
    assert R.qualify(unit,root_model['root_symbol'],names)==root_model
    reject('physical cell duplicate',lambda:R.qualify(unit,root_model['root_symbol'],names+[names[0]]))
    reject('physical cells reordered',lambda:R.qualify(unit,root_model['root_symbol'],list(reversed(names))))
    assert len(rejected)==16
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    inputs=[nsref,owned_ref,query_ref,ste_ref,root_ref,machine_ref,support_ref,*[A.artifact(m.__file__)for m in[A,Q,S,R,Q.H,S.H,R.H]],A.artifact(__file__)]
    for proof in[query,ste,root]:inputs.extend(proof.get('inputs',[]))
    for ref in inputs:A.checked(ref)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,namespace=nsref,whole_query_STE_and_root_Source_replays_equal=True,original_hidden_flags_preserved=True,physical_BSS_root_order_verified=True,root_Model_not_mislabelled_String=True,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,rejections=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('work','namespace','owners','metadata-machine','code-machine','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
