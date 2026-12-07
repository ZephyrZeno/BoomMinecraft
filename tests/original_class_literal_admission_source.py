"""Replay real literal admissions and reject changed types, Code and ownership."""
from pathlib import Path
import argparse,importlib.util,json,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('literal_admission_tests_API',ROOT/'scripts/original-class-literal-admission-source.py');A=F.A
def read(ref):return json.loads(A.checked(ref).read_bytes())
def run(args):
    sr=A.artifact(args.source);source=read(sr);current=read(source['new_source']);delta=source['source_delta'];mr=A.artifact(args.metadata);meta=read(mr);parent=read(source['actual_parent']);nsr=source['namespace'];namespace=read(nsr)
    owners=[u for u in meta['units']if u['role']=='Class-identities-and-names'];assert len(owners)==1;owner=owners[0];assert meta['actual_build']==source['actual_parent']and parent['objects'].count(owner['object'])==1 and parent['namespace']==nsr
    text=A.checked(owner['assembly']).read_text(encoding='utf8');rejected=[]
    with F.C.S.base_scope(Path(current['batch']),Path(current['plan'])):
        sources=F.C.Sources(Path(current['batch']),Path(current['plan']));proof=F.qualify(sources,current,delta,text,namespace);assert proof['selected_original_sites']==len(delta['source_map_additions']['selected_Class_literals'])and proof['new_functions']==0
        first=sorted(delta['source_map_additions']['selected_Class_literals'])[0];row=delta['source_map_additions']['selected_Class_literals'][first]
        def refuse(label,selection=current,extension=delta,assembly=text,ns=namespace):
            try:F.qualify(sources,selection,extension,assembly,ns)
            except(ValueError,KeyError):rejected.append(label)
            else:raise AssertionError('Accepted '+label)
        bad=copy.deepcopy(delta);bad['verified_unchanged_prefix_and_explicit_additions']=False;refuse('unverified extension',extension=bad)
        for field,value in(('type_id',row['type_id']+1),('class_sha256','foreign'),('constant',1)):
            bad=copy.deepcopy(delta);bad['source_map_additions']['selected_Class_literals'][first][field]=value;refuse('changed '+field,extension=bad)
        bad=dict(current,selected_Class_literals=dict(current['selected_Class_literals']));bad['selected_Class_literals'].pop(first);refuse('missing current literal',selection=bad)
        used={uid for item in proof['sites']for uid in item['selected_callers']};bad=dict(current,selected_methods={k:v for k,v in current['selected_methods'].items()if int(k)not in used});refuse('unselected original callers',selection=bad)
        body=F.V.literal_body(first,row['type_id']).removeprefix('.code\n');refuse('different retained type procedure',assembly=text.replace(body,body.replace('mov r8d,','mov r8d,1+',1),1))
        refuse('missing original type prefix',ns=dict(namespace,type_capacity=0))
    inputs=[sr,source['new_source'],source['actual_parent'],mr,nsr,owner['assembly'],owner['object'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.V.__file__),*proof['inputs']]
    for r in inputs:A.checked(r)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);path=out/'verification.json'
    path.write_text(json.dumps(dict(verified=True,original_Source=sr,actual_parent=source['actual_parent'],namespace=nsr,retained_owner=owner,qualification=proof,rejected=rejected,new_functions=0,new_Class_rows=0,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),sites=proof['selected_original_sites'],refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('source','metadata','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
