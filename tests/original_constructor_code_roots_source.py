"""Reproduce the real missing constructor and verify selection reaches closure."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('constructor_root_tests_API',ROOT/'scripts/original-constructor-code-roots-source.py')
A=load('constructor_root_tests_pins',ROOT/'scripts/original-source-delta.py')
def read(ref):return json.loads(A.checked(ref).read_bytes())
def run(args):
    before_ref=A.artifact(args.before);after_ref=A.artifact(args.after);before,after=map(read,(before_ref,after_ref));a,b=read(before['new_source']),read(after['new_source'])
    model_ref=a['constructor_invocation_sites']['metadata'];assert b['constructor_invocation_sites']['metadata']==model_ref;model=read(model_ref)
    ar=read(before['Class_state_source'])['CINV_projection'];br=read(after['Class_state_source'])['CINV_projection'];ad,bd=map(read,(ar,br))
    found=F.discover(model,a,ad);closed=F.discover(model,b,bd)
    assert [r['UID']for r in found['original_method_roots']]==[141167]and not found['fixed_point']and not found['backend_work_required']
    assert closed['fixed_point']and not closed['original_method_roots']and not closed['backend_work_required']and '141167'in b['selected_methods']and 'boom_m141167'in b['selected_function_sha256']
    index=found['original_method_roots'][0]['directory_index'];unsupported=copy.deepcopy(model);unsupported['records'][index]['target_emitted']=False
    denied=F.discover(unsupported,a,ad);assert not denied['original_method_roots']and not denied['fixed_point']and [r['UID']for r in denied['backend_work_required']]==[141167]
    rejected=[]
    def refuse(label,source=model,directory=ad,selection=a):
        try:F.discover(source,selection,directory)
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=copy.deepcopy(ad);bad['verified']=False;refuse('unqualified directory',directory=bad)
    bad=copy.deepcopy(ad);bad['changed_indices']+=bad['changed_indices'][:1];refuse('duplicate changed coordinate',directory=bad)
    bad=copy.deepcopy(ad);bad['changed_indices']=[len(model['records'])];refuse('out of range coordinate',directory=bad)
    bad=copy.deepcopy(ad);bad['pending_method_UIDs']=[];refuse('incomplete canonical pending inventory',directory=bad)
    bad=copy.deepcopy(model);bad['records'][index]['code_sha256']=None;refuse('missing original Code',source=bad)
    bad=copy.deepcopy(model);bad['records'][index]['source_sha256']='foreign';refuse('missing original Class digest',source=bad)
    inputs=[before_ref,after_ref,before['new_source'],after['new_source'],model_ref,ar,br,A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.C.__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,before=before_ref,after=after_ref,discovered=found,closed=closed,
        unsupported_Code_explicitly_reported=True,rejected=rejected,real_original_ctor_UID=141167,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,receipt=A.artifact(path),discovered_UID=141167,fixed_point=True,refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('before','after','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
