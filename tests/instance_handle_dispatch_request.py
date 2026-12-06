"""Check that the actual Rust producer refuses incomplete or relabelled inputs."""
from pathlib import Path
import argparse,copy,importlib.util,json,subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('instance_handle_request_pins',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)


def run(args):
    request_ref=A.artifact(args.request);request=json.loads(A.checked(request_ref).read_bytes())
    build_ref=A.artifact(args.tool_build);build=json.loads(A.checked(build_ref).read_bytes())
    assert build['verified'];tool=A.checked(build['tool']);A.checked(build['source'])
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    existing=out/'existing';existing.mkdir();(existing/'keep.txt').write_text('unchanged\n',encoding='ascii')
    cases=[];outputs=[]
    mutations=[
        ('empty declarations',lambda q:q.update(members=[])),
        ('unknown request field',lambda q:q.update(invented=True)),
        ('handle contract digest',lambda q:q['handle_contracts']['digest'].update(sha256='0'*64)),
        ('namespace digest',lambda q:q['namespace']['digest'].update(sha256='0'*64)),
        ('receiver omitted',lambda q:q['derived'].pop()),
        ('receiver duplicated',lambda q:q['derived'].__setitem__(1,copy.deepcopy(q['derived'][0]))),
        ('receiver loader changed',lambda q:q['derived'][0].update(loader='invented-loader')),
        ('receiver method UID changed',lambda q:q['derived'][0]['method_ids'].__setitem__(0,q['derived'][0]['method_ids'][0]+1)),
        ('original type capacity changed',lambda q:q.update(original_type_capacity=q['original_type_capacity']+1)),
        ('existing output refused',lambda q:q.update(output=str(existing))),
        ('output outside ignored directory',lambda q:q.update(output=str(ROOT/'rejected-instance-handle-output'))),
    ]
    for index,(label,mutate)in enumerate(mutations):
        bad=copy.deepcopy(request);bad['output']=str(out/('unused-'+str(index)));mutate(bad)
        path=out/(str(index)+'.json');path.write_text(json.dumps(bad)+'\n',encoding='utf8');stdout=out/(str(index)+'.log');stderr=out/(str(index)+'.stderr.log')
        with stdout.open('xb')as o,stderr.open('xb')as e:
            result=subprocess.run([str(tool),'--request',str(path)],cwd=ROOT,stdout=o,stderr=e,creationflags=subprocess.CREATE_NO_WINDOW,timeout=40)
        assert result.returncode!=0 and stderr.stat().st_size>0,(label,result.returncode)
        if label=='existing output refused':assert list(existing.iterdir())==[existing/'keep.txt']and(existing/'keep.txt').read_text(encoding='ascii')=='unchanged\n'
        else:assert not Path(bad['output']).exists(),label
        outputs +=[A.artifact(p)for p in(path,stdout,stderr)]
        cases.append(dict(case=label,exit_code=result.returncode,request=outputs[-3],stdout=outputs[-2],stderr=outputs[-1],output_not_written=True))
    inputs=[request_ref,build_ref,build['tool'],build['source'],A.artifact(__file__),A.artifact(A.__file__)]
    for ref in inputs+outputs:A.checked(ref)
    result=dict(verified=True,cases=cases,inputs=inputs,outputs=outputs,actual_Rust_tool_executed=True,inputs_before_after_equal=True,game_Code_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,refusals=len(cases),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('request','tool-build','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
