"""Replay full typed MH coupling with distinct Object and Object/int CPs."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('reference_typed_image_suite',ROOT/'tests/derived_lambdaform_bound_typed_integration_source.py')
M=load('reference_typed_image_API',ROOT/'scripts/derived-lambdaform-reference-typed-integration-source.py')
_run,SUITE_SOURCE_INVERSE=M.H.project(BASE.run,[
    ("('entry name relabeled',lambda n:n['slots'][0]['methods'][0].update(name='invoke'))",
     "('entry name relabeled',lambda n:n['slots'][0]['methods'][0].update(name='unrelated_entry'))"),
    ("len(rows)==8 and all(r['full_user_argument_ids']==[4591,109940]and r['result']==109944 for r in rows)",
     "len(rows)==16 and sum(r['full_user_argument_ids']==[4591,109940]and r['result']==109944 for r in rows)==8 and sum(r['full_user_argument_ids']==[4591]and r['result']==4591 for r in rows)==8"),
    ("mutate(bad['slots'][0]['call_sites'][0])","mutate(bad['slots'][0]['call_sites'][-1])"),
    ("cp=carrier['slots'][0]['call_sites'][0]['constant']","cp=carrier['slots'][0]['call_sites'][-1]['constant']")
],dict(M=M,__file__=__file__))


def run(context_module,candidate,output):
    _run(context_module,candidate,output);file=output/'verification.json';value=json.loads(file.read_bytes())
    value.update(distinct_Object_and_int_call_domains_checked=True,shared_suite_source_inverse=SUITE_SOURCE_INVERSE)
    value['inputs'] += [M.F.A.artifact(BASE.__file__),M.F.A.artifact(M.BASE.__file__)]
    for ref in value['inputs']:M.F.A.checked(ref)
    file.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,proof=M.F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('context-module','candidate','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();run(args.context_module,args.candidate,args.output)
