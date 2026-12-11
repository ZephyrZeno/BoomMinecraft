"""Reuse whole-support/Context tests with the actual final integer call domain."""
from pathlib import Path
import argparse,importlib.util,json,inspect
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('reference_typed_support_suite',ROOT/'tests/derived_lambdaform_bound_typed_support_source.py')
S=load('reference_typed_support_API',ROOT/'scripts/derived-lambdaform-reference-typed-support-source.py');F=S.F
changes=[("pc=proof['entry_shape']['invoke_PCs'][0]","pc=proof['entry_shape']['invoke_PCs'][-1];final_index=len(carrier['slots'][0]['call_sites'])-1")]
changes += [(line,line.replace("s['call_sites'][0]","s['call_sites'][final_index]"))for line in inspect.getsource(BASE.run).splitlines()if "s['call_sites'][0]"in line]
_run,SUITE_SOURCE_INVERSE=F.H.project(BASE.run,changes,dict(S=S,F=F,__file__=__file__))


def run(args):
    _run(args);file=args.output/'verification.json';value=json.loads(file.read_bytes());value.update(final_integer_call_domain_selected=True,shared_suite_source_inverse=SUITE_SOURCE_INVERSE)
    value['inputs'] += [F.A.artifact(BASE.__file__)]
    for ref in value['inputs']:F.A.checked(ref)
    file.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,proof=F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
