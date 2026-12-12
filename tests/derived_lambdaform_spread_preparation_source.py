"""Replay the whole original spread qualification and capacity-bound reservation."""
from pathlib import Path
import importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

BASE=load('spread_preparation_retained_cases',ROOT/'tests/derived_lambdaform_reference_return_source.py')
B=load('spread_preparation_capacity_view',ROOT/'scripts/generated-spread-batch-source.py')

def run(args):
    io=load('spread_preparation_actual_context',args.actual_context);bound=B.SpreadBatch(io,io.context())
    before="len(shape['ordered_call_expressions'])==len(shape['invoke_PCs'])"
    after="len(shape['ordered_call_expressions'])==len(shape['invoke_PCs'])+sum(len(row['PCs']) for row in shape['static_sites'])"
    replay,inverse=B.F.H.project(BASE.run,[(before,after)],dict(F=bound.F,__file__=__file__))
    replay(args)
    file=args.output/'verification.json';v=json.loads(file.read_bytes())
    v.update(whole_original_spread_reservation_replayed=True,ordinary_static_effects_not_ignored=True,
        actual_capacity_bound=bound.binding,Source_suite_inverse=inverse)
    v['inputs'] += [B.F.A.artifact(BASE.__file__),B.F.A.artifact(B.__file__),B.F.A.artifact(args.actual_context),*bound.binding['inputs']]
    for ref in v['inputs']:B.F.A.checked(ref)
    file.write_text(json.dumps(v,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=v['case_count'],proof=B.F.A.artifact(file))),flush=True)
