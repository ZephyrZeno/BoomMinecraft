"""Reuse complete Class/Code/tail checks for the additive module-reference profile."""
from pathlib import Path
import argparse,importlib.util,types

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

T=load('module_projection_frozen_checks',ROOT/'tests/normal_lambda_static_inventory_projection.py')
R=load('module_projection_runtime',ROOT/'scripts/normal-lambda-static-module-cohort-runtime-source.py')
ASM=load('module_projection_assembly',ROOT/'scripts/normal-lambda-static-module-cohort-assembly.py')
H=R.F.H
runtime=types.SimpleNamespace(**dict(R.__dict__,A=R.MIRROR.A,S=R.BASE))
run,PROJECTION_INVERSE=H.project(T.run,[
    ('for path in(__file__,R.__file__,R.S.__file__,ASM.__file__):',
     'for path in(__file__,CURRENT_FILE,R.__file__,R.S.__file__,ASM.__file__,H.__file__):'),
    ('proof=dict(verified=True,passed=passed,',
     'proof=dict(verified=True,complete_frozen_projection_inverse=PROJECTION_INVERSE,passed=passed,')],
    dict(R=runtime,ASM=ASM,H=H,CURRENT_FILE=__file__))
run.__globals__['PROJECTION_INVERSE']=PROJECTION_INVERSE


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
