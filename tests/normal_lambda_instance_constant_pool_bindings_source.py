"""Check every instance-cohort CP binding and separate canonical array fixtures.

The cohort need not contain the earlier static cohort's particular int-array
constant. All encoded Class constants are still checked; array refusal cases
use an explicitly separate original type fixture when needed.
"""
from pathlib import Path
import argparse,importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
BASE=load('instance_CP_preserved_tests',ROOT/'tests/normal_lambda_constant_pool_bindings_source.py')
H=load('instance_CP_test_inverse',ROOT/'scripts/normal-lambda-initializer-source.py')
fixtures="""assert facts
        fixture_record=ns['new_normal_additions'][0];array_fixtures=[]
        for descriptor in ('[I','[Ljava/lang/Object;'):
            ident,fixture=F.resolve(sources,fixture_record,descriptor)
            original=sources.ty(fixture_record['origin']['loader'],descriptor)
            assert ident==original['id']and fixture['original_type']==original and original['kind']==3
            array_fixtures.append(fixture)"""
run,INVERSE=H.project(BASE.run,[
    ("assert arrays and any(r['name']=='[I'for r in arrays)",fixtures),
    ("original=arrays[0]['original_type']","original=array_fixtures[0]['original_type']"),
    ("for path in(__file__,F.__file__,F.C.__file__,CP.__file__,A.__file__):","for path in(__file__,CURRENT_FILE,H.__file__,F.__file__,F.C.__file__,CP.__file__,A.__file__):"),
    ('array_bindings=arrays,','array_bindings=arrays,separate_original_array_fixtures=array_fixtures,complete_frozen_test_inverse=INVERSE,'),
],dict(CURRENT_FILE=__file__,H=H))
run.__globals__['INVERSE']=INVERSE


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
