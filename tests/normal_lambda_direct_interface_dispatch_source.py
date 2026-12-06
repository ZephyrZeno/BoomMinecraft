"""Verify complete inherited selection when the batch has no extended defaults.

The maintained closed-graph fixtures still cover shadowing, diamond selection
and ambiguity. Real batch coverage requires every actual concrete declaration;
it does not claim a parent-interface default when that shape is absent.
"""
from pathlib import Path
import argparse
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
BASE=load('direct_interface_preserved_inherited_tests',ROOT/'tests/normal_lambda_inherited_dispatch_source.py')
H=load('direct_interface_test_inverse',ROOT/'scripts/normal-lambda-initializer-source.py')
run,INVERSE=H.project(BASE.run,[
    ("assert overridden;passed.append(","assert actual;passed.append("),
    ("case=overridden[0]","case=(overridden or actual)[0]"),
    ("source=source_ref,inputs=inputs,","source=source_ref,complete_frozen_test_inverse=INVERSE,extended_default_cases_present=bool(overridden),inputs=inputs,"),
    ("(__file__,M.__file__,M.I.__file__","(__file__,CURRENT_FILE,H.__file__,M.__file__,M.I.__file__")],dict(CURRENT_FILE=__file__,H=H))
run.__globals__['INVERSE']=INVERSE
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
