"""Reuse the complete mixed-ledger runtime producer for reference dataflow.

The source inverse changes only the binding contract. The producer retains
every existing named/ordinary/hidden identity and checks whole old metadata.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('reference_dataflow_runtime_contract','derived-reference-lambdaform-source.py')
D=load('reference_dataflow_runtime_previous','derived-hidden-after-named-runtime-source.py')
_project,CONTRACT_SOURCE_INVERSE=F.H.project(D.project_units,[
    ("F=load('derived-lambdaform-reference-projection-source')",
     "F=load('derived-reference-lambdaform-source')")],{})

def project_units(*args,**kwargs):
    plans,model=_project(*args,**kwargs)
    model.update(reference_dataflow_contract=True,contract_source_inverse=CONTRACT_SOURCE_INVERSE)
    model['Source_APIs'] += [F.A.artifact(__file__),F.A.artifact(D.__file__)]
    return plans,model
