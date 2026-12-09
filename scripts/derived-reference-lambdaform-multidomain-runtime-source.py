"""Complete mixed-ledger runtime projection for multidomain reference Code."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('multidomain_runtime_contract','derived-reference-lambdaform-multidomain-source.py')
D=load('multidomain_runtime_existing','derived-hidden-after-named-runtime-source.py')
_project,CONTRACT_SOURCE_INVERSE=F.H.project(D.project_units,[("F=load('derived-lambdaform-reference-projection-source')","F=load('derived-reference-lambdaform-multidomain-source')")],{})
def project_units(*args,**kwargs):
    plans,model=_project(*args,**kwargs);model.update(reference_multidomain_contract=True,contract_source_inverse=CONTRACT_SOURCE_INVERSE);model['Source_APIs'] += [F.A.artifact(__file__),F.A.artifact(D.__file__)];return plans,model
