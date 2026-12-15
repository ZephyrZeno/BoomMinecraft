"""Append proved BMH metadata without changing legacy slot validation."""
from pathlib import Path
import importlib.util,types,hashlib
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('bound_runtime_contract','derived-lambdaform-bound-typed-source.py')
D=load('bound_runtime_retained','derived-hidden-after-named-runtime-source.py')


def private_load(name):
    module=D.load(name)
    if name!='derived-class-runtime-source':return module
    original=module._slot_shape
    bound,inverse=F.H.project(original,[("name=='java.lang.invoke.LambdaForm$MH/0x'","name=='java.lang.invoke.LambdaForm$BMH/0x'")],{})
    def slot_shape(slot,*args):
        if not slot.get('typed_bound_dataflow_source'):return original(slot,*args)
        proof=F.N.read(slot['typed_bound_dataflow_source']);blob=F.N.checked(slot['class_file']).read_bytes();raw=F.C.I.Source(blob)
        F.require(proof['verified']and proof['schema']==F.schema_for(proof['entry_shape']) and raw.name=='java/lang/invoke/LambdaForm$BMH'and
                  slot['source_sha256']==hashlib.sha256(blob).hexdigest()and F.N.checked(proof['class_file']).read_bytes()==blob and
                  proof['entry_shape']==F.entry_shape(raw),'Whole typed original bound LF required before its private metadata bridge')
        return bound(slot,*args)
    module._slot_shape=slot_shape;return module


_project,CONTRACT_SOURCE_INVERSE=F.H.project(D.project_units,[
    ("F=load('derived-lambdaform-reference-projection-source')","F=load('derived-lambdaform-bound-typed-source')"),
    ("owner==raw.name=='java/lang/invoke/LambdaForm$MH'","owner==raw.name=='java/lang/invoke/LambdaForm$BMH'")
],dict(load=private_load))


def project_units(*args,**kwargs):
    plans,model=_project(*args,**kwargs)
    model.update(typed_bound_contract=True,legacy_slot_validator_preserved=True,contract_source_inverse=CONTRACT_SOURCE_INVERSE)
    model['Source_APIs'] += [F.A.artifact(__file__),F.A.artifact(D.__file__)]
    return plans,model
