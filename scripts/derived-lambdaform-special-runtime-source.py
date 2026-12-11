"""Append typed, Source-qualified DMH special identities after all named Classes.

Only a slot carrying this family's complete Classfile/dataflow proof may use
the new declaration check. All legacy slots keep the unchanged old validator;
old runtime procedures are reconstructed and compared, not translated here.
"""
from pathlib import Path
import importlib.util,types,hashlib
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('special_runtime_contract','derived-lambdaform-special-source.py')
D=load('special_runtime_retained','derived-hidden-after-named-runtime-source.py')


def private_load(name):
    module=D.load(name)
    if name!='derived-class-runtime-source':return module
    original=module._slot_shape
    def slot_shape(slot,type_id,method_uid,field_uid):
        if slot.get('definition_profile')!=F.PROFILE or not slot.get('special_entry_source'):
            return original(slot,type_id,method_uid,field_uid)
        proof=F.N.read(slot['special_entry_source']);blob=F.N.checked(slot['class_file']).read_bytes();raw=F.C.I.Source(blob)
        F.require(proof['verified']and proof['schema']==F.SCHEMA and raw.name=='java/lang/invoke/LambdaForm$DMH'and
                  slot['source_sha256']==hashlib.sha256(blob).hexdigest()and F.N.checked(proof['class_file']).read_bytes()==blob and
                  proof['entry_shape']==F.entry_shape(raw)and slot['runtime_class_name']==raw.name.replace('/','.')+'/0x'+format(type_id,'016x'),
                  'Complete Source-qualified typed DMH special slot required')
        expected=[(row['name'],row['descriptor'],row['access'])for row in raw.methods]
        def pair(methods,*flags):
            F.require([(row['name'],row['descriptor'],row['access'])for row in methods]==expected,
                      'Original Source-qualified special declarations required')
            F.N.static_entry_pair(methods)
        checked=types.FunctionType(original.__code__,dict(original.__globals__,_method_pair=pair),original.__name__,original.__defaults__)
        return checked(slot,type_id,method_uid,field_uid)
    module._slot_shape=slot_shape
    return module


_project,CONTRACT_SOURCE_INVERSE=F.H.project(D.project_units,[
    ("F=load('derived-lambdaform-reference-projection-source')","F=load('derived-lambdaform-special-source')"),
    ("owner==raw.name=='java/lang/invoke/LambdaForm$MH'","owner==raw.name=='java/lang/invoke/LambdaForm$DMH'"),
],dict(load=private_load))


def project_units(*args,**kwargs):
    plans,model=_project(*args,**kwargs)
    model.update(typed_special_contract=True,original_legacy_slot_validator_preserved=True,
                 new_slot_eligibility_from_complete_original_dataflow=True,contract_source_inverse=CONTRACT_SOURCE_INVERSE)
    model['Source_APIs'] += [F.A.artifact(__file__),F.A.artifact(D.__file__)]
    return plans,model
