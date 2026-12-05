"""Exact ClassData, full kind2 keys and per-PC roots for static Object/I/J Code."""
import importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('static_key_support_original','derived-lambdaform-static-key-source.py')
S=load('static_key_support_retained','derived-lambdaform-static-init-support-source.py')
V,B,H,K=S.V,S.B,S.H,S.K
T=S.T
require=F.require
def _static_key(site):
    model=site['key_model'];return model,K.validate_model(model)
def _edits(proof):
    return[(row['before'],row['after'].replace('lambdaform-dmh-static-init',F.PROFILE).replace('static_init','static_key').replace('invokeStaticInit','invokeStatic'))for row in proof['edits']]
_checked,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,_edits(S.VALIDATOR_SOURCE_INVERSE),dict(_static_key=_static_key))
_render,RENDERER_SOURCE_INVERSE=H.project(B.definition_assembly,_edits(S.RENDERER_SOURCE_INVERSE),dict(_static_key=_static_key))

def _validate(namespace,carrier,*,compilation_profile):
    return T.validated_slots(_checked,F,namespace,carrier,compilation_profile=compilation_profile)

def _reference_maps(namespace,carrier):
    return T.reference_maps(F,namespace,carrier)

def _canonical_types(sources,namespace,carrier):
    return T.canonical_types(F,sources,namespace,carrier)

validate,VALIDATE_SOURCE_INVERSE=H.project(V.validate,[
    ("'StaticVirtualSignaturePolymorphic'}and","'StaticKeySignaturePolymorphic'}and"),
    ("groups['StaticVirtualSignaturePolymorphic'][0]['constant']==proof['virtual_constant']","groups['StaticKeySignaturePolymorphic'][0]['constant']==proof['static_constant']"),
    ("site['constant']==proof['virtual_constant']","site['constant']==proof['static_constant']"),
    ("PC=shape['virtual_PC']","PC=shape['static_PC']"),
    ("shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])","_canonical_types(sources,namespace,carrier)\n    _reference_maps(namespace,carrier)\n    shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])")],dict(F=F,_validate=_validate,_reference_maps=_reference_maps,_canonical_types=_canonical_types))
assembly,ASSEMBLY_SOURCE_INVERSE=H.project(V.assembly,[('signature_kind=1','signature_kind=2')],dict(F=F,validate=validate,_render=_render,VALIDATOR_SOURCE_INVERSE=VALIDATOR_SOURCE_INVERSE,RENDERER_SOURCE_INVERSE=RENDERER_SOURCE_INVERSE))
