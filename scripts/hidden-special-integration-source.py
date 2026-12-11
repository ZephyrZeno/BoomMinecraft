"""Admit Source-qualified typed DMH special declarations, frames and keys.

Build-side validation only. Complete BSGN keys are kept distinct from raw MHSI
requests. Actual COFF/PE admission and original-entry execution are separate.
"""
from pathlib import Path
import importlib.util,types

ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('special_integration_contract','derived-lambdaform-special-source.py')
R=load('special_integration_dimensions','hidden-reference-integration-source.py')
I=load('special_integration_keys','derived-inline-signature-source.py')
S=load('special_integration_frames','hidden-generated-stack-trace-source.py')
require,H=F.require,F.H

plan,PLAN_SOURCE_INVERSE=H.project(R.plan,[
    ("['invoke', '<clinit>']","['invokeSpecial', '<clinit>']")],{})

special_consumers,KEY_SOURCE_INVERSE=H.project(I.virtual_consumers,[
    ("'lambdaform-dmh-virtual'","'lambdaform-dmh-special'"),
    ("shape=F.entry_shape(original['descriptor'],list(F.C.I.stream(code)))","shape=F.entry_shape(raw)"),
    ("site['signature_kind']==1","site['signature_kind']==3"),
    ("site['original_declaration_uid']==46747","site['original_declaration_uid']==46749"),
    ("model['original_native_declaration']['UID']==46747","model['original_native_declaration']['UID']==46749"),
    ("PC=shape['virtual_PC']","PC=shape['special_PC']"),
    ("uses[0]['PCs']==[shape['virtual_PC']]","uses[0]['PCs']==[shape['special_PC']]"),
    ('signature_kind=1,current_type_capacity','signature_kind=3,current_type_capacity'),
    ("schema='source_bound_virtual_inline_consumers_v1'","schema='source_bound_special_inline_consumers_v1'"),
    ('Original kind1 Code0 declaration','Original kind3 Code0 declaration'),
],dict(F=F,V=I.S))

_hidden_records,FRAME_SOURCE_INVERSE=H.project(S.hidden_records,[
    ("g.get('definition_profile')=='lambdaform-mh-static-entry'","g.get('definition_profile')=='lambdaform-dmh-special'"),
    ("raw.name=='java/lang/invoke/LambdaForm$MH'","raw.name=='java/lang/invoke/LambdaForm$DMH'"),
],{})


def hidden_records(namespace,trace_unit):
    proof=F.N.read(namespace['definition_source'])
    raw=F.C.I.Source(F.N.checked(proof['class_file']).read_bytes())
    require(proof['verified']and proof['schema']==F.SCHEMA and proof['entry_shape']==F.entry_shape(raw),
            'Complete original typed special dataflow required for hidden frames')
    for slot in namespace['slots']:
        require(slot['special_entry_source']==namespace['definition_source']and
                F.N.checked(slot['class_file']).read_bytes()==F.N.checked(proof['class_file']).read_bytes(),
                'Every hidden frame must belong to this exact qualified Classfile')
    return _hidden_records(namespace,trace_unit)


# Keep the actual already-projected emitter code; do not inspect its synthetic
# compile filename and accidentally reconstruct the pre-hidden named emitter.
project_frames=types.FunctionType(S.project.__code__,dict(S.project.__globals__,hidden_records=hidden_records),S.project.__name__,S.project.__defaults__)
FRAME_PROJECT_SOURCE_INVERSE=dict(S.SOURCE_INVERSE,projected_emitter_code_unchanged=True,only_hidden_records_global_rebound=True)
