"""Member metadata for source-qualified zero-capture initializer Class programs.

The existing member producer is unchanged. Its independent Class verifier is
locally supplied by the initializer profile; original source qualification and
normal-record checks are prerequisites. No shared mutable module state changes.
"""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


R=load('initializer_members_source','normal-lambda-initializer-runtime-source.py')
M=load('initializer_members_original_producer','normal-lambda-batch-members-source.py')
_model,SOURCE_INVERSE=R.F.project(M.model,[],dict(V=types.SimpleNamespace(I=R.F.C.I,C=R.F.C,semantics=R.semantics)))


def model(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    R.require(records and not namespace['new_reference_fields'],'Explicit zero-capture initializer namespace required')
    cid,uid,fid=(namespace['old_'+key]for key in ('type_capacity','method_capacity','field_capacity'))
    for record in records:
        R.require(not record['contract']['captures'],'Zero-capture member profile required')
        R.F.verify_contract(sources,record['contract'])
        R.normal_record(record,R.B.checked(record['class_file']).read_bytes(),cid,uid,fid)
        cid+=1;uid+=3
    R.require((cid,uid,fid)==(namespace['type_capacity'],namespace['method_capacity'],namespace['field_capacity']),
        'Complete explicit member frontier required')
    return _model(records,namespace,assemblies,type_ids,nestmate_proof,reference_captures=False)
