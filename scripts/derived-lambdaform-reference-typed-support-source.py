"""Reuse typed support checks for a separately qualified original MH family."""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('reference_typed_support_contract','derived-lambdaform-reference-typed-source.py')
BASE=load('reference_typed_shared_support','derived-lambdaform-bound-typed-support-source.py')
B,L,H,require=BASE.B,BASE.L,BASE.H,F.require
TYPE_IDS,check_current_types,argument_types,return_type_id=BASE.TYPE_IDS,BASE.check_current_types,BASE.argument_types,BASE.return_type_id
validate_sites=types.FunctionType(BASE.validate_sites.__code__,dict(BASE.validate_sites.__globals__,F=F),BASE.validate_sites.__name__)
_validate=types.FunctionType(BASE._validate.__code__,dict(BASE._validate.__globals__,F=F,validate_sites=validate_sites),BASE._validate.__name__)


def validate(sources,namespace,carrier,definition_source):
    return _validate(sources,namespace,carrier,definition_source)


_assembly,INITIALIZER_SOURCE_INVERSE=H.project(L.assembly,[],dict(F=F,validate=validate,VALIDATOR_INVERSE=BASE.VALIDATOR_SOURCE_INVERSE))


def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in('no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse'):result.pop(key)
    proof=F.N.read(definition_source)
    result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),
        initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE,validator_Source_inverse=BASE.VALIDATOR_SOURCE_INVERSE,
        call_site_Source_inverse=BASE.SITE_SOURCE_INVERSE,entry_result_descriptor=proof['entry_result_descriptor'],
        double_arguments_are_GC_references=False,int_arguments_are_GC_references=False,reference_result_is_GC_reference=proof['entry_result_descriptor']==F.OBJECT,
        synthetic_reference_result=False,ordered_call_expressions_preserved=True,shared_typed_support_source=F.A.artifact(BASE.__file__))
    return result
