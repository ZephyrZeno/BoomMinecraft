"""Validate typed BMH invokeBasic vectors and retain the ASM initializer."""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('bound_typed_support_contract','derived-lambdaform-bound-typed-source.py')
BASE=load('bound_typed_support_retained','derived-reference-lambdaform-multidomain-support-source.py')
T=load('bound_typed_support_sort_table','derived-reference-lambdaform-int-support-source.py')
B,L,H,require=BASE.B,BASE.L,BASE.H,F.require
TYPE_IDS=dict(T.TYPE_IDS,D=109943)
LONG_ID = 109941


def check_current_types(assembly, type_capacity):
    model=T.check_current_types(assembly,type_capacity)
    require(model['canonical_type_ids']['D']==TYPE_IDS['D'], 'Expected the original double type ID')
    require(model['canonical_type_ids']['J'] == LONG_ID, 'Expected the original long type ID')
    return model


def argument_types(descriptor,*,allow_zero_user=False):
    if F.has_long_argument(descriptor):
        args, _ = F.LONG_FLOW.signature(descriptor, allow_zero_user=allow_zero_user)
        return [LONG_ID if p == 'J' else TYPE_IDS['Object' if p == F.OBJECT else p] for p in args]
    if descriptor.endswith(')J'):
        args, _ = F.long_signature(descriptor, allow_zero_user=allow_zero_user)
        return [TYPE_IDS['Object']] * len(args)
    return [TYPE_IDS['Object'if p==F.OBJECT else p]for p in F.signature(descriptor,allow_zero_user=allow_zero_user,allow_double=True)[0]]


def return_type_id(descriptor):
    if F.has_long_argument(descriptor):
        _, result = F.LONG_FLOW.signature(descriptor)
        return LONG_ID if result == 'J' else TYPE_IDS['Object' if result == F.OBJECT else result]
    if descriptor.endswith(')J'):
        F.long_signature(descriptor, allow_zero_user=True)
        return LONG_ID
    return TYPE_IDS[{F.OBJECT:'Object','I':'I','V':'V','D':'D'}[F.signature(descriptor,allow_zero_user=True,allow_double=True)[1]]]


_validated,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,[
    ("expected_return = 109940 if special",
     "expected_return = return_type_id(site['invocation_descriptor']) if static_entry else 109940 if special"),
],dict(_mh_mixed_descriptor=argument_types,return_type_id=return_type_id))
validate_sites,SITE_SOURCE_INVERSE=H.project(BASE.validate_sites,[
    ('len(expected)>1','len(expected)>=1'),
    ("argc=F.object_parameters(original['invocation_descriptor'])","types=argument_types(original['invocation_descriptor'],allow_zero_user=True);argc=len(types)"),
    ('user_parameter_type_ids=[4591]*argc','user_parameter_type_ids=types'),
    ('raw_parameter_type_ids=[4941]+[4591]*argc','raw_parameter_type_ids=[4941]+types'),
    ('return_type_id=4591',"return_type_id=return_type_id(original['invocation_descriptor'])"),
],dict(F=F,argument_types=argument_types,return_type_id=return_type_id))
_validate=types.FunctionType(BASE.validate.__code__,dict(BASE.__dict__,F=F,validate_sites=validate_sites,
    B=types.SimpleNamespace(_validated_slots=_validated)),BASE.validate.__name__)


def validate(sources,namespace,carrier,definition_source):
    return _validate(sources,namespace,carrier,definition_source)


_assembly,INITIALIZER_SOURCE_INVERSE=H.project(L.assembly,[],dict(F=F,validate=validate,VALIDATOR_INVERSE=VALIDATOR_SOURCE_INVERSE))


def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in('no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse'):result.pop(key)
    proof=F.N.read(definition_source)
    result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),
        initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE,call_site_Source_inverse=SITE_SOURCE_INVERSE,
        validator_Source_inverse=VALIDATOR_SOURCE_INVERSE,entry_result_descriptor=proof['entry_result_descriptor'],
        double_arguments_are_GC_references=False,int_arguments_are_GC_references=False,reference_result_is_GC_reference=proof['entry_result_descriptor']==F.OBJECT,
        synthetic_reference_result=False,ordered_call_expressions_preserved=True)
    if 'J' in proof['entry_shape']['parameter_descriptors']:
        require(proof['schema'] == F.LONG_ARGUMENT_SCHEMA and proof['category2_slots_source_checked']
                and proof['long_values_are_GC_references'] is False, 'Expected bound long source')
        result.update(long_arguments_are_GC_references=False, category2_local_and_logical_operand_maps_checked=True)
    return result
