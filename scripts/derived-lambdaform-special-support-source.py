"""Check complete special-entry carriers and retain ClassData/first-error ASM."""
from pathlib import Path
import importlib.util
from functools import partial
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('special_support_contract','derived-lambdaform-special-source.py')
V=load('special_support_initializer','derived-lambdaform-virtual-support-source.py')
T=load('special_support_original_types','derived-static-entry-support-source.py')
D=load('special_double_keys','method-handle-link-special-double-source.py')
B,H,require=V.B,V.H,F.require


def _key(site):
    if F.wide_signature(site['invocation_descriptor']):
        model=site['key_model']
        require(model['descriptor']==site['invocation_descriptor'],'Original wide special descriptor required')
        return model,D.validate_model(model)
    return B._special_key(site)


# Keep the generic hidden-class validator and other signature kinds unchanged.
# This projection is local to the special profile, including its embedded key.
_descriptor,DESCRIPTOR_SOURCE_INVERSE=H.project(B._dmh_descriptor,[
    ('(?:Ljava/lang/Object;|V|I)', '(?:Ljava/lang/Object;|V|I|J|D)'),
    ('(?:Ljava/lang/Object;|I)*', '(?:Ljava/lang/Object;|I|J|D)*'),
    ('MemberName;|I"', 'MemberName;|I|J|D"'),
    ("'I': 109940", "'I': 109940, 'J': 109941, 'D': 109943"),
    ('Object/I inputs and an Object or void result','Object/I/J/D inputs with an exact supported result'),
    ('reference/I argument vector','reference/I/J/D argument vector')],{})
_validate,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,[
    ("expected_return = 109940 if special",
     "expected_return = 109941 if special and site['invocation_descriptor'].endswith(')J') else 109943 if special and site['invocation_descriptor'].endswith(')D') else 109940 if special")
],dict(_dmh_descriptor=_descriptor,_special_key=_key))
_render,RENDERER_SOURCE_INVERSE=H.project(B.definition_assembly,[],dict(_validated_slots=_validate,_special_key=_key))


def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source)
    require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,
            'Complete current special-entry Source required')
    require(namespace['definition_profile']==carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace and
            len(carrier['slots'])==len(namespace['slots']),'Complete original special namespace and carrier required')
    # The full instruction and descriptor check above has admitted wide parameters.
    reader = SimpleNamespace(require=F.require, entry_parameters=partial(F.entry_parameters, allow_long=True))
    T.canonical_types(reader, sources, namespace, carrier)
    shape=proof['entry_shape']
    for compiled,reserved in zip(carrier['slots'],namespace['slots']):
        require(compiled['definition']['runtime_type_id']==reserved['type_id']and len(compiled['methods'])==2 and
                len(compiled['call_sites'])==1 and not compiled.get('retained_arrays')and not compiled.get('ordinary_virtual_calls'),
                'Exact special caller, initializer and explicit operations required')
        groups={}
        for binding in compiled['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','StaticSpecialSignaturePolymorphic'}and
                len(groups['NormalStatic'])==2 and all(len(groups[key])==1 for key in('ClassLiteral','OwnStaticField','StaticSpecialSignaturePolymorphic')),
                'Only original ClassData, internalMemberName and special bindings required')
        for member_key,constant_key in(('internal_member','internal_constant'),('classdata_member','classdata_constant')):
            member=proof[member_key];bound=[row for row in groups['NormalStatic']if row['constant']==proof[constant_key]]
            require(len(bound)==1 and all(bound[0][key]==value for key,value in dict(holder=member['class_id'],declared_slot=member['declared_slot'],method_uid=member['method'],code_sha256=member['code_sha256']).items()),
                    'Original normal helper identity and Code must remain exact')
            normal=F.N.read(bound[0]['source_proof'])
            require(normal['original_member']==member and normal['actual_parent']==namespace['parent']and normal['normal_entry_provided']and normal['normal_body_provided'],
                    'Whole exact-parent selected normal-helper Source required')
        require(groups['ClassLiteral'][0]['constant']==proof['self_class_constant']and groups['OwnStaticField'][0]['constant']==proof['static_field_constant']and
                groups['StaticSpecialSignaturePolymorphic'][0]['constant']==proof['special_constant'],'Original constant binding coverage required')
        require(compiled['methods'][0]['code_sha256']==proof['entry_Code_SHA256']and compiled['methods'][1]['code_sha256']==proof['initializer_Code_SHA256']and
                compiled['methods'][0]['original_PC_sequence']==[op['pc']for op in shape['program']],'Every original Code byte and instruction required')
        maps=[{key:row[key]for key in('pc','local_slots','operand_values')}for row in compiled['methods'][0]['reference_maps']]
        require(maps==shape['expected_reference_maps'],'Complete original Object/I/J/D/control root flow must equal compiler maps')
        site=compiled['call_sites'][0]
        require(site['constant']==proof['special_constant']and site['signature_kind']==3 and site['source_opcode']==184 and
                site['invocation_descriptor']==shape['target_descriptor']and site['raw_argument_count']==shape['argument_count']and
                site['occurrences']==[dict(method_ordinal=0,PC=shape['special_PC'],opcode=184)],'Original special call descriptor and occurrence required')
        bound=groups['StaticSpecialSignaturePolymorphic'][0];source=F.N.read(bound['source_proof'])
        require(source['original_declaration']==proof['special_declaration']and source['definition_source']==definition_source and
                source['invocation_descriptor']==shape['target_descriptor']and source['label']==site['label']and
                source['source_opcode']==184 and source['source_signature_kind']==3,'Whole signature Source must belong to this original CP/domain')
    return _validate(namespace,carrier,compilation_profile=F.PROFILE)


_assembly,ASSEMBLY_SOURCE_INVERSE=H.project(V.assembly,[('signature_kind=1','signature_kind=3')],dict(F=F,validate=validate,
    _render=_render,VALIDATOR_SOURCE_INVERSE=VALIDATOR_SOURCE_INVERSE,
    RENDERER_SOURCE_INVERSE=RENDERER_SOURCE_INVERSE))


def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    proof=F.N.read(definition_source)
    result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),
                  initializer_adapter_Source=ASSEMBLY_SOURCE_INVERSE,entry_result_descriptor=proof['entry_result_descriptor'],
                  descriptor_Source_inverse=DESCRIPTOR_SOURCE_INVERSE,double_result_is_GC_reference=False,
                  int_result_is_GC_reference=False,reference_result_is_GC_reference=proof['entry_result_descriptor']==F.OBJECT,
                  exact_int_arguments_preserved=True,exact_double_arguments_preserved=True,
                  exact_long_arguments_preserved='J' in proof['entry_shape']['parameter_descriptors'],
                  long_result_is_GC_reference=False,
                  MemberName_control_from_original_helper=True)
    return result
