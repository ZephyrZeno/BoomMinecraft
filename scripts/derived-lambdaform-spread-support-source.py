"""Validate original array/static bindings and retain the ASM initializer.

No static check, array operation, Java body or managed value is synthesized.
The maintained spread validator and original bytecode emitter own those paths.
"""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('spread_support_contract','derived-lambdaform-spread-source.py')
BASE=load('spread_support_typed_sites','derived-lambdaform-reference-typed-support-source.py')
B,L,H,require=BASE.B,BASE.L,BASE.H,F.require
TYPE_IDS,check_current_types,argument_types,return_type_id=BASE.TYPE_IDS,BASE.check_current_types,BASE.argument_types,BASE.return_type_id
validate_sites=F.types.FunctionType(BASE.validate_sites.__code__,dict(BASE.validate_sites.__globals__,F=F),BASE.validate_sites.__name__)
_validated,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,[],{})

def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source)
    require(proof==F.qualify(sources,namespace['parent'],namespace['capture']) and namespace['definition_source']==definition_source,
            'Whole original spread qualification and defining request required')
    require(carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace and len(carrier['slots'])==len(namespace['slots']),
            'Exact complete original spread compiler carrier required')
    shape=proof['entry_shape'];fields={row['constant']:row for row in proof['field_bindings']}
    statics={row['constant']:row for row in proof['static_call_members']};cache={}
    def read(ref):
        key=(ref['path'],ref['digest']['sha256'])
        if key not in cache:cache[key]=F.N.read(ref)
        return cache[key]
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        require(slot['definition']['runtime_type_id']==reserved['type_id'],'Exact independent spread Class identity required')
        groups={}
        for binding in slot['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','InstanceField','SignaturePolymorphic'} and
                len(groups['InstanceField'])==len(fields) and len(groups['NormalStatic'])==1+len(statics) and
                len(groups['ClassLiteral'])==len(groups['OwnStaticField'])==1,'Every original field, static check and ClassData binding required')
        require({row['constant'] for row in groups['InstanceField']}==set(fields),'Complete original field CP coverage required')
        for binding in groups['InstanceField']:
            original=fields[binding['constant']]
            require(all(binding[key]==original[key] for key in ['holder','declared_slot','field_id','offset','storage_bytes']),
                    'Original reference field mapping required')
            metadata=read(binding['metadata']);pointer=binding['metadata_pointer']
            require(pointer.startswith('/rows/') and pointer[6:].isdigit() and int(pointer[6:])<len(metadata['rows']) and
                    metadata['rows'][int(pointer[6:])]==original,'Whole original field provenance row required')
        array,=slot['retained_arrays'];array_proof=read(array['source_proof'])
        require(array_proof['verified'] and array_proof['schema']=='source_bound_retained_original_reference_array_v1' and
                array_proof['source_epoch']==carrier['source_epoch'] and array_proof['retained_arrays']==[proof['retained_array']] and
                array_proof['original_component_Class']==proof['original_component_Class'] and
                array_proof['original_array_catalogue']==proof['array_catalogue'] and
                array_proof['original_array_catalogue_rows']==proof['original_array_catalogue_rows'],
                'Exact retained original Object[] catalogue and component proof required')
        require(array['metadata_pointer']=='/retained_arrays/0' and all(array[key]==proof['retained_array'][key] for key in
                ['descriptor','runtime_type_id','component_type_id']),'Array CP binding must point to the exact retained row')
        calls=slot['ordinary_static_calls'];bound={row['constant']:row for row in groups['NormalStatic'] if row['constant'] in statics}
        require(len(calls)==len(bound)==len(statics) and {row['constant'] for row in calls}==set(statics),
                'Complete original ordinary static check coverage required')
        for call in calls:
            original=statics[call['constant']];member=original['member'];binding=bound[call['constant']]
            values=dict(holder=member['class_id'],declared_slot=original['declared_slot'],method_uid=member['method'],code_sha256=member['code_sha256'])
            require(all(binding[key]==value and call[key]==value for key,value in values.items()) and
                    call['method_name']==member['name'] and call['invocation_descriptor']==member['descriptor'] and call['source_opcode']==184 and
                    call['occurrences']==[dict(method_ordinal=0,PC=pc,opcode=184) for pc in original['PCs']],
                    'Original static method identity, descriptor and every source PC must agree')
            helper=read(binding['source_proof']);names=['boom_m'+str(member['method']),'boom_m'+str(member['method'])+'_body']
            require(helper['method_uid']==member['method'] and helper['code_sha256']==member['code_sha256'] and
                    helper['original_member']==member and helper['normal_entry_provided'] is True and helper['normal_body_provided'] is True and
                    helper['actual_parent']==namespace['parent'],'Both ordinary original static entry/body sources required')
            selected=read(helper['source_closure'])
            require(str(member['method']) in selected['selected_methods'] and helper['compiled_original_functions']==
                    {name:selected['selected_function_sha256'][name] for name in names},'Static helper must be selected original Code, not a replacement')
        methods=slot['methods']
        require(len(methods)==2 and methods[0]['code_sha256']==proof['entry_Code_SHA256'] and methods[1]['code_sha256']==proof['initializer_Code_SHA256'] and
                methods[0]['original_PC_sequence']==[row['pc'] for row in shape['program']],'Complete original entry and initializer Code/PC required')
        validate_sites(slot,shape,definition_source,proof['invoke_declaration'])
        require([{key:row[key] for key in ['pc','local_slots','operand_values']} for row in methods[0]['reference_maps']]==shape['expected_reference_maps'],
                'Compiler and independent spread dataflow GC maps must agree at every original PC')
    return _validated(namespace,carrier,compilation_profile='lambdaform-mh-spread')

_assembly,INITIALIZER_SOURCE_INVERSE=H.project(L.assembly,[],dict(F=F,validate=validate,VALIDATOR_INVERSE=VALIDATOR_SOURCE_INVERSE))
def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in ['no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse']:result.pop(key)
    result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),
        initializer_adapter_Source=INITIALIZER_SOURCE_INVERSE,validator_Source_inverse=VALIDATOR_SOURCE_INVERSE,
        original_array_operations_emitted_by_backend=True,ordinary_static_original_Code_selected=True,
        captured_oops_not_runtime_constants=True,reference_result_is_GC_reference=True,synthetic_reference_result=False,
        extra_array_layout_or_static_check_implementation=False)
    return result
