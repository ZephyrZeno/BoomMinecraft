"""Bind original reference composition Code to maintained ClassData support."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
F=load('reference_composition_support_source','derived-lambdaform-reference-composition-source.py')
B=load('reference_composition_maintained_support','derived-hidden-support-source.py')
L=load('reference_composition_initializer_adapter','derived-lambdaform-leaf-support-source.py')
H=load('reference_composition_projection','normal-lambda-initializer-source.py')
require=F.require

def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source)
    require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,
        'Complete original composition source required')
    require(carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace,
        'Exact independently reserved composition namespace required')
    require(len(carrier['slots'])==len(namespace['slots']),'Complete composition carrier required')
    shape=proof['entry_shape'];expected_fields={r['constant']:r for r in proof['field_bindings']}
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        require(slot['definition']['runtime_type_id']==reserved['type_id']and not slot.get('retained_arrays',[])and not slot.get('ordinary_static_calls',[]),
            'Exact composition carrier and original operations required')
        groups={}
        for binding in slot['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','InstanceField','SignaturePolymorphic'}and
            len(groups['InstanceField'])==2 and all(len(v)==1 for k,v in groups.items()if k!='InstanceField'),
            'Exactly two original reference loads, one shared invokeBasic CP and ClassData bindings required')
        require({r['constant']for r in groups['InstanceField']}==set(expected_fields),'Complete original field CP coverage required')
        for bound in groups['InstanceField']:
            original=expected_fields[bound['constant']]
            require(all(bound[k]==original[k]for k in('holder','declared_slot','field_id','offset','storage_bytes')),'Exact original reference field binding required')
            meta=F.N.read(bound['metadata']);pointer=bound['metadata_pointer']
            require(pointer.startswith('/rows/')and pointer[6:].isdigit()and meta['rows'][int(pointer[6:])]==original,'Whole original reference field metadata row required')
        methods=slot['methods'];require(len(methods)==2 and methods[0]['code_sha256']==proof['entry_Code_SHA256']and methods[1]['code_sha256']==proof['initializer_Code_SHA256'],
            'Whole original entry and initializer Code required')
        require(methods[0]['original_PC_sequence']==[r['pc']for r in shape['program']],'Complete original instruction sequence required')
        site,=slot['call_sites']
        require(site['constant']==shape['invoke_constant']and site['occurrences']==[dict(method_ordinal=0,PC=pc,opcode=182)for pc in shape['invoke_PCs']],
            'Both original calls through the same CP must remain present')
        maps={r['pc']:r for r in methods[0]['reference_maps']}
        require(maps[0]['local_slots']==[0,1]and 0 in maps[shape['invoke_PCs'][0]]['local_slots']and
            all(maps[pc]['operand_values']==[0,1]for pc in shape['invoke_PCs'])and maps[shape['return_PC']]['operand_values']==[0],
            'Bound carrier, both call arguments and returned Object remain GC references')
    return B._validated_slots(namespace,carrier,compilation_profile=F.PROFILE)

_assembly,INITIALIZER_ADAPTER_SOURCE=H.project(L.assembly,[],dict(F=F,validate=validate))

def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in('no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse'):result.pop(key)
    result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),
        initializer_adapter_Source=INITIALIZER_ADAPTER_SOURCE,mode2_reference_calls_per_entry=2,reference_result_is_GC_reference=True)
    return result
