"""Bind one original reference projection call to maintained ASM support."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('reference_projection_support_contract','derived-lambdaform-reference-projection-source.py')
R=load('reference_projection_support_composition','derived-lambdaform-reference-composition-support-source.py')
B,L,H=R.B,R.L,R.H
require=F.require

def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source)
    require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,
            'Complete original projection source required')
    require(carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace and
            len(carrier['slots'])==len(namespace['slots']),'Exact complete independently reserved projection carrier required')
    shape=proof['entry_shape'];original,=proof['field_bindings']
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        require(slot['definition']['runtime_type_id']==reserved['type_id']and not slot.get('retained_arrays',[])and not slot.get('ordinary_static_calls',[]),
                'Exact projection carrier and original operations required')
        groups={}
        for binding in slot['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','InstanceField','SignaturePolymorphic'}and all(len(v)==1 for v in groups.values()),
                'Exactly one original field, one call CP and real ClassData bindings required')
        bound,=groups['InstanceField']
        require(bound['constant']==original['constant']and all(bound[k]==original[k]for k in('holder','declared_slot','field_id','offset','storage_bytes')),
                'Complete original reference field binding required')
        meta=F.N.read(bound['metadata']);pointer=bound['metadata_pointer']
        require(pointer.startswith('/rows/')and pointer[6:].isdigit()and int(pointer[6:])<len(meta['rows'])and meta['rows'][int(pointer[6:])]==original,'Whole original field provenance row required')
        methods=slot['methods'];require(len(methods)==2 and methods[0]['code_sha256']==proof['entry_Code_SHA256']and methods[1]['code_sha256']==proof['initializer_Code_SHA256'],
                'Whole original projection and initializer Code required')
        require(methods[0]['original_PC_sequence']==[r['pc']for r in shape['program']],'Complete original instruction sequence required')
        site,=slot['call_sites'];require(site['constant']==shape['invoke_constant']and site['occurrences']==[dict(method_ordinal=0,PC=13,opcode=182)],'Keep the one original reference call at PC13')
        maps={r['pc']:r for r in methods[0]['reference_maps']}
        require(maps[0]['local_slots']==[0,1,2]and maps[13]['local_slots']==[0,1,2,3]and
                maps[13]['operand_values']==[0,1]and maps[16]['operand_values']==[0],
                'Declared inputs, saved handle, actual call operands and returned Object remain GC references')
    return B._validated_slots(namespace,carrier,compilation_profile=F.PROFILE)

_assembly,INITIALIZER_ADAPTER_SOURCE=H.project(L.assembly,[],dict(F=F,validate=validate))
def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in('no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse'):result.pop(key)
    result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),
                  initializer_adapter_Source=INITIALIZER_ADAPTER_SOURCE,mode2_reference_calls_per_entry=1,reference_result_is_GC_reference=True)
    return result
