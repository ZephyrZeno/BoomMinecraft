"""Validate generic original reference dataflow against the actual compiler IR."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('reference_lf_support_contract','derived-reference-lambdaform-source.py')
R=load('reference_lf_support_existing','derived-lambdaform-reference-composition-support-source.py');B,L,H=R.B,R.L,R.H;require=F.require

def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source);require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,'Complete original reference LF source required')
    require(carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace and len(carrier['slots'])==len(namespace['slots']),'Exact independently reserved compiler carrier required')
    shape=proof['entry_shape'];fields={r['constant']:r for r in proof['field_bindings']}
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        require(slot['definition']['runtime_type_id']==reserved['type_id']and not slot.get('retained_arrays',[])and not slot.get('ordinary_static_calls',[]),'Exact carrier and explicitly bound operation domain required')
        groups={}
        for binding in slot['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','InstanceField','SignaturePolymorphic'}and len(groups['InstanceField'])==len(fields)and all(len(rows)==1 for kind,rows in groups.items()if kind!='InstanceField'),'Complete discovered reference bindings required')
        require({r['constant']for r in groups['InstanceField']}==set(fields),'Every discovered field CP must be bound exactly once')
        for binding in groups['InstanceField']:
            original=fields[binding['constant']];require(all(binding[k]==original[k]for k in('holder','declared_slot','field_id','offset','storage_bytes')),'Exact original final reference field mapping required')
            metadata=F.N.read(binding['metadata']);pointer=binding['metadata_pointer'];require(pointer.startswith('/rows/')and pointer[6:].isdigit()and int(pointer[6:])<len(metadata['rows'])and metadata['rows'][int(pointer[6:])]==original,'Whole original field provenance required')
        methods=slot['methods'];require(len(methods)==2 and methods[0]['code_sha256']==proof['entry_Code_SHA256']and methods[1]['code_sha256']==proof['initializer_Code_SHA256'],'Every original Code byte must remain covered')
        require(methods[0]['original_PC_sequence']==[r['pc']for r in shape['program']],'Complete original instruction sequence required')
        site,=slot['call_sites'];require(site['constant']==shape['invoke_constant']and site['occurrences']==[dict(method_ordinal=0,PC=pc,opcode=182)for pc in shape['invoke_PCs']],'Every original invocation must remain present')
        actual=[{key:row[key]for key in('pc','local_slots','operand_values')}for row in methods[0]['reference_maps']]
        require(actual==shape['expected_reference_maps'],'Independent reference dataflow and compiler maps must agree at every original PC')
    return B._validated_slots(namespace,carrier,compilation_profile=F.PROFILE)

_assembly,INITIALIZER_ADAPTER_SOURCE=H.project(L.assembly,[],dict(F=F,validate=validate))
def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in('no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse'):result.pop(key)
    proof=F.N.read(definition_source);result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),initializer_adapter_Source=INITIALIZER_ADAPTER_SOURCE,mode2_reference_calls_per_entry=len(proof['entry_shape']['invoke_PCs']),reference_result_is_GC_reference=True,complete_reference_dataflow_checked=True)
    return result
