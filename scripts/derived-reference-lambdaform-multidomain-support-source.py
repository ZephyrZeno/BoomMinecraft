"""Validate every independent reference invokeBasic domain in compiler carriers."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('multidomain_support_contract','derived-reference-lambdaform-multidomain-source.py')
R=load('multidomain_support_maintained','derived-lambdaform-reference-composition-support-source.py');B,L,H=R.B,R.L,R.H;require=F.require

def validate_sites(slot,shape,definition_source,invoke_declaration):
    """Join CP binding, immutable Source proof, descriptor and every occurrence."""
    typ=slot['definition']['runtime_type_id'];expected={s['constant']:s for s in shape['invoke_sites']}
    require(len(expected)==len(shape['invoke_sites'])and len(expected)>1,'Distinct source CP domains required')
    bindings=[b for b in slot['bindings']if b['kind']=='SignaturePolymorphic'];sites=slot['call_sites']
    require(len(bindings)==len(sites)==len(expected),'Complete signature CP binding/site cardinality required')
    bound={b['constant']:b for b in bindings};actual={s['constant']:s for s in sites}
    require(len(bound)==len(bindings)and len(actual)==len(sites)and set(bound)==set(actual)==set(expected),'No missing, duplicate or foreign signature domain')
    for constant,original in expected.items():
        binding=bound[constant];site=actual[constant];argc=F.object_parameters(original['invocation_descriptor']);label=f'boom_derived_basic_{typ}_{constant}'
        require(all(binding[key]==value for key,value in dict(holder=4941,declared_slot=4,declaration_uid=46746,label=label).items()),'Exact original invokeBasic binding and per-CP label required')
        values=dict(label=label,mode=2,source_opcode=182,user_parameter_type_ids=[4591]*argc,user_argument_count=argc,raw_parameter_type_ids=[4941]+[4591]*argc,raw_argument_count=argc+1,return_type_id=4591,caller_type_id=typ,original_declaration_uid=46746,invocation_descriptor=original['invocation_descriptor'],occurrences=[dict(method_ordinal=0,PC=pc,opcode=182)for pc in original['invoke_PCs']],entry_point='boom_mhn_invoke_exact_external')
        require(all(site.get(key)==value for key,value in values.items()),'Every call descriptor, argument vector, original PC and route must match its own CP')
        proof=F.N.read(binding['source_proof'])
        require(proof.get('declaration_uid')==46746 and proof.get('invocation_descriptor')==original['invocation_descriptor']and proof.get('source_opcode')==182 and proof.get('source_callsite_mode')==2 and proof.get('label')==label and proof.get('original_declaration')==invoke_declaration and proof.get('original_source')==definition_source and proof.get('source_PC_occurrences')==original['invoke_PCs'],'Whole source proof must belong to this CP/descriptor and occurrence group')
    require(sorted(pc for s in expected.values()for pc in s['invoke_PCs'])==shape['invoke_PCs'],'Complete ordered invokeBasic occurrence coverage required')

def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source);require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,'Complete original multidomain LF Source required')
    require(carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace and len(carrier['slots'])==len(namespace['slots']),'Exact complete reserved compiler carrier required')
    shape=proof['entry_shape'];fields={r['constant']:r for r in proof['field_bindings']}
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        require(slot['definition']['runtime_type_id']==reserved['type_id']and not slot.get('retained_arrays',[])and not slot.get('ordinary_static_calls',[]),'Exact carrier and explicitly qualified operations required')
        groups={}
        for binding in slot['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','InstanceField','SignaturePolymorphic'}and len(groups['InstanceField'])==len(fields)and all(len(groups[k])==1 for k in ['ClassLiteral','OwnStaticField','NormalStatic']),'Complete original fields, ClassData and signature binding domains required')
        require({r['constant']for r in groups['InstanceField']}==set(fields),'Every original field CP required exactly once')
        for binding in groups['InstanceField']:
            original=fields[binding['constant']];require(all(binding[k]==original[k]for k in ['holder','declared_slot','field_id','offset','storage_bytes']),'Exact original final field mapping required')
            metadata=F.N.read(binding['metadata']);pointer=binding['metadata_pointer'];require(pointer.startswith('/rows/')and pointer[6:].isdigit()and int(pointer[6:])<len(metadata['rows'])and metadata['rows'][int(pointer[6:])]==original,'Whole original field provenance row required')
        methods=slot['methods'];require(len(methods)==2 and methods[0]['code_sha256']==proof['entry_Code_SHA256']and methods[1]['code_sha256']==proof['initializer_Code_SHA256'],'Every original Code byte must remain covered')
        require(methods[0]['original_PC_sequence']==[r['pc']for r in shape['program']],'Complete original instruction sequence required')
        validate_sites(slot,shape,definition_source,proof['invoke_declaration'])
        actual=[{key:row[key]for key in ['pc','local_slots','operand_values']}for row in methods[0]['reference_maps']];require(actual==shape['expected_reference_maps'],'Independent dataflow and compiler maps must agree at every PC')
    return B._validated_slots(namespace,carrier,compilation_profile=F.PROFILE)

_assembly,INITIALIZER_ADAPTER_SOURCE=H.project(L.assembly,[],dict(F=F,validate=validate))
def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    result=_assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol)
    for key in ['no_polymorphic_call_sites','int_result_is_GC_reference','validator_Source_inverse']:result.pop(key)
    proof=F.N.read(definition_source);shape=proof['entry_shape'];result.update(validator_source=F.A.artifact(__file__),maintained_validator_source=F.A.artifact(B.__file__),initializer_adapter_Source=INITIALIZER_ADAPTER_SOURCE,mode2_reference_calls_per_entry=len(shape['invoke_PCs']),reference_signature_domains=len(shape['invoke_sites']),reference_result_is_GC_reference=True,complete_reference_dataflow_checked=True)
    return result
