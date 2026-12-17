"""Source-bound BMH image dimensions, frames, complete queries and raw sites."""
from pathlib import Path
import importlib.util,types,re,hashlib
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


F=load('bound_image_contract','derived-lambdaform-bound-typed-source.py')
T=load('bound_image_types','derived-lambdaform-bound-typed-support-source.py')
R=load('bound_image_dimensions','hidden-reference-integration-source.py')
S=load('bound_image_frames','hidden-generated-stack-trace-source.py')
Q=load('bound_image_queries','hidden-class-query-cohort-source.py')
H,require=F.H,F.require


def original(namespace):
    proof=F.N.read(namespace['definition_source']);raw=F.C.I.Source(F.N.checked(proof['class_file']).read_bytes())
    schema = F.schema_for(proof['entry_shape']) if hasattr(F, 'schema_for') else F.SCHEMA
    require(proof['verified']and proof['schema']==schema and raw.name=='java/lang/invoke/LambdaForm$BMH'and
            proof['entry_shape']==F.entry_shape(raw)and F.N.checked(namespace['class_file']).read_bytes()==F.N.checked(proof['class_file']).read_bytes()and
            all(row['typed_bound_dataflow_source']==namespace['definition_source']for row in namespace['slots']),
            'Whole exact original typed BMH cohort required')
    for slot in namespace['slots']:
        require(slot['source_sha256']==proof['class_file']['digest']['sha256']and F.N.checked(slot['class_file']).read_bytes()==F.N.checked(proof['class_file']).read_bytes()and
                len(slot['methods'])==len(raw.methods),'Exact reserved Classfile and method population required')
        for reserved,method in zip(slot['methods'],raw.methods):
            code=raw.code(method)['bytes']
            require(all(reserved[k]==method[k]for k in('name','descriptor','access'))and reserved['code_length']==len(code)and
                    reserved['code_sha256']==hashlib.sha256(code).hexdigest(),'Every reserved original method declaration and Code required')
    return proof,raw


_plan,PLAN_SOURCE_INVERSE=H.project(R.plan,[("['invoke', '<clinit>']","[ENTRY_NAME, '<clinit>']")],{})


def plan(previous,namespace,root_scope,**kwargs):
    proof,raw=original(namespace)
    bound=types.FunctionType(_plan.__code__,dict(_plan.__globals__,ENTRY_NAME=raw.methods[0]['name']),_plan.__name__)
    return bound(previous,namespace,root_scope,**kwargs)


_records,FRAME_SOURCE_INVERSE=H.project(S.hidden_records,[("raw.name=='java/lang/invoke/LambdaForm$MH'","raw.name=='java/lang/invoke/LambdaForm$BMH'")],{})


def hidden_records(namespace,trace_unit):
    original(namespace);return _records(namespace,trace_unit)


project_frames=types.FunctionType(S.project.__code__,dict(S.project.__globals__,hidden_records=hidden_records),S.project.__name__)
_cohort,COHORT_SOURCE_INVERSE=H.project(Q.Q.cohort,[("raw.name=='java/lang/invoke/LambdaForm$MH'","raw.name=='java/lang/invoke/LambdaForm$BMH'")],{})


def cohort(namespace):
    original(namespace);return _cohort(namespace)


_queries=types.FunctionType(Q._project.__code__,dict(Q._project.__globals__,cohort=cohort),Q._project.__name__)
_query_units,QUERY_SOURCE_INVERSE=H.project(Q.project_units,[],dict(_project=_queries))


def project_queries(namespace,current_units):
    plans,model=_query_units(namespace,current_units)
    model.update(typed_bound_Source_inputs=[F.A.artifact(m.__file__)for m in(F,T,R,S,Q,Q.Q,H)]+[F.A.artifact(__file__)],
                 original_projected_emitter_code_unchanged=True,all_five_physical_directories_checked=True)
    return plans,model


def review_sites(shape,carrier,namespace,bspc,sorts,assembly):
    proof,raw=original(namespace);require(shape==proof['entry_shape'],'Original typed dataflow shape required')
    require(len(sorts)==bspc['type_capacity']==namespace['type_capacity'],'Complete current type sort domain required')
    ids=bspc['canonical_type_ids'];require(all(ids[k]==v for k,v in T.TYPE_IDS.items())and sorts[ids['Object']]==1 and sorts[ids['I']]==6 and sorts[ids['D']]==9 and sorts[ids['V']]==10 and sorts[4941]==1,'Original canonical Object/int/double/void/MH identities required')
    # The same reviewer is bound to both MH and BMH readers. Only the latter
    # defines long_shape, but both supply the verified JVM descriptors.
    if 'J' in shape['parameter_descriptors'] or shape['entry_result_descriptor'] == 'J':
        require(ids.get('J') == T.LONG_ID and sorts[ids['J']] == 7, 'Expected the canonical long sort')
    expected={row['constant']:row for row in shape['invoke_sites']};require(expected and len(expected)==len(shape['invoke_sites'])and len(carrier['slots'])==len(namespace['slots']),'Every original CP and reserved caller required')
    rows=[]
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        cid=slot['definition']['runtime_type_id'];require(cid==reserved['type_id']and sorts[cid]==1,'Exact reserved hidden caller required')
        sites=slot['call_sites'];require(len(sites)==len(expected)and {s['constant']for s in sites}==set(expected),'Complete call-site domains required')
        for site in sites:
            cp=site['constant'];source=expected[cp];descriptor=source['invocation_descriptor'];args=T.argument_types(descriptor,allow_zero_user=True);result=T.return_type_id(descriptor)
            values=dict(mode=2,source_opcode=182,caller_type_id=cid,entry_point='boom_mhn_invoke_exact_external',invocation_descriptor=descriptor,
                user_parameter_type_ids=args,raw_parameter_type_ids=[4941,*args],return_type_id=result,user_argument_count=len(args),raw_argument_count=len(args)+1,
                occurrences=[dict(method_ordinal=0,PC=pc,opcode=182)for pc in source['invoke_PCs']])
            require(all(site.get(k)==v for k,v in values.items()),'Exact original typed invocation and occurrence coverage required')
            vector=f'boom_derived_sigpoly_types_{cid}_{cp}';pointer='OFFSET '+vector if args else'0'
            block=f'boom_derived_sigpoly_site_{cid}_{cp} DWORD 04953484Dh,1,64,2\n DWORD {len(args)},{result},{cid},{cp}\n QWORD {pointer}\n QWORD {bspc["source_epoch"]},{bspc["namespace_token"]},0\n'
            require(assembly.count(block)==1 and (not args or assembly.count(vector+' DWORD '+','.join(map(str,args))+'\n')==1),'Complete exact raw MHSI header and typed vector required')
            rows.append(dict(caller=cid,CP=cp,full_user_argument_ids=args,result=result,mode=2,request_ABI='MHSI64/1',complete_BSGN=False,original_call_PCs=site['occurrences']))
    require(not re.search(r'^\s*BYTE 66,83,71,78(?:,|$)',assembly,re.M),'Raw typed MHSI must not be relabeled a complete key')
    return rows
