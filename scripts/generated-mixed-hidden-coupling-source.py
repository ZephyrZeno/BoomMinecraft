"""Select exact family signature checks and retained-array CP bindings."""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]

def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

B=load('mixed_coupling_families','generated-mixed-hidden-batch-source.py')
CP=load('mixed_coupling_original_arrays','generated-spread-batch-coupling-source.py')
T=load('mixed_coupling_typed_sites','derived-lambdaform-reference-typed-integration-source.py')
S=load('mixed_coupling_spread_sites','derived-lambdaform-spread-integration-source.py')
require=B.require

def signature_api(schema):return {'typed':T,'spread':S}[B.family_for_schema(schema)]

def resolver(sources,namespace,*,read):
    require(namespace.get('batch_only') and namespace['batch_groups'],'Explicit mixed original batch required')
    spread=[];families=[]
    for group in namespace['batch_groups']:
        proof=read(group['definition_source']);family=B.family_for_schema(proof['schema']);families.append(family)
        if family=='spread':spread.append(group)
    if spread:
        # Identity/parent/capacity/slot contents are unchanged; CP's own complete
        # original-array proof is replayed for every array-bearing family.
        resolve,model=CP.resolver(sources,dict(namespace,batch_groups=spread),read=read)
    else:
        def resolve(name):
            require(not name.startswith('['),'A separate source-bound array family is required')
            cls=sources.lookup('bootstrap',name);require(cls is not None,'Original bootstrap CP Class must resolve: '+name);return cls['id']
        model=dict(verified=True,array_Class_bindings={},definition_sources=[],original_array_identity_retained=True,array_Object_alias=False,new_array_layout=False,Source_APIs=[])
    model.update(complete_batch_group_count=len(namespace['batch_groups']),source_families=families,array_family_group_count=len(spread))
    model['Source_APIs'] += [B.TYPED.A.artifact(__file__),B.TYPED.A.artifact(B.__file__),B.TYPED.A.artifact(CP.__file__)]
    return resolve,model
