"""Batch the separately qualified typed and array-spread original MH families.

Selection never relaxes either contract: the original instruction stream
selects a family, and that family's complete qualifier/reserver is replayed.
All groups share one actual capacity admission and independent actual base.
"""
from pathlib import Path
import importlib.util
ROOT=Path(__file__).resolve().parents[1]

def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

CAP=load('mixed_hidden_capacity','hidden-capacity-bound-batch-source.py')
SPREAD=load('mixed_hidden_spread','generated-spread-batch-source.py')
TYPED=CAP.BATCH.F
SCHEMAS={'typed':TYPED.SCHEMA,'spread':SPREAD.F.SCHEMA}
require=TYPED.require
require(len(set(SCHEMAS.values()))==2,'Separate original family contracts required')

def family_for_schema(schema):
    names=[name for name,value in SCHEMAS.items() if value==schema]
    require(len(names)==1,'Unknown original hidden-Class source family');return names[0]

def family_for_raw(raw):
    body=raw.code(raw.methods[0]);require(body is not None,'Concrete original entry Code required')
    return 'spread' if any(op['opcode'] in (50,184) for op in TYPED.C.I.stream(body['bytes'])) else 'typed'

class MixedBatch(CAP.BoundBatch):
    def __init__(self,io,context):
        self.actual_context=context;super().__init__(io,context)

    def _build_views(self):
        super()._build_views();typed=self.F;typed_preparer=self.preparer
        spread=SPREAD.SpreadBatch(self.io,self.actual_context)
        require(spread.binding==self.binding,'Both original families require the same actual native capacity')
        self.families={'typed':typed,'spread':spread.F}
        self.family_preparers={'typed':typed_preparer,'spread':spread.preparer}
        def entry_shape(raw):return self.families[family_for_raw(raw)].entry_shape(raw)
        def qualify(sources,parent,capture):
            request=typed.N.read(capture);raw=typed.C.I.Source(typed.N.checked(request['classfile']).read_bytes())
            return self.families[family_for_raw(raw)].qualify(sources,parent,capture)
        def reserve(sources,parent,previous,capture,definition_source,metadata_view,*,capacity=8):
            proof=typed.N.read(definition_source);family=family_for_schema(proof['schema'])
            return self.families[family].reserve(sources,parent,previous,capture,definition_source,metadata_view,capacity=capacity)
        self.F=CAP.shadow(typed,entry_shape=entry_shape,qualify=qualify,reserve=reserve)
        def prepare(io,context,output,parent_prototype,provenance_prototype,capacity=8):
            frontier=io.read(context['state']['next_source']);qualification=frontier['current_source_qualification']
            require(qualification['qualified'],'An explicitly qualified actual original request is required')
            ref=qualification.get('Source',qualification.get('source'));require(ref is not None,'Pinned original family proof required')
            proof=io.read(ref);family=family_for_schema(proof['schema'])
            return self.family_preparers[family].prepare(io,context,output,parent_prototype,provenance_prototype,capacity)
        self.preparer=CAP.shadow(typed_preparer,prepare=prepare)
        self.batch=CAP.shadow(self.batch,F=self.F,M=self.preparer)
        self.batch.prepare=CAP.clone(self.batch.prepare,M=self.preparer)
        validate=CAP.clone(self.runtime.validate,F=self.F,B=self.batch)
        original_load=self.runtime._project.__globals__['load']
        def runtime_load(name):return self.F if name=='derived-lambdaform-reference-typed-source' else original_load(name)
        project=CAP.clone(self.runtime._project,load=runtime_load,validate_batch=validate)
        self.runtime=CAP.shadow(self.runtime,F=self.F,B=self.batch,validate=validate,_project=project)
        self.runtime.project_units=CAP.clone(self.runtime.project_units,F=self.F,B=self.batch,_project=project)
        self.inverses['spread_reservation']=spread.inverses['spread_reservation']

    def prepare(self,io,context,frontier_refs,output,parent_prototype,provenance_prototype,*,capacity=8):
        ref=super().prepare(io,context,frontier_refs,output,parent_prototype,provenance_prototype,capacity=capacity)
        result=io.read(ref);families=[]
        for group in result['groups']:
            proof=io.read(group['definition_source']);families.append(family_for_schema(proof['schema']))
        result.update(source_families=families,original_family_qualifiers_and_reservers_unchanged=True)
        result['inputs'] += [io.artifact(__file__),io.artifact(SPREAD.__file__),io.artifact(SPREAD.F.__file__)]
        for pin in result['inputs']:io.checked(pin)
        return io.save(Path(output)/'mixed-batch-verification.json',result)

    def project_units(self,*args,**kwargs):
        plans,model=super().project_units(*args,**kwargs)
        model['Source_APIs'] += [self.io.artifact(__file__),self.io.artifact(SPREAD.__file__),self.io.artifact(SPREAD.F.__file__)]
        model['separate_original_family_contracts_replayed']=True
        return plans,model
