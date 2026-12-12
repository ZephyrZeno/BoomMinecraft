"""Capacity-admitted preparation/replay for source-qualified spread Code.

This build-time family leaves every existing contract closed. Extra original
Class/array/static-call bindings are appended as explicit, independently pinned
inputs; neither captured fields nor the actual namespace are changed.
"""
from pathlib import Path
import copy,importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location('spread_batch_'+name.replace('-','_'),ROOT/'scripts'/(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
CAP=load('hidden-capacity-bound-batch-source')
F=load('derived-lambdaform-spread-source')
V=load('generated-frontier-input-view')
require=F.require

def augment_preparation(io,context,result_ref,output):
    result=io.read(result_ref);proof=io.read(result['definition_source']);template=io.read(result['template'])
    old=io.read(result['original_bindings']);types=copy.deepcopy(old['types'])
    folder=Path(output)/'spread-original-bindings';folder.mkdir()
    with F.C.S.base_scope(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan'])):
        sources=F.C.Sources(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan']))
        pending=[proof['original_static_holder']['id']]
        while pending:
            ident=pending.pop()
            if str(ident) in types:continue
            cls=sources.classes[ident];blob,refs=F.A.original_class(context['summary'],cls)
            types[str(ident)]=dict(name=cls['name'],class_file=io.save(folder/(str(ident)+'.class'),blob),source_origin=cls['origin'],source_inputs=refs)
            if cls['superclass']:pending.append(sources.lookup(cls['origin']['loader'],cls['superclass'])['id'])
    member,={row['member']['method']:row['member'] for row in proof['static_call_members']}.values()
    uid=member['method'];names=['boom_m'+str(uid),'boom_m'+str(uid)+'_body'];selection=context['selection']
    require(str(uid) in selection['selected_methods'] and all(name in selection['selected_function_sha256'] for name in names),
            'Both original static helper functions must already be selected')
    helper=io.save(folder/'static-call-source.json',dict(method_uid=uid,code_sha256=member['code_sha256'],normal_entry_provided=True,normal_body_provided=True,
        original_member=member,actual_parent=context['actual_parent_ref'],source_closure=context['state']['source_closure'],
        compiled_original_functions={name:selection['selected_function_sha256'][name] for name in names}))
    array=io.save(folder/'retained-array-source.json',dict(verified=True,schema='source_bound_retained_original_reference_array_v1',
        source_epoch=template['parent']['source_epoch'],retained_arrays=[proof['retained_array']],original_component_Class=proof['original_component_Class'],
        original_array_catalogue=proof['array_catalogue'],original_array_catalogue_rows=proof['original_array_catalogue_rows'],
        actual_parent=context['actual_parent_ref'],source_namespace=context['namespace_ref'],no_new_array_identity_or_ordinary_layout=True))
    bindings=io.save(folder/'original-types.json',dict(old,types=types,static_call_source=helper,retained_array_source=array,
        original_bindings= result['original_bindings'],original_static_holder=proof['original_static_holder'],source_family=io.artifact(F.__file__)))
    result.update(original_bindings=bindings,original_preparation=result_ref,static_call_source=helper,retained_array_source=array,
        kind='current_authority_Object_array_spread_intake',extra_original_bindings_are_source_pinned=True)
    result['inputs'] += [io.artifact(__file__),io.artifact(F.__file__),bindings,helper,array,context['state']['source_closure'],
                        *[row['class_file'] for row in types.values()]]
    for ref in result['inputs']:io.checked(ref)
    return io.save(Path(output)/'spread-preparation.json',result)

class SpreadBatch(CAP.BoundBatch):
    def _build_views(self):
        super()._build_views()
        leaf,inverse=F.H.project(F.L.reserve,[("len(old['templates'])<64","len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
            dict(F._reserve.__globals__,NATIVE_TEMPLATE_LIMIT=self.binding['template_limit']))
        original=CAP.clone(F.reserve,_reserve=leaf)
        def reserve(*args,**kwargs):
            result=original(*args,**kwargs)
            result['native_capacity_binding']=copy.deepcopy(self.binding)
            result['native_capacity_reservation_Source_inverse']=copy.deepcopy(inverse)
            return result
        self.F=CAP.shadow(F,reserve=reserve)
        core=CAP.clone(self.preparer._prepare,F=self.F)
        retained_prepare=CAP.clone(self.preparer.prepare,_prepare=core)
        def prepare(io,context,output,parent_prototype,provenance_prototype,capacity=8):
            return augment_preparation(io,context,retained_prepare(io,context,output,parent_prototype,provenance_prototype,capacity),output)
        self.preparer=CAP.shadow(self.preparer,F=self.F,_prepare=core,prepare=prepare)
        self.batch=CAP.shadow(self.batch,F=self.F,M=self.preparer)
        self.batch.prepare=CAP.clone(self.batch.prepare,M=self.preparer)
        validate=CAP.clone(self.runtime.validate,F=self.F,B=self.batch)
        original_load=self.runtime._project.__globals__['load']
        def runtime_load(name):return self.F if name=='derived-lambdaform-reference-typed-source' else original_load(name)
        project=CAP.clone(self.runtime._project,load=runtime_load,validate_batch=validate)
        self.runtime=CAP.shadow(self.runtime,F=self.F,B=self.batch,validate=validate,_project=project)
        self.runtime.project_units=CAP.clone(self.runtime.project_units,F=self.F,B=self.batch,_project=project)
        self.inverses['spread_reservation']=inverse

    def prepare(self,io,context,frontier_refs,output,parent_prototype,provenance_prototype,*,capacity=8):
        ref=super().prepare(io,context,frontier_refs,output,parent_prototype,provenance_prototype,capacity=capacity)
        result=io.read(ref);result['spread_family_Source']=io.artifact(F.__file__)
        result['inputs'] += [io.artifact(__file__),io.artifact(F.__file__)]
        return io.save(Path(output)/'spread-batch-verification.json',result)

    def project_units(self,*args,**kwargs):
        plans,model=super().project_units(*args,**kwargs)
        model['Source_APIs'] += [self.io.artifact(__file__),self.io.artifact(F.__file__)]
        model['spread_original_Code_and_arrays_preserved']=True
        return plans,model

def requalify_frontier(io,context,original_ref,output):
    """Record a new rule result; never edit the sealed observation or old result."""
    folder=Path(output);require(not folder.exists() and folder.resolve().is_relative_to(ROOT/'.boom'),'Fresh ignored source qualification required');folder.mkdir()
    original=io.read(original_ref);view=V.normalized_view(original,original_ref)
    request=CAP.BATCH.M.captured_request(io,context,view);capture=io.save(folder/'capture.json',request)
    with F.C.S.base_scope(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan'])):
        sources=F.C.Sources(Path(context['prefix']['base']['batch']),Path(context['prefix']['base']['plan']))
        proof=F.qualify(sources,context['actual_parent_ref'],capture)
    source=io.save(folder/'qualification.json',proof)
    view.update(previous_source_qualification=copy.deepcopy(original['current_source_qualification']),
        current_source_qualification=dict(qualified=True,source=source,rule=F.SCHEMA),source_requalification_only=True)
    view['inputs'] += [original_ref,source,io.artifact(__file__),io.artifact(F.__file__)]
    require(all(view[key]==original[key] for key in ['actual_build','actual_PE','actual_request','requested_Classfile']),
            'Original actual authority and raw request must remain exact')
    return io.save(folder/'frontier.json',view)
