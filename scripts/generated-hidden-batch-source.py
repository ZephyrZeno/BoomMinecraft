"""Plan one append-only AOT batch from independently qualified current requests.

Each local reservation is first produced against the real image by the existing
strict single-request preparer. Only new identities are rebased; captured data,
Code, prior identities and actual parent authority are never rewritten.
"""
from pathlib import Path
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


M=load('hidden_batch_existing_prepare',ROOT/'scripts/generated-reference-typed-prepare.py')
V=load('hidden_batch_input_view',ROOT/'scripts/generated-frontier-input-view.py')
F=M.F
require=F.require


def combine(previous,local_namespaces):
    """Pure identity projection, not provenance admission or machine success."""
    require(isinstance(local_namespaces,list) and local_namespaces,'Nonempty qualified batch required')
    require(len(previous['templates'])+len(local_namespaces)<=64,'Current native template limit exceeded')
    result=copy.deepcopy(previous);slots=[];templates=[];spans=[];groups=[]
    seen={row['class_file']['digest']['sha256']for row in previous['templates']}
    offset=0
    for ordinal,local in enumerate(local_namespaces):
        require(local['parent']==local_namespaces[0]['parent'] and local['old_namespace']==local_namespaces[0]['old_namespace'],
                'Every local reservation must use the same actual base')
        require(local['all_slots']==previous['all_slots']+local['slots'] and local['templates'][:-1]==previous['templates'],
                'Exact complete retained hidden prefix required')
        require(local['all_normal_additions']==previous['all_normal_additions'] and local['all_named_additions']==previous['all_named_additions'] and not local['named_additions'],
                'Ordinary and named identities must remain exact')
        count=len(local['slots']);require(type(count)is int and count>0,'Nonempty local reservation required')
        require(local['definition_profile']==F.PROFILE and (local['flags'],local['initialize'],local['lookup_type'])==(10,1,4925),'Unchanged qualified defining domain required')
        require(local['parent_root_spans']==local_namespaces[0]['parent_root_spans'] and local['planned_root_spans']==local['parent_root_spans']+1,'Exact actual root base required')
        require(local['new_failure_root_spans']==[dict(symbol='boom_hidden_definition_roots_template'+str(len(previous['templates'])),count=2*count)],'Exact original local root span required')
        require(len(previous['all_slots'])+offset+count<=4096,'Native slot limit exceeded')
        for key,multiplier in [('type_capacity',1),('method_capacity',2),('field_capacity',1),('runtime_rows',1)]:
            require(local['old_'+key]==previous[key] if 'old_'+key in local else key=='runtime_rows',
                    'Actual base cursor required: '+key)
            require(local[key]==previous[key]+multiplier*count,'Complete local identity tail required: '+key)
            require(previous[key]+multiplier*(offset+count)<2**32,'Native identity overflow')
        cf=local['class_file'];sha=cf['digest']['sha256'];require(sha not in seen,'Duplicate raw Classfile in batch');seen.add(sha)
        projected=copy.deepcopy(local);tail=[]
        for index,row in enumerate(local['slots']):
            require(row['type_id']==row['class_id']==previous['type_capacity']+index and row['template_index']==len(previous['templates']),
                    'Exact local type and template cursor required')
            require(row['class_mirror']['type_id']==row['type_id'] and row['runtime_class_name'].endswith('/0x'+format(row['type_id'],'016x')),'Exact local mirror/name identity required')
            require(row['class_file']==cf and row['source_sha256']==sha,'Original raw Classfile identity required')
            require([m['id']for m in row['methods']]==[previous['method_capacity']+2*index+i for i in range(2)],'Exact two-method local cursor required')
            require(all(m['class_id']==row['type_id']for m in row['methods']) and row['static_field']['id']==previous['field_capacity']+index,'Exact method/field owners required')
            new=copy.deepcopy(row);cid=row['type_id']+offset
            new.update(type_id=cid,class_id=cid,template_index=len(previous['templates'])+ordinal)
            new['class_mirror']['type_id']=cid
            new['runtime_class_name']=row['runtime_class_name'].rsplit('/0x',1)[0]+'/0x'+format(cid,'016x')
            for method in new['methods']:method['id']+=2*offset;method['class_id']=cid
            new['static_field']['id']+=offset;tail.append(new)
        root=dict(symbol='boom_hidden_definition_roots_template'+str(len(previous['templates'])+ordinal),count=2*count)
        template=copy.deepcopy(local['templates'][-1]);template['index']=len(previous['templates'])+ordinal
        projected.update(slots=tail,all_slots=copy.deepcopy(previous['all_slots'])+copy.deepcopy(slots)+tail,
                         templates=copy.deepcopy(previous['templates'])+copy.deepcopy(templates)+[template],
                         new_failure_root_spans=[root],additional_definition_root_cells=2*count,
                         parent_root_spans=local['parent_root_spans']+ordinal,planned_root_spans=local['parent_root_spans']+ordinal+1,
                         identity_projection_only=True,actual_base_namespace=local['old_namespace'],local_reservation_requalified=True)
        for key,multiplier in [('type_capacity',1),('method_capacity',2),('field_capacity',1),('runtime_rows',1)]:
            projected['old_'+key]=previous[key]+multiplier*offset
            projected[key]=previous[key]+multiplier*(offset+count)
        projected.update(old_name_units=previous['name_units']+4*offset,name_units=previous['name_units']+4*(offset+count),
                         pages=(projected['field_capacity']+1023)//1024,definition_capacity=len(projected['all_slots']))
        groups.append(projected);slots.extend(tail);templates.append(template);spans.append(root);offset+=count
    result.update(schema=4,definition_profile=local_namespaces[0]['definition_profile'],profile='source-qualified current-request hidden batch',
                  parent=local_namespaces[0]['parent'],metadata_context=local_namespaces[0]['metadata_context'],old_namespace=local_namespaces[0]['old_namespace'],
                  slots=slots,all_slots=copy.deepcopy(previous['all_slots'])+slots,templates=copy.deepcopy(previous['templates'])+templates,
                  new_failure_root_spans=spans,additional_definition_root_cells=2*offset,
                  total_definition_root_cells=2*sum('static_field'in s for s in previous['all_slots']+slots),
                  parent_root_spans=local_namespaces[0]['parent_root_spans'],planned_root_spans=local_namespaces[0]['parent_root_spans']+len(spans),
                  new_HCD_slots=offset,new_HCD_templates=len(groups),new_named_classes=0,new_named_methods=0,new_named_fields=0,
                  new_normal_additions=[],named_additions=[],new_ordinary_classes=0,new_ordinary_methods=0,
                  new_reference_fields=offset,new_capture_fields=0,new_scalar_fields=0,lookup_type=4925,lookup_types=[4925],flags=10,initialize=1,
                  old_name_units=previous['name_units'],name_units=previous['name_units']+4*offset,
                  definition_capacity=len(previous['all_slots'])+offset,source_only=True,compiled=False,linked=False,executed=False,fullGame=False,
                  batch_only=True,actual_parent_namespace_unchanged=True)
    for key,multiplier in [('type_capacity',1),('method_capacity',2),('field_capacity',1),('runtime_rows',1)]:
        result['old_'+key]=previous[key];result[key]=previous[key]+multiplier*offset
    result['pages']=(result['field_capacity']+1023)//1024
    for key in ('class_file','capture','definition_source'):result.pop(key,None)
    return result,groups


def prepare(io,context,frontier_refs,output,parent_prototype,provenance_prototype,*,capacity=8):
    output=Path(output).resolve();require(output.is_relative_to(ROOT/'.boom') and not output.exists(),'Fresh ignored batch output required')
    require(frontier_refs,'At least one observed frontier required');parent=context['actual_parent_ref'];old=context['namespace'];inputs=[];unique={};observations=[]
    for frontier_ref in frontier_refs:
        frontier=io.read(frontier_ref)
        require(frontier['verified'] and frontier['actual_build']==parent and frontier['actual_PE']==context['current_PE'],'Only exact current-image observations admitted')
        require(frontier['next_source_kind']=='generated-hidden-Class-template' and frontier['current_source_qualification']['qualified'],'Qualified original hidden request required')
        view=V.normalized_view(frontier,frontier_ref);request=M.captured_request(io,context,view)
        sha=request['classfile']['digest']['sha256'];io.checked(request['classfile'])
        require(sha not in {t['class_file']['digest']['sha256']for t in old['templates']},'Already installed template is not missing work')
        observations.append(dict(frontier=frontier_ref,Classfile=request['classfile']))
        if sha in unique:require(io.checked(unique[sha]['request']['classfile']).read_bytes()==io.checked(request['classfile']).read_bytes(),'Conflicting duplicate Classfile')
        else:unique[sha]=dict(frontier=frontier_ref,value=frontier,view=view,request=request)
        inputs += [frontier_ref,request['classfile'],request['actual_observation'],request['actual_observation_proof']]
    require(len(old['templates'])+len(unique)<=64 and len(old['all_slots'])+capacity*len(unique)<=4096,'Complete batch exceeds current native bank; no partial success claimed')
    output.mkdir();records=[];locals_=[]
    for ordinal,(sha,row)in enumerate(sorted(unique.items())):
        folder=output/('group-'+str(ordinal));folder.mkdir();view=dict(row['view']);view['inputs'] += [row['frontier'],io.artifact(V.__file__)]
        view_ref=io.save(folder/'frontier-view.json',view)
        current=dict(context,state=dict(context['state'],next_source=view_ref),current_intake_view_only=True)
        preparation_ref=M.prepare(io,current,folder/'prepared',parent_prototype,provenance_prototype,capacity)
        preparation=io.read(preparation_ref);local_ref=preparation['namespace'];local=io.read(local_ref);locals_.append(local)
        records.append(dict(ordinal=ordinal,frontier=row['frontier'],view=view_ref,preparation=preparation_ref,local_namespace=local_ref,
                            Classfile=row['request']['classfile'],capture=preparation['capture'],definition_source=preparation['definition_source']))
    combined,projected=combine(old,locals_);previous_ref=context['namespace_ref']
    for record,namespace in zip(records,projected):
        namespace['old_namespace']=previous_ref
        ref=io.save(output/('group-'+str(record['ordinal']))/'projected-namespace.json',namespace)
        record['namespace']=ref;previous_ref=ref
    combined['batch_groups']=records;combined['base_prefix']=old['base_prefix']
    namespace_ref=io.save(output/'namespace.json',combined)
    inputs += [io.artifact(__file__),io.artifact(M.__file__),io.artifact(V.__file__),context['state_ref'],parent,context['current_PE'],context['namespace_ref'],namespace_ref,
               *[record[k]for record in records for k in ('frontier','view','preparation','local_namespace','capture','definition_source','namespace')]]
    for reference in inputs:io.checked(reference)
    return io.save(output/'verification.json',dict(verified=True,actual_parent=parent,actual_PE=context['current_PE'],namespace=namespace_ref,groups=records,
                    observations=observations,unique_templates=len(records),new_slots=len(combined['slots']),
                    all_captures_keep_exact_original_parent=True,old_identities_unchanged=True,identities_rebased_without_Code_changes=True,
                    input_current_image_only=True,game_Native_or_JVM_executed=False,actual_graph_installed=False,inputs=inputs,full_game_ready=False))
