"""Group-aware hidden-Class image coupling; offline Source projection only.

Each Code/CP/frame source stays attached to its own Classfile. Sequential member
and root edits are Source cursors, never claims of intermediate linked images.
The caller must independently qualify the whole batch against its actual parent.
"""
from pathlib import Path
import copy
import hashlib
import importlib.util
import struct
import types


def load(name):
    spec=importlib.util.spec_from_file_location('hidden_batch_coupling_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


M=load('derived-class-members-source')
HDR=load('named-member-import-prefix-source')
Q=load('hidden-class-query-cohort-source')
FRAMES=load('hidden-generated-stack-trace-source')
ROOTS=load('native-strong-root-bank-source')
CP=load('normal-constant-pool-source')
require=M.require


def sha(value):return hashlib.sha256(value).hexdigest()


def partition(namespace):
    """Check all new IDs and their original source/root ownership, without I/O."""
    require(namespace.get('batch_only') and namespace.get('actual_parent_namespace_unchanged'), 'Explicit actual-parent batch proposal required')
    groups=namespace['batch_groups'];slots=namespace['slots'];templates=namespace['templates']
    require(groups and slots and len(groups)<=len(templates),'Nonempty complete batch required')
    require(not any(k in namespace for k in ('class_file','capture','definition_source')),'A batch must not claim a singular Class source')
    start=len(templates)-len(groups);result=[]
    require([g['type_id']for g in slots]==list(range(namespace['old_type_capacity'],namespace['type_capacity'])),'Complete contiguous Class tail required')
    methods=[m for g in slots for m in g['methods']]
    require([m['id']for m in methods]==list(range(namespace['old_method_capacity'],namespace['method_capacity'])),'Complete contiguous method tail required')
    require([g['static_field']['id']for g in slots]==list(range(namespace['old_field_capacity'],namespace['field_capacity'])),'Complete contiguous field tail required')
    for i,group in enumerate(groups):
        index=start+i;ref=group['Classfile'];selected=[g for g in slots if g['template_index']==index]
        require(group['ordinal']==i and selected and templates[index]['class_file']==ref,'Every new template requires its own original Classfile')
        require(all(g['class_file']==ref and g['source_sha256']==ref['digest']['sha256'] and
                    len(g['methods'])==2 and all(m['class_id']==g['type_id']for m in g['methods'])for g in selected),'Exact per-Class source and method ownership required')
        result.append(dict(template_index=index,group=copy.deepcopy(group),class_file=copy.deepcopy(ref),slots=copy.deepcopy(selected)))
    require([g for r in result for g in r['slots']]==slots,'No reordered, missing or foreign-template Class allowed')
    require(len({r['class_file']['digest']['sha256']for r in result})==len(result),'Byte-identical sources must be deduplicated before coupling')
    spans=[dict(symbol='boom_hidden_definition_roots_template'+str(r['template_index']),count=2*len(r['slots']))for r in result]
    require(namespace['new_failure_root_spans']==spans,'One disjoint complete physical root bank per template required')
    return result


def project_members(namespace,sources,host_class_file,*,host_class_id,host_Class_SHA256,type_ids,read_class):
    """Project every distinct Class through the maintained complete member writer."""
    views=partition(namespace);current=dict(sources);models=[];steps=[]
    append,header_inverse=HDR.project(M.append_assemblies)
    for view in views:
        blob=read_class(view['class_file']);require(sha(blob)==view['class_file']['digest']['sha256'],'Original member Class bytes differ')
        model=M.project(blob,host_class_file,host_class_id=host_class_id,host_Class_SHA256=host_Class_SHA256,
                        slots=[dict(type_id=g['type_id'],first_method_uid=g['methods'][0]['id'])for g in view['slots']],
                        type_ids=type_ids,definition_flags=10,sources=current)
        rendered,inverse=append(model,current)
        require(all(inverse[k]['complete_source_inverse_equal']for k in sources),'Every whole member Source inverse must close')
        require(all(inverse[k]['original_SHA256']==sha(current[k].encode()) and inverse[k]['new_SHA256']==sha(rendered[k].encode())for k in sources),'Member Source-cursor hashes differ')
        models.append(dict(template_index=view['template_index'],Classfile=view['class_file'],member_model=model))
        steps.append(inverse);current=rendered
    final=M.inspect_sources(current,host_class_id)
    require(final['type_capacity']==final['class_capacity']==namespace['type_capacity'] and final['method_capacity']==namespace['method_capacity'],'Whole batch member capacities differ')
    require(sum(len(r['member_model']['MHCT_rows'])for r in models)==len(namespace['slots']),'Every real entry, excluding clinit, must have one target row')
    return current,dict(verified=True,groups=models,Source_cursor_inverses=steps,MHCT_header_projection=header_inverse,
                        initial_Source_SHA256={k:sha(v.encode())for k,v in sources.items()},final_Source_SHA256={k:sha(v.encode())for k,v in current.items()},
                        all_per_Class_Code_hashes_preserved=True,all_whole_Source_inverses_equal=True,intermediate_actual_images_claimed=False,
                        clinit_excluded_from_reflection=True,Source_only=True,actual_graph_installed=False)


def _query_cohort(namespace):
    views=partition(namespace);first=None
    forbidden={'InnerClasses','EnclosingMethod','NestHost','NestMembers','RuntimeVisibleAnnotations','PermittedSubclasses'}
    for view in views:
        blob=Q.R.checked(view['class_file']).read_bytes();raw=Q.R.module('verify-translation-ir').Source(blob)
        require(raw.name=='java/lang/invoke/LambdaForm$MH' and raw.parent=='java/lang/Object' and not raw.interfaces and
                not any(name in forbidden for name,_ in raw.attrs),'Every original Class must independently prove the same absent query attributes')
        require(all(g.get('definition_profile')=='lambdaform-mh-static-entry' and g['class_mirror']['flags']==3 and
                    g['class_mirror']['loader']==g['class_mirror']['module']==0 and
                    g['runtime_class_name']==raw.name.replace('/','.')+'/0x'+format(g['type_id'],'016x')for g in view['slots']),
                'Exact independently named bootstrap hidden query sources required')
        if first is None:first=raw
    # The shared writer consumes only the qualified absence/direct-interface
    # facts above. It does not use the first Class's Code, fields, CP or frames.
    return namespace['slots'],first


_queries=types.FunctionType(Q._project.__code__,dict(Q._project.__globals__,cohort=_query_cohort),Q._project.__name__)
_query_units=types.FunctionType(Q.project_units.__code__,dict(Q.project_units.__globals__,_project=_queries),Q.project_units.__name__)


def project_queries(namespace,current_units):
    views=partition(namespace);plans,model=_query_units(namespace,current_units)
    refs=[r['class_file']for r in views]
    for plan in plans:
        plan.pop('absent_attributes_source',None);plan['absent_attributes_sources']=copy.deepcopy(refs)
    model.pop('Class_source',None)
    model.update(Class_sources=refs,shared_query_absence_facts_only=True,all_Class_sources_independently_parsed=True,
                 common_Code_CP_or_frame_source_claimed=False,Source_only=True)
    return plans,model


def project_frames(namespace,current_unit,trace_unit):
    partition(namespace)
    return FRAMES.project(namespace,current_unit,trace_unit)


def project_roots(namespace,support_units,entry_text,span_count):
    views=partition(namespace);current=entry_text;models=[];inverses=[]
    require(set(support_units)=={r['template_index']for r in views},'Exactly one actual support COFF per root bank required')
    for view,span in zip(views,namespace['new_failure_root_spans']):
        names=[name for g in view['slots']for name in ('boom_s'+str(g['type_id'])+'_0','boom_hidden_failure'+str(g['type_id']))]
        model=ROOTS.qualify(support_units[view['template_index']],span['symbol'],names)
        require(model['root_cells']==span['count'],'Complete physical ClassData/failure bank required')
        after,inverse=ROOTS.project(current,model,span_count+len(models))
        require(ROOTS.restore(after,inverse)==current,'Whole per-bank root Source inverse required')
        models.append(model);inverses.append(inverse);current=after
    restored=current
    for inverse in reversed(inverses):restored=ROOTS.restore(restored,inverse)
    require(restored==entry_text,'Whole original root registration Source must restore exactly')
    return current,dict(verified=True,banks=models,Source_cursor_inverses=inverses,complete_source_inverse=True,
                        root_span_count=inverses[-1]['span_count'],selected_spans=inverses[-1]['selected_span_count'],
                        selected_cells=inverses[-1]['selected_cell_count'],new_physical_cells=sum(r['root_cells']for r in models),
                        intermediate_actual_images_claimed=False,Source_only=True,roots_registered=False)


def append_constant_pool(payload,meta,namespace,*,read_class,resolve_class):
    """Append each original pool, retaining all old directory/entry/raw bytes."""
    views=partition(namespace)
    require(isinstance(payload,bytes) and len(payload)==meta['readonly_section_bytes'] and sha(payload)==meta['readonly_section_sha256'],'Whole actual parent ROM payload required')
    require(meta['type_capacity']==namespace['old_type_capacity'] and meta['directory_bytes']==24*meta['type_capacity'],'Complete parent CP directory required')
    require(meta['entry_section_offset']%8==0 and meta['raw_section_offset']%16==0 and
            meta['directory_bytes']<=meta['entry_section_offset'] and
            meta['entry_section_offset']+8*meta['constant_pool_entries']<=meta['raw_section_offset'] and
            meta['raw_section_offset']+meta['raw_CP_bytes']==len(payload),'Complete nonoverlapping parent ROM spans required')
    directory=bytearray(payload[:meta['directory_bytes']]);entries=bytearray(payload[meta['entry_section_offset']:meta['entry_section_offset']+8*meta['constant_pool_entries']]);data=bytearray(payload[meta['raw_section_offset']:])
    parsed={}
    for view in views:
        blob=read_class(view['class_file']);require(sha(blob)==view['class_file']['digest']['sha256'],'Original CP Class bytes differ')
        parsed[view['class_file']['digest']['sha256']]=CP.parse_class_pool(blob)
    bindings=[]
    for slot in namespace['slots']:
        source=parsed[slot['source_sha256']];items=source['entries'];start=len(entries)//8;begin=len(data);resolved={}
        for tag,offset,one,two in items:
            target=0xffffffff
            if tag==7:
                name=items[one][2]
                target=slot['type_id'] if name==source['name'] else resolve_class(name)
                require(type(target)is int and (target==slot['type_id']if name==source['name']else 0<=target<meta['type_capacity']), 'CP Class must resolve to its own hidden identity or an actual parent Class')
                resolved[name]=target
            require(begin+max(offset,0)<2**32,'CP raw offset exceeds uint32')
            entries.extend(struct.pack('<II',0xffffffff if offset<0 else begin+offset,target))
        data.extend(source['raw']);require(len(data)<2**32 and len(entries)//8<2**32,'Complete CP dimensions exceed uint32')
        directory.extend(struct.pack('<6I',start,len(items),1,begin,len(source['raw']),0))
        bindings.append(dict(type_id=slot['type_id'],Class_bindings=resolved,original_Class=slot['class_file']))
    entry_at=(len(directory)+7)&~7;raw_at=(entry_at+len(entries)+15)&~15
    result=bytes(directory)+bytes(entry_at-len(directory))+bytes(entries)+bytes(raw_at-entry_at-len(entries))+bytes(data)
    updated=dict(meta,type_capacity=namespace['type_capacity'],derived_class_pools=meta['derived_class_pools']+len(namespace['slots']),
                 directory_bytes=len(directory),constant_pool_entries=len(entries)//8,raw_CP_bytes=len(data),entry_section_offset=entry_at,
                 raw_section_offset=raw_at,readonly_section_bytes=len(result),readonly_section_sha256=sha(result))
    require(result[:meta['directory_bytes']]==payload[:meta['directory_bytes']] and
            result[entry_at:entry_at+8*meta['constant_pool_entries']]==payload[meta['entry_section_offset']:meta['entry_section_offset']+8*meta['constant_pool_entries']] and
            result[raw_at:raw_at+meta['raw_CP_bytes']]==payload[meta['raw_section_offset']:], 'Every old directory, entry and raw CP byte must remain exact')
    require(len(directory)==24*namespace['type_capacity'],'One physical CP directory row per Class required')
    return result,updated,bindings
