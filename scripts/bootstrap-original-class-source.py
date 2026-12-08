"""Qualify immutable java.base class structure for trusted VM policy5.

This profile preserves original declarations, layouts, fields, initializer and
compiler diagnostics. It does not admit Java execution, class initialization,
native implementations, nonbootstrap loaders or generated class definitions.
"""
import hashlib
import importlib.util
from pathlib import Path
import copy
import struct


def load(name):
    spec=importlib.util.spec_from_file_location('boot_original_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


D=load('class-declaration-source');B=load('class-bootstrap-interface-source')
I=load('normal-lambda-initializer-source');need=D.need
metadata,INVERSE=I.project(D.metadata_declaration,[
    ("(loader, flags, reserved) == (2, 1, 0)","(loader, flags, reserved) == (0, 1, 0)"),
    ("method_facts[method['method_id']] == 0","method_facts[method['method_id']] == method['CallerSensitive']"),
    ("MHRM_CallerSensitive=0","MHRM_CallerSensitive=method['CallerSensitive']")],{})


def qualify(catalogue,source,methods,fields,*,type_record,type_row,jcls_source,mhrm_source,
            method_range,normal_range,normal_rows,names,payloads,method_facts,canonical_name,
            state,layout,runtime,direct_dependencies,alias_owner,initial_bound,nonnull_PD_binding):
    cid=catalogue['id'];origin=catalogue['origin'];j=jcls_source.splitlines()
    values=list(map(int,j[1].strip()[6:].split(',')))
    need(origin['loader']=='bootstrap'and origin['source_id']=='jdk:java.base'and not origin.get('generated')and
         source.name==catalogue['name']==canonical_name and source.access==catalogue['access']and
         not source.access&0xa200 and source.parent and type_record['kind']==1,
         'Exact original ordinary java.base Class, with a real superclass, required')
    need((values[2],values[3],values[4],values[5],values[6])==(0,0,1,source.access,65),
         'Actual nonhidden JCLS bootstrap/java.base/access/major identity required')
    need(alias_owner==cid and initial_bound==1 and not nonnull_PD_binding,
         'Original self-alias, bound null PD cell without a nonnull factory writer required')
    result=metadata(catalogue,methods,type_record,type_row,jcls_source,mhrm_source,method_range,
        normal_range,normal_rows,names,payloads,method_facts,structural=True)
    need(len(methods)==len(source.methods)==len(catalogue['method_ids'])and
         [m['method_id']for m in methods]==catalogue['method_ids'],
         'Complete original methods, constructor and initializer inventory required')
    need(state['source_sha256']==origin['sha256']and state['name']==source.name and state['access']==source.access,
         'Original class-state identity required')
    statics=[f for f in fields if f['access']&8]
    need(len(state['fields'])==len(statics)and all((a['name'],a['descriptor'],a['access'],a['constant'])==
        (b['name'],b['descriptor'],b['access'],b['constant_value'])for a,b in zip(state['fields'],statics)),
        'Every original static field and ConstantValue must be retained')
    initializers=[m for m in methods if m['name']=='<clinit>']
    need(len(initializers)<=1 and bool(initializers)==(state['initializer']is not None),
         'Complete original initializer inventory required')
    if initializers:
        init,=initializers
        need(state['initializer']['method']==init['method_id']and state['initializer']['code_sha256']==init['compiler']['code_sha256'],
             'Actual original initializer UID and Code digest required')
    need(layout['class_id']==cid and layout['source_sha256']==origin['sha256']and
         layout['name']==source.name and layout['defining_loader']=='bootstrap'and layout['candidate']is not None and
         runtime['type_id']==cid and runtime['kind']==0 and runtime['payload_bytes']==layout['candidate']['payload_bytes']and
         runtime['reference_prefix']==layout['candidate']['reference_prefix'],
         'Complete original instance layout and actual RTYP dimensions required')
    own=[r['member']for r in layout['candidate']['fields']if r['member']['owner']==cid]
    instance=[(index,f)for index,f in enumerate(fields)if not f['access']&8]
    need(len(own)==len(instance)and all((a['owner'],a['index'],a['name'],a['descriptor'],a['access'])==
        (cid,index,b['name'],b['descriptor'],b['access'])for a,(index,b)in zip(own,instance)),
        'Every own instance declaration must agree with the original packed layout')
    need(direct_dependencies and direct_dependencies[0]==type_record['parent_component']and
         len(direct_dependencies)==1+len(source.interfaces)and len(set(direct_dependencies))==len(direct_dependencies)and
         cid not in direct_dependencies,'Exact original superclass and direct interfaces required')
    result.update(definition_policy=5,source_profile='original-java-base-ordinary-class-structure-v1',
        original_origin=origin,original_fields=fields,original_class_state=state,original_packed_layout=layout,
        original_RTYP=runtime,dependencies=direct_dependencies,current_PD=dict(alias_owner=cid,initial_bound=1,
            initial_root=0,in_nonnull_factory_bindings=False,PD_state_modified=False),
        loader=0,module=0,loaded_state_seeded=False,Class_defined=False,method_execution_admitted=False,
        class_initialization_requested=False,ConstantValue_initialized_claimed=False,
        instance_allocation_admitted=False,metadata_Source_inverse=INVERSE)
    return result


def definition_row(record,*,matcher_index,dependency_first):
    need(record['definition_policy']==5 and record['loader']==record['module']==0 and
         record['source_profile']=='original-java-base-ordinary-class-structure-v1'and
         not record['loaded_state_seeded']and not record['method_execution_admitted'],
         'Separately qualified structural bootstrap record required')
    cid=record['class_id'];mr=list(map(int,record['MHRM_ClassRows64_Source'].splitlines()[0].strip()[6:].split(',')))
    return dict(class_id=cid,name=record['name'],name_id=record['TypeRow16'][0],defining_loader=0,module=0,policy=5,
        parent=record['VM_Classfile_parent'],dependency_first=dependency_first,dependency_count=len(record['dependencies']),
        dependencies=record['dependencies'],matcher_index=matcher_index,PD_alias_owner=cid,runtime_package=mr[3],
        original_Class_SHA256=record['original_Class_SHA256'],original_Class_access=record['access'],original_interface=False,
        definition_state_initialized=False,bootstrap_dependency_requires_actual_VM_definition=True,
        method_execution_admitted=False,class_initialization_requested=False)


def append_definitions(definition,book,matcher_rows,blob,records,*,epoch):
    """Append qualified original dependencies; retain generated admission policy."""
    L=load('named-generated-class-loading-source');L.validate_matcher(book,matcher_rows,blob)
    old_indices={r['class_id']:i for i,r in enumerate(book['classes'])}
    L.validate_definition(definition,book,old_indices)
    need(type(epoch)is int and 0<epoch<2**64 and epoch!=book['Source_epoch']and records,
         'Fresh immutable epoch and qualified original dependencies required')
    added=[];new_blob=bytearray(blob);ids=set(old_indices)
    for record in sorted(records,key=lambda r:r['class_id']):
        cid=record['class_id'];origin=record['original_origin'];raw=L.N.A.checked(record['original_Class']).read_bytes()
        source=L.N.I.Source(raw)
        need(cid not in ids and cid<book['type_capacity']and origin['loader']=='bootstrap'and origin['source_id']=='jdk:java.base'and
             not origin.get('generated')and origin['sha256']==record['original_Class_SHA256']==hashlib.sha256(raw).hexdigest()and
             source.name==record['name']and record['definition_policy']in(2,3,5),
             'New exact original java.base byte/identity and structural policy required')
        need(not any(r['loader']==0 and r['name']==source.name for r in book['classes']+added),
             'Original class name is already present in the bootstrap byte book')
        new_blob.extend(bytes((-len(new_blob))%8));offset=len(new_blob);new_blob.extend(raw)
        added.append(dict(class_id=cid,loader=0,name=source.name,source_id=origin['source_id'],length=len(raw),
            FNV64=L.B.fnv64(raw),original_sha256=origin['sha256'],offset=offset))
        ids.add(cid)
    entries=copy.deepcopy(book['classes'])+added;entries.sort(key=L.matcher_key)
    indices={r['class_id']:i for i,r in enumerate(entries)}
    rows=b''.join(struct.pack('<4I3Q',r['class_id'],r['loader'],r['length'],1,r['FNV64'],r['offset'],0)for r in entries)
    model=copy.deepcopy(definition)
    for row in model['rows']:row['matcher_index']=indices[row['class_id']]
    for record in sorted(records,key=lambda r:r['class_id']):
        cid=record['class_id'];first=len(model['dependencies'])
        if record['definition_policy']==5:row=definition_row(record,matcher_index=indices[cid],dependency_first=first)
        else:
            m=list(map(int,record['MHRM_ClassRow64_Source'].splitlines()[0].strip()[6:].split(',')))
            need(not record['original_fields']and not record['native_methods']and record['clinit']is None and
                 record['defining_loader']==record['module_id']==0 and not record['method_execution_admitted'],
                 'Existing independently qualified fieldless bootstrap interface profile required')
            row=dict(class_id=cid,name=record['name'],name_id=record['name_id'],defining_loader=0,module=0,
                policy=record['definition_policy'],parent=0xffffffff,dependency_first=first,
                dependency_count=len(record['dependencies']),dependencies=record['dependencies'],matcher_index=indices[cid],
                PD_alias_owner=cid,runtime_package=m[3],original_Class_SHA256=record['original_Class_SHA256'],
                original_Class_access=record['access'],original_interface=True,definition_state_initialized=False,
                bootstrap_dependency_requires_actual_VM_definition=True)
        need(set(row['dependencies'])<=ids and cid not in row['dependencies'],'Complete direct dependency byte-book closure required')
        model['rows'].append(row);model['dependencies'].extend(row['dependencies'])
    model['rows'].sort(key=lambda r:r['class_id']);model['Source_epoch']=epoch
    new_book=dict(book,Source_epoch=epoch,row_count=len(entries),classes=entries)
    new_book.pop('rows',None);new_book.pop('blob',None)
    L.validate_matcher(new_book,rows,bytes(new_blob));L.validate_definition(model,new_book,indices)
    return model,new_book,rows,bytes(new_blob)


def reindex_archive(archive,old_definition,new_definition):
    old={r['class_id']:(i,r)for i,r in enumerate(old_definition['rows'])}
    new={r['class_id']:(i,r)for i,r in enumerate(new_definition['rows'])}
    need(archive['Source_epoch']==old_definition['Source_epoch'],'Same previous immutable archive epoch required')
    result=copy.deepcopy(archive)
    for row in result['rows']:
        cid=row['class_id'];oi,prior=old[cid];ni,current=new[cid]
        need(row['definition_index']==oi and row['matcher_index']==prior['matcher_index'],
             'Whole original archive definition/matcher indices must join their CID')
        row.update(definition_index=ni,matcher_index=current['matcher_index'])
    result['Source_epoch']=new_definition['Source_epoch']
    return result


def dependency_order(model,requested):
    """Validate the complete trusted bootstrap subgraph and bounded recursion."""
    rows={r['class_id']:r for r in model['rows']};done=set();order=[]
    def visit(cid,active):
        need(cid in rows and cid not in active and len(active)<128,'Complete acyclic bounded bootstrap hierarchy required')
        if cid in done:return
        row=rows[cid]
        need(row['defining_loader']==row['module']==0 and(row['policy']in(2,3,5)or
             row['policy']==0 and cid==model['bootstrap_root_ClassID']),
             'Every bootstrap dependency needs its own qualified trusted policy')
        for parent in row['dependencies']:visit(parent,active+[cid])
        done.add(cid);order.append(cid)
    for cid in requested:visit(cid,[])
    return order
