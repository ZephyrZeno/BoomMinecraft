"""Project a real hidden suffix after separately owned ordinary named Classes.

Use a fresh producer instance. Preserve named static-field declarations, indexed
Class names and dynamic Module roots while keeping all original instructions
and full before/after metadata reconstruction checks.
"""
from pathlib import Path
import copy,importlib.util,hashlib

def load(name):
    s=importlib.util.spec_from_file_location('hidden_after_named_'+name,Path(__file__).with_name(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

def project_units(sources,summary,prefix,old,namespace,current_units,*,progress=None):
    D=load('derived-class-runtime-source');N=load('named-generated-class-namespace-source');F=load('derived-lambdaform-reference-projection-source')
    P=load('normal-lambda-retained-int-predicate-fields-source');MD=load('dynamic-modules-source');I=load('jcls-indexed-name-source');need=D.require
    need(namespace.get('definition_profile')==F.PROFILE and namespace.get('flags')==10 and
         namespace.get('initialize')==1 and namespace.get('lookup_type')==4925,
         'Only the source-qualified initialized bootstrap LambdaForm/ClassData append is in this producer domain')
    N.occupancy(old);N.occupancy(namespace);F.mixed_occupancy(old);F.mixed_occupancy(namespace)
    need(namespace['all_slots']==old['all_slots']+namespace['slots']and
         namespace['all_normal_additions']==old['all_normal_additions']and
         namespace.get('all_named_additions',[])==old.get('all_named_additions',[])and not namespace['named_additions']and
         namespace['templates'][:-1]==old['templates'],'One hidden template after unchanged complete retained ledgers required')
    proof=F.N.read(namespace['definition_source']);need(proof==F.qualify(sources,namespace['parent'],namespace['capture']),'Complete original projection definition source required')
    units=current_units if isinstance(current_units,dict)else{u['role']:u for u in current_units};prior=sorted(old['all_slots']+old['all_normal_additions']+old.get('all_named_additions',[]),key=lambda r:r['type_id'])
    caps={key:old[value]for key,value in[('types','type_capacity'),('methods','method_capacity'),('fields','field_capacity')]}
    need([r['type_id']for r in prior]==list(range(prefix['appended_ranges']['types'][1],old['type_capacity'])),
         'Complete retained hidden/ordinary/named identity suffix required')
    blob=D.checked(namespace['class_file']).read_bytes();raw=D.R.module('verify-translation-ir').Source(blob)
    owner,frames=F.F.original_methods(blob);need(owner==raw.name=='java/lang/invoke/LambdaForm$MH'and len(frames)==len(raw.methods)==2,
                                               'Complete original hidden methods and annotation frames required')
    for i,slot in enumerate(namespace['slots']):
        D._slot_shape(slot,caps['types']+i,caps['methods']+2*i,caps['fields']+i)
        need(slot['source_sha256']==hashlib.sha256(blob).hexdigest()and slot['class_mirror']['superclass']==4591 and
             slot['runtime_class_name']==raw.name.replace('/','.')+'/0x'+format(slot['type_id'],'016x')and
             all(slot['static_field'][key]==raw.fields[0][key]for key in('name','descriptor','access')),
             'Exact original Class, Object parent, unique hidden name and ClassData declaration required')
        for row,method,frame in zip(slot['methods'],raw.methods,frames):
            code=raw.code(method);need(code is not None and all(row[key]==method[key]for key in('name','descriptor','access'))and
                 row['code_length']==len(code['bytes'])and row['code_sha256']==hashlib.sha256(code['bytes']).hexdigest()and
                 row['frame_flags']==F.F.flags(raw.name,frame,True,True,False),'Original complete Code and VM annotation flags required')
    need(namespace['type_capacity']==caps['types']+len(namespace['slots'])and namespace['method_capacity']==caps['methods']+2*len(namespace['slots'])and
         namespace['field_capacity']==caps['fields']+len(namespace['slots']),'Exact hidden static-entry capacity deltas required')
    effective=copy.deepcopy(prefix);effective['generated'].extend(copy.deepcopy(prior))
    for key,value in caps.items():effective['appended_ranges'][key][1]=value
    def prepare(summary_arg,prefix_arg,prior_arg,namespace_arg,blob_arg,units_arg,**kwargs):
        need(namespace_arg is namespace and blob_arg==blob and summary_arg is summary and prefix_arg is prefix,
             'Only this complete source-qualified hidden append may use the private producer')
        return dict(summary=summary,prefix=effective,slots=namespace['slots'],units=units,blob=blob,raw=raw,prior_slots=prior),caps
    D._prepare=prepare;append_old=D._append_static_fields
    def append_fields(rows,arena,ranges,records):
        for record in records:
            if record.get('definition_profile')!=N.PROFILE:append_old(rows,arena,ranges,[record]);continue
            need(record['type_id']==len(ranges)and not record['own_instance_fields'],'Retained named inherited-layout/static-field tail required')
            ranges.append([len(rows),len(record['fields'])])
            for field in record['fields']:
                need(field['id']==len(rows)and field['access']&8 and field['reference']and field['storage_bytes']==8,
                     'Every retained named reference-static declaration remains exact')
                data=field['name'].encode('utf-16-le','surrogatepass');encoded=[int.from_bytes(data[i:i+2],'little')for i in range(0,len(data),2)]
                rows.append(dict(id=field['id'],class_id=record['type_id'],class_sha256=record['source_sha256'],field_index=field['index'],name=field['name'],descriptor=field['descriptor'],access=field['access'],kind=9,storage_bytes=8,reference=True,name_offset=len(arena),name_units=len(encoded),address_map=None));arena.extend(encoded)
    D._append_static_fields=append_fields
    helper=D.R.module('normal-lambda-primitive-runtime-source');helper.checked_layout=P.checked_layout
    original_jcls,indexed_inverse=I.project(D.R.jcls_body)
    def jcls(*args):
        text,names=original_jcls(*args);text,inverse=MD.class_pool(text,65,128);need(inverse['module_capacity']==128,'Retain actual dynamic Module root capacity')
        return text,names
    D.R.jcls_body=jcls
    plans,model=D.project_units(summary,prefix,old['all_slots'],namespace,blob,units,prior_ordinary=old['all_normal_additions'],progress=progress)
    model.update(retained_named_Class_count=len(old.get('all_named_additions',[])),retained_named_records_exact=True,
                 prior_ordinary_and_hidden_records_exact=True,current_Module_capacity_retained=128,
                 indexed_JCLS_name_projection=indexed_inverse,hidden_slot_append_only=True,actual_graph_installed=False,
                 Source_APIs=[D.R.artifact(m.__file__)for m in[D,D.R,N,F,P,MD,I,I.F]])
    return plans,model
