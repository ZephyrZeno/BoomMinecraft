"""Compose complete ordinary named-Class runtime metadata at a verified tail.

The mature metadata producer retains all reconstruction/inverse checks. A fresh
private producer instance supplies the ordinary Class profile, ordered real
constructor records, external static storage, and the retained module overlay.
No shared module is patched, no Java body is synthesized, and no class is
published by this source operation. Dispatch extensions are explicit inputs.
"""
import copy
import importlib.util
from pathlib import Path
import types


def load(name):
    spec=importlib.util.spec_from_file_location('named_runtime_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def append_named_fields(rows, arena, ranges, record, namespace_api):
    """Append UFMP declarations in classfile order, including compact instance fields."""
    need = namespace_api.need
    typ = record['type_id']
    fields = record['fields']
    instance = [f for f in fields if not f['access'] & 8]
    need(typ == len(ranges) and record['own_instance_fields'] == instance and
         record['static_fields'] == [f for f in fields if f['access'] & 8],
         'Exact static and instance declaration partitions required')
    if instance:
        need(record.get('definition_flags') == 4 and
             record['raw_class_name'].startswith('java/lang/invoke/BoundMethodHandle$Species_') and
             namespace_api.subclass_layout(typ, fields, record['parent_layout']) == record['compact_layout'],
             'Verified compact Species layout required')
        slots = {s['member']['index']: s for s in record['compact_layout']['fields'] if s['member']['owner'] == typ}
        need(set(slots) == {f['index'] for f in instance} and
             all(slots[f['index']]['offset'] == f['offset'] for f in instance),
             'Every instance map must identify its own exact compact offset')
    ranges.append([len(rows), len(fields)])
    for i, field in enumerate(fields):
        kind, width, reference = namespace_api.shape(field['descriptor'])
        static = bool(field['access'] & 8)
        need(field['id'] == len(rows) and field['class_id'] == typ and field['index'] == i and
             (field['kind'], field['storage_bytes'], field['reference']) == (kind, width, reference) and
             (not static or reference), 'Named field identity or descriptor differs')
        data = field['name'].encode('utf-16-le', 'surrogatepass')
        encoded = [int.from_bytes(data[j:j+2], 'little') for j in range(0, len(data), 2)]
        rows.append(dict(id=field['id'], class_id=typ, class_sha256=record['source_sha256'], field_index=i,
                         name=field['name'], descriptor=field['descriptor'], access=field['access'], kind=kind,
                         storage_bytes=width, reference=reference, name_offset=len(arena), name_units=len(encoded),
                         address_map=None if static else field['id']))
        arena.extend(encoded)


def project_units(summary,prefix,old,namespace,emission,members,current_units,*,dispatch_append=None,progress=None):
    D=load('derived-class-runtime-source');N=load('named-generated-class-namespace-source')
    S=load('named-generated-class-support-source');K=load('named-generated-class-constructors-source')
    P=load('normal-lambda-retained-int-predicate-fields-source');MD=load('dynamic-modules-source');I=load('jcls-indexed-name-source')
    need=D.require;units=current_units if isinstance(current_units,dict)else{u['role']:u for u in current_units}
    N.occupancy(old);N.occupancy(namespace);g,=namespace['named_additions'];typ=g['type_id']
    need(namespace['all_named_additions']==old.get('all_named_additions',[])+[g]and
         namespace['all_slots']==old['all_slots']and namespace['all_normal_additions']==old['all_normal_additions']and
         namespace['templates']==old['templates'],'One complete ordinary named append after unchanged retained ledgers required')
    need(g['type_id']==old['type_capacity']and namespace['type_capacity']==old['type_capacity']+1 and
         namespace['method_capacity']==old['method_capacity']+len(g['methods'])and
         namespace['field_capacity']==old['field_capacity']+len(g['fields'])and
         (not g['own_instance_fields'] or g.get('definition_flags')==4),'Exact named field tail required')
    static=g['static_fields']
    instance=g['own_instance_fields']
    root_symbol=f'boom_named_static_and_failure_roots_{typ}'
    support_text,support_model=S.render(namespace,emission,root_symbol=root_symbol,external_storage=True)
    K.declarations(namespace,members)
    old_ctor_rows=K.C.constructor_count(D.checked(units['normal-Constructors-capacity']['assembly']).read_text(encoding='utf8'),old['type_capacity'])
    prior=sorted(old['all_slots']+old['all_normal_additions']+old.get('all_named_additions',[]),key=lambda r:r['type_id'])
    caps={key:old[value]for key,value in [('types','type_capacity'),('methods','method_capacity'),('fields','field_capacity')]}
    need([r['type_id']for r in prior]==list(range(prefix['appended_ranges']['types'][1],old['type_capacity'])),
         'Exact complete retained type prefix required')
    effective=copy.deepcopy(prefix);effective['generated'].extend(copy.deepcopy(prior))
    for key,value in caps.items():effective['appended_ranges'][key][1]=value
    blob=D.checked(g['class_file']).read_bytes();raw=D.R.module('verify-translation-ir').Source(blob)
    need(raw.name==g['raw_class_name']and set(D.ROLES)<=set(units),'Actual original named Class and nineteen current owners required')
    view=dict(namespace,lookup_type=typ)
    def prepare(summary_arg,prefix_arg,prior_arg,namespace_arg,blob_arg,units_arg,**kwargs):
        need(namespace_arg is view and blob_arg==blob,'Only this qualified ordinary append may use the private producer')
        return dict(summary=summary,prefix=effective,slots=[g],units=units,blob=blob,raw=raw,prior_slots=prior),caps
    D._prepare=prepare
    original_fields=D.C.fields
    captured=types.SimpleNamespace(**vars(D.C));captured.fields=lambda row:row['fields']if row.get('definition_profile')==N.PROFILE else original_fields(row)
    D.C=captured
    append_old_fields=D._append_static_fields
    def append_fields(rows,arena,ranges,records):
        for record in records:
            if record.get('definition_profile')!=N.PROFILE:
                append_old_fields(rows,arena,ranges,[record]);continue
            append_named_fields(rows,arena,ranges,record,N)
    D._append_static_fields=append_fields
    helper=D.R.module('normal-lambda-primitive-runtime-source');helper.checked_layout=P.checked_layout
    original_jcls,jcls_inverse=I.project(D.R.jcls_body)
    def jcls(*args):
        text,names=original_jcls(*args);text,proof=MD.class_pool(text,65,128)
        need(proof['module_capacity']==128,'Retain current dynamic Module roots and capacity')
        return text,names
    D.R.jcls_body=jcls
    BaseEdit=D.R.Edit;root_model={};dispatch_facts=[]
    class OrdinaryEdit(BaseEdit):
        def plan(self,**detail):
            role=self.unit['role']
            if role=='runtime-globals' and instance:
                marker='.data?\nALIGN 8\nboom_batch_runtime_slots'
                maps=''.join(' QWORD 0\n' if f['access']&8 else
                             f' QWORD OFFSET boom_batch_field_record{f["id"]}\n' for f in g['fields'])
                self.replace(' QWORD 0\n'*len(g['fields'])+marker,maps+marker,
                             'Named instance fields use their compiled FMAP records')
                self.externs(f'boom_batch_field_record{f["id"]}' for f in instance)
                detail.update(instance_address_maps=[f['id'] for f in instance])
            elif role=='Unsafe-field-pool' and instance:
                self.externs(f'boom_field_map{f["id"]}' for f in instance)
            elif role=='normal-Constructors-capacity':
                self.text=self.original;self.edits=[];self.extern_prefix=''
                before,after=K.append_catalogue(self,namespace,members)
                need(before==old_ctor_rows,'Same RTCN and selected-site ordinal domain')
                detail=dict(type_capacity=namespace['type_capacity'],old_constructor_rows=before,new_constructor_rows=after)
            elif role=='normal-ConstructorInvoke-capacity':
                self.text=self.original;self.edits=[];self.extern_prefix=''
                K.append_invoke(self,namespace,members,old_ctor_rows)
                detail=dict(type_capacity=namespace['type_capacity'],appended_constructor_rows=len(members['constructors']),actual_compiler_entries_required=True)
            elif role=='selected-dispatch':
                K.append_sites(self,namespace,members,old_ctor_rows,D.R.module('normal-methods-source').descriptor_types)
                count_label='boom_probe_static_root_count QWORD '
                import re
                matches=re.findall(r'(?m)^'+count_label+r'(\d+)$',self.text);need(len(matches)==1,'One current ordinary static root count required')
                root_count=int(matches[0]);root_label='boom_probe_static_roots LABEL QWORD\n'
                start=self.text.index(root_label)+len(root_label);end=self.text.index('.const\n'+count_label,start)
                body=self.text[start:end]
                need(sum(1 for line in body.splitlines()if re.fullmatch(r'boom_\w+ QWORD \?',line))==root_count,
                     'Every current physical ordinary root cell must remain exact')
                added=f'PUBLIC {root_symbol}\n{root_symbol} LABEL QWORD\n'
                for field in static:added+=f'PUBLIC boom_s{typ}_{field["index"]}\nboom_s{typ}_{field["index"]} QWORD ?\n'
                failure=f'boom_named_failure{typ}';added+=f'PUBLIC {failure}\n{failure} QWORD ?\n'
                self.replace('.const\n'+count_label+str(root_count)+'\n',added+'.const\n'+count_label+str(root_count+len(static)+1)+'\n',
                    'Actual contiguous ordinary static/failure root cells append')
                root_model.update(previous_cells=root_count,cells=root_count+len(static)+1,
                    static_indices=[root_count+i for i in range(len(static))],failure_index=root_count+len(static),
                    appended_root_cells=len(static)+1,new_root_span=False,root_symbol=root_symbol,actual_root_registration_pending=True)
                if dispatch_append is not None:dispatch_facts.extend(dispatch_append(self))
                detail=dict(type_capacity=namespace['type_capacity'],real_constructor_rows=len(members['constructors']),
                    static_and_failure_roots=root_model,dispatch_tables=dispatch_facts,dispatch_extension_pending=dispatch_append is None)
            return super().plan(**detail)
    D.R.Edit=OrdinaryEdit
    plans,model=D.project_units(summary,prefix,old['all_slots'],view,blob,units,prior_ordinary=old['all_normal_additions'])
    model.update(ordinary_named_Class=True,lookup_type=typ,hidden_lookup_domain_reused=False,
        ordinary_static_root_append=root_model,external_class_support=support_model,
        new_constructor_rows=len(members['constructors']),current_Module_capacity_retained=128,
        virtual_dispatch_extension_pending=dispatch_append is None,actual_namespace_installed=False,Class_defined=False,whole_graph_admission=False,
        indexed_JCLS_name_projection=jcls_inverse,
        Source_APIs=[D.R.artifact(module.__file__)for module in [D,N,S,K,P,MD,I,I.F]])
    if progress is not None:
        for plan in plans:progress(plan['role'])
    return plans,model,support_text
