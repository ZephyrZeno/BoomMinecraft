"""Reserve ordinary named generated-Class metadata without hidden-Class slots.

Inputs are immutable source views qualified by the caller against one actual
graph. This operation checks raw declarations, original parent/interface types,
compiler identities and the observed loader/module domain. It does not publish
a Class, link code, grant package access or claim runtime dependency closure.
"""
import copy
import hashlib
import json
import importlib.util
from pathlib import Path


def _module(name):
    spec=importlib.util.spec_from_file_location('named_namespace_'+name,
        Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=_module('original-source-delta')
I=_module('verify-translation-ir')
F=_module('verify-batch-frames')
SHAPES={'Z':(1,1,False),'B':(2,1,False),'C':(3,2,False),'S':(4,2,False),
        'I':(5,4,False),'J':(6,8,False),'F':(7,4,False),'D':(8,8,False)}
PROFILE='ordinary-generated-named-Class-v1'
# The locked original inventory names root 2 "vanilla-application"; the
# compiler's generated-definition provenance calls the same canonical root
# "application". They are aliases, never separate defining domains.
LOADERS={'bootstrap':0,'platform':1,'application':2,'vanilla-application':2}


def need(condition,message):
    if not condition:raise ValueError(message)


def shape(descriptor):
    if descriptor.startswith(('L','[')):return 9,8,True
    need(descriptor in SHAPES,'Exact Java field descriptor required')
    return SHAPES[descriptor]


def compact_layout(typ, members):
    """Reconstruct ABI 2 independently from the root-first declaration stream."""
    slots = []
    seen = set()
    for field in members:
        key = field['owner'], field['index']
        need(key not in seen and not field['access'] & 8, 'Duplicate or static instance declaration')
        seen.add(key)
        _, width, reference = shape(field['descriptor'])
        slots.append(dict(member=dict(field), storage_bytes=width, reference=reference))
    slots.sort(key=lambda f: (not f['reference'], -f['storage_bytes']))
    cursor = 0
    for slot in slots:
        width = slot['storage_bytes']
        slot['offset'] = (cursor + width - 1) // width * width
        cursor = slot['offset'] + width
    return dict(payload_bytes=cursor, reference_prefix=sum(f['reference'] for f in slots),
                fields=slots, **{'class': typ})


def instance_members(typ, fields):
    return [dict(owner=typ, index=i, name=f['name'], descriptor=f['descriptor'], access=f['access'])
            for i, f in enumerate(fields) if not f['access'] & 8]


def subclass_layout(typ, fields, parent):
    inherited = [slot['member'] for slot in parent['fields']]
    need(compact_layout(parent['class'], inherited) == parent, 'Parent differs from compact ABI 2')
    return compact_layout(typ, inherited + instance_members(typ, fields))


def original_resolver(original_classes):
    """Resolve the locked built-in parent-first domains, never by bare name.

    Resolve in the complete catalogue before requesting sparse Class bytes.
    Otherwise an omitted parent source could silently select a child shadow.
    Custom/transforming loaders need a separate, source-qualified policy.
    """
    need([r['id']for r in original_classes]==list(range(len(original_classes))),
         'Dense immutable original Class directory required')
    directory={}
    for row in original_classes:
        loader=row['origin']['loader']
        need(loader in LOADERS,'Unqualified original Class loader')
        key=LOADERS[loader],row['name']
        need(key not in directory,'Duplicate loader-qualified original Class name')
        directory[key]=row['id']
    def resolve(name,loader):
        need(type(loader)is int and loader in LOADERS.values(),'Explicit built-in loader ID required')
        for parent in range(loader+1):
            if (parent,name)in directory:return directory[parent,name]
        raise ValueError('Unprovided original hierarchy type: '+name)
    return resolve


def occupancy(namespace):
    hidden=namespace.get('all_slots',namespace['slots'])
    ordinary=namespace.get('all_normal_additions',namespace.get('normal_additions',[]))
    named=namespace.get('all_named_additions',[])
    types=[row['type_id']for row in [*hidden,*ordinary,*named]]
    need(len(types)==len(set(types))and sorted(types)==list(range(namespace['definition_type_base'],namespace['type_capacity'])),
         'Complete mixed type identity suffix required')
    methods=[method['id']for row in [*hidden,*ordinary,*named]for method in row['methods']]
    fields=[]
    for row in hidden:
        fields.extend(row['fields']if row.get('definition_profile')=='caller-captured-reference-lambda'
                      else [row['static_field']]if 'static_field'in row else [])
    fields.extend(field for row in ordinary for field in row['layout']['fields'])
    fields.extend(field for row in named for field in row['fields'])
    for ids,capacity,label in [(methods,namespace['method_capacity'],'method'),
                               ([field['id']for field in fields],namespace['field_capacity'],'field')]:
        need(ids and len(ids)==len(set(ids))and sorted(ids)==list(range(min(ids),capacity)),
             'Complete mixed '+label+' identity suffix required')
    need(len(hidden)==namespace['definition_capacity']and
         [row['index']for row in namespace['templates']]==list(range(len(namespace['templates']))),
         'Hidden reservation/template ledger must remain separate')
    return hidden,ordinary,named


def qualify_clean_module(capture,module,*,loader,raw_class_name):
    """Bind a built-in Module/package to the same clean native request.

    A bootstrap loader is represented by a NULL oop, not by a borrowed app
    loader or a fabricated legacy post-failure publication receipt.
    """
    need(type(loader)is int and loader in(0,1,2)and
         module.get('loader_id')==loader and module.get('publication_observed_in_clean_request')is True and
         type(module.get('canonical_Module'))is int and module['canonical_Module']>0,
         'Actual clean canonical built-in Module publication required')
    argv=capture.get('argv');oop=module.get('loader_oop')
    need(type(oop)is int and (oop==0 if loader==0 else oop>0)and
         capture.get('ClassLoader_NULL')is(loader==0)and capture.get('actual_loader_root_matches')==[loader]and
         isinstance(argv,list)and bool(argv)and argv[0]==capture.get('ClassLoader_object',{}).get('oop')==oop,
         'Same actual canonical loader root and native loader oop required')
    packages=module.get('packages');observed=capture.get('published_dynamic_Modules')
    need(isinstance(packages,list)and bool(packages)and all(isinstance(p,str)and p for p in packages)and
         len(packages)==len(set(packages))and isinstance(observed,list)and all(isinstance(row,dict)for row in observed),
         'Complete source-bound clean Module package directory required')
    matches=[row for row in observed if row.get('module_id')==module.get('module_id')and
             row.get('loader_id')==loader and row.get('Module',{}).get('oop')==module['canonical_Module']and
             row.get('loader_oop')==oop and row.get('actual_loader_matches_request')is True and
             row.get('name',{}).get('text')==module.get('name')]
    need(len(matches)==1 and packages==[p['name']for p in matches[0]['packages']]and
         raw_class_name.rpartition('/')[0]in packages,
         'Requested package must belong to the same observed canonical Module')


def qualify_ordinary_module(template, raw, capture, module, lid):
    need(capture['verified']and capture['ClassLoader_NULL']is(lid==0)and capture['bootstrap_loader_key']==lid and
         capture['Context_kind']==0 and capture['pending_clear']and not capture['Context_or_Java_or_code_writes']and
         capture['class_name']['text']==raw.name.replace('/','.')and
         capture['expected_Classfile']['digest']==template['input']['class_file']['digest'],
         'Actual clean named-Class request must match original bytes/name/loader')
    need(module['loader_id']==lid and
         type(module['module_id'])is int and 0<=module['module_id']<128 and module['canonical_Module']and
         template['provenance']['module']==str(module['module_id'])+':'+module['name'],
         'Observed canonical loader/module identity differs')
    if lid==0:
        if 'publication_observed_in_clean_request'in module:
            qualify_clean_module(capture,module,loader=0,raw_class_name=raw.name)
        else:
            need(module['publication_retained_at_next_failure']and module['owned_buffers']==0,
                 'Retained canonical bootstrap module publication required')
    else:
        need(capture.get('actual_loader_root_matches')==[lid]and
             type(module.get('loader_oop'))is int and module['loader_oop']!=0 and
             capture['argv'][0]==capture['ClassLoader_object']['oop']==module['loader_oop']and
             module.get('publication_observed_in_clean_request')is True,
             'Actual canonical nonnull loader/module publication required')
        matches=[row for row in capture.get('published_dynamic_Modules',[])
                 if row['module_id']==module['module_id']and row['loader_id']==lid and
                 row['Module']['oop']==module['canonical_Module']and row['loader_oop']==module['loader_oop']and
                 row['actual_loader_matches_request']and row['name']['text']==module['name']]
        need(len(matches)==1 and module.get('packages')==[p['name']for p in matches[0]['packages']]and
             raw.name.rpartition('/')[0]in module['packages'],
             'Requested runtime package must belong to the observed canonical Module')


def qualify_lookup_species(template, raw, capture, proof):
    """Qualify a named java.base lookup without assuming a clean entry or Module publication."""
    p = template['provenance']
    cf = template['input']['class_file']
    host = 'java/lang/invoke/BoundMethodHandle'
    lookup = capture['lookup_class']
    need(raw.parent == host and raw.name.startswith(host + '$Species_') and raw.access & 0x610 == 0x10 and
         not raw.interfaces and p['lookup_host_name'] == host and p['loader'] == 'bootstrap' and
         p['loader_generation'] == 0 and p['module'] == 'java.base' and p['definition_flags'] == 4 and
         proof['schema'] == 'captured_lookup_species_v1' and proof['verified'] is True and
         proof['runtime_admission_complete'] is False and proof['hidden'] is False and
         proof['raw_class_name'] == raw.name == capture['name']['text'] and
         proof['lookup_type_id'] == lookup['represented_type_id'] and
         proof['lookup_host_sha256'] == p['lookup_host']['digest']['sha256'] and
         proof['capture_sha256'] == template['input']['capture']['digest']['sha256'] and
         proof['class_file_sha256'] == cf['digest']['sha256'] and
         proof['parent_seal_sha256'] == template['parent']['source_seal']['digest']['sha256'] and
         proof['actual_observation_proof'] == capture['actual_observation_proof'] and
         all(proof[k] == p[k] for k in ('module', 'loader', 'definition_flags', 'generator_code_sha256')),
         'Exact named Species lookup provenance required')
    need(capture['verified'] and capture['complete_original_arguments_observed'] and
         capture['captured_after_only_Context_kind_store'] and capture['captured_Context_kind'] == 20 and
         capture['clean_Context_not_claimed'] and not capture['guest_code_Context_and_data_written'] and
         capture['request_uses_entry_Context'] and capture['parent_build'] == template['parent']['source_seal'] and
         capture['classfile'] == cf and lookup['loader_index'] == lookup['module_index'] == 0 and
         capture['loader_argument']['oop'] == capture['protection_domain']['oop'] == capture['initialize'] == 0 and
         capture['definition_flags'] == 4 and capture['class_data'] == {'oop': 0} and
         capture['argv'] == [0, lookup['oop'], capture['name']['oop'], capture['source_byte_array']['oop'],
                             0, cf['digest']['size'], 0, 0, 4, 0], 'Actual post-store lookup arguments required')


def reserve(old,template,emission,capture,module,original_types,parent_layout,original_classes,*,source_refs):
    """Append one complete ordinary Class record; no files or runtime writes.

    parent_layout is the locked original layout candidate. original_types are
    sparse source-bound Classfile/ID records from the same compiler epoch.
    source_refs binds the actual graph, capture, module and compiler receipts;
    the caller must verify those receipts and current object ownership first.
    """
    hidden,ordinary,prior_named=occupancy(old)
    species = template['provenance']['definition_flags'] == 4
    need(template['schema']==1 and template['symbolic_decode_complete']and
         template['provenance']['hidden']is False and template['provenance']['definition_flags'] in (0, 4) and
         not template['provenance']['class_data_present'],'Ordinary named source profile required')
    need(emission['bytecode_type_verified']and emission['assembly_emitted']and
         not emission['runtime_admission_complete']and emission['template_key']==template['key'],
         'Actual type-verified compiler emission required')
    need(source_refs and all(isinstance(value,dict)and'path'in value and'digest'in value for value in source_refs.values()),
         'Explicit immutable source receipt references required')
    blob=A.checked(template['input']['class_file']).read_bytes();raw=I.Source(blob)
    need(template['name']==raw.name and template['superclass']==raw.parent and
         template['interfaces']==raw.interfaces and template['access']==raw.access and
         template['major']==int.from_bytes(blob[6:8],'big')and not raw.access&0xa200,
         'Ordinary concrete Class declaration differs')
    loader=template['provenance']['loader'];need(loader in LOADERS,'Explicit built-in generated-Class loader required')
    lid=LOADERS[loader]
    if species:
        proof = json.loads(A.checked(template['definition_name']['source_proof']).read_bytes())
        need(module is None and capture == json.loads(A.checked(template['input']['capture']).read_bytes()),
             'Use the original lookup capture and its host domain')
        qualify_lookup_species(template, raw, capture, proof)
        module_id = capture['lookup_class']['module_index']
    else:
        qualify_ordinary_module(template, raw, capture, module, lid)
        module_id = module['module_id']
    typ,first_method,first_field=(old[key]for key in('type_capacity','method_capacity','field_capacity'))
    definition=emission['definition'];need(definition['runtime_type_id']==definition['logical_class_id']==typ and
         emission['runtime_type_id']==typ and definition['template']==template['key']and
         definition['loader']==loader and not definition['class_data_present']and
         definition['methods']==list(range(first_method,first_method+len(raw.methods)))and
         definition['fields']==list(range(first_field,first_field+len(raw.fields))),
         'Compiler identities must equal the current complete namespace tail')
    resolve=original_resolver(original_classes)
    need(not any(LOADERS[row['origin']['loader']]==lid and row['name']==raw.name for row in original_classes)and
         not any(row['class_mirror']['loader']==lid and row['runtime_class_name']==raw.name.replace('/','.')for row in prior_named),
         'Ordinary binary name already exists in this loader')
    if species:
        host = resolve(raw.parent, lid)
        need(host == proof['lookup_type_id'] and original_classes[host]['origin']['source_id'] == 'jdk:java.base' and
             original_classes[host]['origin']['sha256'] == proof['lookup_host_sha256'],
             'Lookup Class differs from bootstrap Class directory')
    types={};qualified_names=set()
    for source in original_types:
        ident=source['runtime_type_id'];parsed=I.Source(A.checked(source['class_file']).read_bytes())
        need(ident not in types,'Unique original source type identities required')
        row=original_classes[ident]
        key=row['origin']['loader'],parsed.name
        need(key not in qualified_names,'Unique loader-qualified original source names required')
        qualified_names.add(key)
        need(parsed.name==row['name']and
             source['class_file']['digest']['sha256']==row['origin']['sha256'],
             f'Original source type differs: {ident} {parsed.name} / {row["name"]} loader={row["origin"]["loader"]}')
        types[ident]=parsed
    def ancestry(ident,active=()):
        need(ident in types and ident not in active,'Complete acyclic original hierarchy required')
        source=types[ident];result={ident};owner_loader=LOADERS[original_classes[ident]['origin']['loader']]
        for parent in ([source.parent]if source.parent else[])+source.interfaces:
            result|=ancestry(resolve(parent,owner_loader),active+(ident,))
        return result
    parent_id=resolve(raw.parent,lid);need(parent_id in types and not types[parent_id].access&0x210,
        'Source-bound nonfinal ordinary superclass required')
    ancestors=ancestry(parent_id)
    initialization_interfaces=[];visited_interfaces=set()
    def initialize_interface(ident):
        if ident in visited_interfaces:return
        visited_interfaces.add(ident);source=types[ident]
        owner_loader=LOADERS[original_classes[ident]['origin']['loader']]
        for inherited_name in source.interfaces:initialize_interface(resolve(inherited_name,owner_loader))
        if any(not method['access']&0x40a and not method['name'].startswith('<')
               for method in source.methods):initialization_interfaces.append(ident)
    for name in raw.interfaces:
        ident=resolve(name,lid)
        need(ident in types and types[ident].access&0x200,'Original interface source required')
        ancestors|=ancestry(ident)
        initialize_interface(ident)
    need(parent_layout['class_id']==parent_id and parent_layout['candidate']is not None and
         parent_layout['source_sha256']==original_classes[parent_id]['origin']['sha256'],
         'Exact original superclass layout required')
    layout=parent_layout['candidate'];inherited=copy.deepcopy(layout['fields'])
    need(layout['class']==parent_id and 0<=layout['reference_prefix']*8<=layout['payload_bytes'],
         'Original parent layout header differs')
    expected_inherited={}
    for owner in ancestry(parent_id):
        for index,field in enumerate(types[owner].fields):
            if not field['access']&8:expected_inherited[owner,index]=field
    found_inherited=set();intervals=[];reference_offsets=[]
    for field in inherited:
        member=field['member'];key=member['owner'],member['index']
        need(key in expected_inherited and key not in found_inherited and
             all(member[name]==expected_inherited[key][name]for name in('name','descriptor','access')),
             'Complete unique original inherited field declarations required')
        found_inherited.add(key);kind,width,reference=shape(member['descriptor']);at=field['offset']
        need(field['storage_bytes']==width and field['reference']is reference and
             type(at)is int and at>=0 and at%width==0 and at+width<=layout['payload_bytes'],
             'Inherited field storage shape or offsets differ')
        intervals.append((at,at+width))
        if reference:reference_offsets.append(at)
        else:need(at>=layout['reference_prefix']*8,'Inherited scalar overlaps the reference prefix')
    need(found_inherited==set(expected_inherited)and
         sorted(reference_offsets)==list(range(0,layout['reference_prefix']*8,8))and
         all(left[1]<=right[0]for left,right in zip(sorted(intervals),sorted(intervals)[1:])),
         'Complete nonoverlapping inherited layout and reference prefix required')
    need(len(raw.fields)==len(template['fields'])and
         all(all(field[key]==declared[key]for key in('name','descriptor','access'))and declared['ordinal']==ordinal
             for ordinal,(field,declared)in enumerate(zip(raw.fields,template['fields']))),
         'Every original declared field and ordinal must be preserved')
    fields=[];instance=[];static=[];offset=layout['payload_bytes'];refs=layout['reference_prefix']
    for ordinal,field in enumerate(raw.fields):
        kind,width,reference=shape(field['descriptor'])
        row=dict(id=first_field+ordinal,class_id=typ,index=ordinal,name=field['name'],descriptor=field['descriptor'],
            access=field['access'],kind=kind,storage_bytes=width,width=width,reference=reference)
        fields.append(row);(static if field['access']&8 else instance).append(row)
    if species:
        packed = subclass_layout(typ, raw.fields, layout)
        inherited = [f for f in packed['fields'] if f['member']['owner'] != typ]
        own = {f['member']['index']: f for f in packed['fields'] if f['member']['owner'] == typ}
        for field in instance:
            field['offset'] = own[field['index']]['offset']
        offset, refs = packed['payload_bytes'], packed['reference_prefix']
    else:
        new_refs=[field for field in instance if field['reference']]
        need(not new_refs or offset==8*refs,'New reference-prefix fields require preserved inherited reference offsets')
        for field in new_refs+[field for field in instance if not field['reference']]:
            width=field['width'];offset=(offset+width-1)//width*width;field['offset']=offset;offset+=width
        refs+=len(new_refs)
    frame_owner,frames=F.original_methods(blob);need(frame_owner==raw.name,'Original method Frame source differs')
    methods=[];initializers=[]
    need(len(raw.methods)==len(template['methods'])==len(emission['methods']),'All original methods required')
    for ordinal,(method,symbolic,compiled,frame)in enumerate(zip(raw.methods,template['methods'],emission['methods'],frames)):
        code=raw.code(method);need(code is not None and not method['access']&0x500,'All concrete original Code bodies required')
        sha=hashlib.sha256(code['bytes']).hexdigest();uid=first_method+ordinal
        need(all(method[key]==symbolic[key]==compiled[key]for key in('name','descriptor','access'))and
             compiled['ordinal']==symbolic['ordinal']==ordinal and compiled['method_uid']==uid and
             compiled['original_code_sha256']==symbolic['code_sha256']==sha,
             'Original method declaration/ordinal/Code/compiler identity differs')
        # Keep visible Java frames for ordinary generated Classes.
        methods.append(dict(id=uid,class_id=typ,ordinal=ordinal,name=method['name'],descriptor=method['descriptor'],
            access=method['access'],code_length=len(code['bytes']),code_sha256=sha,
            frame_flags=F.flags(raw.name,frame,True,False,False)))
        if method['name']=='<clinit>':initializers.append(uid)
    need(len(initializers)<=1 and max(typ+1,first_method+len(methods),first_field+len(fields))<2**32,
         'Valid initializer and native uint32 identity limits required')
    record=dict(type_id=typ,class_id=typ,definition_profile=PROFILE,class_file=template['input']['class_file'],
        source_sha256=template['input']['class_file']['digest']['sha256'],raw_class_name=raw.name,
        runtime_class_name=raw.name.replace('/','.'),defined_name=raw.name.replace('/','.'),
        class_mirror=dict(component=None,flags=int(module_id==0),loader=lid,module=module_id,major=template['major'],
            raw_access=raw.access,superclass=parent_id,type_id=typ),
        type=dict(id=typ,kind=1,marker_flags=0,parent_component=parent_id,ancestors=sorted(ancestors),
            defining_loader=loader,name=raw.name,source_sha256=template['input']['class_file']['digest']['sha256']),
        fields=fields,static_fields=static,own_instance_fields=instance,inherited_fields=inherited,
        layout=dict(abi=2,payload_bytes=offset,reference_prefix=refs,fields=inherited+copy.deepcopy(instance)),
        methods=methods,initializer=initializers[0]if initializers else None,access_domain_alias=typ,
        initialization_interfaces=initialization_interfaces,
        ordinary_name_has_no_hidden_suffix=True,hidden=False,class_data_present=False,
        source_refs=copy.deepcopy(source_refs),compiler_definition_key=definition['key'],
        pending_provider_methods=copy.deepcopy(emission['pending_provider_methods']),
        module_package_admission_pending=True,runtime_admission_complete=False)
    if species:
        record.update(definition_flags=4, compact_layout=packed, parent_layout=layout,
                      lookup_definition=template['definition_name']['source_proof'])
    result=copy.deepcopy(old)
    name_units=sum(len(field['name'].encode('utf-16-le','surrogatepass'))//2 for field in fields)
    result.update(schema=4,definition_profile=PROFILE,scope='One complete ordinary named generated Class reservation; not a hidden definition',
        old_type_capacity=typ,type_capacity=typ+1,old_method_capacity=first_method,method_capacity=first_method+len(methods),
        old_field_capacity=first_field,field_capacity=first_field+len(fields),
        old_runtime_rows=old['runtime_rows'],runtime_rows=old['runtime_rows']+1,
        old_name_units=old['name_units'],name_units=old['name_units']+name_units,
        pages=(first_field+len(fields)+1023)//1024,named_additions=[record],
        all_named_additions=copy.deepcopy(prior_named)+[record],new_named_classes=1,new_named_methods=len(methods),
        new_named_fields=len(fields),new_HCD_slots=0,new_HCD_templates=0,
        source_refs=copy.deepcopy(source_refs),source_only=True,compiled=False,linked=False,executed=False,fullGame=False)
    occupancy(result)
    need(result['all_slots']==old['all_slots']and result['templates']==old['templates']and
         result['all_normal_additions']==old['all_normal_additions']and
         result['all_named_additions'][:-1]==prior_named,'Previous hidden/ordinary/named records changed')
    return result
