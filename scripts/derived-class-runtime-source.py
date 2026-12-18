"""Append source-bound static hidden-Class metadata to explicit current ASM units.

This module emits metadata source only. Compilation, definition authorization,
canonical mirrors, static storage and registered roots remain separate inputs.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

_spec=importlib.util.spec_from_file_location('derived_runtime_helpers',Path(__file__).with_name('normal-lambda-runtime-append-source.py'))
R=importlib.util.module_from_spec(_spec);sys.modules[_spec.name]=R;_spec.loader.exec_module(R)
require,artifact,checked,read=R.require,R.artifact,R.checked,R.read
C=R.module('derived-captured-lambda-runtime-source')
ROLES=('runtime-globals','runtime-rows','Class-identities-and-names','Unsafe-array-scales',
       'Unsafe-field-class-ranges','Unsafe-field-pool','Class-forName-capacity','selected-dispatch',
       'contiguous-frames','class-flags-v1','normal-unsafe-class-initialization-v1','G-builtin-capacity',
       'normal-Constructors-capacity','normal-ConstructorInvoke-capacity','Array-capacity-and-range',
       'generated-access-context','nio-registry-derived-UFMP-capacity','raf-ids-registry-derived-UFMP-capacity',
       'inflater-ids-registry-derived-UFMP-capacity')
DMH_STATIC_DESCRIPTORS=(
    '(Ljava/lang/Object;Ljava/lang/Object;I)Ljava/lang/Object;',
    '(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V',
)
DMH_SPECIAL_DESCRIPTORS=(
    '(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V',
    '(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)I',
)
MH_DELEGATE_DESCRIPTORS=(
    '(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V',
)


def region(text,start,end):
    require(text.count(start)==1,'Unique metadata region '+start)
    at=text.index(start)+len(start)
    return text[at:text.index(end,at)]


def extend_numbers(edit,start,end,count,tail,label):
    old=region(edit.text,start,end)
    require(all(re.fullmatch(r' DWORD \d+(?:,\d+)*',line)for line in old.splitlines()),'Integer metadata shape: '+label)
    values=[int(n)for line in old.splitlines()for n in line.removeprefix(' DWORD ').split(',')]
    require(len(values)==count,'Integer metadata count: '+label)
    values.extend(tail)
    new=''.join(' DWORD '+','.join(map(str,values[i:i+16]))+'\n'for i in range(0,len(values),16))
    edit.replace(start+old+end,start+new+end,label)


def _append_static_fields(rows,arena,ranges,slots):
    for slot in slots:
        if slot.get('definition_profile')==C.PROFILE:
            C.append_fields(rows,arena,ranges,slot);continue
        if 'static_field'not in slot:
            require(slot.get('fields')==[] and slot.get('initializer','missing')is None and slot['type_id']==len(ranges),
                    'Source-proven zero-field NoWork Class range required')
            ranges.append([len(rows),0]);continue
        field=slot['static_field'];raw=field['name'].encode('utf-16-le')
        units=[int.from_bytes(raw[i:i+2],'little')for i in range(0,len(raw),2)]
        require(field['id']==len(rows) and slot['type_id']==len(ranges),'Contiguous static field/type namespace')
        ranges.append([len(rows),1])
        rows.append(dict(id=field['id'],class_id=slot['type_id'],class_sha256=slot['source_sha256'],
            field_index=0,name=field['name'],descriptor=field['descriptor'],access=field['access'],kind=9,
            storage_bytes=8,reference=True,name_offset=len(arena),name_units=len(units),address_map=None))
        arena.extend(units)


def _retained_fields(slot):
    return slot['layout']['fields'] if 'origin' in slot else C.fields(slot)


def _ordinary_shape(slot,type_id,method_uid,field_uid):
    I=R.module('verify-translation-ir')
    U=R.module('normal-lambda-primitive-runtime-source')
    blob=checked(slot['class_file']).read_bytes();raw=I.Source(blob)
    require(slot['type_id']==slot['class_id']==slot['type']['id']==type_id and
            raw.name==slot['type']['name'] and
            hashlib.sha256(blob).hexdigest()==slot['origin']['sha256']==slot['type']['source_sha256'],
            'Retained ordinary Class identity/source differs')
    require(len(raw.methods)==len(slot['methods']),'Retained ordinary method count differs')
    for index,(method,declared) in enumerate(zip(raw.methods,slot['methods'])):
        code=raw.code(method)
        require(code is not None and declared['id']==method_uid+index and declared['class_id']==type_id and
                all(method[key]==declared[key] for key in ('name','descriptor','access')) and
                declared['code_length']==len(code['bytes']) and
                declared['code_sha256']==hashlib.sha256(code['bytes']).hexdigest() and
                declared['frame_flags']==(4|16|int(method['name']=='<init>')),
                'Retained ordinary method identity/Code/frame differs')
    U.checked_layout(slot,raw.fields)
    require([f['id'] for f in slot['layout']['fields']]==list(range(field_uid,field_uid+len(raw.fields))),
            'Retained ordinary field cursor differs')


def _field_inputs(summary,prefix,prior_slots,raw_reader):
    helper=R.module('normal-lambda-primitive-runtime-source')
    rows,arena,ranges=helper.field_inputs(summary,prefix,raw_reader)
    for slot in prior_slots:
        if 'origin' not in slot:
            _append_static_fields(rows,arena,ranges,[slot]);continue
        raw=raw_reader.Source(checked(slot['class_file']).read_bytes())
        shapes=helper.checked_layout(slot,raw.fields);begin=len(rows)
        require(slot['type_id']==len(ranges),'Retained ordinary UFMP type cursor differs')
        for field,declared,shape in zip(slot['layout']['fields'],raw.fields,shapes):
            require(field['id']==len(rows),'Retained ordinary UFMP field cursor differs')
            encoded=field['name'].encode('utf-16-le','surrogatepass')
            units=[int.from_bytes(encoded[i:i+2],'little') for i in range(0,len(encoded),2)]
            rows.append(dict(id=field['id'],class_id=slot['class_id'],class_sha256=slot['origin']['sha256'],
                field_index=field['index'],name=field['name'],descriptor=field['descriptor'],access=declared['access'],
                kind=shape['kind'],storage_bytes=shape['storage_bytes'],reference=shape['reference'],
                name_offset=len(arena),name_units=len(units),address_map=field['id']))
            arena.extend(units)
        ranges.append([begin,len(raw.fields)])
    return rows,arena,ranges


def _method_pair(methods,injected=False,generic=False,virtual=False,static_init=False,static_key=False):
    if static_key:
        require(len(methods)==2 and methods[0]['name']=='invokeStatic'and methods[0]['access']==8 and
            re.fullmatch(r'\(Ljava/lang/Object;(?:Ljava/lang/Object;|I|J|F|D){0,31}\)I',methods[0]['descriptor'])is not None and
            (methods[1]['name'],methods[1]['descriptor'],methods[1]['access'])==('<clinit>','()V',8),
            'Original Object/I/J/F/D noninitializing static int entry and ClassData initializer required')
        return
    if static_init:
        require(len(methods)==2 and methods[0]['name']=='invokeStaticInit'and methods[0]['access']==8 and
            re.fullmatch(r'\(Ljava/lang/Object;(?:Ljava/lang/Object;|I|J|F|D){0,31}\)I',methods[0]['descriptor'])is not None and
            (methods[1]['name'],methods[1]['descriptor'],methods[1]['access'])==('<clinit>','()V',8),
            'Original Object/I/J/F/D initializing static int entry and ClassData initializer required')
        return
    if virtual:
        require(len(methods)==2 and methods[0]['name']=='invokeVirtual'and methods[0]['access']==8 and
            re.fullmatch(r'\((?:Ljava/lang/Object;){2,32}\)I',methods[0]['descriptor'])is not None and
            (methods[1]['name'],methods[1]['descriptor'],methods[1]['access'])==('<clinit>','()V',8),
            'Original Object-argument DMH virtual int entry and initializer required')
        return
    if injected:
        require(len(methods)==2 and [(m['name'],m['descriptor'],m['access'])for m in methods]==[
            ('invoke_V','(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;',8),
            ('reflect_invoke_V','(Ljava/lang/invoke/MethodHandle;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;',8)],
            'Two exact injected-invoker static entry declarations required')
        return
    if generic:
        R.module('derived-class-namespace-source').static_entry_pair(methods)
        return
    require(len(methods)==2 and methods[0]['access']==methods[1]['access']==8 and
            methods[0]['name']in('invoke','invokeStatic','invokeSpecial','delegate') and methods[1]['name']=='<clinit>' and
            methods[1]['descriptor']=='()V','Static source entry and initializer declarations required')
    if methods[0]['name']=='invokeStatic':
        require(methods[0]['descriptor']in DMH_STATIC_DESCRIPTORS,
                'Only the observed exact Object/I DMH static descriptors are admitted')
    elif methods[0]['name']=='invokeSpecial':
        require(methods[0]['descriptor']in DMH_SPECIAL_DESCRIPTORS,
                'Only the observed exact Object/I DMH special descriptor is admitted')
    elif methods[0]['name']=='delegate':
        require(methods[0]['descriptor']in MH_DELEGATE_DESCRIPTORS,
                'Only the observed exact Object/I MH delegate descriptor is admitted')


def _special_wide_pair(slot):
    """Only admit a special entry with a long or double argument or result qualified for this class."""
    methods = slot['methods']
    require(slot.get('definition_profile') == 'lambdaform-dmh-special' and slot.get('special_entry_source')
            and slot['runtime_class_name'] == 'java.lang.invoke.LambdaForm$DMH/0x' + format(slot['type_id'], '016x'),
            'The original DMH domain and a qualified special source are required')
    source = read(checked(slot['special_entry_source']))
    entry, initializer = methods
    require(source['verified'] and source['profile'] == slot['definition_profile']
            and source['class_file'] == slot['class_file'] and source['signature_kind'] == 3
            and source['entry_result_descriptor'] == source['entry_shape']['entry_result_descriptor']
            and source['entry_result_descriptor'] in ('J', 'D', 'I', 'V', 'Ljava/lang/Object;')
            and (source['entry_result_descriptor'] in ('D', 'J') or
                 any(p in ('J', 'D') for p in source['entry_shape']['parameter_descriptors']))
            and source['entry_Code_SHA256'] == entry['code_sha256']
            and source['initializer_Code_SHA256'] == initializer['code_sha256'],
            'Special slot must retain the qualified class, entry and initializer')
    descriptor = '(' + ''.join(source['entry_shape']['parameter_descriptors']) + ')' + source['entry_result_descriptor']
    require((entry['name'], entry['access'], entry['descriptor']) == ('invokeSpecial', 8, descriptor)
            and (initializer['name'], initializer['access'], initializer['descriptor']) == ('<clinit>', 8, '()V'),
            'Expected the original static special entry and ClassData initializer')


_special_double_pair = _special_wide_pair


def _interface_pair(slot):
    """Admit only the two original methods of the captured DMH interface class."""
    require(slot.get('definition_profile') == 'lambdaform-dmh-interface'
            and slot.get('interface_entry_source')
            and slot['runtime_class_name'] == 'java.lang.invoke.LambdaForm$DMH/0x' + format(slot['type_id'], '016x'),
            'A qualified interface definition and its unique runtime name are required')
    source = read(checked(slot['interface_entry_source']))
    entry, initializer = slot['methods']
    require(source['verified'] and source['profile'] == slot['definition_profile']
            and source['class_file'] == slot['class_file']
            and source['class_file']['digest']['sha256'] == slot['source_sha256']
            and source['raw_class_name'] == 'java/lang/invoke/LambdaForm$DMH'
            and source['signature_kind'] == 4
            and source['entry_Code_SHA256'] == entry['code_sha256']
            and source['initializer_Code_SHA256'] == initializer['code_sha256'],
            'Different interface class, entry or initializer')
    api = R.module('derived-lambdaform-interface-source')
    require((entry['name'], entry['access']) == ('invokeInterface', 8)
            and (initializer['name'], initializer['access'], initializer['descriptor']) == ('<clinit>', 8, '()V')
            and api.entry_shape(entry['descriptor'], source['original_entry_program']) == source['shape'],
            'Expected the original interface descriptor, receiver check and ClassData initializer')


def _bound_double_pair(slot):
    _typed_wide_pair(slot, long_result=False)


def _typed_wide_pair(slot, *, long_result):
    """Match the runtime name, proof key and both Code hashes to one owner."""
    reference = slot.get('typed_reference_dataflow_source')
    bound = slot.get('typed_bound_dataflow_source')
    require(bool(reference) != bool(bound), 'Expected exactly one typed method handle source')
    family = 'MH' if reference else 'BMH'
    owner = 'java/lang/invoke/LambdaForm$' + family
    require(slot.get('definition_profile') == 'lambdaform-mh-static-entry'
            and slot['runtime_class_name'] == owner.replace('/', '.') + '/0x' + format(slot['type_id'], '016x'),
            'Expected a matching typed method handle class')
    source = read(checked(reference or bound))
    entry, initializer = slot['methods']
    shape = source['entry_shape']
    parameters = shape['parameter_descriptors']
    result = shape['entry_result_descriptor']
    if long_result and 'J' in parameters:
        require(bound and entry['name'] == 'reinvoke' and 1 <= len(parameters) <= 31
                and parameters[0] == 'Ljava/lang/Object;'
                and all(p in ('Ljava/lang/Object;', 'I', 'J') for p in parameters)
                and result in ('Ljava/lang/Object;', 'I', 'J', 'V')
                and source.get('category2_slots_source_checked') is True
                and source.get('long_values_are_GC_references') is False
                and shape.get('category2_TOP_loads_forbidden') is True,
                'Expected a bound long argument with verified category-2 locals')
        schema = 'long_arguments'
    elif long_result:
        require(bound and entry['name'] == 'reinvoke' and result == 'J'
                and 1 <= len(parameters) <= 31 and all(p == 'Ljava/lang/Object;' for p in parameters),
                'Expected a bound long result with Object parameters')
        schema = 'terminal_long'
    else:
        require(('D' in parameters or result == 'D') and result in ('D', 'V', 'I', 'Ljava/lang/Object;'),
                'Expected a double argument or result')
        schema = 'double_arguments' if 'D' in parameters else 'terminal_double'
    require(source['verified'] and source['schema'] == f'source_bound_{family}_{schema}_v1'
            and source['raw_class_name'] == owner
            and source['profile'] == slot['definition_profile'] and source['class_file'] == slot['class_file']
            and source['class_file']['digest']['sha256'] == slot['source_sha256']
            and source['entry_Code_SHA256'] == entry['code_sha256']
            and source['initializer_Code_SHA256'] == initializer['code_sha256']
            and source['entry_result_descriptor'] == result
            and entry['descriptor'] == '(' + ''.join(parameters) + ')' + result
            and source['invoke_declaration'] == dict(holder=4941, declared_slot=4, declaration_uid=46746),
            'Typed entry, signature and initializer must match the original source')


def _slot_shape(slot,type_id,method_uid,field_uid):
    if slot.get('definition_profile')==C.PROFILE:
        C.slot_shape(slot,type_id,method_uid,field_uid,R.module('derived-class-namespace-source'));return
    require(slot['type_id']==slot['class_id']==type_id,'Append-only Class/Type identity')
    require(slot['layout']==dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),'Zero-instance-layout static hidden Class required')
    require(re.fullmatch(r'[0-9a-f]{64}',slot['source_sha256'])is not None,'Original Class SHA256 required')
    mirror=slot['class_mirror']
    injected=slot.get('definition_profile')=='caller-sensitive-injected-invoker'
    if injected:
        proof=read(checked(slot['definition_source']));host=proof['host']
        require(slot.get('fields')==[] and 'static_field'not in slot and slot.get('initializer','missing')is None and
                slot['raw_class_name']=='InjectedInvoker' and slot['defined_name']==proof['requested_binary_name'] and
                slot['lookup_type']==slot['access_domain_alias']==host['type_id'] and
                slot['effective_nest_host']==host['nest_host_type_id'],'Source-bound injected-invoker domain/NoWork layout differs')
        require(mirror['type_id']==type_id and mirror['component']is None and mirror['flags']==2 and
                mirror['loader']==host['loader']>0 and mirror['module']==host['module']>0 and mirror['raw_access']==0x22 and mirror['major']==65,
                'Known app hidden-Class mirror domain')
    else:
        require(mirror['type_id']==type_id and mirror['component']is None and mirror['flags']==3 and
                mirror['loader']==mirror['module']==0 and mirror['raw_access']==0x30 and mirror['major']==65,
                'Known bootstrap hidden-Class mirror domain')
    name=slot['runtime_class_name']
    require(name.endswith('/0x'+format(type_id,'016x')),'Source-bound unique hidden Class name')
    methods=slot['methods']
    require(len(methods)==2 and [(m['id'],m['class_id'],m['ordinal'])for m in methods]==
            [(method_uid,type_id,0),(method_uid+1,type_id,1)],'Two append-only method identities')
    generic=slot.get('definition_profile')=='lambdaform-mh-static-entry'
    if generic and slot.get('typed_bound_dataflow_source') and 'J' in methods[0]['descriptor']:
        _typed_wide_pair(slot, long_result=True)
    elif generic and (methods[0]['descriptor'].endswith(')D') or
                    ((slot.get('typed_bound_dataflow_source') or slot.get('typed_reference_dataflow_source'))
                     and 'D' in methods[0]['descriptor'])):
        _bound_double_pair(slot)
    elif generic:
        require(name=='java.lang.invoke.LambdaForm$MH/0x'+format(type_id,'016x'),
                'Generic static-entry source remains in the original MH Class domain')
    if methods[0]['name'] == 'invokeInterface' or slot.get('definition_profile') == 'lambdaform-dmh-interface':
        _interface_pair(slot)
    elif methods[0]['name']=='invokeSpecial' and any(k in methods[0]['descriptor'] for k in ('D', 'J')):
        _special_wide_pair(slot)
    else:
        _method_pair(methods,injected,generic,slot.get('definition_profile')=='lambdaform-dmh-virtual',slot.get('definition_profile')=='lambdaform-dmh-static-init',slot.get('definition_profile')=='lambdaform-dmh-static-key')
    if injected:return
    field=slot['static_field']
    require(field['id']==field_uid and field['index']==0 and field['access']==0x18 and
            field['descriptor']=='Ljava/lang/invoke/LambdaForm;','One static final LambdaForm reference required')


def _prepare(summary,prefix,prior_slots,namespace,raw_class,current_units,*,prior_ordinary=None):
    require(isinstance(raw_class,bytes) and 0<len(raw_class)<=1048576,'Bounded original Classfile bytes required')
    require(raw_class[:8]==bytes.fromhex('cafebabe00000041'),'Known Java21 Classfile version required')
    require(isinstance(prior_slots,list) and isinstance(namespace['slots'],list) and namespace['slots'],
            'Explicit prior definitions and nonempty append required')
    require('all_slots' not in namespace or namespace['all_slots']==prior_slots+namespace['slots'],
            'Complete reserved-definition lineage differs')
    if prior_ordinary is not None:
        require(isinstance(prior_ordinary,(list,tuple)) and
                list(prior_ordinary)==namespace.get('all_normal_additions',[]),
                'Complete retained ordinary lineage differs')
        prior_slots=sorted(prior_slots+list(prior_ordinary),key=lambda row:row['type_id'])
    injected=namespace.get('definition_profile')=='caller-sensitive-injected-invoker'
    generic=namespace.get('definition_profile')=='lambdaform-mh-static-entry'
    captured=namespace.get('definition_profile')==C.PROFILE
    if captured:
        A=R.module('derived-captured-lambda-source')
        proof,request,_,_,_=A.definition(namespace['parent'],namespace['capture'],namespace['definition_source'])
        require(namespace['flags']==7 and namespace['initialize']==1 and namespace['lookup_type']==proof['host']['type_id']and
                namespace['raw_class_name']==namespace['defined_name']==proof['raw_class_name'],'Captured source domain differs')
    elif injected:
        N=R.module('derived-class-namespace-source')
        proof,request,_,_,_=N.injected_definition(namespace['parent'],namespace['capture'],namespace['definition_source'])
        require(namespace['flags']==3 and namespace['initialize']==1 and namespace['lookup_type']==proof['host']['type_id'] and
                namespace['raw_class_name']=='InjectedInvoker' and namespace['defined_name']==proof['requested_binary_name'],
                'Source-bound injected-invoker definition domain differs')
    else:
        require(namespace['flags']==10 and namespace['initialize']==1 and namespace['lookup_type']==4925,
                'Known bootstrap LambdaForm hidden-definition source domain')
    digest=hashlib.sha256(raw_class).hexdigest()
    declared=namespace['class_file']['digest']
    require(declared['sha256']==digest and declared['size']==len(raw_class),'Namespace and captured Classfile identity differ')
    if 'sha1'in declared:require(declared['sha1']==hashlib.sha1(raw_class).hexdigest(),'Captured Classfile SHA1 differs')
    basecaps={key:prefix['appended_ranges'][key][1]for key in ('types','fields','methods')}
    oldcaps=dict(types=basecaps['types']+len(prior_slots),fields=basecaps['fields']+sum(len(_retained_fields(s))for s in prior_slots),
                 methods=basecaps['methods']+sum(len(s['methods'])for s in prior_slots))
    slots=namespace['slots'];count=len(slots)
    method_uid,field_uid=basecaps['methods'],basecaps['fields']
    for i,slot in enumerate(prior_slots+slots):
        shape=_ordinary_shape if 'origin' in slot else _slot_shape
        shape(slot,basecaps['types']+i,method_uid,field_uid)
        method_uid+=len(slot['methods']);field_uid+=len(_retained_fields(slot))
    deltas=dict(types=count,fields=sum(len(C.fields(s))for s in slots),methods=sum(len(s['methods'])for s in slots))
    for kind,key in (('types','type_capacity'),('fields','field_capacity'),('methods','method_capacity')):
        require(namespace['old_'+key]==oldcaps[kind] and namespace[key]==oldcaps[kind]+deltas[kind],
                'Namespace capacity is not the exact retained-prefix append: '+kind)
    I=R.module('verify-translation-ir');M=R.module('normal-methods-source');F=R.module('verify-batch-frames')
    raw=I.Source(raw_class);name,access,methods=M.original_methods(raw_class);frame_name,frames=F.original_methods(raw_class)
    require(name==frame_name==raw.name and access==raw.access==(0x1030 if captured else 0x22 if injected else 0x30) and raw.parent=='java/lang/Object' and
            (raw.interfaces==[p['name']for p in proof['interfaces']]if captured else not raw.interfaces) and
            len(raw.fields)==(len(slots[0]['fields'])if captured else 0 if injected else 1) and len(methods)==len(frames)==2,
            'Unsupported hidden-Class declaration/layout shape')
    require(all(key not in ('InnerClasses','EnclosingMethod','NestHost','NestMembers')for key,_ in raw.attrs),
            'Effective nesting needs its own source admission')
    if generic:
        require(raw.name=='java/lang/invoke/LambdaForm$MH' and
                all(s.get('definition_profile')=='lambdaform-mh-static-entry'for s in slots),
                'Exact generic MH static-entry namespace/slot source profile required')
    if namespace.get('definition_profile')in('lambdaform-dmh-virtual','lambdaform-dmh-static-init','lambdaform-dmh-static-key'):
        require(raw.name=='java/lang/invoke/LambdaForm$DMH'and all(s.get('definition_profile')==namespace['definition_profile']for s in slots),
            'Actual DMH virtual profile and original class name required')
    if not captured:_method_pair(methods,injected,generic,namespace.get('definition_profile')=='lambdaform-dmh-virtual',namespace.get('definition_profile')=='lambdaform-dmh-static-init',namespace.get('definition_profile')=='lambdaform-dmh-static-key')
    declaration=None if injected or captured else raw.fields[0]
    if declaration is not None:
        require(declaration['access']==0x18 and declaration['descriptor']=='Ljava/lang/invoke/LambdaForm;',
                'Unsupported static reference declaration')
        if generic:require(declaration['name']=='_D_0','Original generic static-entry ClassData field required')
    for slot in slots:
        require(slot['source_sha256']==digest and slot['class_mirror']['superclass']==(proof['type_ids']['Ljava/lang/Object;']if captured else 4591) and
                slot['runtime_class_name']==(namespace['defined_name']if injected or captured else raw.name).replace('/','.')+'/0x'+format(slot['type_id'],'016x'),
                'Source Class/mirror/name identity differs')
        if declaration is not None:
            require(all(slot['static_field'][key]==declaration[key]for key in ('name','descriptor','access')),
                    'Original static declaration differs')
        if captured:
            require(all(all(field[key]==decl[key]for key in('name','descriptor','access'))for field,decl in zip(slot['fields'],raw.fields)),
                    'Original captured instance declarations differ')
        for ordinal,(row,method,frame)in enumerate(zip(slot['methods'],methods,frames)):
            code=raw.code(raw.methods[ordinal]);require(code is not None,'Original Java Code required')
            require(all(row[key]==method[key]for key in ('name','descriptor','access')) and
                    row['code_length']==len(code['bytes']) and row['code_sha256']==hashlib.sha256(code['bytes']).hexdigest() and
                    row['frame_flags']==F.flags(raw.name,frame,True,True,False),'Original Code or Frame annotation identity differs')
    units=current_units if isinstance(current_units,dict)else{unit['role']:unit for unit in current_units}
    require(set(ROLES)<=set(units) and all(units[role]['role']==role for role in ROLES),'All nineteen distinct current source roles required')
    effective=copy.deepcopy(prefix);effective['generated'].extend(copy.deepcopy(prior_slots))
    for kind,value in oldcaps.items():effective['appended_ranges'][kind][1]=value
    return dict(summary=summary,prefix=effective,slots=slots,units=units,blob=raw_class,raw=raw,
                prior_slots=prior_slots),oldcaps


def _registrar_dimension(edit,prefix,key,before,after):
    if before==after:return
    edit.replace(f'{prefix}_UFMP_{key} EQU {before}',f'{prefix}_UFMP_{key} EQU {after}','UFMP '+key+' dimension')


def project_units(summary,prefix,prior_slots,namespace,raw_class,current_units,*,raw_reader=None,progress=None,prior_ordinary=None):
    """Return nineteen complete R.Edit plans and derived dimensions, without writes.

    prefix is the original generated-Class expansion before all hidden slots.
    prior_slots contains every retained hidden definition, in append order.
    prior_ordinary contains every later ordinary generated Class in the namespace.
    Their combined ID order is checked against original Class, Code and fields.
    current_units must refer to the actual current source graph; graph/PE proof,
    executable Java emission and definition-bank admission remain caller duties.
    """
    c,caps=_prepare(summary,prefix,prior_slots,namespace,raw_class,current_units,prior_ordinary=prior_ordinary)
    prior_slots=c['prior_slots']
    base_prefix=prefix
    OLD_TYPES,OLD_FIELDS,OLD_METHODS=(caps[key]for key in ('types','fields','methods'))
    COUNT=len(c['slots']);CLASS_SHA=hashlib.sha256(raw_class).hexdigest()
    if raw_reader is None:raw_reader=R.module('normal-lambda-overlay').C.I
    plans=[]
    # Projection body follows. All capacities are local inputs, never image IDs.
    slots=c['slots'];units=c['units'];summary=c['summary'];prefix=c['prefix']
    captured=namespace.get('definition_profile')==C.PROFILE
    newcap=OLD_TYPES+COUNT;newfc=OLD_FIELDS+sum(len(C.fields(g))for g in slots);newmc=OLD_METHODS+sum(len(g['methods'])for g in slots)
    def editor(role):return R.Edit(units[role])
    def emit(edit,**detail):
        plans.append(edit.plan(**detail))
        if progress is not None:progress(edit.unit['role'])
    e=editor('runtime-globals')
    headers=re.findall(r'(?m)^boom_runtime_type_map DWORD 052545950h,2,(\d+),(\d+)$',e.text)
    require(len(headers)==1 and int(headers[0][1])==OLD_TYPES,'Exact current RTYP header')
    old_runtime_rows=int(headers[0][0]);new_runtime_rows=old_runtime_rows+COUNT
    if 'old_runtime_rows'in namespace:require(namespace['old_runtime_rows']==old_runtime_rows,'Namespace old RTYP rows differ')
    if 'runtime_rows'in namespace:require(namespace['runtime_rows']==new_runtime_rows,'Namespace new RTYP rows differ')
    e.replace(f'boom_runtime_type_map DWORD 052545950h,2,{old_runtime_rows},{OLD_TYPES}',
        f'boom_runtime_type_map DWORD 052545950h,2,{new_runtime_rows},{newcap}','RTYP count/capacity')
    marker='PUBLIC boom_batch_field_records\nboom_batch_field_records LABEL QWORD\n'
    old=region(e.text,'boom_batch_type_descriptors LABEL QWORD\n',marker)
    require(len(old.splitlines())==OLD_TYPES,'Old TYPE pointer capacity')
    e.replace(marker,''.join(f' QWORD OFFSET boom_t{g["type_id"]}\n'for g in slots)+marker,'TYPE pointer append')
    marker='.data?\nALIGN 8\nboom_batch_runtime_slots'
    old=region(e.text,'boom_batch_field_records LABEL QWORD\n',marker)
    require(len(old.splitlines())==OLD_FIELDS,'Old FMAP pointer capacity')
    # Static fields have no instance-address FMAP; never invent an instance map.
    fmap_tail=''.join(f' QWORD OFFSET boom_batch_field_record{f["id"]}\n'if g.get('definition_profile')==C.PROFILE else' QWORD 0\n'for g in slots for f in C.fields(g))
    e.replace(marker,fmap_tail+marker,'Actual appended FMAP records'if captured else'Static FMAP directory absent entries')
    if captured:
        e.replace('\nEND\n',C.fmap_assembly(slots)+'\nEND\n','Source-proven captured FMAP records/callbacks')
        if 'EXTERN boom_field_address:PROC\n'not in e.text:
            fmap_prefix='EXTERN boom_field_address:PROC\n';e.text=fmap_prefix+e.text;e.extern_prefix=fmap_prefix+e.extern_prefix
    e.externs(f'boom_t{g["type_id"]}'for g in slots);emit(e,type_capacity=newcap,field_capacity=newfc)
    e=editor('runtime-rows')
    extra=''.join(f' QWORD OFFSET boom_layout{g["type_id"]},OFFSET boom_t{g["type_id"]}\n DWORD {g["type_id"]},0\n QWORD {g["layout"]["payload_bytes"]}\n DWORD {g["layout"]["reference_prefix"]},0\n'for g in slots)
    e.replace('\n\nEND',extra+'\n\nEND','New actual captured instance layouts'if captured else'New zero-instance normal layouts')
    e.externs(f'boom_{p}{g["type_id"]}'for g in slots for p in ('layout','t'));emit(e,appended_runtime_rows=COUNT)
    aggregate=copy.deepcopy(prefix);aggregate['generated'].extend(slots);aggregate['appended_ranges']['types'][1]=newcap
    e=editor('Class-identities-and-names');J=R.module('verify-batch-classes')
    before,oldnames=R.jcls_body(summary,prefix,J);after,newnames=R.jcls_body(summary,aggregate,J)
    e.replace(before,after,'Canonical hidden Class/loader/module/names append')
    e.externs(f'boom_t{g["type_id"]}'for g in slots);emit(e,type_capacity=newcap,name_roots=newnames*2,canonical_names=[oldnames,newnames])
    e=editor('Unsafe-array-scales');U=R.module('verify-batch-unsafe');unsafe=summary['unsafe_bootstrap']
    with zipfile.ZipFile(checked(unsafe['index']))as archive:
        scales=json.loads(archive.read('scales.json'));um=[json.loads(line)for line in archive.open('methods.jsonl')]
    oldextra=OLD_TYPES-len(scales);require(oldextra==len(prefix['generated']),'Existing generated nonarray scales')
    e.replace(U.data(unsafe['class_id'],unsafe['constants_class_id'],scales+[0]*oldextra,um),
        U.data(unsafe['class_id'],unsafe['constants_class_id'],scales+[0]*(oldextra+COUNT),um),'Nonarray scale append');emit(e,type_capacity=newcap)
    O=R.module('normal-lambda-overlay');T=R.module('normal-lambda-primitive-runtime-source')
    fields,arena,ranges=_field_inputs(summary,base_prefix,prior_slots,raw_reader)
    oldfc=len(fields);require(oldfc==OLD_FIELDS and len(ranges)==OLD_TYPES,'Existing UFMP prefix')
    newfields=copy.deepcopy(fields);newarena=arena[:];newranges=copy.deepcopy(ranges)
    _append_static_fields(newfields,newarena,newranges,slots)
    oldpages,newpages=((len(rows)+1023)//1024 for rows in (fields,newfields))
    for key,value in [('old_name_units',len(arena)),('name_units',len(newarena)),('pages',newpages)]:
        if key in namespace:require(namespace[key]==value,'Namespace UFMP dimension differs: '+key)
    e=editor('Unsafe-field-class-ranges');e.replace(R.names_body(arena),R.names_body(newarena),'UFMP field name append')
    e.replace(R.ranges_body(ranges),R.ranges_body(newranges),'UFMP static field declaration ranges')
    if oldpages!=newpages:
        e.replace(R.pages_body(oldpages),R.pages_body(newpages),'UFMP page directory append')
        e.externs(f'boom_java_unsafe_field_page{p}'for p in range(oldpages,newpages))
    emit(e,type_capacity=newcap,field_capacity=newfc,static_address_service_not_provided=True)
    e=editor('Unsafe-field-pool');e.replace(R.field_page(fields,oldpages-1),'\n'.join(R.field_page(newfields,p)for p in range(oldpages-1,newpages)),'UFMP Field64 append')
    if captured:e.externs(f'boom_field_map{f["id"]}'for g in slots for f in g['fields'])
    e.replace(f'boom_java_unsafe_field_pool DWORD 055464D50h,2,{OLD_TYPES},{OLD_FIELDS}',f'boom_java_unsafe_field_pool DWORD 055464D50h,2,{newcap},{newfc}','UFMP capacities')
    uf=summary['unsafe_fields'];string=summary['string_literals']['source_layout']
    e.replace(f" DWORD {len(arena)},{oldpages},{string['value_offset']},{string['coder_offset']},{uf['class_id']},64\n",
        f" DWORD {len(newarena)},{newpages},{string['value_offset']},{string['coder_offset']},{uf['class_id']},64\n",'UFMP UTF16/page capacities');emit(e,type_capacity=newcap,field_capacity=newfc)
    e=editor('Class-forName-capacity');e.replace(f'boom_java_class_lookup_pool DWORD 04A43464Eh,1,{OLD_TYPES},',f'boom_java_class_lookup_pool DWORD 04A43464Eh,1,{newcap},','JCFN capacity')
    emit(e,type_capacity=newcap,hidden_names_not_added_to_forName=True)
    e=editor('selected-dispatch');start='boom_java_class_initialization_map LABEL QWORD\n';old=region(e.text,start,'\n.const')
    require(old.count(' QWORD ')==OLD_TYPES,'Current Class initialization map capacity')
    e.replace(start+old+'\n.const',start+old.rstrip('\n')+'\n'+''.join(f' QWORD OFFSET boom_class{g["type_id"]},0\n'for g in slots)+'\n\n.const','New exact SALC initializer map tail')
    e.externs(f'boom_class{g["type_id"]}'for g in slots)
    if captured:
        N=R.module('derived-class-namespace-source')
        ctor_text=checked(units['normal-Constructors-capacity']['assembly']).read_text(encoding='utf8')
        old_ctor_rows=C.constructor_count(ctor_text,OLD_TYPES)
        dispatch_units=units if 'mhn-method-pool-and-original-services' in units else None
        dispatch=C.append_dispatch(e,namespace,slots,summary,N,current_units=dispatch_units);C.append_constructor_sites(e,slots,old_ctor_rows,N)
        emit(e,type_capacity=newcap,dispatch_tables=dispatch,real_constructor_site_rows=COUNT,old_dispatch_receiver_prefix_preserved=True)
    else:emit(e,type_capacity=newcap,dispatch_tables_unchanged=True)
    e=editor('contiguous-frames');oldcount=len(re.findall(r'(?m)^boom_trace_method\d+ DWORD',e.text));marker='.data\nALIGN 8\nPUBLIC boom_trace_pool\n'
    ms=[m for g in slots for m in g['methods']]
    extra=''.join(f'PUBLIC boom_trace_method{m["id"]}\nboom_trace_method{m["id"]} DWORD {m["id"]},{m["frame_flags"]}\n QWORD OFFSET boom_t{m["class_id"]}\n DWORD {m["code_length"]},{m["class_id"]}\n QWORD 0\n'for m in ms)
    e.replace(marker,extra+marker,'Original Code/VM annotation Frame append')
    e.replace(f' DWORD {oldcount},0\n QWORD OFFSET boom_trace_methods,0,0',f' DWORD {oldcount+len(ms)},0\n QWORD OFFSET boom_trace_methods,0,0','Trace count')
    e.externs(f'boom_t{g["type_id"]}'for g in slots);emit(e,old_frames=oldcount,new_frames=oldcount+len(ms),appended_methods=ms)
    # These consumers seal type capacities but retain their current native code.
    e=editor('class-flags-v1');CF=R.module('class-flags-source');cf=CF.original(c['blob'])
    e.replace(f'boom_provider_class_flags_pool DWORD 04A434647h,1,{OLD_TYPES},16',f'boom_provider_class_flags_pool DWORD 04A434647h,1,{newcap},16','ClassFlags capacity')
    marker='provider_class_flags_rows LABEL BYTE\n';old=region(e.text,marker,'.code\n')
    require(len(old.rstrip().splitlines())==OLD_TYPES,'ClassFlags actual directory count')
    e.replace(marker+old+'.code\n',marker+old.rstrip('\n')+'\n'+(f" DWORD {cf['raw_flags']},{cf['modifiers']},1,0\n"*COUNT)+'.code\n','Actual raw Class flags append');emit(e,type_capacity=newcap)
    e=editor('normal-unsafe-class-initialization-v1');e.replace(f'boom_provider_unsafe_class_init_pool DWORD 05543494Eh,1,{OLD_TYPES},0',f'boom_provider_unsafe_class_init_pool DWORD 05543494Eh,1,{newcap},0','UCIN capacity');emit(e,type_capacity=newcap)
    e=editor('G-builtin-capacity');marker='boom_class_lookup_loader_config DWORD 0474C434Ah,1\n';block=region(e.text,marker,'\nALIGN 8\n')
    [values]=re.findall(r'(?m)^ DWORD ([0-9]+(?:,[0-9]+){9})$',block);numbers=list(map(int,values.split(',')));require(numbers[5]==OLD_TYPES,'Builtin lookup source capacity')
    numbers[5]=newcap;e.replace(' DWORD '+values+'\n',' DWORD '+','.join(map(str,numbers))+'\n','Builtin loader capacity');emit(e,hidden_names_not_added=True)
    e=editor('normal-Constructors-capacity')
    if captured:
        old_ctor_rows,new_ctor_rows=C.append_constructors(e,namespace,slots,OLD_TYPES,newcap,R.module('derived-class-namespace-source'))
        emit(e,type_capacity=newcap,original_constructor_rows=old_ctor_rows,appended_constructor_rows=COUNT,symbolic_REF8_resolution_provided=False)
    else:
        e.replace(f'boom_provider_constructor_pool DWORD 04E435452h,1,{OLD_TYPES},',f'boom_provider_constructor_pool DWORD 04E435452h,1,{newcap},','Constructor capacity')
        # This exact Classfile declares no constructors: available empty is correct.
        marker='ALIGN 8\nprovider_ctor_rows LABEL BYTE\n';e.replace(marker,(' DWORD 0,0,1,0\n'*COUNT)+marker,'No declared constructors');emit(e,type_capacity=newcap)
    e=editor('normal-ConstructorInvoke-capacity')
    if captured:
        C.append_constructor_invoke(e,slots,OLD_TYPES,newcap,old_ctor_rows);emit(e,type_capacity=newcap,appended_constructor_rows=COUNT,actual_compiler_entries_required=True)
    else:
        e.replace(f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{OLD_TYPES},',f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{newcap},','Constructor invocation capacity');emit(e,type_capacity=newcap)
    e=editor('Array-capacity-and-range');e.replace(f' DWORD {OLD_TYPES},0\n',f' DWORD {newcap},0\n','Reflection Array capacity')
    kernel=checked(artifact(R.installed_root()/'native/providers/reflection_array_normal.asm.inc')).read_text(encoding='utf8');e.replace(kernel,' QWORD 0\n DWORD 0,0\n'*COUNT+kernel,'Explicit unavailable new array-component rows');emit(e,type_capacity=newcap,arrays_of_new_hidden_types_provided=False)
    # AccessController uses UID-indexed rows. Every new original method keeps its
    # real Trace pointer and its VM annotation view flags.
    e=editor('generated-access-context');marker='.data\nALIGN 4\nPUBLIC boom_provider_access_domain_bound\n'
    extra=''.join(f' QWORD OFFSET boom_trace_method{m["id"]}\n DWORD {m["class_id"]},{(2 if m["frame_flags"]&8 else 0)|(4 if m["frame_flags"]&64 else 0)}\n SDWORD 0\n DWORD 0\n QWORD 0\n'for m in ms)
    e.replace(marker,extra+marker,'Access Frame UID append')
    extend_numbers(e,'boom_provider_access_domain_bound LABEL DWORD\n','.data?\nALIGN 8\n',OLD_TYPES,[0]*COUNT,'Access domain-bound tail')
    e.replace(f'boom_provider_access_domain_roots QWORD {OLD_TYPES} DUP(?)',f'boom_provider_access_domain_roots QWORD {newcap} DUP(?)','Access root bank tail')
    e.replace(f'boom_provider_access_domain_root_count QWORD {OLD_TYPES}',f'boom_provider_access_domain_root_count QWORD {newcap}','Access root count')
    e.replace(f' DWORD 0,8,48,49,16,{OLD_TYPES}\n',f' DWORD 0,8,48,49,16,{newcap}\n','Access normal type capacity')
    e.replace(f' DWORD {OLD_METHODS},0\n',f' DWORD {newmc},0\n','Access normal method capacity')
    extend_numbers(e,'provider_access_domain_aliases LABEL DWORD\n','.code\n',OLD_TYPES,[namespace['lookup_type']]*COUNT,'Actual defining host protection-domain aliases')
    e.externs(f'boom_trace_method{m["id"]}'for m in ms);emit(e,type_capacity=newcap,method_capacity=newmc,additional_existing_Access_root_cells=COUNT)
    # Registrars bind the complete Field64 dimensions at open. Use only exact
    # source-owned EQU statements, not any occurrence of the same integer.
    for role,prefix_name in [('nio-registry-derived-UFMP-capacity','WNID'),('raf-ids-registry-derived-UFMP-capacity','RFID'),('inflater-ids-registry-derived-UFMP-capacity','INID')]:
        e=editor(role)
        for key,before,after in [('TYPES',OLD_TYPES,newcap),('FIELDS',OLD_FIELDS,newfc),('NAME_UNITS',len(arena),len(newarena)),('PAGES',oldpages,newpages)]:
            require(re.search(r'(?m)^'+prefix_name+'_UFMP_'+key+' EQU '+str(before)+r'$',e.text)is not None,'Current registrar dimension differs: '+key)
            _registrar_dimension(e,prefix_name,key,before,after)
        emit(e,type_capacity=newcap,field_capacity=newfc,name_units=len(newarena),pages=newpages)

    require(tuple(plan['role']for plan in plans)==ROLES,'Complete ordered metadata plan set')
    model=dict(type_capacity=newcap,field_capacity=newfc,method_capacity=newmc,name_units=len(newarena),pages=newpages,
        previous_dimensions=dict(types=OLD_TYPES,fields=OLD_FIELDS,methods=OLD_METHODS,name_units=len(arena),pages=oldpages),
        runtime_rows=[old_runtime_rows,new_runtime_rows],prior_definitions=len(prior_slots),new_definitions=COUNT,
        original_Class_sha256=CLASS_SHA,lookup_type=namespace['lookup_type'],native_or_Java_Code_emitted=captured,
        additional_existing_Access_root_cells=COUNT,standalone_static_failure_roots_provided=False,
        whole_graph_admission=False,no_Class_unloading_profile=True)
    if captured:model.update(Java_Code_emitted=False,native_metadata_callback_count=sum(len(g['fields'])for g in slots),
                             symbolic_REF8_resolution_provided=False)
    return plans,model


def render(plans):
    require(tuple(plan['role']for plan in plans)==ROLES,'Nineteen ordered source plans required')
    return {plan['role']:plan['text']for plan in plans}


def main(args):
    paths={key:getattr(args,key)for key in ('summary','prefix','prior_slots','namespace','units','class_file')}
    inputs={key:artifact(path)for key,path in paths.items()}
    prior=read(paths['prior_slots']);require(isinstance(prior,list),'prior-slots input must be a complete ordered list')
    plans,model=project_units(read(paths['summary']),read(paths['prefix']),prior,read(paths['namespace']),
        paths['class_file'].read_bytes(),read(paths['units']),progress=lambda role:print(role,flush=True))
    output=args.output.resolve();root=R.installed_root()
    require(any(output.is_relative_to(root/name)for name in ('.boom','dist'))and not output.exists(),'Fresh ignored output directory required')
    output.mkdir(parents=True)
    for plan in plans:
        path=output/(plan['role']+'.asm');path.write_text(plan.pop('text'),encoding='utf-8',newline='\n');plan['assembly']=artifact(path)
    with(output/'source-plans.json').open('x',encoding='utf-8',newline='\n')as stream:
        json.dump(dict(units=plans,model=model,inputs=inputs,compiled=False,linked=False),stream,indent=2);stream.write('\n')
    print(json.dumps(artifact(output/'source-plans.json')),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('summary','prefix','prior-slots','namespace','units','class-file','output'):
        parser.add_argument('--'+key,type=Path,required=True)
    main(parser.parse_args())
