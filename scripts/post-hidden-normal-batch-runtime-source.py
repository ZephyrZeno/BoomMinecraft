"""One Source-owned ordinary-Lambda batch over an interleaved global ledger.

No automatic ID allocation, HCD reservation, machine build or runtime admission.
Callers provide explicit records/Class bytes and source-owned failure storage.
"""
import copy
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path, PureWindowsPath
import re
import sys
import types
import zipfile


def installed_root():
    for path in Path(__file__).resolve().parents:
        if(path/'Cargo.toml').is_file()and(path/'scripts/derived-class-runtime-source.py').is_file():return path
    raise ValueError('Installed runtime Source root unavailable')


ROOT=installed_root()


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
    sys.modules[name]=m;spec.loader.exec_module(m);return m


D=load('batch669_mature_runtime19',ROOT/'scripts/derived-class-runtime-source.py')
V=load('batch669_normal_Class_semantics',ROOT/'scripts/verify-normal-lambda-shared-cp-source.py')
PRIVATE=load('batch674_formal_private_Class_semantics',ROOT/'scripts/verify-normal-lambda-private-source.py')
OWN=load('batch674_formal_private_own_Source',ROOT/'scripts/normal-lambda-private-own-source.py')
CONSTRUCTOR=load('batch699_shared_constructor_Class',Path(__file__).with_name('verify-normal-lambda-shared-constructor-source.py'))
R=D.R;ROLES=D.ROLES
SCHEMA='global_post_hidden_normal_batch_source_v1'


def require(ok,why):
    if not ok:raise ValueError(why)


def checked(ref):
    path=Path(ref['path']);blob=path.read_bytes()
    require(ref['digest']['size']==len(blob)and ref['digest']['sha256']==hashlib.sha256(blob).hexdigest(),'Immutable Source input '+str(path))
    return path


def checked_json(ref,value):
    require(json.loads(checked(ref).read_bytes())==value,'Complete supplied Source view changed')


def _project_root(path):
    """The batch and the pinned prefix must both live inside project storage."""
    require(isinstance(path, str) and path.count('\\.boom\\') == 1, 'Expected one project storage directory')
    root, suffix = path.split('\\.boom\\')
    require(re.fullmatch(r'[A-Za-z]:\\.+', root) and suffix and str(PureWindowsPath(path)) == path
            and '..' not in PureWindowsPath(path).parts, 'Expected an absolute canonical project path')
    return root


def checked_prefix(ref, prefix):
    """Allow an intact project move without rebasing any class or method identities."""
    original = json.loads(checked(ref).read_bytes())
    if original == prefix:
        return
    batch = original.get('base', {}).get('batch')
    old = _project_root(batch)
    current = _project_root(ref['path'])
    require(old != current, 'Complete supplied Source view changed')

    def move(path):
        if not isinstance(path, str) or not path.startswith(old + '\\'):
            return path
        require(str(PureWindowsPath(path)) == path and '..' not in PureWindowsPath(path).parts,
                'Noncanonical project input')
        return current + path[len(old):]

    def relocate(value):
        if isinstance(value, list):
            for item in value:
                relocate(item)
        if isinstance(value, dict):
            if 'path' in value and 'digest' in value:
                value['path'] = move(value['path'])
            for item in value.values():
                relocate(item)

    base = original['base']
    for name in ('batch', 'plan'):
        if name in base:
            base[name] = move(base[name])
    relocate(original)
    require(original == prefix, 'Only the project directory of pinned inputs may change')


def fields(g):
    if 'fields'in g:return g['fields']
    if 'static_field'in g:return[g['static_field']]
    return g['layout']['fields']


def prior_normals(prior):return prior.get('all_normal_additions',prior.get('normal_additions',[]))


def ledger(prefix,prior):
    """Prove complete non-overlap/coverage; HCD positions need not be a suffix."""
    original=prefix['original_ranges'];ranges=prefix['appended_ranges'];ordinary=prefix['generated']
    hidden=prior['all_slots'];extras=prior_normals(prior)
    require(len(hidden)==prior['definition_capacity']and len(prior['templates'])>0,'Complete retained HCD catalogue')
    require([g['type_id']for g in ordinary]==list(range(*ranges['types']))and ranges['types'][0]==original['types'],
        'Retained dense ordinary prefix IDs')
    if 'one_extra_normal'in prior:require(extras==[prior['one_extra_normal']],'Legacy single-normal view must agree exactly')
    records=[('ordinary_prefix',g)for g in ordinary]+[('HCD',g)for g in hidden]+[('prior_ordinary',g)for g in extras]
    ids={kind:[]for kind in('types','methods','fields')};owners={kind:{}for kind in ids};bindings=set()
    for domain,g in records:
        cid=g['type_id'];require(cid==g['class_id'],'Retained Class and Type identity')
        values=dict(types=[cid],methods=[m['id']for m in g['methods']],fields=[f['id']for f in fields(g)])
        require(all(m['class_id']==cid for m in g['methods']),'Retained method holder identity')
        for kind,vals in values.items():
            for ident in vals:
                require(type(ident)is int and original[kind]<=ident<prior[{'types':'type_capacity','methods':'method_capacity','fields':'field_capacity'}[kind]]and
                    ident not in owners[kind],'Global ID collision or out-of-range retained '+kind)
                owners[kind][ident]=domain;ids[kind].append(ident)
        if domain!='HCD':
            key=g['contract']['binding_label'];require(key not in bindings,'Retained ordinary factory duplicated');bindings.add(key)
    for kind,key in(('types','type_capacity'),('methods','method_capacity'),('fields','field_capacity')):
        require(sorted(ids[kind])==list(range(original[kind],prior[key])),'Whole global '+kind+' occupancy has a hole or understated cap')
    require([g['type_id']for g in hidden]==sorted(g['type_id']for g in hidden),'Retained HCD map order')
    return dict(original_ranges=copy.deepcopy(original),ordinary_prefix_classes=len(ordinary),HCD_slots=len(hidden),
        HCD_templates=len(prior['templates']),prior_ordinary_classes=len(extras),
        ordered_after_prefix=[dict(kind=domain,type_id=g['type_id'])for domain,g in sorted(
            [(d,g)for d,g in records if d!='ordinary_prefix'],key=lambda x:x[1]['type_id'])],
        complete_type_method_field_occupancy=True,factory_bindings=sorted(bindings))


def _private_contract_shape(plan):
    """Check the finite own-private proof links; original Source replay is separate."""
    implementation=plan['implementation'];member=plan['implementation_member'];host=plan['host']
    access=plan['private_access'];lookup=access['lookup_host'];invocation=plan['invocation']
    require(plan['rule']==OWN.RULE and implementation['reference_kind']==7 and implementation['interface'] is False,
        'Exact private-own rule and original REF7 required')
    require(not host['origin'].get('generated') and not lookup['origin'].get('generated') and
        not lookup['access']&0x200 and host['class_id']==lookup['id']==member['class_id'] and
        host['name']==lookup['name']==implementation['owner']==member['owner'] and
        host['origin']==lookup['origin']==access['declaring_Class'] and
        member['class_sha256']==host['origin']['sha256'] and
        member['loader']==host['origin']['loader'] and member['source_id']==host['origin']['source_id'],
        'Exact original own host/Class/loader/source proof links required')
    require(all(member[k]==implementation[k] for k in ('owner','name','descriptor')) and
        member['access']&7==2 and not member['access']&(8|0x100|0x400) and
        not member['name'].startswith('<') and re.fullmatch('[0-9a-f]{64}',member['code_sha256']) and
        access['target_method']==member['method'], 'Exact own-private concrete nonstatic member required')
    require(access['mode']=='original_lookup_host_hidden_nestmate_own_private' and
        access['hidden_nestmate'] is True and access['STRONG'] is True and
        access['raw_NestHost_invented'] is False and access['private_method_non_overridable'] is True and
        access['ordinary_target']==plan['ordinary_target'] and
        plan['ordinary_target']['class_sha256']==host['origin']['sha256'] and
        plan['ordinary_target']['CallerSensitive'] is False and plan['ordinary_target']['signature_polymorphic'] is False,
        'Existing formal private/nestmate/non-overridable/annotation proof required')
    require(invocation['reference_kind']==7 and invocation['normalized_reference_kind']==5 and
        plan['normalized_invocation_kind']==5 and invocation['opcode']==182 and
        invocation['exact_original_normal_member_entry_required'] is True and
        invocation['virtual_override_selection_required'] is False and
        invocation['direct_declared_Java_body_required'] is False and
        invocation['declaring_owner_initialization_requested'] is False,
        'Preserve original REF7, normalized182 and exact normal entry; no public override body shortcut')
    require(all(OWN.reference(t) for t in plan['captures']),
        'This unchanged batch metadata layout supports reference captures only')


def semantics_verifier(contract):
    """Route only an existing explicit rule/kind pair; never relabel REF7 as REF5."""
    if contract['rule']==CONSTRUCTOR.X.RULE:
        CONSTRUCTOR.X.contract_shape(contract)
        return CONSTRUCTOR
    kind=contract['implementation']['reference_kind']
    if contract['rule']==OWN.RULE:
        _private_contract_shape(contract)
        return PRIVATE
    require(kind in (5,6,9) and 'private_access' not in contract and
        'normalized_invocation_kind' not in contract and
        contract.get('invocation',{}).get('reference_kind')!=7,
        'Private REF7 evidence cannot enter the unchanged shared/public verifier')
    return V


def record_semantics(record,blob):
    """Independent generated-Class verification; does not replace original site proof."""
    plan=record['contract'];verifier=semantics_verifier(plan)
    if verifier in(PRIVATE,CONSTRUCTOR):
        require(record['origin']['generated']['generator']==(OWN.RULE if verifier is PRIVATE else CONSTRUCTOR.X.RULE) and
            record['origin']['loader']==plan['host']['origin']['loader'],
            'Private record origin must retain the actual host/rule domain')
    return verifier.semantics(blob,plan,record)


def verify_contract(sources,contract):
    """Replay the original formal Source eligibility before a caller appends records."""
    if contract['rule']==CONSTRUCTOR.X.RULE:
        return CONSTRUCTOR.X.verify_contract(sources,contract)
    if semantics_verifier(contract) is PRIVATE:
        actual=OWN.site(sources,sources.classes[contract['host']['class_id']],contract['constant'])
        require(actual==contract,'Complete original private-own Class/Code/CP/access contract differs')
        return [copy.deepcopy(contract['source_instruction'])]
    return V.X.verify_contract(sources,contract)


def normal_record(record,blob,cid,uid,fid):
    """Validate real Class semantics, tail IDs, layout and source-origin structure."""
    require(record['type_id']==record['class_id']==cid,'New ordinary exact global type tail')
    plan=record['contract'];record_semantics(record,blob);raw=V.I.Source(blob)
    require(record['class_file']['digest']==dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()),'Exact new Class bytes')
    fs=record['layout']['fields'];require(record['layout']==dict(abi=2,payload_bytes=8*len(fs),reference_prefix=len(fs),fields=fs)and
        len(fs)==len(plan['captures']),'Reference normal capture layout')
    for index,(field,decl,descriptor)in enumerate(zip(fs,raw.fields,plan['captures'])):
        require(field==dict(id=fid+index,index=index,name='c'+str(index),descriptor=descriptor,offset=8*index,reference=True,storage_bytes=8)and
            decl['access']==0x1012,'Actual synthetic private final capture declaration and tail ID')
    require(len(record['methods'])==3,'Three ordinary declarations, including constructor')
    for ordinal,(row,method)in enumerate(zip(record['methods'],raw.methods)):
        code=raw.code(method)['bytes']
        require(row==dict(id=uid+ordinal,class_id=cid,name=method['name'],descriptor=method['descriptor'],access=method['access'],
            code_length=len(code),code_sha256=hashlib.sha256(code).hexdigest(),frame_flags=20|int(ordinal==0),original=False),
            'Exact method declaration, Code, holder, UID and Trace flags')
    require(record['runtime_class_name']==V.C.runtime_class_name(plan,cid)and
        record['origin']['sha256']==record['class_file']['digest']['sha256']and record['origin']['loader']==plan['host']['origin']['loader'],
        'Normal Class runtime name and original host source loader')
    origin=record['origin']['generated'];expected=(CONSTRUCTOR.X if plan['rule']==CONSTRUCTOR.X.RULE else V.X).instruction_origin(plan)
    require(all(origin.get(k)==v for k,v in expected.items())and
        origin['host_sha256']==plan['host']['origin']['sha256']and origin['host_class']==plan['host']['name']and
        origin['host_source_id']==plan['host']['origin']['source_id'],'Complete retained original Code/PC origin')
    mirror=record['class_mirror'];require(mirror['type_id']==cid and mirror['raw_access']==raw.access and mirror['major']==65 and
        mirror['superclass']==record['object_constructor']['class_id']and mirror['component']is None and
        mirror['flags']in(2,3)and type(mirror['loader'])is int and type(mirror['module'])is int,
        'Normal mirror identity and source domain')
    require((mirror['loader']==0 and mirror['module']==0)if mirror['flags']&1 else(mirror['loader']>0 and mirror['module']>0),
        'Explicit bootstrap or registered app mirror domain')
    ty=record['type'];require(ty['id']==cid and ty['kind']==1 and ty['marker_flags']==0 and
        ty['parent_component']==record['object_constructor']['class_id']and
        ty['ancestors']==sorted(set(ty['ancestors']))and
        {ty['parent_component'],plan['interface']['class_id']}<=set(ty['ancestors'])and
        ty['defining_loader']==record['origin']['loader']and ty['name']==plan['generated_name']and
        ty['source_sha256']==record['origin']['sha256'],'Actual normal TYPE/ancestors/source identity')
    require(record['new_arrays']==[]and not record['array_of_generated_class_supported']and
        not record['additional_instance_roots'],'No new array or automatic root profile implied')
    return raw


def failure_storage(plan,records,prior):
    """Source-prove independent symbols or one declared array plus exact aliases.

    Physical span and consumer registration remain separate future admission.
    """
    require(plan['mode']in('individual','contiguous'),'Explicit new failure-storage mode')
    ids=[g['type_id']for g in records];spans=copy.deepcopy(plan['spans']);covered=[];symbols=set()
    oldnames={'boom_lambda_failure_root'+str(g['type_id'])for g in prior_normals(prior)}
    for s in prior.get('new_failure_root_spans',[]):oldnames.add(s.get('base_symbol',s.get('symbol')))
    for span in spans:
        require(span['count']==len(span['type_ids'])and span['count']>0 and span['symbol']not in symbols|oldnames and
            re.fullmatch(r'[A-Za-z_]\w*',span['symbol'])is not None,'Unique independent root span and exact count')
        symbols.add(span['symbol']);covered.extend(span['type_ids'])
        source=checked(span['assembly']).read_text(encoding='utf8')
        require(source.count('.data?\n')==1,'Source-owned zero-initialized root storage')
        bss=source.split('.data?\n',1)[1];bss=re.split(r'(?m)^\.(?:code|data|const)\b|^END\b',bss)[0]
        declaration=span['symbol']+' QWORD '+str(span['count'])+' DUP(?)'
        require(len(re.findall(r'(?m)^'+re.escape(declaration)+r'$',bss))==1 and
            'PUBLIC '+span['symbol']+'\n'in source,'Exact new root array Source declaration')
        if plan['mode']=='individual':
            require(span['count']==1 and span['symbol']=='boom_lambda_failure_root'+str(span['type_ids'][0]),
                'Each individual span owns one canonical ordinary failure symbol')
        else:
            for index,cid in enumerate(span['type_ids']):
                alias='boom_lambda_failure_root'+str(cid)
                require(re.search(r'(?m)^'+alias+r' EQU '+re.escape(span['symbol'])+r'\+'+str(8*index)+r'$',source)is not None and
                    'PUBLIC '+alias+'\n'in source,'Contiguous claim needs every exact canonical alias/addend in Source')
        span.update(contiguous_with_old_roots=False,registration_required_before_Class_ensure=True,
            physical_and_consumer_wiring_proof_required=True)
    require(covered==ids and len(set(covered))==len(ids),'Every new Class owns exactly one planned failure cell')
    require(len(spans)==len(records)if plan['mode']=='individual'else len(spans)==1,'Exact individual or one proven contiguous batch span')
    return spans


def namespace(parent_ref,parent,prior_ref,prior,prefix_ref,prefix,record_inputs,root_storage_plan):
    """Validate one explicit batch. Never assigns IDs or writes a real namespace."""
    checked_json(parent_ref,parent);checked_json(prior_ref,prior);checked_prefix(prefix_ref,prefix)
    require(prior['base_prefix']==prefix_ref and parent['linked']and parent['inputs_before_after_equal']and parent['root_spans']>0,
        'Explicit linked parent Source view; this is not graph/run admission')
    before=ledger(prefix,prior)
    require(isinstance(record_inputs,list)and record_inputs,'Explicit nonempty ordinary batch')
    records=[];refs=[];classes=[];cid,uid,fid=(prior[k]for k in('type_capacity','method_capacity','field_capacity'))
    keys=set(before['factory_bindings']);names={g['runtime_class_name']for g in prefix['generated']+prior['all_slots']+prior_normals(prior)}
    for value in record_inputs:
        g=value['record'];checked_json(value['record_ref'],g);raw=normal_record(g,value['class_bytes'],cid,uid,fid)
        require(g['contract']['binding_label']not in keys and g['runtime_class_name']not in names,'No old or duplicate batch factory/Class identity')
        keys.add(g['contract']['binding_label']);names.add(g['runtime_class_name']);records.append(copy.deepcopy(g));refs.append(value['record_ref'])
        classes.append(g['class_file']);cid+=1;uid+=3;fid+=len(raw.fields)
    spans=failure_storage(root_storage_plan,records,prior)
    result=dict(schema=SCHEMA,profile='ordinary-normal-batch-over-complete-global-occupancy',parent=parent_ref,old_namespace=prior_ref,
        base_prefix=prefix_ref,normal_prefix=prefix_ref,normal_additions=copy.deepcopy(prior_normals(prior))+records,
        all_normal_additions=copy.deepcopy(prior_normals(prior))+records,new_normal_additions=records,
        record_sources=refs,slots=[],all_slots=copy.deepcopy(prior['all_slots']),templates=copy.deepcopy(prior['templates']),
        definition_capacity=prior['definition_capacity'],definition_type_base=prior['definition_type_base'],
        old_type_capacity=prior['type_capacity'],type_capacity=cid,old_method_capacity=prior['method_capacity'],method_capacity=uid,
        old_field_capacity=prior['field_capacity'],field_capacity=fid,old_name_units=prior['name_units'],
        name_units=prior['name_units']+sum(len(f['name'].encode('utf-16-le'))//2 for g in records for f in g['layout']['fields']),
        pages=(fid+1023)//1024,old_runtime_rows=prior['runtime_rows'],runtime_rows=prior['runtime_rows']+len(records),
        additional_definition_root_cells=0,total_definition_root_cells=prior['total_definition_root_cells'],
        lookup_types=[g['contract']['host']['class_id']for g in records],new_failure_root_spans=spans,
        parent_root_spans=parent['root_spans'],planned_root_spans=parent['root_spans']+len(spans),
        retained_occupancy=before,new_ordinary_classes=len(records),new_ordinary_methods=3*len(records),
        new_reference_fields=fid-prior['field_capacity'],new_HCD_slots=0,new_HCD_templates=0,
        prior_ordinary_records_exact=True,prior_HCD_records_exact=True,
        original_Source_contract_reverification_by_caller_required=True,root_physical_registration_pending=True,
        old_root_spans_retained_by_parent=True,HCD_global_capacity_synchronization_required=True,
        coupled_member_signature_and_Code_producers_not_invoked=True,
        parent_graph_and_run_admission_not_granted=True,source_only=True,compiled=False,linked=False,executed=False,fullGame=False)
    ledger(prefix,result)
    return result


def metadata_records(records,class_blobs):
    require(len(records)==len(class_blobs),'Every normal Class blob explicit')
    result=[]
    for g,blob in zip(records,class_blobs):
        raw=V.I.Source(blob);row=copy.deepcopy(g);row['source_sha256']=g['class_file']['digest']['sha256']
        row['fields']=[dict(f,class_id=g['type_id'],access=d['access'],width=f['storage_bytes'])for f,d in zip(g['layout']['fields'],raw.fields)]
        row['initializer']='boom_lambda_initialize'+str(g['type_id'])
        for ordinal,m in enumerate(row['methods']):m['ordinal']=ordinal
        result.append(row)
    return result


def retained_after_prefix(prior):
    normals=metadata_records(prior_normals(prior),[checked(g['class_file']).read_bytes()for g in prior_normals(prior)])
    return sorted([(True,g)for g in prior['all_slots']]+[(False,g)for g in normals],key=lambda p:p[1]['type_id'])


def access_aliases(records):return[g['contract']['host']['class_id']for g in records]


def append_normal_fields(rows,arena,ranges,records):
    for g in records:
        require(g['type_id']==len(ranges),'Whole global UFMP Class order')
        ranges.append([len(rows),len(g['fields'])])
        for f in g['fields']:
            require(f['id']==len(rows)and f['access']==0x1012 and f['reference']and f['storage_bytes']==8,'Real ordinary reference Field64')
            units=[int.from_bytes(f['name'].encode('utf-16-le')[i:i+2],'little')for i in range(0,len(f['name'].encode('utf-16-le')),2)]
            rows.append(dict(id=f['id'],class_id=g['type_id'],class_sha256=g['source_sha256'],field_index=f['index'],name=f['name'],
                descriptor=f['descriptor'],access=f['access'],kind=9,storage_bytes=8,reference=True,
                name_offset=len(arena),name_units=len(units),address_map=f['id']));arena.extend(units)


def constructor_types(g,proof):
    types=proof['per_record'][str(g['type_id'])]['type_ids']
    return[types[f['descriptor']]for f in g['fields']]


def append_constructors(edit,namespace,records,oldcap,newcap,N,proof):
    oldrows=D.C.constructor_count(edit.text,oldcap)
    edit.replace(f'boom_provider_constructor_pool DWORD 04E435452h,1,{oldcap},{oldrows}',
        f'boom_provider_constructor_pool DWORD 04E435452h,1,{newcap},{oldrows+len(records)}','Batch RTCN capacity')
    marker='ALIGN 8\nprovider_ctor_rows LABEL BYTE\n'
    ranges=edit.text.split('provider_ctor_ranges LABEL BYTE\n',1)[1].split(marker,1)[0]
    require(len(ranges.splitlines())==oldcap,'Whole prior constructor ranges')
    edit.replace(marker,''.join(f' DWORD {oldrows+i},1,1,0\n'for i in range(len(records)))+marker,'Batch constructor ranges')
    at=edit.text.index('provider_ctor_rows LABEL BYTE\n')+len('provider_ctor_rows LABEL BYTE\n')
    pattern=re.compile(r' DWORD \d+,\d+,\d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+\n QWORD [^\n]+\n DWORD \d+,\d+\n QWORD [^\n]+\n DWORD \d+,0\n QWORD [^\n]+\n')
    for _ in range(oldrows):
        row=pattern.match(edit.text,at);require(row is not None,'Complete prior RTCN row');at=row.end()
    extra='';params=''
    for g in records:
        ids=constructor_types(g,proof);ctor=g['methods'][0];label='normal_batch_ctor_params'+str(g['type_id'])
        require(ctor['name']=='<init>'and ctor['access']==0x1002,'Actual normal synthetic constructor')
        ptr='OFFSET '+label if ids else'0'
        extra+=f' DWORD {g["type_id"]},0,{ctor["access"]},{len(ids)}\n QWORD {ptr},0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n DWORD 0,0\n QWORD 0\n'
        if ids:params+=label+' DWORD '+','.join(map(str,ids))+'\n'
    anchor=edit.text[at:at+100];require(anchor,'Constructor tail source anchor')
    edit.replace(anchor,extra+params+anchor,'Batch Row80 constructors and nonempty parameter vectors')
    return oldrows,oldrows+len(records)


def append_constructor_invoke(edit,records,oldcap,newcap,oldrows):
    edit.replace(f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{oldcap},{oldrows}',
        f'boom_provider_constructor_invoke_pool DWORD 04B56494Eh,1,{newcap},{oldrows+len(records)}','Batch NIVK capacity')
    label='provider_cinvoke_records LABEL BYTE\n';start=edit.text.index(label)+len(label);end=edit.text.index('.code\n',start)
    body=edit.text[start:end];require(len(body.splitlines())==2*oldrows,'Whole prior NIVK record prefix')
    tail=''.join(f' DWORD {g["type_id"]},0,{g["methods"][0]["id"]},4098,{len(g["fields"])},1\n QWORD 0\n'for g in records)
    edit.replace(label+body+'.code\n',label+body+tail+'.code\n','Batch normal NIVK rows')


def append_constructor_sites(edit,records,oldrows,N,proof):
    label='boom_provider_constructor_selected_sites LABEL QWORD\n';start=edit.text.index(label)+len(label)
    boundary=re.search(r'(?m)^ALIGN 8\nprovider_cinvoke_site\d+ DWORD',edit.text[start:]);require(boundary is not None,'CINV directory boundary')
    end=start+boundary.start();body=edit.text[start:end];require(len(body.splitlines())==oldrows,'Whole prior CINV directory')
    refs='';data='';imports=set()
    for i,g in enumerate(records):
        row=oldrows+i;cid=g['type_id'];uid=g['methods'][0]['id'];ids=constructor_types(g,proof)
        ptr='OFFSET provider_cinvoke_params'+str(row)if ids else'0'
        refs+=f' QWORD OFFSET provider_cinvoke_site{row},0\n'
        data+=f'ALIGN 8\nprovider_cinvoke_site{row} DWORD 0564E4943h,1,{cid},{len(ids)},0,0\n QWORD OFFSET boom_layout{cid},OFFSET boom_class{cid},OFFSET boom_m{uid},{ptr}\n DWORD {uid},0\n'
        if ids:
            data+=f'provider_cinvoke_params{row} LABEL BYTE\n'+''.join(f' DWORD 8,{t}\n QWORD OFFSET boom_t{t}\n'for t in ids)
        imports|={f'boom_layout{cid}',f'boom_class{cid}',f'boom_m{uid}'}|{f'boom_t{t}'for t in ids}
    anchor=edit.text[end:end+100];edit.replace(label+body,label+body+refs,'Batch CINV pointer directory')
    edit.replace(anchor,data+anchor,'Batch real CINV64 sites and zero/nonzero parameters');edit.externs(imports)


def append_dispatch_rows(edit,records,declarations,tables,proof):
    """Retain every old row; append only descendants of each declaration holder."""
    changed=[];imports=set();seen_sams=set();row_pattern=re.compile(r' DWORD (\d+),\d+\n QWORD (?:0|OFFSET boom_m\d+)\n')
    for table in tables:
        uid=table['resolved_method']
        if uid not in declarations:continue
        decl=declarations[uid];tid=table['id'];label='boom_batch_vtable'+str(tid)
        match=re.search(r'(?m)^'+label+r' DWORD 056445350h,1,(\d+),0\n QWORD OFFSET boom_batch_vrows'+str(tid)+r',([^\n]+)\n DWORD (\d+),0\nboom_batch_vrows'+str(tid)+r' LABEL BYTE\n',edit.text)
        if match is None:continue
        at=match.end();count=int(match[1]);receivers=[]
        for _ in range(count):
            row=row_pattern.match(edit.text,at);require(row is not None,'Complete existing dispatch rows');receivers.append(int(row[1]));at=row.end()
        require(all(a<b for a,b in zip(receivers,receivers[1:]))and(not receivers or receivers[-1]<records[0]['type_id']),
            'Old dispatch rows ordered before whole batch')
        eligible=[g for g in records if decl['holder']in g['type']['ancestors']]
        if not eligible:continue
        extra=''
        for g in eligible:
            sam=g['methods'][2]
            if(sam['name'],sam['descriptor'])==(decl['name'],decl['descriptor']):target=sam['id'];seen_sams.add(g['type_id'])
            elif not decl['access']&(8|2|0x400):
                # A superinterface can be overridden by another inherited
                # declaration. An ancestor list alone cannot resolve that case.
                # The finite Object / directly implemented interface domain is
                # sufficient for this batch; wider defaults need source-owned
                # resolution rather than a guessed direct target.
                require(decl['holder']in(g['object_constructor']['class_id'],g['contract']['interface']['class_id']),
                    'Inherited non-SAM default requires an explicit resolution extension')
                target=decl['UID']
            else:raise ValueError('No Source-owned concrete inherited or SAM dispatch target')
            extra+=f' DWORD {g["type_id"]},0\n QWORD OFFSET boom_m{target}\n';imports.add(f'boom_m{target}')
        before=edit.text[match.start():at]
        after=before.replace(f'{label} DWORD 056445350h,1,{count},0',f'{label} DWORD 056445350h,1,{count+len(eligible)},0',1)+extra
        edit.replace(before,after,'Batch receiver-domain dispatch:'+str(tid))
        changed.append(dict(id=tid,resolved_method=uid,old_rows=count,new_rows=count+len(eligible),
            appended_receiver_types=[g['type_id']for g in eligible]))
    require(seen_sams=={g['type_id']for g in records},'Every new SAM needs an actual exact dispatch table')
    edit.externs(imports);return changed


def append_dispatch(edit,namespace,records,summary,N,proof,*,current_units=None):
    if current_units is None:
        parent=N.read(namespace['parent']);metadata=N.read(parent['metadata_candidate'])
        current_units={u['role']:u for u in metadata['units']}
    owner=current_units['mhn-method-pool-and-original-services']
    source=N.checked(owner['assembly']).read_text(encoding='utf8')
    ranges=source.split('mhmm_class_method_ranges LABEL DWORD\n',1)[1].split('ALIGN 4\nmhmm_method_facts LABEL BYTE\n',1)[0].splitlines()
    declarations={}
    for value in proof['original_classes']:
        cid=value['type_id'];blob=checked(value['class_file']).read_bytes();raw=V.I.Source(blob)
        require(raw.name==value['name'],'Exact original dispatch Class name')
        first,count=map(int,re.fullmatch(r' DWORD (\d+),(\d+)',ranges[cid]).groups())
        require(count==len(raw.methods),'Actual original method range and Class declaration count')
        for i,m in enumerate(raw.methods):declarations[first+i]=dict(m,UID=first+i,holder=cid)
    with zipfile.ZipFile(N.checked(N.artifact(summary['dispatch']['index']['path'])))as z:
        tables=[json.loads(line)for line in z.open('tables.jsonl')]
    return append_dispatch_rows(edit,records,declarations,tables,proof)


def runtime_source():
    """One bounded clone of the mature19-role projector, complete literal inverse."""
    old=inspect.getsource(D.project_units);new=old;edits=[]
    changes=[("captured=namespace.get('definition_profile')==C.PROFILE","captured=True"),
        ("fmap_tail=''.join(f' QWORD OFFSET boom_batch_field_record{f[\"id\"]}\\n'if g.get('definition_profile')==C.PROFILE else' QWORD 0\\n'for g in slots for f in C.fields(g))",
         "fmap_tail=''.join(f' QWORD OFFSET boom_batch_field_record{f[\"id\"]}\\n'for g in slots for f in C.fields(g))"),
        ("    if captured:\n        e.replace('\\nEND\\n',C.fmap_assembly(slots)+'\\nEND\\n','Source-proven captured FMAP records/callbacks')\n        if 'EXTERN boom_field_address:PROC\\n'not in e.text:\n            fmap_prefix='EXTERN boom_field_address:PROC\\n';e.text=fmap_prefix+e.text;e.extern_prefix=fmap_prefix+e.extern_prefix\n",
         "    e.externs(f'boom_batch_field_record{f[\"id\"]}'for g in slots for f in C.fields(g))\n"),
        ("[namespace['lookup_type']]*COUNT","ACCESS_ALIASES(slots)"),
        ("lookup_type=namespace['lookup_type']","lookup_types=[g['contract']['host']['class_id']for g in slots]")]
    for before,after in changes:
        require(new.count(before)==1,'Exact batch runtime19 Source seam');new=new.replace(before,after,1);edits.append(dict(before=before,after=after))
    restored=new
    for row in reversed(edits):restored=restored.replace(row['after'],row['before'],1)
    require(restored==old,'Complete mature runtime19 projector Source inverse')
    return new,dict(edits=edits,complete_old_projector_source_inverse=True,projector_invocations=1)


def project_units(summary,prefix,prior,namespace,class_blobs,current_units,normal_proof,*,raw_reader=None,progress=None):
    require(namespace['schema']==SCHEMA and namespace['all_slots']==prior['all_slots']and namespace['templates']==prior['templates']and
        namespace['all_normal_additions'][:len(prior_normals(prior))]==prior_normals(prior)and not namespace['slots'],
        'Complete prior ordinary/HCD lineage retained')
    ledger(prefix,prior);new=namespace['new_normal_additions']
    require(namespace['all_normal_additions']==prior_normals(prior)+new and
        namespace['normal_additions']==namespace['all_normal_additions']and
        namespace['definition_capacity']==prior['definition_capacity']and
        namespace['total_definition_root_cells']==prior['total_definition_root_cells'],
        'Whole new batch and prior ordinary/HCD views must agree')
    require(new and len(new)==len(class_blobs),'Nonempty complete new batch Class inputs')
    cid,uid,fid=(prior[k]for k in('type_capacity','method_capacity','field_capacity'))
    for g,blob in zip(new,class_blobs):normal_record(g,blob,cid,uid,fid);cid+=1;uid+=3;fid+=len(g['layout']['fields'])
    require((cid,uid,fid)==(namespace['type_capacity'],namespace['method_capacity'],namespace['field_capacity']),
        'Exact total batch capacity deltas')
    records=metadata_records(new,class_blobs)
    for g in records:
        fact=normal_proof['per_record'][str(g['type_id'])]
        require(fact['host_type_id']==g['contract']['host']['class_id']and fact['interface_type_id']==g['contract']['interface']['class_id']and
            fact['type_ids']['Ljava/lang/Object;']==g['object_constructor']['class_id'],'Each record original host/interface/type facts')
        constructor_types(g,normal_proof)
    historical=retained_after_prefix(prior)
    effective=copy.deepcopy(prefix);effective['generated'].extend(copy.deepcopy([g for _,g in historical]))
    for kind,key in(('types','type_capacity'),('fields','field_capacity'),('methods','method_capacity')):
        require(namespace['old_'+key]==prior[key],'Current capacity join');effective['appended_ranges'][kind][1]=prior[key]
    units=current_units if isinstance(current_units,dict)else{u['role']:u for u in current_units}
    require(set(ROLES)<=set(units),'All19 current Source roles')
    def prepare(*args,prior_ordinary=None):
        require(prior_ordinary is None,'Batch preparation already includes the complete prior ordinary ledger')
        return dict(summary=summary,prefix=effective,prior_slots=[g for _,g in historical],
            slots=records,units=units,blob=class_blobs[0],raw=V.I.Source(class_blobs[0])),\
            dict(types=prior['type_capacity'],fields=prior['field_capacity'],methods=prior['method_capacity'])
    def field_inputs(summary_input,prefix_input,unused,reader):
        # Reuse the current mixed-ledger reader for retained scalar/reference
        # captures. The new batch still passes normal_record's reference rule.
        return D._field_inputs(summary_input,prefix_input,[g for _,g in historical],reader)
    helpers=types.SimpleNamespace(PROFILE=D.C.PROFILE,fields=fields,constructor_count=D.C.constructor_count,
        append_dispatch=lambda e,n,s,su,N,*,current_units=None:append_dispatch(e,n,s,su,N,normal_proof,current_units=current_units),
        append_constructors=lambda e,n,s,o,c,N:append_constructors(e,n,s,o,c,N,normal_proof),
        append_constructor_invoke=append_constructor_invoke,
        append_constructor_sites=lambda e,s,o,N:append_constructor_sites(e,s,o,N,normal_proof))
    text,inverse=runtime_source();scope=dict(D.__dict__,_prepare=prepare,_field_inputs=field_inputs,_append_static_fields=append_normal_fields,
        C=helpers,ACCESS_ALIASES=access_aliases)
    exec(compile(text,str(Path(__file__).resolve()),'exec'),scope)
    plans,model=scope['project_units'](summary,prefix,prior['all_slots'],namespace,class_blobs[0],units,
        raw_reader=raw_reader,progress=progress)
    require(tuple(p['role']for p in plans)==ROLES,'Exactly19 plans from one mature projector invocation')
    model.update(scope='one ordinary batch over interleaved prior global occupancy',new_definitions=0,new_HCD_slots=0,new_HCD_templates=0,
        retained_HCD_slots=len(prior['all_slots']),retained_prior_ordinary=len(prior_normals(prior)),new_ordinary_classes=len(records),
        new_ordinary_methods=sum(len(g['methods'])for g in records),Java_Code_emitted=False,native_or_Java_Code_emitted=False,
        native_metadata_callback_count=0,new_Code_units_own_TYPE_LOUT_SALC_FMAP=True,
        new_failure_root_spans=namespace['new_failure_root_spans'],failure_root_physical_registration_pending=True,
        UFMP_name_units_added=namespace['name_units']-namespace['old_name_units'],
        JCLS_names=[dict(type_id=g['type_id'],text=g['runtime_class_name'],UTF16_units=len(g['runtime_class_name'].encode('utf-16-le'))//2)for g in records],
        Source_inverse=inverse,projector_invocations=1,whole_graph_admission=False)
    return plans,model
