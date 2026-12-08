"""Current compiler/input and inherited-address-map gates for generated Code.

An old compiler receipt is not a current code-generation proof merely because
its captured Class bytes or IDs still match. Metadata eligibility likewise
does not establish that the emitted instructions use the inherited field map.
"""
import copy
import re


def need(value,message):
    if not value:raise ValueError(message)


def require_current_compiler(build,expected_inputs,artifact):
    need(build.get('verified')is True and build.get('all_processes_hidden_and_captured')is True and
        build.get('inputs_before_after_equal')is True and build.get('game_runtime_built')is False,
        'Verified build-time compiler, not a game runtime, required')
    sources=build['library_Source'];by_path={r['path'].casefold():r for r in sources}
    expected={r['path'].casefold():r for r in expected_inputs}
    need(len(by_path)==len(sources)==len(expected_inputs)==len(expected)and by_path==expected,
        'Complete exact current compiler input set required')
    for ref in [*sources,build['tool']]:
        need(artifact(ref['path'])==ref,'Changed compiler source or binary: '+ref['path'])
    stages={r['stage']:r for r in build['runs']}
    need({'test-source','test-emitter','build'}<=stages.keys()and
        all(stages[s]['exit_code']==0 and stages[s]['CreateNoWindow']is True for s in('test-source','test-emitter','build')),
        'Current compiler tests and successful actual hidden build required')
    return dict(verified=True,tool=build['tool'],compiler_input_count=len(sources),current_inputs_equal=True,
        stale_receipts_accepted=False,game_runtime_built=False)


def inherited_metadata(previous,binding,record,field_map_source,class_range_source):
    need(binding['kind']=='InstanceField'and record['hidden']is False and
        record['definition_profile']=='ordinary-generated-named-Class-v1',
        'Ordinary named generated inherited-field source required')
    field=previous['field'];fid=binding['field_id'];holder=binding['holder'];slot=binding['declared_slot'];typ=record['type_id']
    for key in('field_id','holder','declared_slot','offset','storage_bytes'):
        need(field[key]==binding[key],'Original inherited metadata '+key+' differs')
    inherited=[r for r in record['inherited_fields']if(r['member']['owner'],r['member']['index'])==(holder,slot)]
    need(len(inherited)==1 and inherited[0]['reference']and inherited[0]['offset']==binding['offset']and
        inherited[0]['storage_bytes']==binding['storage_bytes']==8 and field['protected_receiver']==typ,
        'Exact subclass, original inherited reference field and physical width required')
    label='boom_java_unsafe_field_ranges LABEL DWORD\n'
    need(class_range_source.count(label)==1,'One complete actual field-ID range directory required')
    lines=class_range_source.split(label,1)[1].splitlines();need(holder<len(lines),'Original holder range absent')
    match=re.fullmatch(r' DWORD (\d+),(\d+)',lines[holder]);need(match is not None,'Exact holder field range required')
    first,count=map(int,match.groups());need(slot<count and first+slot==fid,'Current actual original field ID differs')
    header=re.findall(r'(?m)^boom_batch_field_record'+str(fid)+r' DWORD 0464D4150h,1,(\d+),8,1,0\n QWORD OFFSET boom_batch_field_rows'+str(fid)+r'\n',field_map_source)
    need(len(header)==1,'Unique actual inherited reference FMAP required')
    rows_label=f'boom_batch_field_rows{fid} LABEL DWORD\n';need(field_map_source.count(rows_label)==1,'Unique complete actual receiver directory required')
    text=field_map_source.split(rows_label,1)[1].split('.code\n',1)[0];rows=[]
    for line in text.splitlines():
        row=re.fullmatch(r' DWORD (\d+),(\d+)',line);need(row is not None,'Complete receiver/offset rows required');rows.append(tuple(map(int,row.groups())))
    need(len(rows)==int(header[0])and [r[0]for r in rows]==sorted({r[0]for r in rows})and
        (holder,binding['offset'])in rows and (typ,binding['offset'])in rows,
        'Actual original holder and generated subclass must both be admitted receivers')
    mapper=f'boom_field_map{fid} PROC\n lea r8,boom_batch_field_record{fid}\n lea r9,boom_runtime_type_map\n jmp boom_field_address\nboom_field_map{fid} ENDP'
    need(field_map_source.count(mapper)==1,'Actual checked runtime field mapper required')
    need(field.get('address_map_id',fid)==fid,'Existing field-map identity cannot be substituted')
    result=copy.deepcopy(previous);result['field']['address_map_id']=fid
    return result,dict(verified=True,field_id=fid,holder=holder,protected_receiver=typ,offset=binding['offset'],
        actual_receiver_rows=rows,original_field_identity_and_offset_unchanged=True,actual_map_contains_subclass=True,
        emitted_use_of_map_still_required=True,Native_executed=False)


def assembly_envelope(emission):
    body=emission['assembly'];need(body==''.join(m['assembly']for m in emission['methods']),'Complete fresh compiler method emission required')
    defined=set(re.findall(r'(?m)^[ \t]*(boom_\w+)(?::|[ \t]+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE)\b)',body))
    imports=sorted(set(re.findall(r'\bboom_\w+\b',body))-defined)
    procs=set(re.findall(r'(?m)^[ \t]*(?:call|jmp)[ \t]+(boom_\w+)\b',body))&set(imports)
    exports=[label for m in emission['methods']for label in(f"boom_m{m['method_uid']}",f"boom_m{m['method_uid']}_body")]
    need(len(exports)==len(set(exports)),'Unique actual method entry and body IDs required')
    text='option casemap:none\n'+''.join(f'EXTERN {name}:{"PROC"if name in procs else"BYTE"}\n'for name in imports)+''.join(f'PUBLIC {name}\n'for name in exports)+'.code\n'+body+'END\n'
    return text,dict(imports=imports,exports=exports,original_methods=len(emission['methods']))
