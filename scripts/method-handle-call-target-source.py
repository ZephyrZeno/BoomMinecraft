"""Project immutable ordinary Java call entries from explicit source evidence.

This library selects no Java Code and provides no native implementation.
Ordinary reflection metadata remains authoritative; constructors retain their
separate existing RTCN/CI directory. All address strings are existing AOT
entry/diagnostic symbols with actual fixed-image ownership evidence.
"""
import hashlib
import json
import re


MAGIC=0x5443484d
POOL='boom_mhn_call_target_pool'
ROWS='boom_mhn_call_target_rows'


def require(value, message):
    if not value:
        raise ValueError(message)


def validate_selected_namespace(classes, source, method_capacity):
    """Reject selected-UID claims outside the explicit original namespace."""
    require(isinstance(source,dict) and isinstance(source.get('selected_methods'),dict),
            'Explicit selected method map required')
    seen=set()
    for key,row in source['selected_methods'].items():
        try:uid=int(key)
        except (TypeError,ValueError):raise ValueError('Invalid selected original MethodUID') from None
        require(not isinstance(key,bool) and str(uid)==str(key) and
                0<=uid<method_capacity and uid not in seen, 'Invalid/duplicate selected original MethodUID')
        seen.add(uid)
        require(isinstance(row,dict) and isinstance(row.get('class_id'),int) and
                0<=row['class_id']<len(classes), 'Selected method original Class unavailable')
        owner=classes[row['class_id']]
        require(uid in owner['method_ids'] and row.get('source_sha256')==owner['origin']['sha256'],
                'Selected UID/Class/source identity differs')


def project(classes, ranges, normal_rows, frames, source, ownership,
            diagnostic_rows, diagnostic_objects, epoch, namespace, method_capacity):
    require(len(classes)==len(ranges) and [c['id'] for c in classes]==list(range(len(classes))),
            'Original Class namespace is not dense')
    require(all(ranges[c['id']]==[c['method_ids'][0] if c['method_ids'] else 0,len(c['method_ids'])]
                for c in classes), 'Original ClassMethodRange8 differs')
    validate_selected_namespace(classes,source,method_capacity)
    selected={int(k):v for k,v in source['selected_methods'].items()}
    states=source['selected_classes']
    require(all(isinstance(c,dict) and 0<=c.get('class_id',-1)<len(classes) and
        c.get('source_sha256')==classes[c['class_id']]['origin']['sha256'] and
        c.get('name')==classes[c['class_id']]['name'] and c.get('access')==classes[c['class_id']]['access'] for c in states),
        'Selected original Class state identity differs')
    selected_classes={c['class_id'] for c in states}
    require(len(selected_classes)==len(states), 'Duplicate selected Class state')
    functions=source['selected_function_sha256']
    require(0<epoch<2**64 and 0<namespace<2**64, 'Explicit fixed epoch/namespace required')
    frame_ids=bytearray(method_capacity)
    selected_frames={}
    excluded_frame_counts=dict(constructor=0,class_initializer=0,Code0=0)
    for row in frames:
        uid=row['id']
        require(0<=uid<method_capacity and frame_ids[uid]==0, 'Frame identity is duplicate/outside original namespace')
        if row['code_sha256'] is None or row['code_length']==0:
            excluded_frame_counts['Code0']+=1
            continue
        frame_ids[uid]=1
        if row['name']=='<init>':excluded_frame_counts['constructor']+=1
        elif row['name']=='<clinit>':excluded_frame_counts['class_initializer']+=1
        if uid in selected:selected_frames[uid]=row
    diagnostics={r['symbol']:r for r in diagnostic_rows if
        re.fullmatch(r'boom_m[0-9]+',r.get('symbol','')) and
        r.get('kind') in ('unselected_method','method') and isinstance(r.get('method'),dict)}
    rows=[];ready=[];pending=[];gaps=[];seen=set();excluded=dict(native_or_abstract=0,Code0=0)
    expected_selected=set();source_digest=hashlib.sha256();previous=-1
    for ordinal,row in enumerate(normal_rows):
        uid=row['method'];owner=row['owner'];slot=row['slot']
        require(0<=owner<len(classes) and 0<=uid<method_capacity and uid not in seen,
                'Normal Method identity is duplicate/out of range')
        seen.add(uid)
        cls=classes[owner]
        require(0<=slot<len(cls['method_ids']) and cls['method_ids'][slot]==uid and
                ranges[owner][0]+slot==uid and row['source_sha256']==cls['origin']['sha256'],
                'Original normal Method/Class/declared-slot identity differs')
        require(row['name'] not in ('<init>','<clinit>'), 'Initializers cannot enter NMTH call domain')
        require(row['modifiers']==row['access']&0x1dff, 'Original recognized modifiers differ')
        if row['access']&0x500:
            excluded['native_or_abstract']+=1
            continue
        if not frame_ids[uid]:
            excluded['Code0']+=1
            continue
        require(uid>previous, 'Original method UID order differs')
        previous=uid
        state=0;entry=callback=None;name='boom_m'+str(uid);body=name+'_body'
        source_row=selected.get(uid)
        if source_row is not None:
            expected_selected.add(uid)
            fr=selected_frames.get(uid)
            require(fr is not None and fr['class_id']==owner and fr['class_sha256']==row['source_sha256'] and
                fr['name']==row['name'] and fr['descriptor']==row['descriptor'] and fr['access']==row['access'],
                'Selected ordinary method differs from original Frame/Class')
            require(source_row==dict(class_id=owner,name=row['name'],descriptor=row['descriptor'],
                code_sha256=fr['code_sha256'],source_sha256=row['source_sha256']),
                'Selected original Code identity differs')
            if owner not in selected_classes:reason='selected_Code_without_selected_Class'
            elif name not in functions or body not in functions:reason='selected_Code_has_no_real_entry_and_body_hash'
            else:
                require(all(isinstance(functions[n],str) and re.fullmatch('[0-9a-f]{64}',functions[n]) for n in (name,body)),
                        'Invalid source function hash')
                actual=ownership.get(name,[]);actual_body=ownership.get(body,[])
                require(len(actual)==len(actual_body)==1, 'Selected entry/body must each have one actual definition: '+name)
                require(actual[0][0] not in diagnostic_objects and actual_body[0][0] not in diagnostic_objects,
                        'Selected Code resolves to actual diagnostic object: '+name)
                state=1;entry=name;reason=None
                ready.append([uid,ordinal,fr['code_sha256'],functions[name],functions[body],actual[0],actual_body[0]])
        else:
            diag=diagnostics.get(name)
            actual=ownership.get(name,[])
            if diag is not None and len(actual)==1 and actual[0][0] in diagnostic_objects:
                original=diag['method']
                require(original['id']==uid and original['name']==row['name'] and
                    original['descriptor']==row['descriptor'] and diag['class_id']==owner and
                    diag['source_sha256']==row['source_sha256'], 'Stable pending diagnostic original identity differs')
                state=2;callback=name;reason=None
                pending.append([uid,ordinal,diag['id'],actual[0],original.get('code_sha256')])
            else:reason='original_Java_Code_not_selected_and_no_actual_registered_method_callback'
        if state==0:gaps.append([uid,reason])
        values=[uid,owner,row['modifiers'],state,entry,callback]
        rows.append(values)
        source_digest.update(json.dumps([ordinal,uid,owner,slot,row['name'],row['descriptor'],row['source_sha256'],
            row['access'],row['unavailable'],values],separators=(',',':')).encode()+b'\n')
    require(set(r[0] for r in ready)|set(g[0] for g in gaps if g[0] in expected_selected)==expected_selected,
            'Selected ordinary Code coverage differs')
    return dict(schema='mhn_raw_Java_call_target_source_v1',ABI=1,pool_bytes=128,row_bytes=32,
        magic=MAGIC,symbols=dict(pool=POOL,rows=ROWS,NMTH='boom_normal_method_pool',MHRM='boom_mhn_method_pool'),
        source_epoch=epoch,namespace_token=namespace,original_method_capacity=method_capacity,
        original_Class_count=len(classes),rows=rows,ready_source_facts=ready,pending_source_facts=pending,gaps=gaps,
        row_counts=dict(ready=len(ready),pending=len(pending),gap=len(gaps)),
        original_normal_method_records=len(seen),excluded_records=excluded,excluded_frame_counts=excluded_frame_counts,
        original_identity_and_Row32_digest=source_digest.hexdigest(),selected_ordinary_Code_count=len(expected_selected),
        selected_ordinary_Code_ready=len(ready),selected_Code_gaps=[g for g in gaps if g[0] in expected_selected],
        constructors_reuse_existing_CI=True,new_Java_fields=[],new_oop_roots=[],new_executable_Code=False,
        target_signature_or_access_admission=False,MethodHandle_execution_admission=False)


def render(model):
    require(model['schema']=='mhn_raw_Java_call_target_source_v1' and model['ABI']==1 and
            model['pool_bytes']==128 and model['row_bytes']==32,'Unknown call-target source ABI')
    rows=model['rows'];counts=model['row_counts'];last=-1;imports={'boom_normal_method_pool','boom_mhn_method_pool'}
    for uid,holder,mods,state,entry,pending in rows:
        require(last<uid<model['original_method_capacity'] and 0<=holder<model['original_Class_count'] and
            mods&~0x1dff==0 and state in (0,1,2), 'Invalid sorted Row32')
        require((entry,pending)==(None,None) if state==0 else
            entry=='boom_m'+str(uid) and pending is None if state==1 else
            entry is None and pending=='boom_m'+str(uid), 'Invalid entry/pending row domain')
        imports.update(v for v in (entry,pending) if v);last=uid
    require(counts=={name:sum(r[3]==state for r in rows) for name,state in [('ready',1),('pending',2),('gap',0)]},
            'Row counts differ')
    parts=['option casemap:none\n']
    parts.extend('EXTERN '+n+(':PROC\n' if re.fullmatch('boom_m[0-9]+',n) else ':BYTE\n') for n in sorted(imports))
    parts+=['.const\nALIGN 8\nPUBLIC '+POOL+'\nPUBLIC '+ROWS+'\n',
        f'{POOL} DWORD 05443484Dh,1,128,{len(rows)}\n',
        f' QWORD 0{model["source_epoch"]:X}h,0{model["namespace_token"]:X}h,OFFSET boom_normal_method_pool,OFFSET boom_mhn_method_pool,OFFSET {ROWS}\n',
        ' DWORD '+','.join(map(str,[model['original_method_capacity'],model['original_Class_count'],32,144,
            counts['ready'],counts['pending'],counts['gap'],0]))+'\n QWORD 0,0,0,0,0\n'+ROWS+' LABEL BYTE\n']
    for uid,holder,mods,state,entry,pending in rows:
        parts.append(f' DWORD {uid},{holder},{mods},{state}\n QWORD '+
            ','.join('OFFSET '+v if v else '0' for v in (entry,pending))+'\n')
    return ''.join(parts)+'END\n',sorted(imports)
