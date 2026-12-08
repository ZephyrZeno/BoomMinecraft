"""Raw sealed-class native metadata; public filtering remains original Java Code.

This fixed-image projection records original attribute CP indices and the
defining-loader resolution for every candidate. A known unsupported runtime
type is an explicit gap, never a fabricated empty result. New definitions and
classpath changes invalidate the projection.
"""
import hashlib


def project(class_row,raw,original_methods):
    if(class_row['name'],class_row['origin']['loader'],class_row['origin']['source_id'])!=('java/lang/Class','bootstrap','jdk:java.base'):
        raise ValueError('Original bootstrap java.lang.Class required')
    sha=hashlib.sha256(raw).hexdigest()
    if sha!=class_row['origin']['sha256']:raise ValueError('Original Class bytes changed')
    owner,methods=original_methods(raw)
    if owner!=class_row['name']or len(methods)!=len(class_row['method_ids']):raise ValueError('Original method inventory differs')
    rows=[(uid,m)for uid,m in zip(class_row['method_ids'],methods)if(m['name'],m['descriptor'])==('getPermittedSubclasses0','()[Ljava/lang/Class;')]
    if len(rows)!=1:raise ValueError('Unique original sealed native required')
    uid,m=rows[0]
    if m['access']!=0x102 or m['code']is not None:raise ValueError('Private instance native changed')
    return dict(method=uid,class_id=class_row['id'],owner=owner,class_sha256=sha,name=m['name'],descriptor=m['descriptor'],access=m['access'],operation=0)


def attribute(source):
    attrs=[body for name,body in source.attrs if name=='PermittedSubclasses']
    if len(attrs)>1:raise ValueError('Duplicate PermittedSubclasses')
    if not attrs:return None
    body=attrs[0]
    if len(body)<2:raise ValueError('Truncated permitted subclass count')
    count=int.from_bytes(body[:2],'big')
    if len(body)!=2+count*2:raise ValueError('Permitted subclass payload length differs')
    result=[]
    for at in range(2,len(body),2):
        cp=int.from_bytes(body[at:at+2],'big')
        if not 0<cp<len(source.cp)or source.cp[cp]is None or source.cp[cp][0]!=7:raise ValueError('Permitted subclass is not a CONSTANT_Class')
        result.append(dict(constant=cp,name=source.class_name(cp)))
    return result


def resolve(source,loader,lookup,class_by_id,available):
    """Do not apply the Java wrapper's direct-subtype predicate in this native."""
    entries=attribute(source)
    if entries is None:return None,[]
    resolved=[];proof=[]
    for entry in entries:
        name=entry['name']
        if name.startswith('['):proof.append(dict(entry,status='non-instance-array'));continue
        ident=lookup(loader,name)
        if ident is None:proof.append(dict(entry,status='missing-from-locked-classpath'));continue
        row=class_by_id.get(ident)
        if row is None or row['name']!=name:raise ValueError('Resolved permitted name identity differs')
        if ident not in available:raise ValueError('Known permitted class has no admitted runtime TYPE: '+name)
        resolved.append(ident);proof.append(dict(entry,status='resolved-instance',type_id=ident,origin=row['origin']))
    return resolved,proof


def directory(type_capacity,records):
    if type(type_capacity)is not int or not 0<type_capacity<=0x100000:raise ValueError('Invalid type capacity')
    rows=[None]*type_capacity;ids=[];sources=[]
    for ident,state,subclasses,origin in records:
        if type(ident)is not int or not 0<=ident<type_capacity or rows[ident]is not None:raise ValueError('Duplicate or invalid type identity')
        if not isinstance(origin,dict)or not origin:raise ValueError('Qualified subclass source required')
        if type(state)is not int or state not in(0,1,2):raise ValueError('Explicit absent/sealed/unsupported state required')
        if state==0:
            if not origin.get('unavailable_reason')or subclasses is not None:raise ValueError('Unsupported row requires its reason')
            rows[ident]=(0,0,0)
        elif state==1:
            if subclasses is not None:raise ValueError('Absent attribute must return NULL')
            rows[ident]=(1,0,0)
        else:
            if not isinstance(subclasses,list)or len(subclasses)>65535 or any(type(i)is not int or not 0<=i<type_capacity for i in subclasses):raise ValueError('Invalid resolved subclass list')
            # Preserve native CP order and duplicates; public Java owns filtering.
            rows[ident]=(2,len(subclasses),len(ids));ids.extend(subclasses)
        sources.append(dict(type_id=ident,state=state,subclasses=subclasses,origin=origin))
    if any(row is None for row in rows):raise ValueError('Complete type source coverage required')
    return rows,ids,sources


def render(native,rows,ids,class_array_id,kernel,native_adapter):
    if(native['name'],native['descriptor'],native['access'],native['operation'])!=('getPermittedSubclasses0','()[Ljava/lang/Class;',0x102,0):raise ValueError('Exact projected native required')
    if not rows or type(class_array_id)is not int or not 0<=class_array_id<len(rows):raise ValueError('Canonical Class[] identity required')
    if len(ids)>0xffffffff or any(type(i)is not int or not 0<=i<len(rows)for i in ids):raise ValueError('Invalid resolved subclass IDs')
    for state,count,start in rows:
        if any(type(v)is not int or v<0 for v in(state,count,start))or state not in(0,1,2)or count>65535 or start+count>len(ids)or(state!=2 and(count or start)):
            raise ValueError('Invalid subclass row')
    pool='boom_class_permitted_subclasses_pool';service='boom_class_permitted_subclasses_service';array='boom_t'+str(class_array_id)
    procs={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',service};data={pool,'boom_trace_pool','boom_class'+str(native['class_id']),'boom_trace_method'+str(native['method'])}
    adapter='OPTION CASEMAP:NONE\n'+''.join('EXTERN '+n+':'+('PROC'if n in procs else'BYTE')+'\n'for n in sorted(procs|data))
    adapter+=f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n"+native_adapter(native['method'],native['class_id'],pool,service,0)+'\nEND\n'
    body='OPTION CASEMAP:NONE\nEXTERN boom_heap_ptr:QWORD\nEXTERN boom_java_class_pool:BYTE\nEXTERN '+array+':BYTE\n.const\nALIGN 8\nPUBLIC '+pool+'\n'
    body+=pool+f' DWORD 043535043h,1,80,{len(rows)}\n QWORD OFFSET boom_class_permitted_subclasses_rows,OFFSET boom_java_class_pool,OFFSET boom_heap_ptr,OFFSET {array},OFFSET boom_class_permitted_subclasses_ids\n DWORD {len(ids)},16,{class_array_id},0\n QWORD 0\n'
    body+='ALIGN 8\nboom_class_permitted_subclasses_rows LABEL BYTE\n'
    for state,count,start in rows:body+=f' DWORD {state},{count}\n QWORD {start}\n'
    body+='boom_class_permitted_subclasses_ids LABEL DWORD\n'
    for start in range(0,len(ids),16):body+=' DWORD '+','.join(str(i)for i in ids[start:start+16])+'\n'
    if not ids:body+=' DWORD 0\n'
    body+=kernel+'\nEND\n'
    return {'class-permitted-subclasses-native':adapter,'class-permitted-subclasses-service':body},dict(native=native,type_capacity=len(rows),resolved_entries=len(ids),unavailable_types=sum(row[0]==0 for row in rows),sealed_types=sum(row[0]==2 for row in rows),pool_ABI=1,pool_bytes=80,row_bytes=16,class_array_type=class_array_id,attribute_absence_is_NULL=True,present_empty_is_fresh_Class_array=True,native_does_not_filter_direct_subtypes=True,public_Java_filter_and_security_unchanged=True,canonical_Class_elements=True,represented_Class_initialized=False,new_persistent_roots=[],automatic_GC_retry=False)
