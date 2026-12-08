"""Source-owned DIRECT interface lists for the fixed-image assembly runtime.

The caller qualifies raw Classfiles, loader resolution, the canonical Class[]
type and the current namespace. Redefinition/new classes require reprojection.
Unsupported source rows remain explicit; they never become empty interfaces.
"""
import hashlib


def project(class_row,raw,original_methods):
    if(class_row['name'],class_row['origin']['loader'],class_row['origin']['source_id'])!=('java/lang/Class','bootstrap','jdk:java.base'):
        raise ValueError('Original bootstrap java.lang.Class required')
    sha=hashlib.sha256(raw).hexdigest()
    if sha!=class_row['origin']['sha256']:raise ValueError('Original Class bytes changed')
    owner,methods=original_methods(raw)
    if owner!=class_row['name']or len(methods)!=len(class_row['method_ids']):raise ValueError('Original method inventory differs')
    rows=[(uid,m)for uid,m in zip(class_row['method_ids'],methods)if(m['name'],m['descriptor'])==('getInterfaces0','()[Ljava/lang/Class;')]
    if len(rows)!=1:raise ValueError('Unique original interface native required')
    uid,m=rows[0]
    if m['access']!=0x102 or m['code']is not None:raise ValueError('Private instance native changed')
    return dict(method=uid,class_id=class_row['id'],owner=owner,class_sha256=sha,name=m['name'],descriptor=m['descriptor'],access=m['access'],operation=0)


def resolve_direct(source,loader,lookup,class_by_id):
    """Resolve only declared interfaces; inherited/transitive lists are wrong."""
    result=[]
    for name in source.interfaces:
        ident=lookup(loader,name)
        if ident is None:raise ValueError('Unresolved direct interface: '+name)
        row=class_by_id.get(ident)
        if row is None or row['name']!=name or not row['access']&0x200:raise ValueError('Resolved target is not the declared interface')
        if ident in result:raise ValueError('Duplicate direct interface')
        result.append(ident)
    return result


def directory(type_capacity,records):
    if type(type_capacity)is not int or not 0<type_capacity<=0x100000:raise ValueError('Invalid type capacity')
    rows=[None]*type_capacity;ids=[];sources=[]
    for ident,interfaces,origin in records:
        if type(ident)is not int or not 0<=ident<type_capacity or rows[ident]is not None:raise ValueError('Duplicate or invalid type identity')
        if not isinstance(origin,dict)or not origin:raise ValueError('Qualified interface source required')
        if interfaces is None:
            if not origin.get('unavailable_reason'):raise ValueError('Explicit unsupported reason required')
            rows[ident]=(0,0,0)
        else:
            if not isinstance(interfaces,list)or len(interfaces)>65535 or any(type(i)is not int or not 0<=i<type_capacity for i in interfaces)or len(interfaces)!=len(set(interfaces)):
                raise ValueError('Invalid ordered direct interfaces')
            rows[ident]=(1,len(interfaces),len(ids));ids.extend(interfaces)
        sources.append(dict(type_id=ident,interfaces=interfaces,origin=origin))
    if any(row is None for row in rows):raise ValueError('Complete type source coverage required')
    return rows,ids,sources


def render(native,rows,ids,class_array_id,kernel,native_adapter):
    if(native['name'],native['descriptor'],native['access'],native['operation'])!=('getInterfaces0','()[Ljava/lang/Class;',0x102,0):raise ValueError('Exact projected native required')
    if not rows or type(class_array_id)is not int or not 0<=class_array_id<len(rows):raise ValueError('Canonical Class[] identity required')
    if len(ids)>0xffffffff or any(type(i)is not int or not 0<=i<len(rows)for i in ids):raise ValueError('Invalid interface IDs')
    for state,count,start in rows:
        if any(type(v)is not int or v<0 for v in(state,count,start))or state not in(0,1)or count>65535 or start+count>len(ids)or(state==0 and(count or start)):
            raise ValueError('Invalid interface row')
    pool='boom_class_interfaces_pool';service='boom_class_interfaces_service';array='boom_t'+str(class_array_id)
    procs={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',service};data={pool,'boom_trace_pool','boom_class'+str(native['class_id']),'boom_trace_method'+str(native['method'])}
    adapter='OPTION CASEMAP:NONE\n'+''.join('EXTERN '+n+':'+('PROC'if n in procs else'BYTE')+'\n'for n in sorted(procs|data))
    adapter+=f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n"+native_adapter(native['method'],native['class_id'],pool,service,0)+'\nEND\n'
    body='OPTION CASEMAP:NONE\nEXTERN boom_heap_ptr:QWORD\nEXTERN boom_java_class_pool:BYTE\nEXTERN '+array+':BYTE\n.const\nALIGN 8\nPUBLIC '+pool+'\n'
    body+=pool+f' DWORD 043464943h,1,80,{len(rows)}\n QWORD OFFSET boom_class_interfaces_rows,OFFSET boom_java_class_pool,OFFSET boom_heap_ptr,OFFSET {array},OFFSET boom_class_interfaces_ids\n DWORD {len(ids)},16,{class_array_id},0\n QWORD 0\n'
    body+='ALIGN 8\nboom_class_interfaces_rows LABEL BYTE\n'
    for state,count,start in rows:body+=f' DWORD {state},{count}\n QWORD {start}\n'
    body+='boom_class_interfaces_ids LABEL DWORD\n'
    for start in range(0,len(ids),16):body+=' DWORD '+','.join(str(i)for i in ids[start:start+16])+'\n'
    if not ids:body+=' DWORD 0\n'
    body+=kernel+'\nEND\n'
    return {'class-interfaces-native':adapter,'class-interfaces-service':body},dict(native=native,type_capacity=len(rows),interface_entries=len(ids),unavailable_types=sum(row[0]==0 for row in rows),pool_ABI=1,pool_bytes=80,row_bytes=16,class_array_type=class_array_id,only_direct_interfaces=True,declaration_order_preserved=True,fresh_typed_Class_array_per_call=True,canonical_Class_elements=True,represented_Class_initialized=False,new_persistent_roots=[],automatic_GC_retry=False)
