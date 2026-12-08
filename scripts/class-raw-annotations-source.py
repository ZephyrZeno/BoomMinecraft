"""Project immutable Classfile annotations into a fixed-image ASM native provider.

Callers qualify Classfile origins, loader identity and current type IDs, then seal
the resulting directory together with the actual JCLS and heap. New definitions
or retransformation require reprojection; unknown rows never mean absent.
"""
import hashlib


def attribute(source):
    """Preserve attribute presence and every raw byte, including constant indexes."""
    rows=[body for name,body in source.attrs if name=='RuntimeVisibleAnnotations']
    if len(rows)>1:raise ValueError('Duplicate class RuntimeVisibleAnnotations')
    return rows[0] if rows else None


def project(class_row,raw,original_methods):
    if (class_row['name'],class_row['origin']['loader'],class_row['origin']['source_id'])!=('java/lang/Class','bootstrap','jdk:java.base'):
        raise ValueError('Original bootstrap java.lang.Class required')
    sha=hashlib.sha256(raw).hexdigest()
    if sha!=class_row['origin']['sha256']:raise ValueError('Original Class bytes changed')
    owner,methods=original_methods(raw)
    if owner!=class_row['name']or len(methods)!=len(class_row['method_ids']):raise ValueError('Original method inventory differs')
    rows=[(uid,m)for uid,m in zip(class_row['method_ids'],methods)if(m['name'],m['descriptor'])==('getRawAnnotations','()[B')]
    if len(rows)!=1:raise ValueError('Unique raw annotation declaration required')
    uid,m=rows[0]
    if m['access']!=0x100 or m['code']is not None:raise ValueError('Instance native declaration changed')
    return dict(method=uid,class_id=class_row['id'],owner=owner,class_sha256=sha,name=m['name'],descriptor=m['descriptor'],access=m['access'],operation=0)


def directory(type_capacity,records):
    """records=(type_id, raw attribute or None, qualified source identity)."""
    if type(type_capacity)is not int or not 0<type_capacity<=0x7fffffff:raise ValueError('Invalid type capacity')
    rows=[None]*type_capacity;blob=bytearray();sources=[]
    for ident,payload,origin in records:
        if type(ident)is not int or not 0<=ident<type_capacity or rows[ident]is not None:raise ValueError('Duplicate or invalid type ID')
        if not isinstance(origin,dict)or not origin:raise ValueError('Qualified source identity required')
        if payload is not None and (not isinstance(payload,bytes)or len(payload)>0x7fffffff):raise ValueError('Invalid raw annotation bytes')
        present=payload is not None;offset=len(blob)if present else 0
        if present:blob.extend(payload)
        rows[ident]=(2 if present else 1,len(payload)if present else 0,offset)
        sources.append(dict(type_id=ident,origin=origin,present=present,length=len(payload)if present else 0,sha256=hashlib.sha256(payload).hexdigest()if present else None,blob_offset=offset))
    if any(row is None for row in rows):raise ValueError('Every runtime type must have qualified annotation provenance')
    return rows,bytes(blob),sources


def render(native,rows,blob,kernel,native_adapter):
    if(native['name'],native['descriptor'],native['access'],native['operation'])!=('getRawAnnotations','()[B',0x100,0):raise ValueError('Exact projected native required')
    if not rows or not isinstance(blob,bytes):raise ValueError('Complete annotation directory required')
    for state,length,offset in rows:
        if state not in (1,2)or min(length,offset)<0 or length>0x7fffffff or(state==1 and(length or offset))or(state==2 and offset+length>len(blob)):
            raise ValueError('Invalid annotation row')
    pool='boom_class_raw_annotations_pool';service='boom_class_raw_annotations_service'
    procs={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',service}
    data={pool,'boom_trace_pool','boom_class'+str(native['class_id']),'boom_trace_method'+str(native['method'])}
    adapter='OPTION CASEMAP:NONE\n'+''.join('EXTERN '+n+(':'+('PROC'if n in procs else'BYTE'))+'\n'for n in sorted(procs|data))
    adapter+=f"PUBLIC boom_m{native['method']}\nPUBLIC boom_m{native['method']}_native\n"+native_adapter(native['method'],native['class_id'],pool,service,0)+'\nEND\n'
    body='OPTION CASEMAP:NONE\nEXTERN boom_heap_ptr:QWORD\nEXTERN boom_java_class_pool:BYTE\n.const\nALIGN 8\nPUBLIC '+pool+'\n'
    body+=pool+f' DWORD 04E4E4152h,1,64,{len(rows)}\n QWORD OFFSET boom_class_raw_annotations_rows,OFFSET boom_java_class_pool,OFFSET boom_heap_ptr\n QWORD OFFSET boom_class_raw_annotations_bytes,{len(blob)}\n DWORD 16,0\n'
    body+='ALIGN 8\nboom_class_raw_annotations_rows LABEL BYTE\n'
    for state,length,offset in rows:body+=f' DWORD {state},{length}\n QWORD {offset}\n'
    body+='boom_class_raw_annotations_bytes LABEL BYTE\n'
    for start in range(0,len(blob),32):body+=' BYTE '+','.join(str(b)for b in blob[start:start+32])+'\n'
    if not blob:body+=' BYTE 0\n'
    body+=kernel+'\nEND\n'
    return {'class-raw-annotations-native':adapter,'class-raw-annotations-service':body},dict(type_capacity=len(rows),present_attributes=sum(r[0]==2 for r in rows),blob_bytes=len(blob),pool_ABI=1,pool_bytes=64,row_bytes=16,constant_pool_indexes_preserved=True,represented_Class_initialized=False,fresh_managed_byte_array_per_present_call=True,new_persistent_oop_roots=[],unknown_rows_rejected=True,native=native)
