"""Source-bound Unsafe allocation pool and existing-RTYP row index.

All executable behavior remains in the separate ASM service. This module never
creates a Class/layout/initializer/constructor, native UID or managed root.
"""
import hashlib
import re

def require(value,message):
    if not value:raise ValueError(message)

def symbol(value):
    require(isinstance(value,str)and re.fullmatch('[A-Za-z_][A-Za-z_0-9]*',value)is not None,'Explicit assembler symbol required')
    return value

def runtime_rows(text,*,row_count,type_capacity,rows_symbol):
    """Read the complete existing four-line Row40 span with no partial regex."""
    marker=symbol(rows_symbol)+' LABEL BYTE\n'
    require(text.count(marker)==1,'Unique actual runtime row span required')
    start=text.index(marker)+len(marker);lines=text[start:].splitlines(keepends=True)
    require(0<row_count<=1048576 and 0<type_capacity<=1048576 and len(lines)>=4*row_count,'Bounded complete runtime rows required')
    rows=[];position=0;seen=set()
    for ordinal in range(row_count):
        a,b,c,d=lines[4*ordinal:4*ordinal+4]
        tag=re.fullmatch(r' QWORD (OFFSET ([A-Za-z_][A-Za-z_0-9]*)|([0-9]+)),OFFSET boom_t([0-9]+)\n',a)
        ident=re.fullmatch(r' DWORD ([0-9]+),([0-9]+)\n',b)
        payload=re.fullmatch(r' QWORD ([0-9]+)\n',c)
        refs=re.fullmatch(r' DWORD ([0-9]+),([0-9]+)\n',d)
        require(tag is not None and ident is not None and payload is not None and refs is not None,'Actual Row40 source shape differs')
        tid,kind=map(int,ident.groups());size=int(payload[1]);refcount,shift=map(int,refs.groups())
        require(tid==int(tag[4]) and tid<type_capacity and tid not in seen and kind in (0,1,2),'Runtime TypeID ownership/kind differs')
        tag_symbol=tag[2];primitive_tag=None if tag[3]is None else int(tag[3])
        if kind==0:
            require(tag_symbol=='boom_layout'+str(tid) and primitive_tag is None and shift==0 and refcount*8<=size,
                'Normal row must retain its original LOUT tag and reference prefix')
        elif kind==1:
            require(tag_symbol is None and primitive_tag in range(260,268) and size==refcount==0 and 0<=shift<=3,
                'Primitive-array row differs')
        else:
            require(tag_symbol=='boom_t'+str(tid) and primitive_tag is None and size==refcount==0 and shift==3,
                'Reference-array row differs')
        rows.append(dict(tag_symbol=tag_symbol,primitive_tag=primitive_tag,type_id=tid,kind=kind,payload_bytes=size,
            reference_prefix=refcount,shift=shift))
        seen.add(tid);position+=len(a)+len(b)+len(c)+len(d)
    require(''.join(lines[4*row_count:]).strip()=='END','Unexpected data after the complete actual Row40 span')
    return rows,dict(start=start,end=start+position,bytes=position,SHA256=hashlib.sha256(text[start:start+position].encode()).hexdigest())

def project(rows,*,type_capacity,source_epoch,namespace_token,ABI,pointers,type_IDs,missing_layout_type_IDs=()):
    require(ABI['pool_symbol']=='boom_unsafe_allocate_instance_pool' and ABI['pool_magic']==0x50494155 and
        ABI['pool_abi']==1 and ABI['pool_bytes']==192,'Explicit frozen UAIP192 contract required')
    require(type(type_capacity)is int and 0<type_capacity<=1048576 and 0<source_epoch<2**64 and 0<namespace_token<2**64,
        'Explicit fixed namespace required')
    required_offsets=list(range(16,152,8));require(set(pointers)==set(required_offsets),'Every UAIP pointer field must be explicit')
    require(set(type_IDs)=={'Unsafe','Class','InstantiationException','IllegalAccessException'} and
        len(set(type_IDs.values()))==4 and all(type(i)is int and 0<=i<type_capacity for i in type_IDs.values()),
        'Distinct original canonical classes required')
    pointers={int(offset):symbol(name)for offset,name in pointers.items()}
    require(pointers[56]=='boom_unsafe_allocate_instance_index' and pointers[64]=='boom_layout'+str(type_IDs['Unsafe']) and
        pointers[80]=='boom_class'+str(type_IDs['InstantiationException']) and pointers[88]=='boom_layout'+str(type_IDs['InstantiationException']) and
        pointers[112]=='boom_class'+str(type_IDs['IllegalAccessException']) and pointers[120]=='boom_layout'+str(type_IDs['IllegalAccessException']),
        'Original layout/descriptor TypeID differs; constructors are not allocation identities')
    index=[None]*type_capacity;seen=set();normal=0
    for ordinal,row in enumerate(rows):
        tid=row['type_id'];require(type(tid)is int and 0<=tid<type_capacity and tid not in seen,'Duplicate or out-of-range runtime TypeID')
        seen.add(tid);require(row['kind']in (0,1,2),'Unknown runtime row kind')
        if row['kind']==0:
            require(row['tag_symbol']=='boom_layout'+str(tid) and row['primitive_tag']is None and row['shift']==0 and
                row['reference_prefix']>=0 and row['reference_prefix']*8<=row['payload_bytes'],'Invalid original normal allocation layout')
            index[tid]=ordinal*40;normal+=1
    require(not any(index[i]is not None for i in missing_layout_type_IDs),'A source-unprovided layout was promoted to allocation ready')
    return dict(schema='source_bound_UAIP192_existing_runtime_index_v1',pool_symbol=ABI['pool_symbol'],index_symbol=pointers[56],
        rows_symbol='boom_batch_runtime_rows',type_capacity=type_capacity,source_epoch=source_epoch,namespace_token=namespace_token,
        pointer_fields=pointers,type_IDs=dict(type_IDs),allocation_policy=1,index=index,normal_runtime_rows=normal,
        omitted_nonobject_or_missing_index_slots=type_capacity-normal,original_runtime_row_count=len(rows),
        no_new_layout_flags_initializer_constructor_UID_or_root=True,Class_initialization_pending_preserved_by_runtime=True,
        original_Java_or_native_methods_made_callable=False)

def assembly(model):
    """Render pointers to existing rows, never copied layouts or initialized state."""
    p={int(k):symbol(v)for k,v in model['pointer_fields'].items()};index=model['index']
    require(len(index)==model['type_capacity'] and model['allocation_policy']==1,'Immutable exact index/policy required')
    imports=sorted((set(p.values())-{model['index_symbol']})|{model['rows_symbol']})
    text=['option casemap:none',*['EXTERN '+name+':BYTE'for name in imports],'.const','ALIGN 8',
        'PUBLIC '+model['pool_symbol'],'PUBLIC '+model['index_symbol'],
        model['pool_symbol']+' DWORD 1346978133,1,192,'+str(model['type_capacity']),
        ' QWORD '+','.join('OFFSET '+p[offset]for offset in range(16,152,8)),
        ' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token']),
        ' DWORD '+','.join(map(str,[model['type_IDs'][key]for key in ('Unsafe','Class','InstantiationException','IllegalAccessException')]))+',1,0',
        model['index_symbol']+' LABEL QWORD']
    text += [' QWORD 0' if offset is None else ' QWORD OFFSET '+model['rows_symbol']+'+'+str(offset)for offset in index]
    text+=['END','']
    return '\n'.join(text),imports
