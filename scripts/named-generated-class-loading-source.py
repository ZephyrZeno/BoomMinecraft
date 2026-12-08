"""Append an exact ordinary generated Class to immutable loading directories.

Recognition and definition admission remain separate: the new definition row
uses policy zero until executable closure is independently qualified. No loaded
entry, definition state, protection domain or Class initialization is seeded.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct


def load(name):
    spec=importlib.util.spec_from_file_location('named_loading_'+name,Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


N=load('named-generated-class-namespace-source')
D=load('class-define-builtin-source')
B=load('class-bytes-match-source')
need=N.need
MAX=0xffffffff


def matcher_key(row):
    return row['loader'],row['length'],row['FNV64'],row['class_id']


def validate_matcher(book,rows,blob):
    """Check every old tuple and byte range before changing row positions."""
    records=book['classes'];cap=book['type_capacity']
    need(book['Source_only']and book['coverage']==[0,0,0]and not book['original_classes_defined']and
         book['Source_epoch']>0 and 0<len(records)==book['row_count']<=1048576 and
         len(rows)==40*len(records),'Complete recognition-only matcher cohort required')
    need(records==sorted(records,key=matcher_key),'Matcher must retain its native binary-search ordering')
    seen=set();names=set();ranges=[]
    for index,row in enumerate(records):
        cid,loader,length,flags,fnv,offset,reserved=struct.unpack_from('<4I3Q',rows,index*40)
        need((cid,loader,length,fnv,offset)==tuple(row[k]for k in('class_id','loader','length','FNV64','offset'))and
             0<=cid<cap and cid not in seen and loader in(0,1,2)and flags==1 and reserved==0 and
             10<=length<=0x7fffffff and offset%8==0 and offset+length<=len(blob),
             'Complete unique matcher tuple and aligned byte bounds required')
        raw=blob[offset:offset+length];identity=(loader,row['name'])
        need(identity not in names and hashlib.sha256(raw).hexdigest()==row['original_sha256']and
             B.fnv64(raw)==fnv,'Every old matcher digest, hash and loader/name identity must agree')
        seen.add(cid);names.add(identity);ranges.append((offset,offset+length))
    ordered=sorted(ranges)
    need(all(left[1]<=right[0]for left,right in zip(ordered,ordered[1:])),
         'Immutable matcher byte ranges may not overlap')
    return {row['class_id']:index for index,row in enumerate(records)}


def validate_definition(definition,book,indices):
    rows=definition['rows'];deps=definition['dependencies']
    need(definition['Source_epoch']==book['Source_epoch']and definition['type_capacity']==book['type_capacity']and
         definition['loader_count']==3 and len(rows)==len(indices)and
         [row['class_id']for row in rows]==sorted(indices),'One complete CID-sorted definition directory required')
    records={row['class_id']:row for row in book['classes']}
    for row in rows:
        cid=row['class_id'];item=records[cid];first,count=row['dependency_first'],row['dependency_count']
        need(row['matcher_index']==indices[cid]and row['name']==item['name']and
             row['defining_loader']==item['loader']and row['original_Class_SHA256']==item['original_sha256']and
             row['definition_state_initialized']is False and 0<=first<=first+count<=len(deps)and
             deps[first:first+count]==row['dependencies'],'Every old definition/matcher/dependency join must agree')


def append_directories(*,namespace,record,members,tables,definition,book,matcher_rows,matcher_blob,epoch):
    """Pure append over caller-qualified namespace, JCLS and member source views."""
    N.occupancy(namespace)
    need(namespace['named_additions']==[record]and record['definition_profile']==N.PROFILE and
         record['hidden']is False and record['access_domain_alias']==record['type_id']and
         type(epoch)is int and 0<epoch<2**64 and epoch!=book['Source_epoch'],
         'One ordinary visible Class and fresh immutable source epoch required')
    cid=record['type_id'];cap=book['type_capacity'];mirror=record['class_mirror']
    lid=mirror['loader']
    need(cid==cap==namespace['old_type_capacity']and namespace['type_capacity']==cap+1 and
         record['class_id']==cid and mirror['type_id']==cid and type(lid)is int and lid in(0,1,2)and
         N.LOADERS.get(record['type']['defining_loader'])==lid and
         0<=mirror['module']<128 and mirror['flags']==int(mirror['module']==0),
         'Exact loader-qualified ordinary named Class at the current type tail required')
    raw=N.A.checked(record['class_file']).read_bytes();source=N.I.Source(raw)
    need(hashlib.sha256(raw).hexdigest()==record['source_sha256']and
         source.name==record['raw_class_name']and source.name.replace('/','.')==record['runtime_class_name']and
         source.access==mirror['raw_access']and int.from_bytes(raw[6:8],'big')==mirror['major']and
         not source.access&0xa200,'Exact original concrete ordinary Classfile required')
    need(len(tables['type_rows'])==cap*16 and len(tables['name_rows'])==definition['name_capacity']*16 and
         len(tables['name_units'])%2==0,'Complete retained registry dimensions required')
    names=tables['name_rows'];units=tables['name_units'];name_id=None
    for ident in range(len(names)//16):
        if D.canonical_name(ident,names,units)==source.name:
            need(name_id is None,'Canonical name directory contains a duplicate name')
            name_id=ident
    appended=name_id is None
    if appended:
        name_id=len(names)//16;encoded=source.name.encode('utf-16-le','surrogatepass')
        need(encoded and not source.name.startswith('[')and '.'not in source.name,
             'Normalized scalar internal binary name required')
        values=[v[0]for v in struct.iter_unpack('<H',encoded)]
        need(sum(1 if 1<=v<=127 else 2 if v<=2047 else 3 for v in values)<=65535,
             'Canonical name exceeds modified UTF8 class-symbol bound')
        h=0
        for value in values:h=(h*31+value)&MAX
        names+=struct.pack('<4I',len(units)//2,len(values),h,0);units+=encoded
    need(len(names)//16<=1048576 and len(units)//2<=268435456,'Named registry capacity bound exceeded')
    indices=validate_matcher(book,matcher_rows,matcher_blob);validate_definition(definition,book,indices)
    need(cid not in indices and not any(row['loader']==lid and row['name']==source.name for row in book['classes']),
         'Generated loader/name or Class identity is already in the byte book')
    member_rows=members['ClassRows64'];joined,=[row for row in member_rows if row['type_id']==cid]
    mr=joined['ClassRows64'];parent=mirror['superclass']
    need(members['Class_SHA256']==record['source_sha256']and members['class_name']==source.name and
         members['lookup_loader']==lid and members['lookup_module']==mirror['module']and
         members['effective_nest_host']==cid and len(mr)==12 and
         (mr[0],mr[1],mr[2],mr[3],mr[4],mr[5],mr[9])==
         (parent,source.access,lid,members['package_identity']['id'],cid,1,1),
         'Exact complete JCLS/member/package/nest/loader/module source join required')
    ancestry=set(record['type']['ancestors']);direct_names=([source.parent]if source.parent else[])+source.interfaces
    by_name={}
    for ident in ancestry:
        need(type(ident)is int and 0<=ident<cap,'Original dependency must be below the retained namespace boundary')
        nid,loader,flags,reserved=struct.unpack_from('<4I',tables['type_rows'],ident*16)
        need(type(loader)is int and 0<=loader<=lid and(flags,reserved)==(1,0),
             'Direct hierarchy requires visible retained ordinary named type identities')
        name=D.canonical_name(nid,tables['name_rows'],tables['name_units'])
        need(name not in by_name,'Reserved ancestry must have unambiguous source-bound hierarchy names')
        by_name[name]=ident
        # Bind ancestry to the actual complete registry's parent-first lookup,
        # not just a sparse set that could omit a bootstrap shadow.
        candidates=[]
        for other in range(cap):
            oname,ol,of,orr=struct.unpack_from('<4I',tables['type_rows'],other*16)
            if of==1 and orr==0 and ol<=lid and oname==nid:candidates.append((ol,other))
        need(candidates and min(candidates)==(loader,ident),
             'Hierarchy type differs from the locked parent-first loader resolution')
    need(all(name in by_name for name in direct_names),'Complete original direct hierarchy source join required')
    direct=[by_name[name]for name in direct_names]
    need(direct and direct[0]==parent and len(set(direct))==len(direct)and
         [value for value in members['captured_interface_holders']if value in direct[1:]]==direct[1:],
         'Original superclass and declaration-ordered direct interfaces must agree')
    offset=(len(matcher_blob)+7)&~7
    blob=matcher_blob+bytes(offset-len(matcher_blob))+raw
    added=dict(class_id=cid,loader=lid,name=source.name,source_id='generated:'+record['source_sha256'],
        length=len(raw),FNV64=B.fnv64(raw),original_sha256=record['source_sha256'],offset=offset,
        ordinary_generated=True,definition_profile=N.PROFILE,Classfile=record['class_file'])
    records=copy.deepcopy(book['classes'])+[added];records.sort(key=matcher_key)
    new_indices={row['class_id']:i for i,row in enumerate(records)}
    packed=b''.join(struct.pack('<4I3Q',row['class_id'],row['loader'],row['length'],1,
        row['FNV64'],row['offset'],0)for row in records)
    defs=copy.deepcopy(definition)
    for row in defs['rows']:row['matcher_index']=new_indices[row['class_id']]
    row=dict(class_id=cid,name=source.name,name_id=name_id,defining_loader=lid,module=mirror['module'],policy=0,
        parent=parent,dependency_first=len(defs['dependencies']),dependency_count=len(direct),dependencies=direct,
        matcher_index=new_indices[cid],PD_alias_owner=cid,runtime_package=members['package_identity']['id'],
        original_Class_SHA256=record['source_sha256'],original_Class_access=source.access,original_interface=False,
        definition_state_initialized=False,bootstrap_dependency_requires_actual_VM_definition=True,
        ordinary_generated=True,executable_admission_pending=True)
    defs['rows'].append(row);defs['dependencies'].extend(direct)
    defs.update(Source_epoch=epoch,type_capacity=cap+1,name_capacity=len(names)//16)
    need(len(defs['dependencies'])<=1048576,'Definition dependency bound exceeded')
    new_tables=dict(tables,type_rows=tables['type_rows']+struct.pack('<4I',name_id,lid,1,0),
        name_rows=names,name_units=units)
    new_book=dict(book,schema='source_named_class_bytes_book_v2',Source_epoch=epoch,type_capacity=cap+1,
        row_count=len(records),classes=records,ordinary_generated_classes_defined=False,
        class_source_profiles=['immutable-original','ordinary-generated-named'])
    # References to output files are supplied by the driver after bytes are saved.
    new_book.pop('rows',None);new_book.pop('blob',None)
    validate_matcher(new_book,packed,blob);validate_definition(defs,new_book,new_indices)
    proof=dict(class_id=cid,name_id=name_id,new_name=appended,previous_name_capacity=definition['name_capacity'],
        name_capacity=defs['name_capacity'],new_type_row=[name_id,lid,1,0],
        matcher_index=new_indices[cid],reindexed_existing_matcher_rows=sum(indices[k]!=new_indices[k]for k in indices),
        previous_blob_bytes=len(matcher_blob),blob_prefix_byte_equal=blob[:len(matcher_blob)]==matcher_blob,
        old_type_name_UTF16_prefix_byte_equal=True,G_maps_byte_equal=True,
        coverage=[0,0,0],loaded_entries_seeded=False,definition_state_seeded=False,
        definition_policy=0,executable_admission_pending=True,Class_defined=False)
    return dict(tables=new_tables,definition=defs,book=new_book,matcher_rows=packed,matcher_blob=blob,proof=proof)


def reindex_archive(archive,old_definition,new_definition):
    """Archive rows contain matcher positions as well; keep their CID joins exact."""
    old={row['class_id']:row for row in old_definition['rows']}
    new={row['class_id']:row for row in new_definition['rows']}
    result=copy.deepcopy(archive)
    need(archive['Source_epoch']==old_definition['Source_epoch'],'Same old archive/definition epoch required')
    for row in result['rows']:
        cid=row['class_id']
        need(cid in old and cid in new and row['matcher_index']==old[cid]['matcher_index'],
             'Every original archive matcher reference must join its original definition row')
        row['matcher_index']=new[cid]['matcher_index']
    result['Source_epoch']=new_definition['Source_epoch']
    return result
