"""Pure hidden-Class native renderer. Metadata and original Code are separate.

All symbols, current source epochs, fields and definition slots are supplied by
the independently verified source producer. No Class IDs are allocated here.
"""
import re
import hashlib


EXPORTS={'boom_hidden_class_open','boom_hidden_class_close','boom_hidden_class_define0'}
DATA={'boom_hidden_class_pool','boom_hidden_class_bank','boom_hidden_class_records','boom_hidden_class_slots'}


def project_native(class_row,original_Class,original_methods):
    """Join the original declaration to its existing UID; allocate no identity.

    original_methods is the enclosing source reader, returning owner/methods.
    Full source/epoch/Frame/native-capability admission remains independent.
    """
    origin=class_row['origin']
    if (class_row['name'],origin['loader'],origin['source_id'])!=('java/lang/ClassLoader','bootstrap','jdk:java.base') or origin.get('generated')is not None:
        raise ValueError('Original bootstrap ClassLoader source required')
    digest=hashlib.sha256(original_Class).hexdigest()
    if digest!=origin['sha256']:raise ValueError('Original Class bytes differ')
    owner,methods=original_methods(original_Class)
    if owner!=class_row['name'] or len(methods)!=len(class_row['method_ids']):
        raise ValueError('Original declaration inventory differs')
    descriptor='(Ljava/lang/ClassLoader;Ljava/lang/Class;Ljava/lang/String;[BIILjava/security/ProtectionDomain;ZILjava/lang/Object;)Ljava/lang/Class;'
    found=[(uid,m)for uid,m in zip(class_row['method_ids'],methods)if(m['name'],m['descriptor'])==('defineClass0',descriptor)]
    if len(found)!=1:raise ValueError('Exact original definition native required')
    uid,method=found[0]
    if method['access']!=0x108 or method['code']is not None:
        raise ValueError('Original package-static native/Code0 ABI differs')
    return dict(method=uid,class_id=class_row['id'],owner=owner,class_sha256=digest,
        name=method['name'],descriptor=descriptor,access=method['access'],code_sha256=None,
        operation=0,original_Frame_flags32_expected=True,new_ID_allocated=False)


def assembly(kernel):
    if not isinstance(kernel,str) or '\r' in kernel or re.search(r'^\s*END\s*$',kernel,re.M|re.I):
        raise ValueError('Complete LF kernel fragment required, without standalone END')
    local=set(re.findall(r'^(\w+) PROC',kernel,re.M))
    exported=set(re.findall(r'^PUBLIC (\w+)',kernel,re.M))
    if exported!=EXPORTS:
        raise ValueError('Exact hidden definition kernel exports required')
    calls=set(re.findall(r'^\s*call (\w+)\s*$',kernel,re.M))-local
    return ('option casemap:none\n'+''.join('EXTERN '+name+':PROC\n' for name in sorted(calls))+
            ''.join('EXTERN '+name+':BYTE\n' for name in sorted(DATA))+kernel+'\nEND\n')


def native_assembly(native,native_adapter):
    if (native.get('name'),native.get('descriptor'),native.get('access'),native.get('code_sha256'))!=(
            'defineClass0','(Ljava/lang/ClassLoader;Ljava/lang/Class;Ljava/lang/String;[BIILjava/security/ProtectionDomain;ZILjava/lang/Object;)Ljava/lang/Class;',0x108,None):
        raise ValueError('Original package-static native declaration required')
    uid,holder=native['method'],native['class_id']
    if type(uid)is not int or type(holder)is not int or min(uid,holder)<0:
        raise ValueError('Exact original numeric declaration identities required')
    pool,service='boom_hidden_class_pool','boom_hidden_class_define0'
    procs={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',service}
    data={pool,'boom_trace_pool','boom_class'+str(holder),'boom_trace_method'+str(uid)}
    return ('option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC' if name in procs else 'BYTE')+'\n' for name in sorted(procs|data))+
            'PUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'+native_adapter(uid,holder,pool,service,0)+'\nEND\n')


def data_assembly(model,slots,classfile,*,symbols=None):
    """Render exact HDCP256/Slot64 data, given independently source-proven rows.

    No namespace allocation, file access, metadata selection or oop construction.
    static_root_addend is a byte offset; class_root_index is a QWORD index.
    """
    if not isinstance(classfile,bytes) or not 0<len(classfile)<=1048576:
        raise ValueError('Verified original Classfile byte span required')
    if hashlib.sha256(classfile).hexdigest()!=model['classfile_sha256']:
        raise ValueError('Classfile identity differs from explicit model')
    capacity=len(slots);base=model['baseline_type_capacity']
    if not 1<=capacity<=4096 or type(base)is not int or not 0<base<2**20 or base+capacity>2**20:
        raise ValueError('Explicit append-only definition slot range required')
    for key in ('source_epoch','namespace_token'):
        if type(model[key])is not int or not 0<model[key]<2**64:raise ValueError('Exact source identity required')
    if model['flags']!=10 or model['profile']!=1 or model['initialize_mask']not in(1,2,3):
        raise ValueError('Known weak-hidden flags/no-unloading profile required')
    offsets=model['Class_field_offsets']
    if set(offsets)!={'classData','classLoader','module','name'} or len(set(offsets.values()))!=4:
        raise ValueError('Four distinct original Class reference fields required')
    refbytes=model['Class_reference_prefix']*8
    if any(type(v)is not int or v<0 or v%8 or v+8>refbytes for v in offsets.values()):
        raise ValueError('Class field outside real reference prefix')
    name=model['nominal_internal_name']
    encoded=name.encode('utf-16-le');units=[int.from_bytes(encoded[i:i+2],'little')for i in range(0,len(encoded),2)]
    if not 1<=len(units)<=65535:raise ValueError('Nonempty verified nominal name required')
    names=dict(heap_cell='boom_heap_ptr',runtime_map='boom_runtime_type_map',class_pool='boom_java_class_pool',method_pool='boom_mhn_method_pool',
        lookup_type='boom_t'+str(model['lookup_type_id']),class_data_layout='boom_layout'+str(model['class_data_type_id']),
        Class_layout='boom_layout'+str(model['Class_type_id']),String_layout='boom_layout'+str(model['String_type_id']))
    if symbols is not None:
        if set(symbols)!=set(names):raise ValueError('Exact HDCP pointer binding keys required')
        names=dict(symbols)
    def symbol(s):
        if not isinstance(s,str)or not re.fullmatch(r'[A-Za-z_]\w*',s):raise ValueError('Native symbol required')
        return s
    imports=set(map(symbol,names.values()));entries=[];bindings=[]
    methods=set()
    for i,slot in enumerate(slots):
        if slot['type_id']!=base+i or slot['class_root_index']!=slot['type_id']:
            raise ValueError('Fresh ordered runtime TypeIDs/root cells required')
        for key in ('class_descriptor','type_descriptor','class_root_symbol'):
            imports.add(symbol(slot[key]))
        count=slot['static_root_cells'];addend=slot.get('static_root_addend',0)
        if type(count)is not int or not 0<=count<=65535 or type(addend)is not int or addend<0 or addend%8:
            raise ValueError('Source-verified static root span required')
        static='0'
        if count:
            imports.add(symbol(slot['static_root_symbol']));static='OFFSET '+slot['static_root_symbol']+'+'+str(addend)
        first,n=slot['first_method_uid'],slot['method_count']
        if type(first)is not int or type(n)is not int or first<0 or not 1<=n<=65535 or first+n>2**32:
            raise ValueError('Actual source member range required')
        current=set(range(first,first+n))
        if current&methods:raise ValueError('Per-definition methods overlap')
        methods|=current
        binding=slot.get('binding_symbol')
        if binding is not None:imports.add(symbol(binding))
        else:
            binding='hcd_definition_binding_'+str(i)
            bindings += [binding+' DWORD '+','.join(map(str,(slot['type_id'],first,n,i))),
                ' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token']),
                ' QWORD OFFSET hcd_template_bytes,OFFSET '+slot['class_descriptor'],
                ' QWORD OFFSET '+slot['type_descriptor']+',0']
        entries += [' DWORD '+str(slot['type_id'])+',0',
            ' QWORD OFFSET '+slot['class_descriptor']+',OFFSET '+slot['type_descriptor'],
            ' QWORD OFFSET '+slot['class_root_symbol']+'+'+str(8*slot['class_root_index'])+','+static,
            ' QWORD '+str(count),' DWORD '+str(first)+','+str(n),' QWORD OFFSET '+binding]
    lines=['option casemap:none']+['EXTERN '+s+':BYTE'for s in sorted(imports)]
    lines += ['.const','ALIGN 8','PUBLIC boom_hidden_class_pool','boom_hidden_class_pool DWORD 050434448h,1,256,'+str(capacity),
        ' QWORD OFFSET '+names['heap_cell']+',OFFSET '+names['runtime_map'],
        ' QWORD OFFSET '+names['class_pool']+',OFFSET '+names['lookup_type'],
        ' QWORD OFFSET hcd_template_bytes,'+str(len(classfile)),
        ' QWORD OFFSET boom_hidden_class_slots,OFFSET boom_hidden_class_bank',
        ' QWORD OFFSET '+names['method_pool']+',OFFSET '+names['class_data_layout'],
        ' QWORD OFFSET '+names['Class_layout']+',OFFSET '+names['String_layout'],
        ' QWORD '+str(model['source_epoch'])+','+str(model['namespace_token']),
        ' DWORD '+','.join(str(offsets[k])for k in('classData','classLoader','module','name')),
        ' DWORD '+','.join(str(model[k])for k in('original_native_uid','profile','flags','lookup_type_id')),
        ' DWORD '+','.join(map(str,(model['byte_array_type_id'],model['initialize_mask'],base,64))),
        ' QWORD OFFSET hcd_expected_name',' DWORD '+str(len(units))+',128',' QWORD 8 DUP(0)',
        'ALIGN 8','PUBLIC boom_hidden_class_slots','boom_hidden_class_slots LABEL BYTE',*entries,
        'ALIGN 8',*bindings,'hcd_template_bytes LABEL BYTE']
    for i in range(0,len(classfile),24):lines.append(' BYTE '+','.join(str(v)for v in classfile[i:i+24]))
    lines += ['ALIGN 2','hcd_expected_name WORD '+','.join(map(str,units)),'.data?','ALIGN 8',
        'PUBLIC boom_hidden_class_bank','boom_hidden_class_bank BYTE 128 DUP(?)',
        'ALIGN 8','PUBLIC boom_hidden_class_records','boom_hidden_class_records BYTE '+str(capacity*128)+' DUP(?)','END']
    return '\n'.join(lines)+'\n'


def data_assembly_v2(model,slots,classfiles,*,symbols=None):
    """Render a shared bank over exact, independently compiled byte templates.

    The original data_assembly remains the complete ABI1 renderer. Source
    compilation/namespace and common lookup/name/classData authorization are
    independent; this function assigns no Class or member IDs.
    """
    if not isinstance(classfiles,(list,tuple)) or not 1<=len(classfiles)<=64:
        raise ValueError('One to64 explicit complete Classfile byte templates required')
    if any(not isinstance(b,bytes)or not 0<len(b)<=1048576 for b in classfiles):
        raise ValueError('Complete bounded Classfile bytes required')
    hashes=[hashlib.sha256(b).hexdigest()for b in classfiles]
    if hashes!=model.get('template_sha256s') or len(set(classfiles))!=len(classfiles):
        raise ValueError('Exact distinct template identities required')
    if model.get('classfile_sha256')!=hashes[0]:
        raise ValueError('Legacy template0 identity must remain exact')
    counts=[0]*len(classfiles)
    for slot in slots:
        kind=slot.get('template_index')
        if type(kind)is not int or not 0<=kind<len(classfiles):
            raise ValueError('Source-owned slot template membership required')
        counts[kind]+=1
    if not all(counts):raise ValueError('Every source template requires its own virgin slots')
    text=data_assembly(model,slots,classfiles[0],symbols=symbols)
    before='boom_hidden_class_pool DWORD 050434448h,1,256,'
    if text.count(before)!=1:raise ValueError('Exact ABI1 pool source required')
    text=text.replace(before,'boom_hidden_class_pool DWORD 050434448h,2,256,')
    before=' QWORD 8 DUP(0)\n'
    if text.count(before)!=1:raise ValueError('Exact former reserved native span required')
    text=text.replace(before,' QWORD OFFSET hcd_template_directory\n DWORD '+str(len(classfiles))+',32\n QWORD 6 DUP(0)\n')
    for slot in slots:
        kind=slot['template_index'];before=' DWORD '+str(slot['type_id'])+',0\n'
        if text.count(before)!=1:raise ValueError('Exact source slot identity required')
        text=text.replace(before,' DWORD '+str(slot['type_id'])+','+str(kind)+'\n')
        if kind and slot.get('binding_symbol')is None:
            before=' QWORD OFFSET hcd_template_bytes,OFFSET '+slot['class_descriptor']+'\n'
            if text.count(before)!=1:raise ValueError('Exact per-definition template binding required')
            text=text.replace(before,' QWORD OFFSET hcd_template_bytes_'+str(kind)+',OFFSET '+slot['class_descriptor']+'\n')
    directory=['ALIGN 8','hcd_template_directory LABEL BYTE']
    for i,(blob,count)in enumerate(zip(classfiles,counts)):
        label='hcd_template_bytes'if i==0 else'hcd_template_bytes_'+str(i)
        directory += [' QWORD OFFSET '+label+','+str(len(blob)),' DWORD '+str(i)+','+str(count),' QWORD 0']
    if text.count('.const\n')!=1:raise ValueError('Exact readonly directory anchor required')
    text=text.replace('.const\n','.const\n'+'\n'.join(directory)+'\n')
    extra=[]
    for i,blob in enumerate(classfiles[1:],1):
        extra += ['ALIGN 8','hcd_template_bytes_'+str(i)+' LABEL BYTE']
        for j in range(0,len(blob),24):extra.append(' BYTE '+','.join(str(v)for v in blob[j:j+24]))
    if text.count('.data?\n')!=1:raise ValueError('Exact native-only bank allocation anchor required')
    text=text.replace('.data?\n','\n'.join(extra)+'\n.data?\n')
    return text
