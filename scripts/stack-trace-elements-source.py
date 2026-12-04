"""Source-qualified native StackTraceElement materialization metadata.

The caller supplies locked original Class bytes and normal physical layouts.
The enclosing graph builder must additionally bind the exact current trace
rows, original callbacks, namespace and immutable module/loader lifetimes.
No game execution, compilation, or implicit exception conversion occurs here.
"""
import hashlib
import importlib.util
from functools import lru_cache
from pathlib import Path

OWNER='java/lang/StackTraceElement'
POOL='boom_stack_trace_elements_pool'
SERVICE='boom_stack_trace_elements_initialize'
KERNEL=Path(__file__).resolve().parents[1]/'native/providers/stack_trace_elements.asm.inc'
FIELDS=(('declaringClassObject','Ljava/lang/Class;','STE_DECLARING_CLASS_OBJECT'),
        ('classLoaderName','Ljava/lang/String;','STE_CLASS_LOADER_NAME'),
        ('moduleName','Ljava/lang/String;','STE_MODULE_NAME'),
        ('moduleVersion','Ljava/lang/String;','STE_MODULE_VERSION'),
        ('declaringClass','Ljava/lang/String;','STE_DECLARING_CLASS'),
        ('methodName','Ljava/lang/String;','STE_METHOD_NAME'),
        ('fileName','Ljava/lang/String;','STE_FILE_NAME'),
        ('lineNumber','I','STE_LINE_NUMBER'))


def require(ok,message):
    if not ok:raise ValueError(message)


@lru_cache(maxsize=None)
def module(name):
    spec=importlib.util.spec_from_file_location('ste_source_'+name.replace('-','_'),Path(__file__).with_name(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def original(row,blob):
    require(row['origin']['loader']=='bootstrap' and row['origin']['source_id']=='jdk:java.base' and
            not row['origin'].get('generated'),'Original bootstrap java.base contract required')
    require(hashlib.sha256(blob).hexdigest()==row['origin']['sha256'],'Original Class digest differs')
    raw=module('verify-translation-ir').Source(blob)
    require(raw.name==row['name'] and [{k:f[k] for k in ('name','descriptor','access')} for f in raw.fields]==row['fields'] and len(raw.methods)==len(row['method_ids']),
            'Original Class inventory differs')
    return raw


def physical(row,layout,name,descriptor):
    require(layout['class_id']==row['id'] and layout['source_sha256']==row['origin']['sha256'] and
            layout['candidate'] is not None and layout['diagnostic'] is None,'Source physical layout required')
    indices=[i for i,f in enumerate(row['fields'])if(f['name'],f['descriptor'])==(name,descriptor) and not f['access']&8]
    require(len(indices)==1,'One original instance field required: '+name)
    field=row['fields'][indices[0]];shape=layout['candidate']
    rows=[r for r in shape['fields']if r['member']==dict(owner=row['id'],index=indices[0],**field)]
    require(len(rows)==1,'Exact original physical field required: '+name)
    found=rows[0];width=4 if descriptor=='I' else 8
    reference=descriptor!='I'
    require(found['storage_bytes']==width and found['reference']==reference and found['offset']%width==0 and
            0<=found['offset']<=shape['payload_bytes']-width and
            (found['offset']<shape['reference_prefix']*8)==reference,'Physical field bounds/reference prefix differ: '+name)
    return dict(name=name,descriptor=descriptor,index=indices[0],offset=found['offset'],width=width,reference=reference)


def project(contracts):
    """contracts maps original binary names to Class, bytes and layout records."""
    needed={OWNER,'java/lang/Class','java/lang/ClassLoader','java/lang/Module',
            'java/lang/module/ModuleDescriptor','java/lang/module/ModuleDescriptor$Version'}
    require(set(contracts)==needed,'Complete original STE/Class/loader/module contracts required')
    parsed={}
    for name,record in contracts.items():
        require(record['Class']['name']==name,'Contract binary name differs')
        parsed[name]=original(record['Class'],record['bytes'])
        shape=record['layout']['candidate']
        require(shape is not None,'Available original physical layout required')
        occupied=set()
        for field in shape['fields']:
            span=set(range(field['offset'],field['offset']+field['storage_bytes']))
            require(not span&occupied,'Physical fields overlap')
            occupied.update(span)
    owner=contracts[OWNER]['Class'];raw=parsed[OWNER]
    native=[(uid,m)for uid,m in zip(owner['method_ids'],raw.methods)if m['name']=='initStackTraceElements' and
            m['descriptor']=='([Ljava/lang/StackTraceElement;Ljava/lang/Object;I)V']
    require(len(native)==1 and native[0][1]['access']==0x10a and raw.code(native[0][1]) is None,'Exact original native declaration required')
    fields={}
    for name,descriptor,symbol in FIELDS:
        fields[symbol]=physical(owner,contracts[OWNER]['layout'],name,descriptor)
    for binary,name,descriptor,symbol in (
        ('java/lang/Class','module','Ljava/lang/Module;','STE_CLASS_MODULE'),
        ('java/lang/Class','classLoader','Ljava/lang/ClassLoader;','STE_CLASS_LOADER'),
        ('java/lang/Module','name','Ljava/lang/String;','STE_MODULE_NAME_FIELD'),
        ('java/lang/Module','descriptor','Ljava/lang/module/ModuleDescriptor;','STE_MODULE_DESCRIPTOR'),
        ('java/lang/module/ModuleDescriptor','version','Ljava/lang/module/ModuleDescriptor$Version;','STE_DESCRIPTOR_VERSION'),
        ('java/lang/module/ModuleDescriptor','rawVersionString','Ljava/lang/String;','STE_DESCRIPTOR_RAW_VERSION'),
        ('java/lang/module/ModuleDescriptor$Version','version','Ljava/lang/String;','STE_VERSION_STRING')):
        c=contracts[binary];fields[symbol]=physical(c['Class'],c['layout'],name,descriptor)
    callbacks={}
    for name,symbol in (('java/lang/Class','STE_CLASS_NAME_CALLBACK'),('java/lang/ClassLoader','STE_LOADER_NAME_CALLBACK')):
        row=contracts[name]['Class'];s=parsed[name]
        candidates=[(uid,m)for uid,m in zip(row['method_ids'],s.methods)if m['name']=='getName' and m['descriptor']=='()Ljava/lang/String;']
        require(len(candidates)==1,'One original name callback required')
        uid,method=candidates[0];code=s.code(method)
        require(code is not None and not method['access']&0x108,'Original instance name callback Code required')
        callbacks[symbol]=dict(uid=uid,class_id=row['id'],symbol='boom_m'+str(uid),
            name=method['name'],descriptor=method['descriptor'],source_sha256=row['origin']['sha256'],
            code_sha256=hashlib.sha256(code['bytes']).hexdigest())
    return dict(schema=1,native=dict(uid=native[0][0],class_id=owner['id'],owner=OWNER,
        source_sha256=owner['origin']['sha256'],name=native[0][1]['name'],descriptor=native[0][1]['descriptor'],access=0x10a),
        fields=fields,callbacks=callbacks,layouts={key:'boom_layout'+str(contracts[name]['Class']['id']) for key,name in
            (('STE_MODULE_LAYOUT','java/lang/Module'),('STE_DESCRIPTOR_LAYOUT','java/lang/module/ModuleDescriptor'),
             ('STE_VERSION_LAYOUT','java/lang/module/ModuleDescriptor$Version'))},
        source_layout_class_ids={name:c['Class']['id']for name,c in contracts.items()},
        max_backtrace_frames=128,Context_domain_opaque=True,implicit_exception_factory=False,
        automatic_GC=False,full_game_ready=False)


def frame(class_row,blob,uid,trace):
    """One original native or Java frame; no selected-Code assumption is made."""
    return frames(class_row,blob,[trace])[0] if trace['id']==uid else _wrong_uid()


def _wrong_uid():
    raise ValueError('Frame UID differs from requested Trace row')


def frames(class_row,blob,traces):
    """Project all requested frames with one parse of the exact original Class."""
    require(hashlib.sha256(blob).hexdigest()==class_row['origin']['sha256'],'Frame Class digest differs')
    source=module('verify-translation-ir').Source(blob)
    require(source.name==class_row['name'] and len(source.methods)==len(class_row['method_ids']),'Frame Class inventory differs')
    require(len(set(class_row['method_ids']))==len(class_row['method_ids']),'Unique original method IDs required')
    require(len({row['id']for row in traces})==len(traces),'Duplicate requested Trace row')
    ordinals={uid:i for i,uid in enumerate(class_row['method_ids'])}
    result=[]
    for trace in traces:
        result.append(_frame(class_row,source,ordinals,trace['id'],trace))
    return result


def _frame(class_row,source,ordinals,uid,trace):
    require(class_row['method_ids'].count(uid)==1,'Frame UID must belong to this exact Class')
    method=source.methods[ordinals[uid]];code=source.code(method)
    flags=trace['flags'];length=len(code['bytes'])if code else 0
    require(trace['id']==uid and trace['class_id']==class_row['id'] and trace['code_length']==length and
            bool(flags&32)==bool(method['access']&0x100) and bool(code)==(not bool(flags&32)) and not flags&128,
            'Exact available source Trace row required')
    files=[source.text(int.from_bytes(value,'big'))for name,value in source.attrs if name=='SourceFile']
    require(len(files)<=1,'Duplicate original SourceFile attributes')
    lines=[]
    if code:
        # HotSpot returns the first exact BCI match; for an in-between BCI it
        # uses the last source entry at the greatest lower BCI. Encode those
        # results as unique sorted interval starts, including PC+1 when needed.
        by_pc={}
        for entry in code['lines']:
            pc,line=entry['pc'],entry['line']
            require(0<=pc<length and 0<=line<=65535,'LineNumberTable bounds differ')
            first,_=by_pc.get(pc,(line,line));by_pc[pc]=(first,line)
        intervals={}
        for pc,(first,last)in sorted(by_pc.items()):
            intervals[pc]=first
            if first!=last and pc+1<length and pc+1 not in by_pc:intervals[pc+1]=last
        lines=[dict(pc=pc,line=line)for pc,line in sorted(intervals.items())]
    return dict(uid=uid,class_id=class_row['id'],flags=flags,code_length=length,
        method_name=method['name'],file_name=files[0]if files else None,lines=lines,
        source_sha256=class_row['origin']['sha256'],code_sha256=hashlib.sha256(code['bytes']).hexdigest()if code else None)


def aliases(model):
    parts=[symbol+' EQU '+str(row['offset'])+'\n'for symbol,row in model['fields'].items()]
    parts += [symbol+' TEXTEQU <'+name+'>\nEXTERN '+name+':BYTE\n'for symbol,name in model['layouts'].items()]
    parts += [symbol+' TEXTEQU <'+row['symbol']+'>\nEXTERN '+row['symbol']+':PROC\n'for symbol,row in model['callbacks'].items()]
    return ''.join(parts)


def native_facade(model):
    uid,cid=model['native']['uid'],model['native']['class_id']
    frames=module('verify-batch-frames')
    body=frames.native_adapter(uid,cid,POOL,SERVICE,0)
    entry=f' cmp DWORD PTR [rcx],0\n jne boom_m{uid}_zero\n'
    require(body.count(entry)==2,'Shared native Context guard differs')
    body=body.replace(entry,entry+f' cmp QWORD PTR [rcx+16],0\n jne boom_m{uid}_zero\n',1)
    return ('option casemap:none\n'+''.join('EXTERN '+name+':'+kind+'\n'for name,kind in
        [(POOL,'BYTE'),(SERVICE,'PROC'),('boom_class'+str(cid),'BYTE'),('boom_trace_pool','BYTE'),
         ('boom_trace_method'+str(uid),'BYTE'),('boom_class_ensure32','PROC'),('boom_trace_enter','PROC'),('boom_trace_leave','PROC')])+
        f'PUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n'+body+'END\n')


def runtime(model):
    return aliases(model)+KERNEL.read_text(encoding='utf8')+'\nEND\n'


def data(model,records,array_type_symbol):
    """Immutable sorted ROM. Names are deduplicated; each original UID is exact."""
    require(records and len(records)<=1048576,'Nonempty bounded method directory required')
    records=sorted(records,key=lambda row:row['uid'])
    require(len({row['uid']for row in records})==len(records),'Duplicate method identity')
    require(array_type_symbol.startswith('boom_t') and array_type_symbol[6:].isdigit(),'Exact STE[] TypeDesc symbol required')
    strings={};payload=[]
    def string(value):
        if value is None:return '0',0
        encoded=value.encode('utf-16le','surrogatepass')
        units=[int.from_bytes(encoded[at:at+2],'little')for at in range(0,len(encoded),2)]
        require(len(units)<=65535,'Source UTF16 name exceeds the String-copy protocol')
        key=tuple(units)
        if key not in strings:
            label='ste_text_'+str(len(strings));strings[key]=label
            payload.append('ALIGN 2\n'+label+' LABEL WORD\n')
            payload.extend(' WORD '+','.join(map(str,units[at:at+16]))+'\n'for at in range(0,len(units),16))
            if not units:payload.append(' WORD 0\n')
        return 'OFFSET '+strings[key],len(units)
    cid=model['native']['class_id'];layout='boom_layout'+str(cid)
    symbols={'boom_heap_ptr','boom_trace_pool','boom_java_class_pool','boom_runtime_type_map',
        'boom_java_platform_properties_pool',layout,array_type_symbol}
    symbols|={'boom_trace_method'+str(row['uid'])for row in records}
    text='option casemap:none\n'+''.join('EXTERN '+name+':BYTE\n'for name in sorted(symbols))
    text+=f'.const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 050455453h,1,{len(records)},128\n'
    text+=' QWORD OFFSET boom_heap_ptr,OFFSET boom_trace_pool,OFFSET boom_java_class_pool,OFFSET boom_runtime_type_map\n'
    text+=f' QWORD OFFSET boom_java_platform_properties_pool,OFFSET ste_methods,OFFSET {layout},OFFSET {array_type_symbol}\n QWORD 0,0\nste_methods LABEL BYTE\n'
    tables=[]
    for index,row in enumerate(records):
        require(0<=row['uid']<=0xffffffff and 0<=row['class_id']<=0xffffffff,'Source frame IDs must be uint32')
        require(row['flags']&~255==0 and not row['flags']&128,'Available Trace flags required')
        native=bool(row['flags']&32);length=row['code_length'];lines=row['lines']
        require((native and length==0 and not lines)or(not native and 1<=length<=65535),'Native/Java Code shape differs')
        require(row['method_name']!='','Original method name cannot be empty')
        require(lines==sorted(lines,key=lambda r:r['pc']) and len({r['pc']for r in lines})==len(lines) and
            all(0<=r['pc']<length and 0<=r['line']<=65535 for r in lines),'Canonical LineNumberTable bounds/order differ')
        name,namesize=string(row['method_name']);file,filesize=string(row['file_name'])
        ptr='OFFSET ste_lines_'+str(index)if lines else '0'
        text+=f" DWORD {row['uid']},{row['class_id']},{row['flags']},{length}\n QWORD OFFSET boom_trace_method{row['uid']},{name},{ptr},{file}\n DWORD {namesize},{filesize},{len(lines)},0\n"
        if lines:tables.append('ALIGN 4\nste_lines_'+str(index)+' LABEL DWORD\n'+''.join(f" DWORD {r['pc']},{r['line']}\n"for r in lines))
    return text+''.join(tables+payload)+'END\n'
