"""Generate Source-bound StackWalker frame metadata and SWGP224 pool.

This is a build-time Source projection, not a Java execution engine or a
compiler. All executable runtime logic lives in the matching assembly units.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import struct
import sys
import threading
import zipfile
from pathlib import Path

sys.dont_write_bytecode=True
SOURCE_ROOT=Path(__file__).resolve().parents[1]
ROOT=None


class SourceIO:
    def __init__(self):self.INPUTS={};self.created=set();self.active=False;self.busy=threading.local();self.out=None
    @staticmethod
    def need(ok,message):
        if not ok:raise ValueError(message)
    @staticmethod
    def artifact(path):
        path=Path(path).resolve(strict=True)
        with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
        return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
    def seal(self,path):
        path=Path(path).resolve(strict=True);key=str(path).casefold()
        if key not in self.INPUTS:self.INPUTS[key]=self.artifact(path)
        return self.INPUTS[key]
    def checked(self,ref):
        actual=self.seal(ref['path']);self.need(actual['digest']=={k:ref['digest'][k]for k in('size','sha256')},'Locked Source input changed: '+ref['path'])
        return Path(actual['path'])
    def pin(self,path,sha):
        ref=self.seal(path);self.need(ref['digest']['sha256']==sha,'Explicit intake SHA256 differs');return ref
    def read(self,ref):return json.loads(self.checked(ref).read_bytes())
    def save(self,path,value):
        path=Path(path).resolve();self.need(self.out is not None and path.is_relative_to(self.out),'Only fresh explicit ignored Source output')
        path.parent.mkdir(parents=True,exist_ok=True)
        blob=value if isinstance(value,bytes)else(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n').encode('utf8')
        with path.open('xb')as stream:stream.write(blob)
        return self.artifact(path)
    def load(self,name,ref):
        path=self.checked(ref);spec=importlib.util.spec_from_file_location(name,path)
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module
    def hook(self,event,args):
        if not self.active or getattr(self.busy,'value',False):return
        self.busy.value=True
        try:
            if event=='open':
                value,mode,flags=args
                if isinstance(value,int):return
                path=Path(os.fsdecode(value)).resolve()
                if flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
                    self.need(self.out is not None and path.is_relative_to(self.out)and str(path).casefold()not in self.INPUTS,'No input or formal file mutation')
                    if not path.exists():self.created.add(path)
                elif path.is_file()and path not in self.created and not path.is_relative_to(Path(sys.base_prefix)):
                    self.seal(path)
            elif event in('subprocess.Popen','os.system','os.startfile','ctypes.dlopen','socket.connect'):
                raise ValueError('Source projection forbids process/native/network launch: '+event)
        finally:self.busy.value=False
    def Reads(self):return self
    def __enter__(self):sys.addaudithook(self.hook);self.active=True;return self
    def __exit__(self,*args):self.active=False


I=SourceIO()


def trace_rows(trace,cap):
    """Parse every actual sparse Trace32 row; UID capacity is not row count."""
    I.need(type(cap)is int and 0<cap<0x1000000,'Bounded explicit namespace method capacity')
    pattern=re.compile(r'(?m)^boom_trace_method([0-9]+) DWORD ([0-9]+),([0-9]+)\n QWORD (0|OFFSET boom_t[0-9]+)\n DWORD ([0-9]+),([0-9]+)\n QWORD 0\n')
    rows=[None]*cap
    for match in pattern.finditer(trace):
        uid,repeat,flags,pointer,length,cid=match.groups();uid,repeat,flags,length,cid=map(int,(uid,repeat,flags,length,cid))
        I.need(uid==repeat and 0<=uid<cap and rows[uid]is None,'Unique exact current Trace row')
        I.need(pointer=='0'or pointer=='OFFSET boom_t'+str(cid),'Current Trace declaring type symbol')
        rows[uid]=(cid,flags,length,pointer!='0')
    count=sum(row is not None for row in rows)
    I.need(trace.count('boom_trace_pool DWORD 05452504Ch,3,0,0FFFFFFFFh\n DWORD '+str(count)+',0\n')==1,
        'Every actual sparse Trace row parsed exactly; UID capacity is not the Trace row count')
    return rows,count


def member_flags(access,name,classaccess,traceflags):
    constructor=name=='<init>'
    if access&8:kind=6
    elif constructor or access&0x12 or classaccess&0x10:kind=7
    elif classaccess&0x200:kind=9
    else:kind=5
    return(access&0x1dff)|(0x20000 if constructor else 0x10000)|(kind<<24)|(0x100000 if traceflags&8 else 0)


def validate_domain(domain,namespace,classes,context):
    I.need(domain['schema']=='source_bound_stack_walk_general_ABI1'and context['schema']=='stack_walk_general_locked_intake_v1',
        'Explicit original Source/layout intake and ABI domain required')
    layouts=I.read(context['original_layouts']);byid={row['id']:row for row in classes}
    for role,spec in domain['types'].items():
        cid=spec['id'];typ=layouts['types'][str(cid)];runtime=layouts['runtime'][str(cid)]
        I.need((typ['name'],typ['defining_loader'])==(spec['name'],'bootstrap'),'Original bootstrap type identity '+role)
        I.need({key:runtime[key]for key in('kind','payload_bytes','reference_prefix','shift')}==spec['runtime'],
            'Original runtime shape '+role)
        if spec.get('Class_SHA256'):
            c=byid[cid]
            I.need(c['name']==spec['name']and c['origin']['loader']=='bootstrap'and
                c['origin']['sha256']==typ['source_sha256']==spec['Class_SHA256'],'Locked original Class Source '+role)
        for field in spec.get('fields',[]):
            source=byid[cid]['fields'][field['ordinal']]
            I.need((source['name'],source['descriptor'])==(field['name'],field['descriptor']),'Original field declaration '+role)
            row,=[r for r in layouts['fields']if r['declaring_class']==cid and r['declaring_field']==field['ordinal']]
            receiver,=[r for r in row['rows']if r['receiver_class']==cid]
            I.need(receiver['offset']==field['offset']and row['storage_bytes']==field['bytes']and row['reference']==field['reference'],
                'Original physical field layout '+role+'.'+field['name'])
    for key in('type_capacity','method_capacity','field_capacity','runtime_rows'):
        I.need(type(namespace[key])is int and namespace[key]>0,'Explicit namespace capacity '+key)
    service=I.checked(context['service_source']).read_text(encoding='utf8')
    dispatch=I.checked(context['dispatch_source']).read_text(encoding='utf8')
    I.need(context['service_source']['digest']['sha256']==domain['service_SHA256']and
        context['dispatch_source']['digest']['sha256']==domain['dispatch_SHA256'],'Matching exact assembly ABI sources')
    for prefix,key in [(' cmp DWORD PTR [r10+12],','method_capacity'),(' cmp DWORD PTR [r10+36],','type_capacity'),
        (' cmp DWORD PTR [r9+208],','type_capacity'),(' cmp DWORD PTR [r9+212],','method_capacity')]:
        I.need(service.count(prefix+str(namespace[key])+'\n')==1,'Namespace capacity must match the explicitly locked kernel guards')
    I.need(service.count('boom_stack_walk_general_identity_roots QWORD 16384 DUP (?)\n')==1 and
        service.count(' lea rdx,[rsp+40]\n lea r8,boom_java_string_intern_pool\n call boom_java_string_intern\n')==2,
        'Exact strong bank and corrected two-call native argv ABI')
    I.need(' cmp QWORD PTR [boom_stack_walk_general_active_count],0\n'in service and
        ' mov eax,87\n'in service and 'PUBLIC boom_stack_walk_general_identity_close\n'in service,
        'Explicit quiescent close and busy87 preservation contract')
    I.need('swg_dispatch_legacy:\n lea r8,boom_provider_stack_walk_pool\n jmp boom_provider_stack_walk_service\n'in dispatch and
        'swg_dispatch_general:\n lea r8,boom_provider_stack_walk_general_pool\n jmp boom_provider_stack_walk_general_service\n'in dispatch,
        'Old mode6 stays an independent retained service/pool route')


def pool_assembly(domain,epoch):
    ids={role:spec['id']for role,spec in domain['types'].items()};f=domain['walker_fields'];callback=domain['callback_uid']
    abstract=ids['abstract'];traverser=ids['traverser'];array=ids['frame_array'];base_virtual=ids['base_virtual'];resolved=ids['resolved_method'];frame=ids['frame'];member=ids['member']
    skip=domain['skip_prefix_types']
    imports=['boom_heap_ptr','boom_trace_pool','boom_java_class_pool','boom_provider_thread_registry','boom_runtime_type_map',f'boom_t{abstract}',f'boom_t{traverser}',f'boom_t{array}',
        *['boom_field_map'+str(f[name])for name in('thread','mode','contScope','continuation')],f'boom_m{callback}',f'boom_t{base_virtual}',
        'boom_stack_walk_frame_metadata','boom_java_platform_properties_pool',f'boom_class{resolved}',f'boom_layout{resolved}',f'boom_t{frame}',f'boom_t{member}','boom_mhn_method_pool']
    pool='option casemap:none\n'+''.join('EXTERN '+name+':BYTE\n'for name in imports)+'.const\nALIGN 4\nswg_skip_classes DWORD '+','.join(map(str,skip))+'\nALIGN 8\nPUBLIC boom_provider_stack_walk_general_pool\n'
    pool+='boom_provider_stack_walk_general_pool DWORD 053574750h,1,1,128\n QWORD OFFSET boom_heap_ptr,OFFSET boom_trace_pool,OFFSET boom_java_class_pool,OFFSET boom_provider_thread_registry\n'
    pool+=f' QWORD OFFSET boom_runtime_type_map,OFFSET boom_t{abstract},OFFSET boom_t{array},OFFSET swg_skip_classes\n DWORD {len(skip)},0\n'
    pool+=' QWORD '+','.join('OFFSET boom_field_map'+str(f[name])for name in('thread','mode','contScope','continuation'))+f',OFFSET boom_m{callback},OFFSET boom_t{base_virtual},OFFSET boom_t{traverser}\n'
    pool+=f' QWORD OFFSET boom_stack_walk_frame_metadata,OFFSET boom_java_platform_properties_pool,OFFSET boom_class{resolved},OFFSET boom_layout{resolved},OFFSET boom_t{frame},OFFSET boom_t{member}\n'
    pool+=' QWORD 0'+format(epoch,'016X')+'h\n DWORD 4096,16384\n QWORD OFFSET boom_mhn_method_pool,0\nEND\n'
    return pool


def frame_assembly(packed,book,type_capacity,epoch):
    """Use the same MASM byte layout for full and incremental generation."""
    cap=len(packed)//24
    I.need(cap>0 and len(packed)%24==0 and len(book)%2==0,'Expected complete frame and UTF16 data')
    body=['option casemap:none\n.const\nALIGN 8\nPUBLIC boom_stack_walk_frame_metadata\n',
        f'boom_stack_walk_frame_metadata DWORD 04D465753h,1,24,{cap}\n',
        ' QWORD OFFSET swgm_rows,OFFSET swgm_utf16\n',f' DWORD {len(book)},{type_capacity}\n QWORD 0{epoch:016X}h,0,0\nALIGN 8\nswgm_rows LABEL BYTE\n']
    for at in range(0,len(packed),24):
        a=struct.unpack_from('<6I',packed,at)
        body.append(' DWORD '+','.join('0'+format(v,'X')+'h' for v in a)+'\n')
    body.append('ALIGN 2\nswgm_utf16 LABEL WORD\n')
    for at in range(0,len(book),32):body.append(' WORD '+','.join(str(v) for v in struct.unpack('<'+'H'*(len(book[at:at+32])//2),book[at:at+32]))+'\n')
    body.append('END\n')
    return ''.join(body)


def main(args):
    global ROOT
    ROOT=args.repository.resolve();out=args.output.resolve()
    I.need(out.is_relative_to(ROOT/'.boom')and not out.exists(),'One fresh ignored automatic metadata projection')
    I.out=out;out.mkdir(parents=True)
    with I.Reads():
        I.seal(__file__)
        contextref=I.pin(args.intake,args.intake_sha256);context=I.read(contextref)
        contractref=context['abi_domain'];contract=I.read(contractref)
        namespace=I.read(context['namespace']);prefix=I.read(namespace['base_prefix']);meta=dict(derived_namespace=context['namespace'])
        classes=[json.loads(line) for line in I.checked(context['source_classes']).read_text().splitlines()]
        traceunit=context['current_trace_unit'];I.need(traceunit['role']=='contiguous-frames','Explicit current sparse Trace Source unit')
        trace=I.checked(traceunit['assembly']).read_text(encoding='utf8')
        validate_domain(contract,namespace,classes,context)
        cap=namespace['method_capacity'];rows,actual_count=trace_rows(trace,cap)
        facts={}
        with zipfile.ZipFile(I.checked(context['frame_index'])) as z:
            for line in z.open('methods.jsonl'):
                r=json.loads(line);uid=r['id'];cid=r['class_id'];c=classes[cid]
                I.need(r['class_sha256']==c['origin']['sha256'] and r['class_name']==c['name'],'Locked original frame name/Class identity')
                ordinal=uid-c['method_ids'][0]
                I.need(c['method_ids'][ordinal]==uid and uid not in facts,'Actual original MethodID/declared ordinal')
                facts[uid]=(cid,r['access'],r['name'],r['descriptor'],r['code_length'],ordinal,c['access'])
        generated=(prefix['generated']+namespace['normal_additions']+namespace['all_slots']+
                   namespace.get('all_named_additions',[]))
        for g in generated:
            cid=g['type_id'];access=g['class_mirror']['raw_access']
            for ordinal,m in enumerate(g['methods']):
                uid=m['id'];I.need(uid not in facts and m['class_id']==cid,'No overwrite of retained ordinary/generated facts')
                facts[uid]=(cid,m['access'],m['name'],m['descriptor'],m['code_length'],ordinal,access)
        # New native providers retain original declarations. Reparse only classes
        # with a currently bound Trace row absent from the old Java-only index.
        missing={uid:row for uid,row in enumerate(rows) if row is not None and not row[1]&128 and row[3] and uid not in facts}
        nativeclasses={row[0] for row in missing.values()}
        rawrefs=[]
        if nativeclasses:
            C=I.load('nativefacts689',I.seal(ROOT/'scripts/constructor-provider-source.py'))
            IR=I.load('nativeIR689',I.seal(ROOT/'scripts/verify-translation-ir.py'))
            summary=I.read(context['summary']);reader=C.RawClasses(summary)
            try:
                for cid in sorted(nativeclasses):
                    I.need(cid<len(classes),'Only genuine original declarations may fill this gap')
                    c=classes[cid];blob=reader.read(c);I.need(hashlib.sha256(blob).hexdigest()==c['origin']['sha256'],'Actual locked native declaration Class')
                    raw=IR.Source(blob);rawrefs.append(dict(class_id=cid,source_sha256=c['origin']['sha256'],methods=[]))
                    for ordinal,(uid,m) in enumerate(zip(c['method_ids'],raw.methods)):
                        if uid not in missing:continue
                        I.need(m['access']&0x100 and raw.code(m) is None and missing[uid][1]&32,'Missing provided original frame is actual native declaration')
                        facts[uid]=(cid,m['access'],m['name'],m['descriptor'],0,ordinal,c['access'])
                        rawrefs[-1]['methods'].append(dict(uid=uid,ordinal=ordinal,name=m['name'],descriptor=m['descriptor'],access=m['access']))
            finally:reader.close()
        book=bytearray();strings={}
        def text(value):
            if value not in strings:
                encoded=value.encode('utf-16-le','surrogatepass');I.need(len(encoded)//2<=65535,'Complete JVM UTF16 unit length')
                strings[value]=(len(book),len(encoded)//2);book.extend(encoded)
            return strings[value]
        packed=bytearray();coverage=dict(original=0,derived=0,unavailable=0,native=0,constructors=0,class_initializers=0)
        selected_samples={}
        namesha=hashlib.sha256()
        for uid,trace_row in enumerate(rows):
            if trace_row is None or trace_row[1]&128 or not trace_row[3]:
                packed.extend(struct.pack('<6I',0xffffffff,0,0,0,0,0));coverage['unavailable']+=1;continue
            cid,flags,length,present=trace_row
            I.need(uid in facts,'Every available current Trace method must have original/derived Source facts')
            owner,access,name,desc,code,ordinal,classaccess=facts[uid]
            I.need(owner==cid and code==length and bool(access&0x100)==bool(flags&32),'Current Trace and original name/descriptor/Code/native facts join exactly')
            I.need(0<=length<=65535 and flags<256,'Exact supported Trace code/flags domain')
            # Native CallInfo direct/static/special/virtual/interface identity.
            # This metadata never redirects Java dispatch or makes a callable MH.
            constructor=name=='<init>'
            memberflags=member_flags(access,name,classaccess,flags)
            no,nl=text(name);do,dl=text(desc)
            packed.extend(struct.pack('<4I4H',cid,memberflags,no,do,nl,dl,length,flags))
            namesha.update(struct.pack('<II',uid,cid)+name.encode('utf-16-le','surrogatepass')+b'\0\0'+desc.encode('utf-16-le','surrogatepass')+b'\0\0')
            coverage['derived' if flags&4 else 'original']+=1
            coverage['native']+=bool(flags&32);coverage['constructors']+=constructor;coverage['class_initializers']+=name=='<clinit>'
            if uid in context.get('sample_uids',[]):
                selected_samples[str(uid)]=dict(class_id=cid,ordinal=ordinal,name=name,descriptor=desc,access=access,member_flags=memberflags,trace_flags=flags,code_length=length)
        I.need(len(packed)==cap*24 and len(book)<0x100000000,'Complete bounded SFM Row24/UTF16 arena')
        epoch=int(traceunit['assembly']['digest']['sha256'][:16],16) or 1
        rawrowref=I.save(out/'method-rows.bin',bytes(packed));bookref=I.save(out/'utf16-book.bin',bytes(book))
        asmref=I.save(out/'frame-metadata.asm',frame_assembly(packed,book,namespace['type_capacity'],epoch))
        poolref=I.save(out/'general-pool.asm',pool_assembly(contract,epoch))
        reportref=I.save(out/'projection.json',dict(verified=True,source_only=True,source_parent=context.get('source_parent'),namespace=meta['derived_namespace'],
            contract=contractref,current_trace_unit=traceunit,frame_index=context['frame_index'],record_bytes=24,record_capacity=cap,
            UTF16_bytes=len(book),deduplicated_strings=len(strings),source_epoch=epoch,coverage=coverage,actual_sparse_Trace_rows=actual_count,
            method_text_stream_SHA256=namesha.hexdigest(),samples=selected_samples,native_classes_reparsed=rawrefs,
            row_binary=rawrowref,UTF16_book=bookref,assembly=asmref,no_manual_method_stubs=True,no_new_IDs=True,
            original_Java_inputs_unmodified=True,Native_or_ML_run=False))
    for ref in I.INPUTS.values():I.need(I.artifact(ref['path'])==ref,'Final automatic projection input changed')
    hand=I.save(out/'handoff.json',dict(verified=True,prepared_only=True,projection=reportref,assembly=asmref,pool=poolref,inputs=list(I.INPUTS.values()),
        inputs_before_after_equal=True,findings=[],ML_LINK_Native_Guest_Git=False))
    print(json.dumps(dict(handoff=hand,coverage=coverage,assembly=asmref)),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository',type=Path,default=SOURCE_ROOT)
    parser.add_argument('--intake',type=Path,required=True);parser.add_argument('--intake-sha256',required=True)
    parser.add_argument('--output',type=Path,required=True);main(parser.parse_args())
