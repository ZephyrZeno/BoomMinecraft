"""Bind original address resolver declarations to ASM and original ASM Code.

This is a build-time qualifier/emitter, not a host implementation of Java
objects, encoding, DNS or exceptions. Existing nonmoving/quiescent GC applies.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re

ROOT=Path(__file__).resolve().parents[1]


def load(name):
    spec=importlib.util.spec_from_file_location('resolver_managed_'+name,ROOT/'scripts'/(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


H=load('inet-local-hostname-source');Q=load('inet-resolver-query-source');A=Q.A;Z=H.Z
N=load('network-interface-init-source')
need=A.require
KERNEL=ROOT/'native/providers/inet_resolver_managed.asm.inc'
POOL='boom_inet_resolver_managed_pool'
SERVICE='boom_inet_resolver_managed_service'
CODEC='dnsx_codec_pool'
HELPERS=('contains','callback_ok','encoding_fallback','encoding','string')
ENCODINGS=[*H.ENCODINGS,('ISO-8859-1',2)]
REFERENCES={'jni_util_md.c':'7a7adff4a3631fa5476d1f1dc54260ea0fccc535bbb149fb72fee21ac59d38a5',
            'utf8.cpp':'f945fbbf90462973d12663df2bcc5baf62881004fb2a88bb37b1f16163d36eb2'}
RECORDS=(('ipv4','java/net/Inet4Address','()V'),('ipv6','java/net/Inet6Address','()V'),
         ('npe','java/lang/NullPointerException','(Ljava/lang/String;)V'),
         ('iae','java/lang/IllegalArgumentException','(Ljava/lang/String;)V'),
         ('oom','java/lang/OutOfMemoryError','(Ljava/lang/String;)V'),
         ('unknown','java/net/UnknownHostException','(Ljava/lang/String;)V'))
FIELDS={
    'DNSM_HOLDER':('java/net/InetAddress','holder','Ljava/net/InetAddress$InetAddressHolder;'),
    'DNSM_ORIGINAL_NAME':('java/net/InetAddress$InetAddressHolder','originalHostName','Ljava/lang/String;'),
    'DNSM_HOST_NAME':('java/net/InetAddress$InetAddressHolder','hostName','Ljava/lang/String;'),
    'DNSM_ADDRESS':('java/net/InetAddress$InetAddressHolder','address','I'),
    'DNSM_FAMILY':('java/net/InetAddress$InetAddressHolder','family','I'),
    'DNSM_HOLDER6':('java/net/Inet6Address','holder6','Ljava/net/Inet6Address$Inet6AddressHolder;'),
    'DNSM_IP':('java/net/Inet6Address$Inet6AddressHolder','ipaddress','[B'),
    'DNSM_SCOPE':('java/net/Inet6Address$Inet6AddressHolder','scope_id','I'),
    'DNSM_SCOPE_SET':('java/net/Inet6Address$Inet6AddressHolder','scope_id_set','Z'),
}


def project_helpers():
    original=H.KERNEL.read_text('utf8');rows=[]
    for suffix in HELPERS:
        pattern=r'(?ms)^hnam_'+suffix+r' PROC\b.*?^hnam_'+suffix+r' ENDP\n'
        matches=re.findall(pattern,original);need(len(matches)==1,'Whole source hostname helper required')
        before=matches[0];after=before.replace('hnam_','dnsx_')
        need(after.replace('dnsx_','hnam_')==before,'Whole private helper Source inverse required')
        rows.append(dict(name=suffix,before=before,after=after))
    table=original.split('hnam_cp1252 WORD ',1)[1].split('.code',1)[0]
    need(len(table.splitlines())==4,'Exact maintained CP1252 table required')
    return rows,'dnsx_cp1252 WORD '+table


def qualify(sources,selection,trace,diagnostics,query,query_ref,hostname,hostname_ref,references,init_source=None,init_source_ref=None,init_unit=None):
    need(query.get('verified')and query.get('rule')=='original_windows_resolver_query_core_v1'
         and query.get('Java_native_entries_bound')is False,'Verified original query core model required')
    need(hostname.get('verified')and hostname.get('rule')=='original_windows_local_hostname_v1','Qualified hostname codec predecessor required')
    for ref in [query_ref,hostname_ref,*query['inputs'],*hostname['inputs']]:A.checked(ref)
    inputs=[query_ref,hostname_ref,*query['inputs'],*hostname['inputs']]
    need(set(references)==set(REFERENCES),'Exact Windows error and VM MUTF8 source set required')
    for name,digest in REFERENCES.items():
        A.checked(references[name]);need(references[name]['digest']['sha256']==digest,'Locked error/VM reference required');inputs.append(references[name])
    need(isinstance(init_unit,dict)and init_unit.get('role')=='Windows-network-initialization-native'
         and init_unit.get('complete_COFF_equal')and init_source.get('verified'),'Current source-qualified InetAddress cache provider required')
    need(N.assembly(init_source)==A.checked(init_unit['assembly']).read_text('utf8'),'Whole retained InetAddress preparation provider Source replay required')
    inputs += [init_source_ref,init_unit['assembly'],init_unit['object'],A.artifact(N.__file__),A.artifact(N.KERNEL),A.artifact(ROOT/'native/runtime/inet_address.asm')]
    for ref in inputs:A.checked(ref)
    selected={r['class_id']:r for r in selection['selected_classes']}
    layouts={}
    with A.checked(sources.summary['layouts']).open(encoding='utf8')as stream:
        for line in stream:
            row=json.loads(line);layouts[row['class_id']]=row
    classes={};raws={};checked_layouts={}
    def original(name):
        if name not in classes:
            host,raw=Q.original(sources,name,inputs)
            need(host['id']in selected and selected[host['id']]['source_sha256']==host['origin']['sha256'],'Selected source-bound original Class state required')
            classes[name],raws[name]=host,raw
        return classes[name],raws[name]
    def layout(name):
        if name in checked_layouts:return checked_layouts[name]
        host,raw=original(name);row=layouts[host['id']]
        need(row['source_sha256']==host['origin']['sha256']and row['name']==name and row['diagnostic']is None,'Complete source layout required')
        fields=[]
        if raw.parent:
            parent=layout(raw.parent)
            fields=[{k:v for k,v in f.items()if k!='offset'}for f in parent['candidate']['fields']]
        for index,f in enumerate(raw.fields):
            if f['access']&8:continue
            descriptor=f['descriptor'];reference=descriptor.startswith(('L','['))
            width=8 if reference or descriptor in('J','D')else dict(I=4,F=4,C=2,S=2,B=1,Z=1)[descriptor]
            fields.append(dict(member=dict(owner=host['id'],index=index,name=f['name'],descriptor=descriptor,access=f['access']),reference=reference,storage_bytes=width))
        fields.sort(key=lambda f:(not f['reference'],-f['storage_bytes']));at=0
        for f in fields:width=f['storage_bytes'];at=(at+width-1)&-width;f['offset']=at;at+=width
        need(row['candidate']==dict(**{'class':host['id']},payload_bytes=at,reference_prefix=sum(f['reference']for f in fields),fields=fields),'Whole inherited layout must replay from original Class fields')
        checked_layouts[name]=row;return row
    def callback(owner,name,desc):
        host,raw=original(owner);rows=[(uid,m)for uid,m in zip(host['method_ids'],raw.methods)if(m['name'],m['descriptor'])==(name,desc)]
        need(len(rows)==1,'Unique original callback required');uid,m=rows[0];code=raw.code(m)
        need(code is not None and not m['access']&(0x100|0x400),'Actual original Java callback Code required')
        fact=dict(class_id=host['id'],name=name,descriptor=desc,code_sha256=hashlib.sha256(code['bytes']).hexdigest(),source_sha256=host['origin']['sha256'])
        symbol='boom_m'+str(uid)
        need(selection['selected_methods'].get(str(uid))==fact and symbol in selection['selected_function_sha256'],'Selected original self-backend callback required')
        need(not any(match[1]==symbol for match in Z.STUB.finditer(diagnostics)),'Callback cannot be a diagnostic')
        pattern=rf'^boom_trace_method{uid} DWORD {uid},(\d+)\n QWORD OFFSET boom_t{host["id"]}\n DWORD {len(code["bytes"])},{host["id"]}\n QWORD 0\n'
        flags=re.findall(pattern,trace,re.M);need(len(flags)==1 and int(flags[0])&(32|128)==0,'Available original callback Trace required')
        return dict(method=uid,symbol=symbol,access=m['access'],entry_sha256=selection['selected_function_sha256'][symbol],**fact)
    records={}
    for key,name,desc in RECORDS:
        cb=callback(name,'<init>',desc);need(cb['access']in(0,1),'Original package/public address or public exception constructor required')
        records[key]=dict(callback=cb,layout=layout(name),Class=classes[name])
    callbacks={key:callback(owner,name,desc)for key,owner,name,desc,_ in H.CALLBACKS}
    callbacks['getBytes']=callback('java/lang/String','getBytes','(Ljava/nio/charset/Charset;)[B')
    callbacks['concat']=callback('java/lang/String','concat','(Ljava/lang/String;)Ljava/lang/String;')
    for key in ('constructor','charset','encoding'):need(callbacks[key]==dict(hostname['callbacks'][key],access=1 if key=='constructor'else 9),'Existing codec callback identity required')
    shape=sources.summary['string_literals']['source_layout'];need(shape==hostname['string_shape'],'Exact retained String shape required');layout('java/lang/String')
    fields={}
    for equ,(owner,name,desc)in FIELDS.items():
        row=layout(owner);matches=[f for f in row['candidate']['fields']if(f['member']['name'],f['member']['descriptor'])==(name,desc)]
        need(len(matches)==1,'Unique physical original field required');fields[equ]=matches[0]
    layout('java/net/InetAddress$InetAddressHolder');layout('java/net/Inet6Address$Inet6AddressHolder')
    throwable,_=original('java/lang/Throwable');rows=[r for r in sources.types.values()if r['name']=='[Ljava/net/InetAddress;']
    need(len(rows)==1 and rows[0]['kind']==3 and rows[0]['defining_loader']=='bootstrap'and rows[0]['parent_component']==classes['java/net/InetAddress']['id'],'Original typed reference array required')
    stages=init_source['stages'];need([r['family']for r in stages]==[0,4,6],'Exact three original InetAddress cache stages required')
    for row,names in zip(stages,[('java/net/InetAddress','java/net/InetAddress$InetAddressHolder'),('java/net/Inet4Address','java/net/Inet4Address'),('java/net/Inet6Address','java/net/Inet6Address$Inet6AddressHolder')]):
        need(row['class_ids']==[original(name)[0]['id']for name in names],'Original InetAddress stage identity required')
        need(row['layouts']==[layout(name)['candidate']for name in names],'Complete retained InetAddress layout agreement required')
    methods=[]
    for op,row in enumerate(query['declarations']):
        host,raw=original(row['owner']);uid=row['method'];m=raw.methods[host['method_ids'].index(uid)]
        need(host['id']==row['class_id']and host['origin']['sha256']==row['source_sha256']and m['access']==0x102 and raw.code(m)is None and str(uid)not in selection['selected_methods'],'Exact still-unprovided native required')
        stops=[m for m in Z.STUB.finditer(diagnostics)if m[1]=='boom_m'+str(uid)];need(len(stops)==1,'Canonical original diagnostic required');ident=int(stops[0][2])
        need(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n')==1,'Exact original native Trace required')
        need(diagnostics.count(f'boom_diagnostic_row{ident} DWORD {ident},2,{host["id"]},{uid},')==1,'Native diagnostic identity required')
        methods.append(dict(row,operation=op,diagnostic_row=ident))
    helper_rows,table=project_helpers()
    return dict(verified=True,rule='original_windows_managed_resolver_v1',records=records,callbacks=callbacks,classes=list(classes.values()),layouts=list(checked_layouts.values()),fields=fields,
        throwable=throwable,reference_array=rows[0],methods=methods,string_shape=shape,compact_strings=sources.summary['string_literals']['compact_strings'],encodings=ENCODINGS,
        projected_helpers=helper_rows,cp1252_table=table,query_source=query_ref,query_policy=query['policy'],init_source=init_source_ref,init_provider=init_unit,init_stages=stages,
        inputs=[*inputs,sources.summary['layouts'],sources.summary['runtime_metadata']['index'],A.artifact(__file__),A.artifact(KERNEL),A.artifact(H.KERNEL),A.artifact(H.__file__),A.artifact(Q.__file__),A.artifact(A.__file__)],
        Source_only=True,Native_executed=False,full_game_ready=False)


def assembly(proof):
    need(proof.get('verified')and proof.get('rule')=='original_windows_managed_resolver_v1','Qualified managed resolver required')
    helpers,table=project_helpers();need(helpers==proof['projected_helpers']and table==proof['cp1252_table'],'Current complete private helper projection required')
    text=''.join(equ+' EQU '+str(row['offset'])+'\n'for equ,row in proof['fields'].items())
    text+='.const\n'+table+'\nALIGN 2\n'
    for i,(name,mode)in enumerate(proof['encodings']):text+='dnsx_enc'+str(i)+' WORD '+','.join(str(ord(c))for c in name)+'\n'
    text+='dnsx_utf8 WORD 85,84,70,45,56\nALIGN 8\ndnsx_encoding_rows LABEL BYTE\n'
    for i,(name,mode)in enumerate(proof['encodings']):text+=f' QWORD OFFSET dnsx_enc{i}\n DWORD {len(name)},{mode}\n'
    shape=proof['string_shape'];cb=proof['callbacks']
    text+=(f'{CODEC} DWORD 04D414E48h,1,128,256\n QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET boom_layout{shape["class_id"]},OFFSET boom_class{shape["class_id"]}\n'
        f' QWORD OFFSET {cb["constructor"]["symbol"]},OFFSET {cb["encoding"]["symbol"]},OFFSET {cb["charset"]["symbol"]},OFFSET dnsx_encoding_rows\n'
        f' DWORD 8,{shape["value_offset"]},{shape["coder_offset"]},{shape["payload_bytes"]}\n DWORD {int(proof["compact_strings"])},264\n QWORD 0\n DWORD 5,0\n QWORD 0\n')
    text+=(f'ALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 04D534E44h,1,320,0\n QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET {CODEC},OFFSET boom_runtime_type_map,OFFSET boom_t{proof["throwable"]["id"]},OFFSET boom_t{proof["reference_array"]["id"]}\n'
        f' QWORD OFFSET {cb["getBytes"]["symbol"]},OFFSET {cb["concat"]["symbol"]},OFFSET boom_layout{proof["fields"]["DNSM_HOST_NAME"]["member"]["owner"]},OFFSET boom_layout{proof["fields"]["DNSM_IP"]["member"]["owner"]}\n')
    for key,_,_ in RECORDS:
        r=proof['records'][key];text+=f' QWORD OFFSET boom_class{r["Class"]["id"]},OFFSET boom_layout{r["Class"]["id"]},OFFSET {r["callback"]["symbol"]}\n'
    text+=' DWORD '+','.join(str(proof['fields'][equ]['offset'])for equ in FIELDS)+',0\n QWORD OFFSET boom_network_init_stages,OFFSET boom_inet_resolver_native_resources,OFFSET boom_network_inet_prepare,0,0\n'
    text+='.code\n'+''.join(row['after']for row in helpers)+KERNEL.read_text('utf8')+'\n'
    for row in proof['methods']:
        before=H.T.boundary(row['method'],row['class_id'],row['operation']);after=before.replace(H.T.POOL,POOL).replace(H.T.SERVICE,SERVICE).replace('wtz_m','dnsm_m')
        need(after.replace(POOL,H.T.POOL).replace(SERVICE,H.T.SERVICE).replace('dnsm_m','wtz_m')==before,'Native Trace Source inverse required');text+=after
    definitions=set(re.findall(r'(?m)^\s*(\w+) (?:PROC|LABEL|DWORD|QWORD|BYTE|WORD|EQU)\b',text));symbols=set(re.findall(r'\bboom_\w+\b',text));calls=set(re.findall(r'(?m)^\s*(?:call|jmp) (\w+)$',text));externs={}
    for name in symbols-definitions:externs[name]='PROC'if name in calls else'QWORD'if name=='boom_heap_ptr'else'BYTE'
    for name,kind in re.findall(r'(?m)^EXTERN (\w+):(\w+)$',text):externs[name]=kind
    text=re.sub(r'(?m)^EXTERN \w+:\w+\n','',text)
    return 'option casemap:none\n'+''.join('EXTERN '+name+':'+kind+'\n'for name,kind in sorted(externs.items()))+text+'\nEND\n'
