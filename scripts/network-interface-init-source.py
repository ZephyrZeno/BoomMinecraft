"""Prepare original Windows network JNI-cache identities for the ASM runtime.

Pinned bootstrap TYPE/Class/layout metadata replaces JNI global references and
field-ID lookup. Constructors remain symbolic identities, never called here.
The retained ASM InetAddress cache service prepares its original three families.
"""
from pathlib import Path
import importlib.util,hashlib,re
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('network_init_source_IO','original-source-delta.py');I=load('network_init_Class','verify-translation-ir.py');R=load('network_init_frames','verify-batch-frames.py');Z=load('network_init_stops','original-diagnostic-retirement-source.py');check=A.require
KERNEL=ROOT/'native/providers/network_interface_init.asm.inc'
REFERENCE_HASHES={'NetworkInterface.c':'e731d26d9392db4ba8ba2b88f4d8a9c582244eceab3205491d5b860519c807c7','net_util.c':'44a9b56b83f0de78e40f2ac69608b0d991c518c227df7163ca97544c3230926e','NetworkInterface.java':'f1dc415086fdc10cd2543869b2931d29118f7bc6b64c8281a912a1974f901e6c','InterfaceAddress.java':'1da2a4ed09899542607c98e264d4ceb4c63dc85d0a68498a1fca6cac3ec9ff08'}
HOSTS=('java/net/NetworkInterface','java/net/InterfaceAddress','java/net/InetAddress','java/net/InetAddress$InetAddressHolder','java/net/Inet4Address','java/net/Inet6Address','java/net/Inet6Address$Inet6AddressHolder')
FIELD_SPECS=(('name','Ljava/lang/String;'),('displayName','Ljava/lang/String;'),('index','I'),('addrs','[Ljava/net/InetAddress;'),('bindings','[Ljava/net/InterfaceAddress;'),('childs','[Ljava/net/NetworkInterface;'))
INTERFACE_FIELDS=(('address','Ljava/net/InetAddress;'),('broadcast','Ljava/net/Inet4Address;'),('maskLength','S'))
INET_FIELDS=((0,'holder','Ljava/net/InetAddress$InetAddressHolder;'),(1,'address','I'),(1,'family','I'),(1,'hostName','Ljava/lang/String;'),(1,'originalHostName','Ljava/lang/String;'))
INET6_FIELDS=((0,'holder6','Ljava/net/Inet6Address$Inet6AddressHolder;'),(1,'ipaddress','[B'),(1,'scope_id','I'),(1,'scope_id_set','Z'),(1,'scope_ifname','Ljava/net/NetworkInterface;'))

def qualify(summary,classes,layouts,selection,trace,diagnostics,references):
    byname={c['name']:c for c in classes};check(set(byname)==set(HOSTS)and len(classes)==7,'Exactly seven original bootstrap network classes required');raws={};inputs=[];layout_map={r['class_id']:r for r in layouts}
    for name in HOSTS:
        host=byname[name];o=host['origin'];check(o['loader']=='bootstrap'and o['source_id']=='jdk:java.base'and o['java_class_major']==65 and not o.get('generated'),'Original Java21 bootstrap network class required')
        data,backing=A.original_class(summary,host);inputs+=backing;raw=I.Source(data);check(raw.name==name and len(raw.methods)==len(host['method_ids']),'Complete original network class inventory required');raws[name]=raw
        check(any(s['class_id']==host['id']and s['source_sha256']==o['sha256']for s in selection['selected_classes']),'Existing selected original Class state required')
        layout=layout_map[host['id']];check(layout['name']==name and layout['source_sha256']==o['sha256']and layout['diagnostic']is None and layout['candidate']is not None,'Source-bound original compact layout required')
        # Independently replay inherited physical fields rather than trust offsets.
        fields=[]
        if raw.parent in raws or raw.parent in byname:
            parent=layout_map[byname[raw.parent]['id']]['candidate'];fields=[dict(f)for f in parent['fields']]
        elif raw.parent!='java/lang/Object':raise ValueError('Unexpected network superclass')
        for index,f in enumerate(raw.fields):
            if f['access']&8:continue
            d=f['descriptor'];ref=d.startswith(('L','['));width=8 if ref or d in('J','D')else dict(I=4,F=4,C=2,S=2,B=1,Z=1)[d]
            fields.append(dict(member=dict(owner=host['id'],index=index,name=f['name'],descriptor=d,access=f['access']),reference=ref,storage_bytes=width))
        fields.sort(key=lambda f:(not f['reference'],-f['storage_bytes']));at=0
        for f in fields:width=f['storage_bytes'];at=(at+width-1)&-width;f['offset']=at;at+=width
        expected=dict(**{'class':host['id']},payload_bytes=at,reference_prefix=sum(f['reference']for f in fields),fields=fields)
        check(layout['candidate']==expected,'Whole inherited compact layout must replay from raw original fields')
    for name,digest in REFERENCE_HASHES.items():check(A.artifact(references/name)['digest']['sha256']==digest,'Pinned upstream Windows network reference required: '+name);inputs.append(A.artifact(references/name))
    natives=[]
    for name in(HOSTS[0],HOSTS[2],HOSTS[4],HOSTS[5]):
        host,raw=byname[name],raws[name];matches=[(uid,m)for uid,m in zip(host['method_ids'],raw.methods)if(m['name'],m['descriptor'])==('init','()V')];check(len(matches)==1,'Unique original init native required');uid,m=matches[0]
        check(m['access']==0x10a and raw.code(m)is None and str(uid)not in selection['selected_methods']and str(uid)not in selection['selected_runtime_provider_natives'],'Unprovided private static native without Java Code required')
        row=f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n';check(trace.count(row)==1,'Current complete original native Trace row required')
        found=[s for s in Z.STUB.finditer(diagnostics)if s[1]=='boom_m'+str(uid)];check(len(found)==1,'Unique original native diagnostic required');stop=int(found[0][2]);check(f'boom_diagnostic_row{stop} DWORD {stop},2,{host["id"]},{uid},'in diagnostics,'Exact original native stop identity required')
        natives.append(dict(method=uid,class_id=host['id'],class_sha256=host['origin']['sha256'],loader='bootstrap',source_id='jdk:java.base',owner=name,name='init',descriptor='()V',access=m['access'],diagnostic_row=stop))
    def ctor(name):
        host,raw=byname[name],raws[name];pairs=[(i,uid,m)for i,(uid,m)in enumerate(zip(host['method_ids'],raw.methods))if(m['name'],m['descriptor'])==('<init>','()V')];check(len(pairs)==1,'Unique original package no-arg constructor required');index,uid,m=pairs[0];code=raw.code(m);check(m['access']==0 and code is not None,'Original package constructor Code required')
        return dict(class_id=host['id'],index=index,method=uid,access=0,Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),executed_by_init=False)
    def field(name,spec):
        host=byname[name];wanted,desc=spec;matches=[f for f in layout_map[host['id']]['candidate']['fields']if(f['member']['owner'],f['member']['name'],f['member']['descriptor'])==(host['id'],wanted,desc)];check(len(matches)==1,'Original declared cached field required');return matches[0]
    cache_classes=[dict(class_id=byname[name]['id'],owner=name,layout=layout_map[byname[name]['id']]['candidate'])for name in HOSTS[:2]]
    fields=[dict(owner=owner,**field(name,spec))for owner,(name,specs)in enumerate(zip(HOSTS[:2],(FIELD_SPECS,INTERFACE_FIELDS)))for spec in specs]
    stages=[]
    for family,names,specs in((0,HOSTS[2:4],INET_FIELDS),(4,(HOSTS[4],HOSTS[4]),()),(6,HOSTS[5:7],INET6_FIELDS)):
        stages.append(dict(family=family,class_ids=[byname[n]['id']for n in names],layouts=[layout_map[byname[n]['id']]['candidate']for n in names],fields=[dict(owner=owner,**field(names[owner],(name,desc)))for owner,name,desc in specs],constructor=None if family==0 else ctor(names[0])))
    return dict(verified=True,rule='original_Windows_network_init_v1',natives=natives,cache_classes=cache_classes,fields=fields,constructors=[ctor(name)for name in HOSTS[:2]],stages=stages,bootstrap_metadata_pinned=True,JNI_GlobalRef_replaced_by_pinned_metadata=True,constructor_Code_execution=False,network_enumeration_implemented=False,inputs=[*inputs,A.artifact(KERNEL),A.artifact(ROOT/'native/runtime/inet_address.asm'),A.artifact(__file__),A.artifact(I.__file__),A.artifact(R.__file__),A.artifact(Z.__file__)],Source_only=True,Native_executed=False,full_game_ready=False)

def assembly(proof):
    check(proof.get('verified')and proof.get('rule')=='original_Windows_network_init_v1','Qualified Windows network init Source required');imports={'boom_class_ensure32':'PROC','boom_inet_address_init':'PROC','boom_trace_enter':'PROC','boom_trace_leave':'PROC','boom_trace_pool':'BYTE'};parts=[]
    for c in proof['cache_classes']:
        cid=c['class_id'];imports.update({'boom_t'+str(cid):'BYTE','boom_class'+str(cid):'BYTE'});l=c['layout'];parts.append(f'ni_layout{cid} DWORD 04F424A43h,2\n QWORD {l["payload_bytes"]}\n DWORD {l["reference_prefix"]},{len(l["fields"])}\n')
    parts.append('ni_classes LABEL BYTE\n')
    for c in proof['cache_classes']:
        cid=c['class_id'];parts.append(f' DWORD {cid},0\n QWORD OFFSET boom_t{cid},OFFSET boom_class{cid},OFFSET ni_layout{cid}\n')
    parts.append('ni_fields LABEL BYTE\n')
    for r in proof['fields']:parts.append(f' DWORD {r["owner"]},{r["storage_bytes"]}\n QWORD {r["offset"]}\n DWORD {r["member"]["index"]},{int(r["reference"])},{r["member"]["owner"]},0\n')
    parts.append('ni_ctors LABEL BYTE\n')
    for owner,c in enumerate(proof['constructors']):parts.append(f' DWORD {owner},{c["index"]},{c["method"]},{c["access"]}\n QWORD OFFSET boom_class{c["class_id"]}\n')
    cache_data=[]
    for stage in proof['stages']:
        family=stage['family'];prefix='ni_inet'+str(family);ids=stage['class_ids']
        for cid in ids:imports.update({'boom_t'+str(cid):'BYTE','boom_class'+str(cid):'BYTE'})
        for i,l in enumerate(stage['layouts']):parts.append(f'{prefix}_layout{i} DWORD 04F424A43h,2\n QWORD {l["payload_bytes"]}\n DWORD {l["reference_prefix"]},{len(l["fields"])}\n')
        parts.append(prefix+'_fields LABEL BYTE\n')
        for f in stage['fields']:parts.append(f' DWORD {f["owner"]},{f["storage_bytes"]}\n QWORD {f["offset"]}\n DWORD {f["member"]["index"]},{int(f["reference"])}\n')
        ctor='0'
        if stage['constructor']:
            c=stage['constructor'];parts.append(f'{prefix}_ctor DWORD 044494D4Ah,1\n QWORD OFFSET boom_t{c["class_id"]}\n DWORD {c["index"]},0\n QWORD 0\n');ctor='OFFSET '+prefix+'_ctor'
        cache_data.append(f'ALIGN 8\nPUBLIC {prefix}_cache\n{prefix}_cache DWORD 052444149h,{1 if family==0 else 2},0,{len(stage["fields"])}\n QWORD OFFSET boom_class{ids[0]},OFFSET boom_t{ids[0]},OFFSET boom_t{ids[1]},OFFSET {prefix}_layout0,OFFSET {prefix}_layout1,OFFSET {prefix}_fields,{ctor},{family}\n')
    parts.append('PUBLIC boom_network_init_stages\nboom_network_init_stages LABEL BYTE\n')
    for stage in proof['stages']:
        ids=stage['class_ids'];family=stage['family'];parts.append(f' QWORD OFFSET boom_class{ids[0]},OFFSET boom_class{ids[1]},OFFSET ni_inet{family}_cache\n DWORD {family},0\n')
    parts.append('PUBLIC boom_network_init_pool\nboom_network_init_pool DWORD 0494E494Eh,1,64,9\n QWORD OFFSET ni_classes,OFFSET ni_fields,OFFSET ni_ctors,OFFSET boom_network_init_stages,OFFSET boom_network_init_ready,0\n')
    adapters=[]
    for index,native in enumerate(proof['natives']):
        uid,cid=native['method'],native['class_id'];imports.update({'boom_class'+str(cid):'BYTE','boom_trace_method'+str(uid):'BYTE'});pool='boom_network_init_pool'if index==0 else'boom_network_init_stages+'+str((index-1)*32);service='boom_network_interface_init'if index==0 else'boom_network_inet_prepare';adapters.append('PUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'+R.native_adapter(uid,cid,pool,service,0))
    header='option casemap:none\n'+''.join('EXTERN '+name+':'+kind+'\n'for name,kind in sorted(imports.items()));kernel=''.join(line for line in KERNEL.read_text(encoding='utf8').splitlines(keepends=True)if not line.startswith('EXTERN '))
    return header+'.const\nALIGN 8\n'+''.join(parts)+'.data\nALIGN 8\nPUBLIC boom_network_init_ready\nboom_network_init_ready DWORD 0\n'+''.join(cache_data)+kernel+''.join(adapters)+'\nEND\n'
