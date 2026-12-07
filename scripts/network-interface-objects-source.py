"""Bind original Windows getAll to actual Java constructors and compact layouts.

The compiler supplies immutable metadata; all OS enumeration, allocation,
constructor calls, field writes, byte copies and exception construction run in
ASM. Native temporaries rely on the current explicit/quiescent collector.
"""
from pathlib import Path
import importlib.util,hashlib
ROOT=Path(__file__).resolve().parents[1]

def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('netif_objects_IO','original-source-delta.py');I=load('netif_objects_Class','verify-translation-ir.py');R=load('netif_objects_frames','verify-batch-frames.py');Z=load('netif_objects_stops','original-diagnostic-retirement-source.py');check=A.require
KERNEL=ROOT/'native/providers/network_interface_objects.asm.inc'
HOSTS=('java/net/NetworkInterface','java/net/InterfaceAddress','java/net/InetAddress','java/net/InetAddress$InetAddressHolder','java/net/Inet4Address','java/net/Inet6Address','java/net/Inet6Address$Inet6AddressHolder','java/net/SocketException')
# Offsets are recovered from complete independently replayed original layouts.
FIELDS={'NIJ_NET_NAME':(0,'name','Ljava/lang/String;'),'NIJ_NET_DISPLAY':(0,'displayName','Ljava/lang/String;'),'NIJ_NET_INDEX':(0,'index','I'),'NIJ_NET_ADDRESSES':(0,'addrs','[Ljava/net/InetAddress;'),'NIJ_NET_BINDINGS':(0,'bindings','[Ljava/net/InterfaceAddress;'),'NIJ_NET_CHILDREN':(0,'childs','[Ljava/net/NetworkInterface;'),'NIJ_BIND_ADDRESS':(1,'address','Ljava/net/InetAddress;'),'NIJ_BIND_BROADCAST':(1,'broadcast','Ljava/net/Inet4Address;'),'NIJ_BIND_MASK':(1,'maskLength','S'),'NIJ_INET_HOLDER':(4,'holder','Ljava/net/InetAddress$InetAddressHolder;'),'NIJ_HOLDER_ADDRESS':(3,'address','I'),'NIJ_HOLDER_FAMILY':(3,'family','I'),'NIJ_INET6_HOLDER':(5,'holder6','Ljava/net/Inet6Address$Inet6AddressHolder;'),'NIJ_HOLDER6_IP':(6,'ipaddress','[B'),'NIJ_HOLDER6_SCOPE':(6,'scope_id','I'),'NIJ_HOLDER6_SCOPE_SET':(6,'scope_id_set','Z'),'NIJ_HOLDER6_SCOPE_IF':(6,'scope_ifname','Ljava/net/NetworkInterface;')}
REFERENCE_SHA256='e731d26d9392db4ba8ba2b88f4d8a9c582244eceab3205491d5b860519c807c7'

def qualify(summary,classes,layouts,selection,trace,diagnostics,array_types,reference):
    hosts={c['name']:c for c in classes};check(set(hosts)==set(HOSTS)and len(classes)==8,'Exactly eight original bootstrap network classes required');raws={};inputs=[];lm={r['class_id']:r for r in layouts};check(set(lm)=={c['id']for c in classes},'Exact complete original network layout set required')
    for name in HOSTS:
        host=hosts[name];o=host['origin'];check(o['loader']=='bootstrap'and o['source_id']=='jdk:java.base'and o['java_class_major']==65 and not o.get('generated'),'Original bootstrap Java21 class required');blob,backing=A.original_class(summary,host);inputs+=backing;raw=I.Source(blob);raws[name]=raw;check(raw.name==name and len(raw.methods)==len(host['method_ids']),'Complete original class and method order required')
        check(any(r['class_id']==host['id']and r['source_sha256']==o['sha256']for r in selection['selected_classes']),'Existing selected original Class state required');layout=lm[host['id']];check(layout['name']==name and layout['source_sha256']==o['sha256']and layout['diagnostic']is None,'Source-bound complete compact layout required')
        if name=='java/net/SocketException':continue # Throwable inheritance validated by the existing exception graph.
        fields=[]
        if raw.parent in hosts:fields=[dict(f)for f in lm[hosts[raw.parent]['id']]['candidate']['fields']]
        else:check(raw.parent=='java/lang/Object','Expected original network superclass required')
        for index,f in enumerate(raw.fields):
            if f['access']&8:continue
            d=f['descriptor'];ref=d.startswith(('L','['));width=8 if ref or d in('J','D')else dict(I=4,F=4,C=2,S=2,B=1,Z=1)[d];fields.append(dict(member=dict(owner=host['id'],index=index,name=f['name'],descriptor=d,access=f['access']),reference=ref,storage_bytes=width))
        fields.sort(key=lambda f:(not f['reference'],-f['storage_bytes']));at=0
        for f in fields:w=f['storage_bytes'];at=(at+w-1)&-w;f['offset']=at;at+=w
        check(layout['candidate']==dict(**{'class':host['id']},payload_bytes=at,reference_prefix=sum(f['reference']for f in fields),fields=fields),'Entire inherited compact layout must replay from original fields')
    check(A.artifact(reference)['digest']['sha256']==REFERENCE_SHA256,'Pinned upstream Windows enumeration and object semantics required');inputs.append(A.artifact(reference))
    host=hosts[HOSTS[0]];raw=raws[HOSTS[0]];pairs=[(uid,m)for uid,m in zip(host['method_ids'],raw.methods)if(m['name'],m['descriptor'])==('getAll','()[Ljava/net/NetworkInterface;')];check(len(pairs)==1,'Unique original getAll required');uid,m=pairs[0];check(m['access']==0x10a and raw.code(m)is None and str(uid)not in selection['selected_methods']and str(uid)not in selection['selected_runtime_provider_natives'],'Unprovided original getAll native required')
    check(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n')==1,'Exact original native Trace row required');stop=[s for s in Z.STUB.finditer(diagnostics)if s[1]=='boom_m'+str(uid)];check(len(stop)==1,'Canonical original native stop required');row=int(stop[0][2]);check(f'boom_diagnostic_row{row} DWORD {row},2,{host["id"]},{uid},'in diagnostics,'Original diagnostic row identity required')
    native=dict(method=uid,class_id=host['id'],class_sha256=host['origin']['sha256'],owner=host['name'],name=m['name'],descriptor=m['descriptor'],access=m['access'],diagnostic_row=row,loader='bootstrap',source_id='jdk:java.base');ctors=[]
    for name in(HOSTS[0],HOSTS[1],HOSTS[4],HOSTS[5],HOSTS[7]):
        host,raw=hosts[name],raws[name];desc='(Ljava/lang/String;)V'if name==HOSTS[7]else'()V';pairs=[(uid,m)for uid,m in zip(host['method_ids'],raw.methods)if(m['name'],m['descriptor'])==('<init>',desc)];check(len(pairs)==1,'Unique original constructor required');cid=host['id'];uid,m=pairs[0];code=raw.code(m);check(code is not None,'Original constructor Code required');fact=dict(class_id=cid,name='<init>',descriptor=desc,code_sha256=hashlib.sha256(code['bytes']).hexdigest(),source_sha256=host['origin']['sha256']);check(selection['selected_methods'].get(str(uid))==fact,'Constructor must be selected actual original Java Code');ctors.append(dict(method=uid,**fact))
    fields={}
    for equ,(owner,name,desc)in FIELDS.items():
        found=[f for f in lm[hosts[HOSTS[owner]]['id']]['candidate']['fields']if(f['member']['name'],f['member']['descriptor'])==(name,desc)];check(len(found)==1,'Unique original physical field required');fields[equ]=found[0]
    arrays=[]
    for name in(HOSTS[0],HOSTS[2],HOSTS[1]):
        rows=[r for r in array_types if r['name']=='[L'+name+';'];check(len(rows)==1,'Original typed reference-array identity required');t=rows[0];check(t['kind']==3 and t['defining_loader']=='bootstrap'and t['parent_component']==hosts[name]['id'],'Bootstrap reference array TYPE required');arrays.append(t)
    return dict(verified=True,rule='original_Windows_network_objects_v1',native=native,constructors=ctors,fields=fields,classes=classes,layouts=layouts,arrays=arrays,Windows_order='reverse_anycast_then_reverse_preferred_or_deprecated_unicast',scope_id_set='signed_jint_scope_positive',scope_ifname_set_written=False,ref_array_type_tags=True,collector='explicit_quiescent_nonmoving',native_temporaries_registered_as_roots=False,exception_message_port='API + hexadecimal Win32 status + bounded FormatMessageW system text',inputs=[*inputs,A.artifact(__file__),A.artifact(KERNEL),A.artifact(I.__file__),A.artifact(R.__file__),A.artifact(Z.__file__)],Source_only=True,Native_executed=False,full_game_ready=False)

def assembly(p):
    check(p.get('verified')and p.get('rule')=='original_Windows_network_objects_v1','Qualified original network object graph required');imports={'boom_heap_ptr':'QWORD','boom_builtin_net_pool':'BYTE','boom_java_platform_properties_pool':'BYTE','boom_runtime_type_map':'BYTE','boom_t4737':'BYTE','boom_network_init_ready':'DWORD','boom_trace_enter':'PROC','boom_trace_leave':'PROC','boom_trace_pool':'BYTE'};equ=''.join(k+' EQU '+str(v['offset'])+'\n'for k,v in p['fields'].items());parts=[]
    for c in p['constructors']:
        cid,uid=c['class_id'],c['method'];imports.update({'boom_class'+str(cid):'BYTE','boom_layout'+str(cid):'BYTE','boom_m'+str(uid):'PROC'})
    byname={c['name']:c for c in p['classes']}
    for name in(HOSTS[3],HOSTS[6]):imports['boom_layout'+str(byname[name]['id'])]='BYTE'
    for t in p['arrays']:imports['boom_t'+str(t['id'])]='BYTE'
    labels=('libnet lease','GetIfTable2','GetUnicastIpAddressTable','GetAnycastIpAddressTable','ConvertInterfaceLuidToNameW','ConvertLengthToIpv4Mask')
    for i,label in enumerate(labels):parts.append('nijo_api'+str(i)+' WORD '+','.join(str(ord(c))for c in label)+'\n')
    parts.append('ALIGN 8\nnijo_error_labels LABEL BYTE\n')
    for i,label in enumerate(labels):parts.append(' QWORD OFFSET nijo_api'+str(i)+'\n DWORD '+str(len(label))+',0\n')
    parts.append('PUBLIC boom_network_objects_pool\nboom_network_objects_pool DWORD 04F4A494Eh,1,240,1\n QWORD OFFSET boom_heap_ptr,OFFSET boom_builtin_net_pool,OFFSET boom_java_platform_properties_pool,OFFSET boom_runtime_type_map,OFFSET boom_t4737,OFFSET boom_network_init_ready\n')
    for c in p['constructors']:parts.append(f' QWORD OFFSET boom_class{c["class_id"]},OFFSET boom_layout{c["class_id"]},OFFSET boom_m{c["method"]}\n')
    parts.append(' QWORD '+','.join('OFFSET boom_t'+str(t['id'])for t in p['arrays'])+'\n');parts.append(' QWORD OFFSET boom_layout'+str(byname[HOSTS[3]]['id'])+',OFFSET boom_layout'+str(byname[HOSTS[6]]['id'])+',OFFSET nijo_error_labels,0\n')
    n=p['native'];uid,cid=n['method'],n['class_id'];imports['boom_trace_method'+str(uid)]='BYTE';kernel=KERNEL.read_text(encoding='utf8')
    for line in kernel.splitlines():
        if line.startswith('EXTERN '):name,kind=line[7:].split(':');imports[name]=kind
    kernel='\n'.join(line for line in kernel.splitlines()if not line.startswith('EXTERN '))+'\n';head='option casemap:none\n'+equ+''.join('EXTERN '+name+':'+kind+'\n'for name,kind in sorted(imports.items()));adapter='PUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'+R.native_adapter(uid,cid,'boom_network_objects_pool','boom_network_interface_get_all',0)
    return head+'.const\nALIGN 8\n'+''.join(parts)+kernel+adapter+'\nEND\n'
