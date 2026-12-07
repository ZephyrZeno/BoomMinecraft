"""Bind original IPv4/IPv6 natives to the current source-qualified libnet owner.

The platform is initialized by the retained original Boolean.getBoolean callback
and real Winsock probes. Queries take a lease and read those existing booleans;
they neither reinterpret an old String ABI nor initialize another socket owner.
"""
from pathlib import Path
import importlib.util,hashlib
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('inet_avail_Source_IO','original-source-delta.py');I=load('inet_avail_original_Class','verify-translation-ir.py');R=load('inet_avail_native_frames','verify-batch-frames.py');Z=load('inet_avail_original_stops','original-diagnostic-retirement-source.py');N=load('inet_avail_library_Source','native-library-source.py');check=A.require
KERNEL=ROOT/'native/providers/inet_availability.asm.inc'
REFERENCE_C_SHA256='ef454f72326492377c8d3cb6b3200c3ccc6b0c915c699767526f21d86fa9a25a'
def qualify(summary,host,boolean_host,selection,trace,diagnostics,lifetime_Source,library_meta,reference_c):
    check(host['name']=='java/net/InetAddress'and host['origin']['loader']=='bootstrap'and host['origin']['source_id']=='jdk:java.base'and host['origin']['java_class_major']==65 and not host['origin'].get('generated'),'Original Java21 InetAddress required')
    data,inputs=A.original_class(summary,host);raw=I.Source(data);check(raw.name==host['name']and len(raw.methods)==len(host['method_ids']),'Complete original InetAddress inventory required')
    check(any(r['class_id']==host['id']and r['source_sha256']==host['origin']['sha256']for r in selection['selected_classes']),'Selected original declaring Class state required')
    rows=[]
    for operation,name in enumerate(('isIPv4Available','isIPv6Supported')):
        found=[(uid,m)for uid,m in zip(host['method_ids'],raw.methods)if(m['name'],m['descriptor'])==(name,'()Z')];check(len(found)==1,'Unique original availability declaration required');uid,m=found[0]
        check(m['access']==0x10a and raw.code(m)is None and str(uid)not in selection['selected_methods']and str(uid)not in selection['selected_runtime_provider_natives'],'Unprovided private static native boolean required')
        row=f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n';check(trace.count(row)==1,'Complete original native Trace row required')
        stops=[s for s in Z.STUB.finditer(diagnostics)if s[1]=='boom_m'+str(uid)];check(len(stops)==1,'Unique canonical availability native stop required');number=int(stops[0][2]);check(f'boom_diagnostic_row{number} DWORD {number},2,{host["id"]},{uid},'in diagnostics,'Exact original native diagnostic identity required')
        rows.append(dict(method=uid,class_id=host['id'],class_sha256=host['origin']['sha256'],loader='bootstrap',source_id='jdk:java.base',owner=host['name'],name=name,descriptor='()Z',access=m['access'],operation=operation,diagnostic_row=number))
    check(A.artifact(reference_c)['digest']['sha256']==REFERENCE_C_SHA256,'Pinned upstream original boolean query implementations required')
    # Replay the complete original library data/helpers, including real Java
    # property callback aliases, platform owner and module resource pointer.
    block=N.data(library_meta);check(lifetime_Source.count(block)==1,'Whole retained libnet metadata and helper Source replay required')
    for name,ref in library_meta['embedded_kernels'].items():check(A.artifact(ROOT/'native/providers'/name)==ref,'Current retained platform kernel Source required');inputs.append(ref)
    for name in('net_util.c','net_util_md.c'):check(A.checked(library_meta['native_sources'][name]).is_file()and library_meta['native_sources'][name]['digest']['sha256']==N.PINS[name],'Pinned original load and OS probe semantics required');inputs.append(library_meta['native_sources'][name])
    check(boolean_host['name']=='java/lang/Boolean'and boolean_host['origin']['loader']=='bootstrap','Original Boolean property callback Class required');boolean_data,more=A.original_class(summary,boolean_host);inputs+=more;br=I.Source(boolean_data)
    original=next(m for m in library_meta['original_java']if(m['owner'],m['name'],m['descriptor'])==('java/lang/Boolean','getBoolean','(Ljava/lang/String;)Z'));uid=original['method'];check(uid in boolean_host['method_ids'],'Original Boolean UID required');bm=br.methods[boolean_host['method_ids'].index(uid)];bc=br.code(bm)
    check((bm['name'],bm['descriptor'])==('getBoolean','(Ljava/lang/String;)Z')and bc is not None and hashlib.sha256(bc['bytes']).hexdigest()==original['code_sha256']and original['class_sha256']==boolean_host['origin']['sha256'],'Exact original Boolean property Code required')
    check(selection['selected_methods'].get(str(uid))==dict(class_id=boolean_host['id'],name=bm['name'],descriptor=bm['descriptor'],code_sha256=original['code_sha256'],source_sha256=boolean_host['origin']['sha256']),'Current selected original Boolean callback required')
    return dict(verified=True,rule='original_InetAddress_libnet_lease_v1',natives=rows,Boolean_getBoolean=original,retained_complete_library_data_and_helpers_replayed=True,lifetime_pool='boom_builtin_net_pool',snapshot_fields=dict(preferIPv4Stack=28,IPv4=32,IPv6=36),lease_services=['boom_builtin_net_platform_acquire','boom_builtin_net_platform_release'],property_reread_by_query=False,new_OS_probes=False,new_Winsock_reference=False,legacy_String_pool_used=False,new_Java_Code=0,new_roots=0,inputs=[*inputs,A.artifact(reference_c),A.artifact(KERNEL),A.artifact(__file__),A.artifact(N.__file__),A.artifact(ROOT/'scripts/native-library-helpers-source.py'),A.artifact(I.__file__),A.artifact(R.__file__),A.artifact(Z.__file__)],Source_only=True,Native_executed=False,full_game_ready=False)
def assembly(proof):
    check(proof.get('verified')and proof.get('rule')=='original_InetAddress_libnet_lease_v1','Qualified original availability Source required');imports={'boom_builtin_net_pool':'BYTE','boom_builtin_net_platform_acquire':'PROC','boom_builtin_net_platform_release':'PROC','boom_class_ensure32':'PROC','boom_trace_pool':'BYTE','boom_trace_enter':'PROC','boom_trace_leave':'PROC'};adapters=[]
    for n in proof['natives']:
        uid,cid=n['method'],n['class_id'];imports.update({'boom_class'+str(cid):'BYTE','boom_trace_method'+str(uid):'BYTE'});adapters.append('PUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'+R.native_adapter(uid,cid,'boom_inet_availability_pool','boom_inet_availability_query',n['operation']))
    head='option casemap:none\n'+''.join('EXTERN '+name+':'+kind+'\n'for name,kind in sorted(imports.items()));data='.const\nALIGN 8\nPUBLIC boom_inet_availability_pool\nboom_inet_availability_pool DWORD 051414E49h,1,2,0\n QWORD OFFSET boom_builtin_net_pool,0\n';kernel=''.join(line for line in KERNEL.read_text(encoding='utf8').splitlines(keepends=True)if not line.startswith('EXTERN '))
    return head+data+kernel+''.join(adapters)+'\nEND\n'
