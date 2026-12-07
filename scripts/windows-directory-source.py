"""Bind original Windows NIO directory operations and their native lifetimes."""
from pathlib import Path
import importlib.util,hashlib
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('directory_Source_IO','original-source-delta.py');I=load('directory_original_Class','verify-translation-ir.py');R=load('directory_original_Frame','verify-batch-frames.py');Z=load('directory_original_stops','original-diagnostic-retirement-source.py');check=A.require
OWNER='sun/nio/fs/WindowsNativeDispatcher';FIRST=OWNER+'$FirstFile';ERROR='sun/nio/fs/WindowsException'
HOSTS=('java/lang/Object','java/lang/Throwable','java/lang/Exception',ERROR,OWNER,FIRST)
SPECS=(('FindFirstFile0','(JLsun/nio/fs/WindowsNativeDispatcher$FirstFile;)V',266),('FindFirstFile1','(JJ)J',266),('FindNextFile0','(JJ)Ljava/lang/String;',266),('FindClose','(J)V',264))
KERNELS=[ROOT/'native/providers'/name for name in('windows_directory_owner.asm.inc','windows_directory.asm.inc')]
C_SHA='d9c4e8b26dfeaee66474473d6f7f262d3cb111a3130ee27c4fcddacc43bb74fb'
SDK={'pointer_bytes':8,'wchar_bytes':2,'WIN32_FIND_DATAW.bytes':592,'WIN32_FIND_DATAW.dwFileAttributes':0,'WIN32_FIND_DATAW.cFileName':44,'WIN32_FIND_DATAW.cFileName_units':260,'ERROR_NO_MORE_FILES':18,'ERROR_INVALID_HANDLE':6,'ERROR_TOO_MANY_OPEN_FILES':4}
def validate_abi(m):check(m.get('probe_complete')is True and all(type(m.get(k))is int and m[k]==v for k,v in SDK.items()),'Complete independently probed Windows x64 find-data ABI required')

def qualify(summary,classes,layouts,selection,trace,diagnostics,abi,reference):
    validate_abi(abi);hosts={c['name']:c for c in classes};check(set(hosts)==set(HOSTS)and len(classes)==6,'Exactly six original directory/Throwable classes required');raws={};lm={r['class_id']:r for r in layouts};inputs=[]
    for name in HOSTS:
        h=hosts[name];o=h['origin'];check(o['loader']=='bootstrap'and o['source_id']=='jdk:java.base'and o['java_class_major']==65 and not o.get('generated'),'Original Java21 bootstrap class required');blob,backing=A.original_class(summary,h);inputs+=backing;raw=I.Source(blob);raws[name]=raw;check(raw.name==name and len(raw.methods)==len(h['method_ids']),'Complete original method inventory required');check(any(c['class_id']==h['id']and c['source_sha256']==o['sha256']for c in selection['selected_classes']),'Existing original Class state required');layout=lm[h['id']];check(layout['name']==name and layout['source_sha256']==o['sha256']and layout['diagnostic']is None,'Original compact layout required');fields=[]
        if name=='java/lang/Object':check(raw.parent=='','Original Object must have no superclass')
        else:check(raw.parent in hosts,'Whole original superclass chain required');fields=[dict(f)for f in lm[hosts[raw.parent]['id']]['candidate']['fields']]
        for index,f in enumerate(raw.fields):
            if f['access']&8:continue
            d=f['descriptor'];ref=d.startswith(('L','['));w=8 if ref or d in('J','D')else dict(I=4,F=4,C=2,S=2,B=1,Z=1)[d];fields.append(dict(member=dict(owner=h['id'],index=index,name=f['name'],descriptor=d,access=f['access']),reference=ref,storage_bytes=w))
        fields.sort(key=lambda f:(not f['reference'],-f['storage_bytes']));at=0
        for f in fields:w=f['storage_bytes'];at=(at+w-1)&-w;f['offset']=at;at+=w
        check(layout['candidate']==dict(**{'class':h['id']},payload_bytes=at,reference_prefix=sum(f['reference']for f in fields),fields=fields),'Whole inherited layout must replay from original fields')
    check(A.artifact(reference)['digest']['sha256']==C_SHA,'Locked upstream Windows NIO directory semantics required');h=hosts[OWNER];raw=raws[OWNER];natives=[]
    for operation,(name,descriptor,access)in enumerate(SPECS):
        pairs=[(uid,m)for uid,m in zip(h['method_ids'],raw.methods)if(m['name'],m['descriptor'])==(name,descriptor)];check(len(pairs)==1,'Unique original directory native required');uid,m=pairs[0];check(m['access']==access and raw.code(m)is None and str(uid)not in selection['selected_methods']and str(uid)not in selection['selected_runtime_provider_natives'],'Unprovided original static native required');check(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{h["id"]}\n DWORD 0,{h["id"]}\n QWORD 0\n')==1,'Complete original native Trace row required');found=[s for s in Z.STUB.finditer(diagnostics)if s[1]=='boom_m'+str(uid)];check(len(found)==1,'Canonical original native stop required');row=int(found[0][2]);check(f'boom_diagnostic_row{row} DWORD {row},2,{h["id"]},{uid},'in diagnostics,'Original diagnostic identity required');natives.append(dict(method=uid,class_id=h['id'],class_sha256=h['origin']['sha256'],owner=OWNER,name=name,descriptor=descriptor,access=access,loader='bootstrap',source_id='jdk:java.base',operation=operation,diagnostic_row=row))
    def original_code(owner,name,desc):
        h,raw=hosts[owner],raws[owner];pairs=[(uid,m)for uid,m in zip(h['method_ids'],raw.methods)if(m['name'],m['descriptor'])==(name,desc)];check(len(pairs)==1,'Unique original constructor/wrapper required');uid,m=pairs[0];code=raw.code(m);check(code is not None,'Original Code required');fact=dict(class_id=h['id'],name=name,descriptor=desc,code_sha256=hashlib.sha256(code['bytes']).hexdigest(),source_sha256=h['origin']['sha256']);check(selection['selected_methods'].get(str(uid))==fact,'Already selected original constructor/wrapper Code required');return dict(method=uid,**fact)
    ctors=[original_code(ERROR,'<init>','(I)V'),original_code(FIRST,'<init>','()V')];wrappers=[original_code(OWNER,'FindFirstFile','(Ljava/lang/String;)Lsun/nio/fs/WindowsNativeDispatcher$FirstFile;'),original_code(OWNER,'FindFirstFile','(Ljava/lang/String;J)J'),original_code(OWNER,'FindNextFile','(JJ)Ljava/lang/String;')];fl=lm[hosts[FIRST]['id']]['candidate'];fieldmap={}
    for equ,name,desc in(('WDR_FIRST_NAME','name','Ljava/lang/String;'),('WDR_FIRST_HANDLE','handle','J'),('WDR_FIRST_ATTRIBUTES','attributes','I')):
        matches=[f for f in fl['fields']if(f['member']['name'],f['member']['descriptor'])==(name,desc)];check(len(matches)==1,'Exact original FirstFile field required');fieldmap[equ]=matches[0]
    return dict(verified=True,rule='original_Windows_directory_v1',natives=natives,constructors=ctors,wrappers=wrappers,classes=classes,layouts=layouts,first_fields=fieldmap,SDK_layout=abi,handle_capacity=4096,call_capacity=256,native_root_spans=[dict(symbol='boom_windows_directory_roots',count=256)],new_original_Java_Code=0,new_Class_states=0,new_namespace_IDs=0,Context24_opaque_preserved=True,collector='explicit_quiescent_nonmoving',inputs=[*inputs,A.artifact(reference),A.artifact(__file__),A.artifact(I.__file__),A.artifact(R.__file__),A.artifact(Z.__file__),*[A.artifact(k)for k in KERNELS]],Source_only=True,Native_executed=False,full_game_ready=False)

def assembly(p):
    check(p.get('verified')and p.get('rule')=='original_Windows_directory_v1','Qualified original directory Source required');validate_abi(p['SDK_layout']);names={c['name']:c['id']for c in p['classes']};ctor=p['constructors'][0];check(ctor['class_id']==names[ERROR],'Original WindowsException constructor required');imports={'boom_class'+str(names[ERROR]):'BYTE','boom_layout'+str(names[ERROR]):'BYTE','boom_m'+str(ctor['method']):'PROC','boom_t'+str(names['java/lang/Throwable']):'BYTE','boom_layout'+str(names[FIRST]):'BYTE','boom_class_ensure32':'PROC','boom_trace_enter':'PROC','boom_trace_leave':'PROC','boom_trace_pool':'BYTE'};equ=f'WDR_EXCEPTION_CLASS TEXTEQU <boom_class{names[ERROR]}>\nWDR_EXCEPTION_LAYOUT TEXTEQU <boom_layout{names[ERROR]}>\nWDR_EXCEPTION_CTOR TEXTEQU <boom_m{ctor["method"]}>\nWDR_THROWABLE_TYPE TEXTEQU <boom_t{names["java/lang/Throwable"]}>\nWDR_FIRST_LAYOUT TEXTEQU <boom_layout{names[FIRST]}>\n';equ+=''.join(k+' EQU '+str(v['offset'])+'\n'for k,v in p['first_fields'].items());m=p['SDK_layout'];equ+=f'WDR_DATA_BYTES EQU {m["WIN32_FIND_DATAW.bytes"]}\nWDR_NAME_OFFSET EQU {m["WIN32_FIND_DATAW.cFileName"]}\nWDR_NAME_UNITS EQU {m["WIN32_FIND_DATAW.cFileName_units"]}\nWDR_ATTRIBUTES_OFFSET EQU {m["WIN32_FIND_DATAW.dwFileAttributes"]}\nWDR_NO_MORE_FILES EQU {m["ERROR_NO_MORE_FILES"]}\n';kernels=[]
    for path in KERNELS:
        text=path.read_text(encoding='utf8')
        for line in text.splitlines():
            if line.startswith('EXTERN '):name,kind=line[7:].split(':');imports[name]=kind
        kernels.append('\n'.join(line for line in text.splitlines()if not line.startswith('EXTERN '))+'\n')
    adapters=[]
    for n in p['natives']:
        uid,cid=n['method'],n['class_id'];imports.update({'boom_class'+str(cid):'BYTE','boom_trace_method'+str(uid):'BYTE'});adapters.append('PUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'+R.native_adapter(uid,cid,'boom_windows_directory_pool','boom_windows_directory_service',n['operation']))
    return 'option casemap:none\n'+equ+''.join('EXTERN '+k+':'+v+'\n'for k,v in sorted(imports.items()))+''.join(kernels)+''.join(adapters)+'\nEND\n'

def project_entry(previous):
    edits=[('EXTERN boom_windows_nio_attributes_drain:PROC\n','EXTERN boom_windows_nio_attributes_drain:PROC\nEXTERN boom_windows_directory_drain:PROC\nEXTERN boom_windows_directory_write_report:PROC\nEXTERN boom_windows_directory_roots:BYTE\n'),('PUBLIC boom_selected_provider_root_span_count\n',' QWORD OFFSET boom_windows_directory_roots,256\nPUBLIC boom_selected_provider_root_span_count\n'),('boom_selected_provider_root_span_count QWORD 80','boom_selected_provider_root_span_count QWORD 81'),('boom_selected_provider_root_cell_count QWORD 54167','boom_selected_provider_root_cell_count QWORD 54423')]
    for a,b in edits:check(previous.count(a)==1,'Unique current Entry root/dependency anchor required')
    begin=previous.index('boom_provider_native_roots_full_snapshot PROC FRAME\n');end=previous.index('boom_provider_native_roots_full_snapshot ENDP',begin)+len('boom_provider_native_roots_full_snapshot ENDP');old=previous[begin:end];new=old
    for a,b in(('sub rsp,1496','sub rsp,1512'),('.allocstack 1496','.allocstack 1512'),('add rsp,1496','add rsp,1512'),(' lea rcx,[rsp+48]\n mov edx,90',' lea rax,boom_windows_directory_roots\n mov QWORD PTR [rsp+1488],rax\n mov QWORD PTR [rsp+1496],256\n lea rcx,[rsp+48]\n mov edx,91')):check(new.count(a)==1,'Exact original root snapshot shape required');new=new.replace(a,b,1)
    edits.append((old,new));edits.append((' call boom_windows_nio_attributes_drain\n',' call boom_windows_directory_drain\n test eax,eax\n jnz vpe_native_owner_error\n call boom_windows_nio_attributes_drain\n'));edits.append(('vpe_report:\n call boom_main_native_memory_write_report','vpe_report:\n call boom_windows_directory_write_report\n test eax,eax\n jnz vpe_io_failed\n call boom_main_native_memory_write_report'));text=previous
    for a,b in edits:check(text.count(a)==1,'Unique exact Entry projection site required');text=text.replace(a,b,1)
    proof=dict(verified=True,edits=edits,old_root_spans=90,new_root_spans=91,old_selected_spans=80,new_selected_spans=81,old_selected_cells=54167,new_selected_cells=54423,new_root=dict(symbol='boom_windows_directory_roots',count=256),all_original_Game_Main_calls_preserved=True,original_Java_Code_unchanged=True,scope='Directory root registration and cleanup/report hooks only')
    check(restore_entry(text,proof)==previous,'Whole Entry Source inverse required');return text,proof

def restore_entry(text,proof):
    for a,b in reversed(proof['edits']):check(text.count(b)==1,'Unique Entry inverse site required');text=text.replace(b,a,1)
    return text
