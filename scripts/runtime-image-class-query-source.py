"""Qualify finite original runtime-image loaded-class queries; never define one.

The projected Core lookup keeps its actual shared lock, lifetime and positive
record checks. Only a qualified current no-record plus an entirely empty
definition state can become a Java null for this call. Unqualified names keep
the existing archive route. No namespace coverage or definition state is set.
"""
from pathlib import Path
import hashlib,importlib.util,json,re,struct,sys,zipfile
ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/class_runtime_image_query.asm.inc'
POOL='boom_class_runtime_image_query_pool'
EXPORT='boom_class_runtime_image_find'
def load(name):
    s=importlib.util.spec_from_file_location('image_query_'+name.replace('-','_'),ROOT/'scripts'/(name+'.py'))
    m=importlib.util.module_from_spec(s);sys.modules[s.name]=m;s.loader.exec_module(m);return m
P=load('class-loading-probe-source');D=load('class-define-builtin-source')
I=load('verify-translation-ir');F=load('normal-protection-domains-assembly')
need=P.need
def sha(text):return hashlib.sha256(text.encode('utf8')).hexdigest()
def checked(ref):
    actual=P.artifact(ref['path']);digest=ref['digest']
    need(set(digest)<={'size','sha256','sha1'}and all(actual['digest'][k]==digest[k]for k in('size','sha256')),
         'Exact complete Source artifact identity required')
    path=Path(actual['path'])
    if 'sha1'in digest:
        with path.open('rb')as stream:need(hashlib.file_digest(stream,'sha1').hexdigest()==digest['sha1'],'Historical SHA1 metadata must also match')
    return path

def project_core(source):
    def proc(name):
        found=re.findall(r'^'+name+r' PROC[^\n]*\n.*?^'+name+r' ENDP\n',source,re.M|re.S)
        need(len(found)==1,'One complete original Core procedure '+name);return found[0]
    original='\n'.join(proc(n)for n in(*P.HELPERS,'boom_class_loading_find'))
    edits=[];text=original
    def edit(before,after):
        nonlocal text
        need(text.count(before)==1,'Unique original Core boundary '+before[:60]);text=text.replace(before,after,1);edits.append((before,after))
    boundary='clf_loader_ready:\n'
    edit(boundary,boundary+''' call rimgq_source_row
 cmp DWORD PTR [rbx],0
 jne clf_done
 cmp QWORD PTR [rbx+16],0
 jne clf_done
 test rax,rax
 jz rimgq_fallback
 mov QWORD PTR [rsp+48],rax
 lea rax,boom_class_runtime_image_query_pool
 mov rax,QWORD PTR [rax+24]
 mov QWORD PTR [rsp+56],rax
''')
    edit('clf_empty:\n test r14d,r14d\n jz clf_locked_unprovided\n jmp clf_unlock\n',
         'clf_empty:\n call rimgq_empty_definition\n jmp clf_unlock\n')
    tail=''' add rsp,64
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
'''
    edit('boom_class_loading_find ENDP\n', '''rimgq_fallback:
 mov rcx,rbx
 mov rdx,rsi
 mov r8d,edi
 mov r9d,r12d
'''+tail+''' jmp boom_class_shared_archive_find
boom_class_loading_find ENDP
''')
    renames=[('boom_class_loading_find',EXPORT)]+[(n,'rimgq_'+n.removeprefix('class_loading_'))for n in P.HELPERS]
    renames += [('clp_','rimgq_clp_'),('clb_','rimgq_clb_'),('clt_','rimgq_clt_'),('cle_','rimgq_cle_'),('clf_','rimgq_clf_')]
    for a,b in renames:text=text.replace(a,b)
    restored=text
    for a,b in reversed(renames):restored=restored.replace(b,a)
    for a,b in reversed(edits):
        need(restored.count(b)==1,'Unique whole Core inverse');restored=restored.replace(b,a,1)
    need(restored==original,'Complete original Core Source restored')
    fragment=KERNEL.read_text(encoding='utf8')
    header='option casemap:none\nEXTERN AcquireSRWLockShared:PROC\nEXTERN ReleaseSRWLockShared:PROC\nPUBLIC '+EXPORT+'\n.code\n'
    assembly=header+text+'\n'+fragment+'\nEND\n'
    return assembly,dict(verified=True,original_selected_procedures=original,projected_body=text,renames=renames,
        edits=[dict(before=a,after=b)for a,b in edits],whole_original_Core_inverse=True,fragment_SHA256=sha(fragment),
        original_positive_record_guards_retained=True,source_pool_and_full_zero_StateRow_required=True,
        definition_state_checked_under_same_Core_shared_lock=True,coverage_changed=False,definition_state_seeded=False,
        fallback='boom_class_shared_archive_find',Source_only=True,actual_admission_pending=True)

def project_adapter(previous):
    old='''clfl_name_found:
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+16]
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,ebp
 call boom_class_shared_archive_find
'''
    new=old.replace('boom_class_shared_archive_find',EXPORT)
    declaration='EXTERN '+EXPORT+':PROC\n'
    need(previous.endswith('END\n')and previous.count(old)==1 and EXPORT not in previous,
         'Exact current whole scalar adapter and known-name archive boundary required')
    result=declaration+previous.replace(old,new,1)
    need(result[len(declaration):].replace(new,old,1)==previous,'Entire scalar adapter Source inverse required')
    return result,dict(verified=True,previous_SHA256=sha(previous),projected_SHA256=sha(result),
        added_extern_prefix=declaration,before=old,after=new,whole_Source_inverse=True,
        all_UTF16_and_actual_loader_guards_retained=True,canonical_unknown_name_behavior_unchanged=True,
        no_other_Java_or_native_method_changed=True,Source_only=True,actual_admission_pending=True)

def scalar_jcls_join(cid,access,major,origin_major,text,literal,module_count):
    lines=text.splitlines()
    need(len(lines)==3 and lines[0].strip()==f'QWORD OFFSET boom_t{cid}'and lines[2].strip()=='QWORD 0',
         'Actual scalar JCLS row required')
    need(lines[1].strip().startswith('DWORD '),'Exact JCLS DWORD record required')
    values=list(map(int,lines[1].strip().removeprefix('DWORD ').split(',')))
    need(literal['type_id']==cid and literal['component']is None and literal['loader']==1
         and not literal['flags']&2 and literal['raw_access']==access and literal['major']==major==origin_major,
         'Original literal Class/loader/access/major identity required')
    need(len(values)==8 and values==[0xffffffff,literal['superclass'],1,literal['module'],literal['flags'],access,major,0]
         and 0<=values[3]<module_count,'Actual JCLS entire Row48 must match the original Class literal')
    return values

def qualify_family(catalogue_ref,selection_ref,original_reader,table_refs,jcls_ref,*,source_id,service_name,Source_epoch,literal_ref):
    """Select all concrete direct providers in one locked original JDK module.

    Inputs are pinned actual catalogue/selection/metadata artifacts, not a caller
    success flag. Code and the complete raw Class are independently joined.
    This qualifies query semantics only; it grants no executable definition.
    """
    need(source_id.startswith('jdk:')and len(source_id)>4 and service_name,'Original JDK module/service profile required')
    for ref in(catalogue_ref,selection_ref,jcls_ref,literal_ref,*table_refs.values()):checked(ref)
    catalogue={}
    with checked(catalogue_ref).open(encoding='utf8')as stream:
        for line in stream:
            row=json.loads(line);need(row['id']not in catalogue,'Unique complete original Class catalogue');catalogue[row['id']]=row
    services=[c for c in catalogue.values()if c['name']==service_name and c['origin']['loader']=='bootstrap'
              and c['origin']['source_id']=='jdk:java.base'and c['access']&0x200 and not c.get('parse_error')]
    need(len(services)==1,'Exact original bootstrap service interface required')
    candidates=[c for c in catalogue.values()if c['origin']['source_id']==source_id and c['origin']['loader']=='platform'
                and service_name in c['interfaces']and not c['access']&(0x200|0x400)]
    need(candidates,'Complete finite original platform service-provider family required')
    wanted={c['id']for c in candidates};facts=F.selected_facts(checked(selection_ref),{u for c in candidates for u in c['method_ids']},wanted)
    literals={}
    with zipfile.ZipFile(checked(literal_ref))as archive:
        for line in archive.open('types.jsonl'):
            row=json.loads(line)
            if row['type_id']in wanted:
                need(row['type_id']not in literals,'Unique original Class literal');literals[row['type_id']]=row
    need(set(literals)==wanted,'Every candidate must have its exact original Class literal')
    typed=checked(table_refs['type_rows']).read_bytes();names=checked(table_refs['name_rows']).read_bytes();units=checked(table_refs['name_units']).read_bytes()
    jcls=D.source_table(checked(jcls_ref),'boom_java_class_records LABEL BYTE',3,wanted)
    text=checked(jcls_ref).read_text(encoding='utf8');headers=re.findall(r'(?m)^boom_java_class_pool DWORD 04A434C53h,1,0,(\d+)\n[^\n]+\n DWORD \d+,(\d+),(\d+),1$',text)
    need(len(headers)==1,'One exact actual JCLS pool header required')
    cap,loaders,modules=map(int,headers[0]);namecap=len(names)//16
    need(len(typed)==cap*16 and len(names)==namecap*16 and len(units)%2==0 and 0<Source_epoch<2**64,'Whole source table bounds')
    rows=[];excluded=[]
    for cls in sorted(candidates,key=lambda c:c['id']):
        cid=cls['id'];origin=cls['origin']
        need(not origin.get('generated')and not origin.get('transformed')and not cls.get('parse_error'),'Untransformed original Class required')
        blob=original_reader(cls);need(hashlib.sha256(blob).hexdigest()==origin['sha256'],'Whole original runtime-image Class hash')
        raw=I.Source(blob);need(raw.name==cls['name']and raw.access==cls['access']and raw.interfaces==cls['interfaces']
            and raw.parent==cls['superclass']and len(raw.methods)==len(cls['method_ids']),'Complete original Class inventory')
        reason=None;method_facts=[]
        if cid not in facts['classes']:reason='Original Class state not selected'
        for uid,m in zip(cls['method_ids'],raw.methods):
            code=raw.code(m)
            if m['access']&0x100:reason='Native declarations outside this initial finite profile';continue
            if code is None:
                need(m['access']&0x400,'Only abstract declarations may lack Code');continue
            expected=dict(class_id=cid,name=m['name'],descriptor=m['descriptor'],code_sha256=hashlib.sha256(code['bytes']).hexdigest(),source_sha256=origin['sha256'])
            if facts['methods'].get(uid)!=expected:reason='Missing/mismatched original Java Code selection '+str(uid)
            method_facts.append(dict(uid=uid,**expected))
        if not method_facts:reason='No executable original provider methods'
        if reason:excluded.append(dict(class_id=cid,name=cls['name'],reason=reason));continue
        name,loader,flags,reserved=struct.unpack_from('<4I',typed,cid*16)
        need(loader==1 and flags==1 and reserved==0 and name<namecap,'Actual original named platform TypeRow required')
        offset,length,value,zero=struct.unpack_from('<4I',names,name*16)
        expected_name=raw.name.encode('utf-16le');need(zero==0 and length*2==len(expected_name)and units[offset*2:(offset+length)*2]==expected_name,'Whole canonical UTF16 name join')
        values=scalar_jcls_join(cid,raw.access,struct.unpack_from('>H',blob,6)[0],origin['java_class_major'],jcls[cid],literals[cid],modules)
        rows.append(dict(loader=loader,name_id=name,class_id=cid,module=values[3],flags=1,name=raw.name,
            original_Class_SHA256=origin['sha256'],original_JCLS_Row48=jcls[cid],methods=method_facts))
    need(rows,'At least one fully Source-qualified original provider required');rows.sort(key=lambda r:(r['loader'],r['name_id']))
    need(len({(r['loader'],r['name_id'])for r in rows})==len(rows),'Unique finite loader/name cells')
    return dict(verified=True,Source_only=True,profile='original_platform_runtime_image_loaded_query_v1',Source_epoch=Source_epoch,
        type_capacity=cap,name_capacity=namecap,loader_count=loaders,module_count=modules,source_id=source_id,service_name=service_name,
        service_class_id=services[0]['id'],candidate_class_ids=sorted(wanted),rows=rows,excluded=excluded,
        original_Class_literals=literals,inputs=[catalogue_ref,selection_ref,jcls_ref,literal_ref,*table_refs.values()],definition_admitted=False,negative_is_not_permanent=True,
        runtime_full_zero_definition_state_required=True,coverage_changed=False,actual_admission_pending=True)

def data_assembly(model):
    need(model['verified']and model['Source_only']and model['rows'],'Qualified finite Source model required')
    rows=model['rows'];need(len(rows)==len({(r['loader'],r['name_id'])for r in rows})and rows==sorted(rows,key=lambda r:(r['loader'],r['name_id'])),'Unique sorted query rows')
    text='option casemap:none\nEXTERN boom_class_loading_pool:BYTE\nEXTERN boom_class_definition_pool:BYTE\n.const\nALIGN 8\nPUBLIC '+POOL+'\n'
    text+=f"{POOL} DWORD 04A525451h,1,64,{len(rows)}\n QWORD OFFSET boom_class_loading_pool,OFFSET boom_class_definition_pool,{model['Source_epoch']}\n"
    text+=f" DWORD {model['type_capacity']},{model['name_capacity']},{model['loader_count']},{model['module_count']}\n QWORD OFFSET rimgq_Source_rows\nrimgq_Source_rows LABEL BYTE\n"
    for row in rows:
        need(row['loader']==1 and row['flags']==1 and 0<=row['name_id']<model['name_capacity']and 0<=row['class_id']<model['type_capacity']and 0<=row['module']<model['module_count'],'Exact original platform query row bounds')
        text+=' DWORD '+','.join(str(row[k])for k in('loader','name_id','class_id','module'))+',1,0\n QWORD 0\n'
    return text+'END\n'


def append_namespace(previous, previous_assembly, *, previous_tables,
                     catalogue_ref, selection_ref, original_reader, table_refs,
                     jcls_ref, Source_epoch, literal_ref):
    """Requalify the finite query when its registry namespace is extended.

    The current original Class/Code/JCLS joins are replayed. A namespace change
    never carries an old epoch or dimensions forward, enlarges the finite query
    family, or turns a query into a definition. Existing registry cells keep
    their exact identities; a different family needs separate qualification.
    """
    keys=('type_rows','name_rows','name_units')
    need(set(previous_tables)==set(table_refs)==set(keys),
         'Complete old/current registry table family required')
    need(previous['verified']and previous['Source_only']
         and data_assembly(previous)==previous_assembly,
         'Whole current query data must replay its qualified Source model')
    need(previous['inputs'][-3:]==[previous_tables[k]for k in keys],
         'Previous registry tables must belong to the qualified query model')
    widths=dict(type_rows=16,name_rows=16,name_units=2);prefixes={}
    for key in keys:
        old=checked(previous_tables[key]).read_bytes()
        new=checked(table_refs[key]).read_bytes()
        need(len(old)%widths[key]==len(new)%widths[key]==0
             and len(new)>=len(old)and new[:len(old)]==old,
             'Every retained registry table byte must remain exact: '+key)
        prefixes[key]=dict(previous_bytes=len(old),current_bytes=len(new),
                           retained_prefix_SHA256=hashlib.sha256(old).hexdigest())
    need(type(Source_epoch)is int and 0<Source_epoch<2**64
         and Source_epoch!=previous['Source_epoch'],
         'A fresh actual registry Source epoch is required')
    current=qualify_family(catalogue_ref,selection_ref,original_reader,table_refs,jcls_ref,
        source_id=previous['source_id'],service_name=previous['service_name'],
        Source_epoch=Source_epoch,literal_ref=literal_ref)
    for key in('profile','source_id','service_name','service_class_id',
               'candidate_class_ids','rows','excluded'):
        need(current[key]==previous[key],
             'Namespace extension must retain the exact finite original query family: '+key)
    # JSON serializes integer Class-ID keys as decimal strings. Compare the
    # complete literal rows after restoring only that representational change.
    literals=lambda value:{int(k):v for k,v in value['original_Class_literals'].items()}
    need(literals(current)==literals(previous),
         'Every original Class literal must remain exact across serialization')
    for key in('type_capacity','name_capacity','loader_count','module_count'):
        need(current[key]>=previous[key], 'Namespace dimensions cannot contract: '+key)
    need(prefixes['type_rows']['previous_bytes']==previous['type_capacity']*16
         and prefixes['type_rows']['current_bytes']==current['type_capacity']*16
         and prefixes['name_rows']['previous_bytes']==previous['name_capacity']*16
         and prefixes['name_rows']['current_bytes']==current['name_capacity']*16,
         'Query dimensions must match the entire original/current registry tables')
    assembly=data_assembly(current)
    proof=dict(verified=True,previous_Source_epoch=previous['Source_epoch'],
        Source_epoch=current['Source_epoch'],registry_prefixes=prefixes,
        previous_dimensions={k:previous[k]for k in('type_capacity','name_capacity','loader_count','module_count')},
        current_dimensions={k:current[k]for k in('type_capacity','name_capacity','loader_count','module_count')},
        complete_original_Class_Code_and_JCLS_qualification_replayed=True,
        finite_query_rows_and_exclusions_unchanged=True,query_kernel_unchanged=True,
        Source_only=True,definition_admitted=False,coverage_changed=False,
        negative_is_not_permanent=True,actual_admission_pending=True)
    return current,assembly,proof
