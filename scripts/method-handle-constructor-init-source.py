"""Project original Constructor identities and emit a readonly MHCI96 ROM.

The existing RTCN/MemberName/RMN directories remain authoritative. This tool
does not duplicate constructor rows, select Java, allocate roots, assemble, or
claim a callable MethodHandle. The metadata projection emits readonly data; render_runtime also composes the
separately supplied ctor-only runtime fragments without changing old REF6 code.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tomllib
import zipfile


def installed_root():
    for root in Path(__file__).resolve().parents:
        cargo=root/'Cargo.toml'
        if cargo.is_file() and (root/'scripts/constructor-provider-source.py').is_file():
            with cargo.open('rb') as f:
                if tomllib.load(f).get('package',{}).get('name')=='boom-minecraft':return root
    raise ValueError('Installed compiler root unavailable')


ROOT=installed_root()


def require(value,message):
    if not value:raise ValueError(message)


def artifact(path,sha1=False):
    path=Path(path).resolve(strict=True);sha=hashlib.sha256();one=hashlib.sha1() if sha1 else None
    with path.open('rb') as f:
        while block:=f.read(1024*1024):
            sha.update(block)
            if one is not None:one.update(block)
    digest=dict(size=path.stat().st_size,sha256=sha.hexdigest())
    if one is not None:digest['sha1']=one.hexdigest()
    return dict(path=str(path),digest=digest)


def checked(ref):
    current=artifact(ref['path'],'sha1' in ref['digest'])
    require(current==ref,'Changed explicit source input: '+ref['path']);return Path(current['path'])


def metadata(summary,classes,constructors,methods,layouts,unsafe_fields,address_maps):
    """Validate source facts; no Sources constructor or graph/code execution."""
    require(len({c['id'] for c in classes})==len(classes),'Duplicate original Class ID')
    cls={c['id']:c for c in classes};names={(c['origin']['loader'],c['name']):c for c in classes}
    selected={name:names.get(('bootstrap',name)) for name in ('java/lang/reflect/Constructor','java/lang/invoke/MemberName','java/lang/invoke/ResolvedMethodName')}
    require(all(selected.values()),'Missing original constructor/MemberName/RMN Class')
    require(all(c['origin']['source_id']=='jdk:java.base' and not c['origin'].get('generated') for c in selected.values()),'Core Classes must be original bootstrap java.base')
    ids={name:c['id'] for name,c in selected.items()};wanted=set(ids.values());shapes={}
    for row in layouts:
        if row['class_id'] in wanted:
            require(row['class_id'] not in shapes,'Duplicate original normal layout');shapes[row['class_id']]=row
    require(set(shapes)==wanted and all(r['candidate'] is not None and r['diagnostic'] is None for r in shapes.values()),'Original normal layouts unavailable')
    for cid,shape in shapes.items():require(shape['source_sha256']==cls[cid]['origin']['sha256'],'Layout Class source changed')
    ctor=ids['java/lang/reflect/Constructor'];mn=ids['java/lang/invoke/MemberName'];rmn=ids['java/lang/invoke/ResolvedMethodName']
    require(constructors['constructor_class']==ctor,'RTCN Constructor type differs')
    require(constructors['layouts'][str(ctor)]==shapes[ctor],'RTCN original Constructor layout differs')
    require(methods['owners']['java/lang/invoke/ResolvedMethodName']==dict(class_id=rmn,source_sha256=cls[rmn]['origin']['sha256']), 'RMN source owner differs')
    require(methods['layouts']['java/lang/invoke/MemberName']==shapes[mn]['candidate'],'MHRM MemberName layout differs')
    require(methods['layouts']['java/lang/invoke/ResolvedMethodName']==shapes[rmn]['candidate'],'MHRM RMN layout differs')
    require(shapes[rmn]['candidate']['payload_bytes']==shapes[rmn]['candidate']['reference_prefix']==0 and cls[rmn]['fields']==[], 'RMN must retain original zero-field Java ABI')
    ranges=methods['class_method_ranges'];facts=methods['method_facts'];capacity=methods['original_method_capacity']
    require(len(ranges)==len(classes)==methods['original_class_count'] and len(facts)==capacity,'MHRM original method namespace differs')
    require(all(ranges[c['id']]==[c['method_ids'][0] if c['method_ids'] else 0,len(c['method_ids'])] for c in classes),'Original ClassMethodRange8 differs')
    records=constructors['records'];seen=set();uids=set();keys=hashlib.sha256();gaps=[];caller_sensitive=[]
    for index,row in enumerate(records):
        owner=cls.get(row['owner']);slot=row['slot'];uid=row['method'];key=(row['owner'],slot)
        require(owner is not None and 0<=slot<len(owner['method_ids']) and owner['method_ids'][slot]==uid,'Constructor UID/declared-slot identity differs')
        require(key not in seen and uid not in uids,'Duplicate original Constructor identity');seen.add(key);uids.add(uid)
        require(owner['origin']['sha256']==row['source_sha256'] and owner['origin']['loader']==row['loader'],'Constructor owner source/loader differs')
        require(row['descriptor'].startswith('(') and row['descriptor'].endswith(')V') and not row['modifiers']&0x108,'A Constructor cannot be static/native or non-void')
        rr=constructors['ranges'][row['owner']]
        require(rr['first']<=index<rr['first']+rr['count'],'RTCN row is outside its original Class range')
        require(0<=uid<capacity and facts[uid] in (0,1),'CallerSensitive fact absent')
        flags=(row['modifiers']&0x1dff)|0x07020000|(0x100000 if facts[uid] else 0)
        keys.update(json.dumps([index,row['owner'],slot,uid,flags,row['descriptor'],row['source_sha256']],separators=(',',':')).encode()+b'\n')
        if row['unavailable']:gaps.append(dict(index=index,owner=row['owner'],slot=slot,method=uid,descriptor=row['descriptor'],reason='original_signature_type_unavailable'))
        if facts[uid]:caller_sensitive.append(uid)
    raw_fields={(r['class_id'],r['field_index']):r for r in unsafe_fields if r['class_id'] in (ctor,mn)}
    maps={r['id']:r for r in address_maps};field_models={}
    field_specs={ctor:(('clazz','Ljava/lang/Class;'),('slot','I'),('modifiers','I'),('root','Ljava/lang/reflect/Constructor;')),
                 mn:(('clazz','Ljava/lang/Class;'),('name','Ljava/lang/String;'),('type','Ljava/lang/Object;'),('method','Ljava/lang/invoke/ResolvedMethodName;'),('resolution','Ljava/lang/Object;'),('flags','I'))}
    for cid,specs in field_specs.items():
        result={};shape=shapes[cid]['candidate']
        for name,desc in specs:
            matched=[f for f in shape['fields'] if (f['member']['owner'],f['member']['name'],f['member']['descriptor'])==(cid,name,desc)]
            require(len(matched)==1,'Original owned field missing: '+name);field=matched[0];index=field['member']['index'];u=raw_fields.get((cid,index))
            require(u is not None and u['class_sha256']==cls[cid]['origin']['sha256'] and (u['name'],u['descriptor'],u['access'])==(name,desc,field['member']['access']), 'Original Field64 identity differs')
            require(u['storage_bytes']==field['storage_bytes'] and u['reference']==field['reference'] and u['address_map'] is not None,'Original Field64 layout differs')
            address=maps.get(u['address_map']);require(address and address['declaring_class']==cid and address['declaring_field']==index,'Original FMAP identity differs')
            require(address['storage_bytes']==field['storage_bytes'] and address['reference']==field['reference'] and
                [r for r in address['rows'] if r['receiver_class']==cid]==[dict(receiver_class=cid,offset=field['offset'])], 'Original FMAP offset differs')
            result[name]=dict(offset=field['offset'],width=field['storage_bytes'],reference=field['reference'],field_id=u['id'],FMAP_symbol='boom_field_map'+str(u['address_map']))
        field_models[cid]=result
    return dict(schema='MHCI96_v1_original_source',ABI=1,bytes=96,magic=0x4d484349,
        core_classes={name:dict(class_id=c['id'],source_sha256=c['origin']['sha256']) for name,c in selected.items()},
        layouts={name:shapes[c['id']]['candidate'] for name,c in selected.items()},fields={name:field_models[c['id']] for name,c in selected.items() if c['id'] in field_models},
        constructor_rows=len(records),original_type_prefix_capacity=constructors['type_capacity'],original_Class_count=len(classes),original_method_capacity=capacity,
        original_ctor_key_and_flags_SHA256=keys.hexdigest(),signature_gaps=gaps,CallerSensitive_constructor_methods=caller_sensitive,
        canonical_source_epoch_token=methods['source_epoch_token'],canonical_source_epoch_from_existing_owner=True,
        recognized_modifier_mask=0x1dff,constructor_kind_flags=0x07020000,nonvirtual_vmindex=-2,
        symbols=dict(MHRM='boom_mhn_method_pool',RTCN='boom_provider_constructor_pool',Constructor_layout='boom_layout'+str(ctor),
            MemberName_layout='boom_layout'+str(mn),MemberName_type='boom_t'+str(mn),RMN_Class='boom_class'+str(rmn),RMN_layout='boom_layout'+str(rmn)),
        indirect_symbols=dict(RTCN_ranges=dict(pool='boom_provider_constructor_pool',Q_offset=32,private_symbol='provider_ctor_ranges',stride=16),
            RTCN_rows=dict(pool='boom_provider_constructor_pool',Q_offset=40,private_symbol='provider_ctor_rows',stride=80),
            ClassMethodRange8=dict(pool='boom_mhn_method_owner_pool',Q_offset=96,private_symbol='mhmm_class_method_ranges',stride=8),
            CallerSensitive_facts=dict(pool='boom_mhn_method_pool',Q_offset=96,private_symbol='mhmm_method_facts',stride=1)),
        duplicated_constructor_rows=False,new_Java_fields=False,new_oop_roots=[],new_Java_source_selection=False,
        runtime_admission_or_callable_MethodHandle_claimed=False)


def render_rom(model,symbol='boom_mhn_constructor_init_pool'):
    require(re.fullmatch(r'boom_[A-Za-z0-9_]+',symbol) is not None,'Invalid native ROM symbol')
    require(model['schema']=='MHCI96_v1_original_source' and model['ABI']==1 and model['bytes']==96,'Unknown MHCI ABI')
    names=model['symbols'];ctor=model['core_classes']['java/lang/reflect/Constructor']['class_id'];fields=model['fields']['java/lang/reflect/Constructor']
    label=symbol+'_messages'
    source='option casemap:none\n'+''.join('EXTERN '+name+':BYTE\n' for name in (names['MHRM'],names['RTCN'],names['Constructor_layout']))
    source+='.const\nALIGN 8\nPUBLIC '+symbol+'\n'+symbol+' DWORD 04D484349h,1,96,0\n'
    source+=' QWORD OFFSET '+names['MHRM']+',OFFSET '+names['RTCN']+',OFFSET '+names['Constructor_layout']+',OFFSET '+label+'\n'
    source+=' DWORD '+','.join(str(fields[name]['offset']) for name in ('clazz','slot','modifiers','root'))+','+str(ctor)+',0\n QWORD 0,0,0\n'
    source+='ALIGN 8\n'+label+' LABEL QWORD\n'
    messages=('mname is null','target is null')
    source+=''.join(f' QWORD OFFSET {label}_{i}\n DWORD {len(text)},0\n' for i,text in enumerate(messages))
    for i,text in enumerate(messages):source+=label+'_'+str(i)+' LABEL WORD\n WORD '+','.join(str(ord(ch)) for ch in text)+'\n'
    return (source+'END\n').encode()



def extract_shared_helpers(source):
    """Reuse exact existing MHRM helper bodies; only the message directory moves."""
    result=[];facts=[]
    for name in ('mhmm_pool_valid','mhmm_check_object','mhmm_class_source_ok','mhmm_throw'):
        begin=source.index(name+' PROC');end=source.index(name+' ENDP',begin)+len(name+' ENDP')
        old=source[begin:end];new=old.replace('mhmm_','mhci_')
        if name=='mhmm_throw':
            old_operand=' add rdi,QWORD PTR [r13+200]'
            require(new.count(old_operand)==1,'Original error-message directory differs')
            new=new.replace(old_operand,' add rdi,QWORD PTR [r15+40]')
        reverse=new.replace(' add rdi,QWORD PTR [r15+40]',' add rdi,QWORD PTR [r13+200]').replace('mhci_','mhmm_')
        require(reverse==old,'Shared helper source inverse differs')
        result.append(new);facts.append(dict(name=name,exact_source_inverse=True,original_sha256=hashlib.sha256(old.encode()).hexdigest()))
    return '\n\n'.join(result)+'\n',facts


def render_runtime(model,*,owner_fragment=None,init_fragment=None,shared_source=None):
    """Compose two new units, retaining the existing owner/root bank and REF6 entry.

    The caller separately admits source epochs, original RTCN/MHRM objects and
    the shared owner lifecycle. This is metadata init, not callable MH support.
    Constructor Row80 is never represented as a NormalMethod Row144.
    """
    if owner_fragment is None:owner_fragment=(ROOT/'native/kernels/mhn_constructor_owner.asm.inc').read_text(encoding='utf-8')
    if init_fragment is None:init_fragment=(ROOT/'native/providers/mhn_constructor_init.asm.inc').read_text(encoding='utf-8')
    if shared_source is None:shared_source=(ROOT/'native/providers/mhn_static_method_resolve.asm.inc').read_text(encoding='utf-8')
    require(model['symbols']['MHRM']=='boom_mhn_method_pool' and model['symbols']['RTCN']=='boom_provider_constructor_pool','Existing runtime metadata namespace differs')
    def imports(proc,data):return ''.join('EXTERN '+n+':PROC\n'for n in sorted(proc))+''.join('EXTERN '+n+':BYTE\n'for n in sorted(data))
    owner='OPTION CASEMAP:NONE\n'+imports({'AcquireSRWLockExclusive','ReleaseSRWLockExclusive'},
        {'boom_mhn_method_owner','boom_mhn_method_records','boom_mhn_resolved_method_roots','boom_mhn_method_owner_pool','boom_mhn_constructor_init_pool'})+'.code\n'+owner_fragment+'\nEND\n'
    procs={'boom_heap_contains','boom_object_check','boom_java_class_typeid','boom_class_ensure32','boom_object_new','boom_exception_set32','boom_java_property_copy','boom_mhn_method_owner_enter','boom_mhn_method_owner_leave','boom_mhn_constructor_owner_intern'}
    rom=render_rom(model).decode('utf-8');require(rom.endswith('END\n') and rom.count('\nEND\n')==1,'Standalone ROM terminator differs')
    embedded=rom[:-4];require(embedded+'END\n'==rom,'Standalone ROM source inverse differs')
    helpers,facts=extract_shared_helpers(shared_source)
    service='OPTION CASEMAP:NONE\n'+imports(procs,{'boom_mhn_method_pool','boom_provider_constructor_pool',model['symbols']['Constructor_layout']})+embedded+'\n.code\n'+helpers+'\n'+init_fragment+'\nEND\n'
    return {'mhn-constructor-owner-extension':owner,'mhn-constructor-init-service':service},dict(shared_helper_source_inverses=facts,standalone_ROM_source_inverse=True,old_REF6_owner_unchanged=True,new_oop_roots=[],metadata_only=True)


def constructor_routing_assembly(original_source,native_declaration,registration):
    """Enable init(Constructor) in an already verified original MHRG source.

    native_declaration is the original Frame declaration joined with the raw
    Class Code facts: id/class_id/class_sha256/loader/source_id/class_name/name/
    descriptor/access/flags/code_length/code_sha256. Registration is the original
    registration model (or its registration member); other handler transforms
    may already be present in original_source. Those twelve rows and all code
    remain byte-exact. Source/epoch/physical admission is the caller's job.
    """
    require(isinstance(original_source,str),'Routing source text required')
    d=native_declaration
    require((d['loader'],d['source_id'],d['class_name'],d['name'],d['descriptor'])==
        ('bootstrap','jdk:java.base','java/lang/invoke/MethodHandleNatives','init',
         '(Ljava/lang/invoke/MemberName;Ljava/lang/Object;)V'),'Original MHN.init native identity differs')
    require(d['access']==0x108 and d['flags']==32 and d['code_length']==0 and d['code_sha256'] is None,
        'Original private-package static native Frame32/Code0 required')
    require(type(d['id'])is int and type(d['class_id'])is int and d['id']>=0 and d['class_id']>=0,
        'Original native/class numeric identities required')
    require(isinstance(d['class_sha256'],str)and re.fullmatch('[0-9a-f]{64}',d['class_sha256'])is not None,
        'Original native Class digest required')
    reg=registration['registration']if 'registration'in registration else registration
    rows=reg['rows'];require(len(rows)==13 and len({r['method']for r in rows})==len(rows),'Original thirteen unique binding records required')
    selected=[(i,r)for i,r in enumerate(rows)if r['method']==d['id']]
    require(len(selected)==1 and selected[0][0]==0,'Original init must be the unique row0')
    _,row=selected[0]
    require(all(row[k]==d[v]for k,v in [('method','id'),('class_id','class_id'),('source_sha256','class_sha256'),
        ('owner','class_name'),('name','name'),('descriptor','descriptor'),('access','access')]),'Registration/native declaration differs')
    require(row['frame_flags']==32 and row['code_sha256']is None and row['operation']==1 and row['support']==0 and
        row['handler']=='boom_mhn_unsupported','Original unsupported init registration required')
    newline='\r\n'if '\r\n'in original_source else '\n'
    require('\r'not in original_source.replace('\r\n',''),'Mixed/unsupported routing newlines')
    text=original_source.replace('\r\n','\n');handler='boom_mhn_constructor_init_external'
    require(not re.search(r'\b'+handler+r'\b',text),'Constructor handler already declared/routed')
    require(text.count('MHRG_NATIVE_COUNT EQU 13\n')==1 and
        text.count('boom_mhn_bindings_input_rows LABEL BYTE\nboom_mhn_bindings_expected_rows LABEL BYTE\n')==1,
        'Original MHRG count/expected-input alias differs')
    pattern=(r'(?m)^ DWORD (\d+),(\d+),(\d+),([01])\n'
        r' QWORD OFFSET (boom_m\d+_native),OFFSET (\w+),OFFSET (boom_trace_method\d+)\n'
        r' QWORD OFFSET mhr_name(\d+),OFFSET mhr_descriptor(\d+)\n DWORD (\d+),(\d+)\n')
    found=list(re.finditer(pattern,text));require(len(found)==len(rows),'Complete original native source row population differs')
    def units(value):
        raw=value.encode('utf-16-le','surrogatepass')
        return [raw[i]|raw[i+1]<<8 for i in range(0,len(raw),2)]
    def words(label):
        matches=list(re.finditer(r'(?m)^'+label+r' LABEL WORD\n((?: WORD [0-9,]+\n)+)',text))
        require(len(matches)==1,'Original binding name/descriptor label differs')
        return [int(v)for line in matches[0][1].splitlines()for v in line[6:].split(',')]
    for i,(match,original)in enumerate(zip(found,rows)):
        require(tuple(map(int,match.group(1,2,3)))==(original['method'],original['class_id'],original['operation']),
            'Native method/class/operation source identity differs')
        require(match[5]=='boom_m'+str(original['method'])+'_native' and match[7]=='boom_trace_method'+str(original['method']) and
            int(match[8])==int(match[9])==i,'Original native callback/Frame/string indices differ')
        require(words('mhr_name'+str(i))==units(original['name']) and words('mhr_descriptor'+str(i))==units(original['descriptor']) and
            int(match[10])==len(units(original['name'])) and int(match[11])==len(units(original['descriptor'])),
            'Original native binding UTF16 name/descriptor differs')
    target=found[0]
    require(target[4]=='0'and target[6]=='boom_mhn_unsupported','Actual row0 must remain unsupported before this composition')
    before=target[0]
    after=before.replace(',0\n',',1\n',1).replace('OFFSET boom_mhn_unsupported,','OFFSET '+handler+',',1)
    require(before!=after,'Constructor row transition missing')
    edits=[]
    result=original_source
    for label,old,new in [('constructor-native-support-and-handler',before,after),
        ('explicit-constructor-handler-extern','option casemap:none\n','option casemap:none\nEXTERN '+handler+':PROC\n')]:
        old,new=old.replace('\n',newline),new.replace('\n',newline)
        require(result.count(old)==1,'Exact original routing edit missing/ambiguous: '+label)
        offset=result.index(old);result=result[:offset]+new+result[offset+len(old):]
        edits.append(dict(label=label,offset=offset,before=old,after=new))
    inverse=result
    for edit in reversed(edits):
        at=edit['offset'];require(inverse[at:at+len(edit['after'])]==edit['after'],'Routing inverse range differs')
        inverse=inverse[:at]+edit['before']+inverse[at+len(edit['after']):]
    require(inverse==original_source,'Complete original routing source inverse differs')
    return result,dict(schema=1,original_native_declaration=dict(d),original_registration_row=dict(row),record_index=0,
        old_support=0,new_support=1,old_handler='boom_mhn_unsupported',new_handler=handler,edits=edits,
        original_source_sha256=hashlib.sha256(original_source.encode()).hexdigest(),source_sha256=hashlib.sha256(result.encode()).hexdigest(),
        exact_original_source_inverse=True,all_other_twelve_native_rows_code_strings_and_cells_exact=True,
        native_Frame32_and_Code0_unchanged=True,registration_bootstrap_unchanged=True,new_oop_roots=[],new_initialization_calls=[],
        wrapper_must_supply_own_ROM=True,provider_implementation_and_owner_admission_separate=True,
        runtime_or_reflection_available_not_inferred=True,ML64_LINK_VM_or_SourceV_executed=False)

def fresh_output(path):
    path=Path(path).absolute();require('..' not in path.parts,'Output traversal')
    require(any(path.is_relative_to(ROOT/key) for key in ('.boom','target','dist')),'Ignored project output required')
    resolved=path.resolve();require(any(resolved.is_relative_to(ROOT/key) for key in ('.boom','target','dist')) and not path.exists(),'Fresh confined output required')
    return path


def project(summary_file,classes_file,constructors_file,method_metadata_file,layouts_file):
    files=dict(summary=Path(summary_file),classes=Path(classes_file),constructors=Path(constructors_file),method_metadata=Path(method_metadata_file),layouts=Path(layouts_file))
    refs={key:artifact(path) for key,path in files.items()}
    summary=json.loads(checked(refs['summary']).read_bytes())
    require(all(refs['layouts']['digest'][key]==summary['layouts']['digest'][key] for key in ('size','sha256')),'Explicit layout file differs from original batch')
    with checked(refs['classes']).open(encoding='utf-8') as f:classes=[json.loads(line) for line in f]
    constructors=json.loads(checked(refs['constructors']).read_bytes());methods=json.loads(checked(refs['method_metadata']).read_bytes())
    require(methods['inputs']['classes']['digest']['sha256']==refs['classes']['digest']['sha256'],'MHRM class namespace differs')
    with zipfile.ZipFile(checked(summary['unsafe_fields']['index'])) as z:fields=[json.loads(line) for line in z.open('fields.jsonl')]
    wanted={r['address_map'] for r in fields if r['class_id'] in (constructors['constructor_class'],methods['owners']['java/lang/invoke/MemberName']['class_id'])}
    with zipfile.ZipFile(checked(summary['runtime_metadata']['index'])) as z:maps=[r for line in z.open('fields.jsonl') if (r:=json.loads(line))['id'] in wanted]
    with checked(refs['layouts']).open(encoding='utf-8') as f:result=metadata(summary,classes,constructors,methods,(json.loads(line) for line in f),fields,maps)
    refs.update(UFMP=summary['unsafe_fields']['index'],runtime_metadata=summary['runtime_metadata']['index'],source_library=artifact(__file__))
    for ref in refs.values():checked(ref)
    result['inputs']=refs;return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('summary','classes','constructors','method-metadata','layouts'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();output=fresh_output(a.output)
    result=project(a.summary,a.classes,a.constructors,a.method_metadata,a.layouts);assembly=render_rom(result)
    output.mkdir(parents=True);(output/'rom.asm').write_bytes(assembly)
    (output/'metadata.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    proof=dict(schema=1,verified=True,scope='Original source/field/catalogue facts and readonly MHCI96 rendering only',metadata=artifact(output/'metadata.json'),
        assembly=artifact(output/'rom.asm'),signature_gap_count=len(result['signature_gaps']),constructor_rows=result['constructor_rows'],
        existing_rows_reused_without_duplication=True,SourceV_ML64_LINK_VM_executed=False)
    (output/'verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(verification=artifact(output/'verification.json'),metadata=proof['metadata'],assembly=proof['assembly'])),flush=True)

if __name__=='__main__':main()
