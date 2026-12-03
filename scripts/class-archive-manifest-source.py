"""Prepare an original-Java archive Manifest factory; never execute Java/native.

The original JAR entry is preserved byte-for-byte. A real byte[] and original
ByteArrayInputStream/Manifest constructors perform parsing in the ASM runtime.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
KERNEL=ROOT/'native/providers/class_archive_manifest.asm.inc'
ABI=ROOT/'native-config/class-archive-manifest-abi.json'
PARSER=ROOT/'scripts/verify-translation-ir.py'
DEFAULT_DEFINITION=ROOT/'.boom/class-define-builtin-v715-a/source-d/verification.json'
DEFAULT_PD=ROOT/'.boom/normal-protection-domains-factories-v537-a/source-c/source-model.json'
DEFAULT_JDK=ROOT/'.boom/jdk-classes/server-v85-6d9bfa1091b543cea6b13d55b1c63c37/image/java.base'
DEFAULT_CODE=ROOT/'.boom/diagnostic-startup/logging-bulk-v313-a/parallel-assembly-835848c1eb6540ebaa17bddf6804b1b0/receipt.json'
SERVER_LOCK=ROOT/'.boom/locks/server.json'
SIGNATURES={
    'stream':('java/io/ByteArrayInputStream','<init>','([B)V'),
    'manifest':('java/util/jar/Manifest','<init>','(Ljava/io/InputStream;)V'),
    'main_attributes':('java/util/jar/Manifest','getMainAttributes','()Ljava/util/jar/Attributes;'),
    'section_attributes':('java/util/jar/Manifest','getAttributes','(Ljava/lang/String;)Ljava/util/jar/Attributes;'),
    'attribute_value':('java/util/jar/Attributes','getValue','(Ljava/lang/String;)Ljava/lang/String;'),
}

def require(value,message):
    if not value:raise ValueError(message)

def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))

def checked(ref):
    actual=artifact(ref['path'])
    require(actual==ref,'Changed Source input: '+ref['path'])
    return Path(ref['path'])

def read(ref):return json.loads(checked(ref).read_bytes())

def save(path,value):
    raw=value if isinstance(value,bytes)else(value.encode()if isinstance(value,str)else(json.dumps(value,indent=2)+'\n').encode())
    with Path(path).open('xb')as stream:stream.write(raw)
    return artifact(path)

def module(path):
    spec=importlib.util.spec_from_file_location('archive_manifest_original_Class',path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value)
    return value

def manifest_expectations(raw):
    """Source fixture expectations only; runtime parsing uses original Java."""
    require(type(raw)is bytes and 0<len(raw)<=16777216,'Complete bounded original Manifest bytes')
    sections=[];current=[]
    for line in raw.splitlines():
        if not line:
            if current:sections.append(current);current=[]
        elif line.startswith(b' '):
            require(current,'Manifest continuation has no header')
            current[-1]+=line[1:]
        else:current.append(line)
    if current:sections.append(current)
    require(sections,'Manifest has original main attributes')
    parsed=[]
    for section in sections:
        values={}
        for line in section:
            require(b': 'in line,'Original Manifest header syntax')
            name,value=line.split(b': ',1)
            key=name.decode('ascii').lower()
            require(key not in values,'Ambiguous duplicate original Manifest attribute')
            values[key]=value.decode('utf-8')
        parsed.append(values)
    main=parsed[0]
    require(main.get('manifest-version')=='1.0','Original Manifest version')
    keys=['specification-title','specification-version','specification-vendor',
          'implementation-title','implementation-version','implementation-vendor','sealed']
    return dict(main_attributes=main,sections=parsed[1:],
        package_observable_main_attributes={key:main.get(key)for key in keys},
        Source_expectations_only=True,original_Java_parsing_executed=False)


def locked_archive(lock,original_jar):
    """Bind an original path, role, classpath membership and complete digest."""
    path=Path(original_jar).resolve(strict=True)
    require(path.suffix.lower()=='.jar','Original archive is a locked JAR')
    matches=[row for row in lock['files']if str(Path(row['path']).resolve()).casefold()==str(path).casefold()]
    require(len(matches)==1,'Exactly one original server-lock archive path')
    row=matches[0]
    require(row['role']in ('library','server-game')and row['id']in lock['classpath'],
        'Original JAR has a runtime classpath role')
    actual=artifact(path)
    require(all(actual['digest'][key]==row['digest'][key]for key in ('size','sha256')),
        'Original server-lock archive size/SHA256')
    return actual,row


def archive_properties(names,expectations):
    """Source facts, without granting signature verification or MR selection."""
    signatures=[];versioned=[]
    for name in names:
        upper=name.upper()
        if upper.startswith('META-INF/')and '/'not in upper[9:]:
            leaf=upper[9:]
            block=leaf.endswith(('.SF','.RSA','.DSA','.EC'))
            custom=leaf.startswith('SIG-')and ('.'not in leaf or
                re.fullmatch(r'[A-Z0-9]{1,3}',leaf.rsplit('.',1)[1])is not None)
            if block or custom:signatures.append(name)
        match=re.fullmatch(r'META-INF/versions/([1-9][0-9]*)/(.+)',name)
        if match and int(match[1])>=9 and not name.endswith('/'):versioned.append(name)
    main=expectations['main_attributes']
    return dict(signature_related_entries=sorted(signatures),signature_material_present=bool(signatures),
        multi_release=main.get('multi-release','').lower()=='true',
        versioned_entries=sorted(versioned),versioned_Class_entries=sorted(name for name in versioned if name.endswith('.class')),
        sealed_main=main.get('sealed','').lower()=='true',
        signature_validation_executed=False,multi_release_Class_selection_admitted=False)

def data_assembly(model,raw):
    s=model['symbols'];r=model['constructors']
    externs={'boom_heap_ptr': 'BYTE'}
    for role in ('stream','manifest'):
        row=r[role]
        externs.update({row['class_symbol']:'BYTE',row['layout_symbol']:'BYTE',row['entry']:'PROC'})
    text='OPTION CASEMAP:NONE\n'+''.join(f'EXTERN {name}:{kind}\n'for name,kind in sorted(externs.items()))
    text+=f'.const\nALIGN 8\nPUBLIC {s["bytes"]}\n{s["bytes"]} LABEL BYTE\n'
    text+=''.join(' BYTE '+','.join(map(str,raw[i:i+32]))+'\n'for i in range(0,len(raw),32))
    text+=f'ALIGN 8\nPUBLIC {s["pool"]}\n{s["pool"]} DWORD 0464D4143h,1,128,{len(raw)}\n'
    text+=f' QWORD {model["Source_epoch"]},OFFSET boom_heap_ptr,OFFSET {s["bytes"]}\n'
    for role in ('stream','manifest'):
        row=r[role]
        text+=f' QWORD OFFSET {row["class_symbol"]},OFFSET {row["layout_symbol"]},OFFSET {row["entry"]}\n'
    text+=f' DWORD {r["stream"]["class_id"]},{r["manifest"]["class_id"]}\n QWORD 0,0,0,0\nEND\n'
    return text

def project(definition_source,pd_model,domain_index,jdk_root,code_receipt,symbol_prefix,original_jar=None):
    require(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',symbol_prefix),'Assembler symbol prefix')
    inputs={}
    def pin(name,value):
        ref=value if isinstance(value,dict)else artifact(value)
        checked(ref);inputs[name]=ref
        return Path(ref['path'])
    definition=read(artifact(pin('definition_Source',definition_source)))
    require(definition['verified']and definition['Source_only']and definition['inputs_before_after_equal'],
        'Current original-Class Source cohort')
    pd=read(artifact(pin('PD_Source_model',pd_model)))
    lock=read(artifact(pin('server_lock',SERVER_LOCK)))
    if original_jar is not None:
        source_archive,locked=locked_archive(lock,original_jar)
        groups=[group for group in pd['groups']if group['code_source'].get('archive')
            and str(Path(group['code_source']['archive']['path']).resolve()).casefold()==source_archive['path'].casefold()]
        require(len(groups)==1,'Locked original JAR has exactly one actual PD origin')
        group=groups[0]
        require(domain_index is None or domain_index==group['domain_index'],'Requested PD domain matches locked JAR')
        domain_index=group['domain_index']
    else:
        domain_index=51 if domain_index is None else domain_index
        groups=[group for group in pd['groups']if group['domain_index']==domain_index]
        require(len(groups)==1,'Exactly one actual PD archive origin')
        group=groups[0]
        source_archive,locked=locked_archive(lock,group['code_source']['archive']['path'])
    source_archive=artifact(group['code_source']['archive']['path'])
    require(all(source_archive['digest'][key]==group['code_source']['archive']['digest'][key]for key in ('size','sha256')),
        'Exact original archive origin')
    pin('original_archive',source_archive)
    with zipfile.ZipFile(checked(source_archive))as archive:
        require(archive.namelist().count('META-INF/MANIFEST.MF')==1,'Exactly one original main Manifest')
        raw=archive.read('META-INF/MANIFEST.MF')
        entry=archive.getinfo('META-INF/MANIFEST.MF')
        archive_names=archive.namelist()
    expectations=manifest_expectations(raw)
    catalogue_ref=definition['inputs']['original_Class_catalogue']
    catalogue={};wanted={row[0]for row in SIGNATURES.values()}
    with pin('original_Class_catalogue',catalogue_ref).open(encoding='utf-8')as stream:
        for line in stream:
            row=json.loads(line)
            if row['name']in wanted:catalogue[row['name']]=row
            if len(catalogue)==len(wanted):break
    require(set(catalogue)==wanted,'Original Java Manifest/stream/attribute classes')
    I=module(pin('original_Class_parser',PARSER));roles={};classes={}
    for name,row in catalogue.items():
        require(row['origin']['loader']=='bootstrap'and row['origin']['source_id']=='jdk:java.base',
            'Original bootstrap java.base parser classes')
        path=pin('original_Class/'+name,Path(jdk_root)/(name+'.class'));blob=path.read_bytes()
        require(hashlib.sha256(blob).hexdigest()==row['origin']['sha256'],'Exact original Class bytes')
        parsed=I.Source(blob)
        require(parsed.name==name and len(parsed.methods)==len(row['method_ids']),'Complete original method order')
        classes[name]=dict(class_id=row['id'],origin=row['origin'],source=inputs['original_Class/'+name])
        for uid,method in zip(row['method_ids'],parsed.methods):
            for role,signature in SIGNATURES.items():
                if (name,method['name'],method['descriptor'])!=signature:continue
                code=parsed.code(method);require(code is not None,'Real Java parser Code, never a native stub')
                calls=[]
                for op in I.stream(code['bytes']):
                    if op['opcode']in (182,183,184,185):
                        operand=op['operand'];cp=operand['Interface']['constant']if 'Interface'in operand else operand['Constant']
                        calls.append(dict(PC=op['pc'],opcode=op['opcode'],**parsed.member(cp)))
                roles[role]=dict(class_id=row['id'],method=uid,owner=name,name=method['name'],descriptor=method['descriptor'],
                    access=method['access'],Class_SHA256=row['origin']['sha256'],Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),
                    Code_bytes=len(code['bytes']),entry='boom_m'+str(uid),class_symbol='boom_class'+str(row['id']),
                    layout_symbol='boom_layout'+str(row['id']),direct_original_calls=calls)
    require(set(roles)==set(SIGNATURES),'All constructor and observable-getter Source roles')
    receipt=read(artifact(pin('actual_Code_receipt',code_receipt)))
    composition_ref=definition['inputs']['actual_parent']
    parent=read(artifact(pin('actual_parent',composition_ref)))
    composition=read(artifact(pin('current_composition',parent['composition'])))
    original_symbols={row['entry']for row in roles.values()}|{row['entry']+'_body'for row in roles.values()}
    owners=[];covered=set()
    for unit in receipt['units']:
        symbols=original_symbols.intersection(unit['exports'])
        if not symbols:continue
        require(unit['object']in composition['actual_linked_objects'],'Original Java callback Code is retained in the current actual graph')
        pin('Code_owner/'+str(unit['unit']),unit['object'])
        pin('Code_Source/'+str(unit['unit']),unit['assembly'])
        owners.append(dict(symbols=sorted(symbols),assembly=unit['assembly'],object=unit['object']))
        covered|=symbols
    require(covered==original_symbols,'Actual original constructor/getter entry and body closure')
    symbols=dict(pool=symbol_prefix+'_pool',service='boom_class_archive_manifest',bytes=symbol_prefix+'_bytes')
    model=dict(schema='class_archive_manifest_model_v1',Source_only=True,Source_epoch=definition['Source_epoch'],
        source_archive=source_archive,jar_entry=dict(name=entry.filename,bytes=entry.file_size,CRC32=entry.CRC),
        manifest_digest=dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
        domain_index=domain_index,constructors={k:roles[k]for k in ('stream','manifest')},
        observable_getters={k:roles[k]for k in ('main_attributes','section_attributes','attribute_value')},
        original_classes=classes,actual_Code_owners=owners,expectations=expectations,symbols=symbols,
        root_cells=0,root_slot_indices=[1,2,3],caller_registered_RootSlots64_required=True,
        all_Java_fields_owned_by_original_constructors=True,transitive_original_Java_execution_verified=False,
        actual_Class_or_package_definition_executed=False,runtime_admitted=False)
    if original_jar is not None:
        model['archive_origin']=dict(server_lock=inputs['server_lock'],locked_entry=locked,
            classpath_index=lock['classpath'].index(locked['id']),properties=archive_properties(archive_names,expectations))
    kernel=pin('factory_kernel',KERNEL).read_text();pin('factory_ABI',ABI);pin('Source_producer',__file__)
    service='OPTION CASEMAP:NONE\n'+kernel.rstrip()+'\nEND\n'
    data=data_assembly(model,raw)
    require(len(re.findall(r'(?m)^\w+ PROC FRAME$',kernel))==1 and 'boom_class_loading_publish'not in kernel,
        'One real Java construction factory, no registry publication')
    for ref in inputs.values():checked(ref)
    return model,raw,service,data,inputs


def prepare(definition_source,pd_model,domain_index,jdk_root,code_receipt,output,symbol_prefix,original_jar=None):
    out=Path(output).resolve()
    require(not out.exists()and out!=(ROOT/'.boom')and out.is_relative_to(ROOT/'.boom'),'Fresh ignored project output')
    model,raw,service,data,inputs=project(definition_source,pd_model,domain_index,jdk_root,code_receipt,symbol_prefix,original_jar)
    symbols=model['symbols']
    out.mkdir(parents=True)
    manifest=save(out/'manifest.bin',raw)
    outputs=dict(model=save(out/'model.json',model),data_assembly=save(out/'manifest-data.asm',data),
        service_assembly=save(out/'manifest-service.asm',service))
    for ref in inputs.values():checked(ref)
    result=dict(schema='class_archive_manifest_Source_v1',verified=True,Source_only=True,
        Source_epoch=model['Source_epoch'],manifest=manifest,source_archive=model['source_archive'],
        symbols=symbols,root_cells=0,root_slot_indices=[1,2,3],outputs=outputs,
        parameters=dict(domain_index=model['domain_index'],jdk_root=str(Path(jdk_root).resolve()),
            symbol_prefix=symbol_prefix,original_jar=(str(Path(original_jar).resolve())if original_jar is not None else None)),
        inputs=inputs,inputs_before_after_equal=True,MF_original_bytes_preserved=True,
        original_Java_constructs_and_parses_Manifest=True,Native_Java_JVM_ML_LINK_executed=False,
        runtime_admitted=False,full_game_ready=False)
    return save(out/'verification.json',result)


def validate(path):
    """Reopen the original JAR and constructor cohort, then replay all outputs."""
    proof=read(artifact(path))
    require(proof['schema']=='class_archive_manifest_Source_v1'and proof['verified']and proof['Source_only']
        and proof['inputs_before_after_equal']and not proof['runtime_admitted']
        and not proof['Native_Java_JVM_ML_LINK_executed'],'Manifest Source-only proof')
    params=proof['parameters'];given=proof['inputs']
    model,raw,service,data,inputs=project(given['definition_Source']['path'],given['PD_Source_model']['path'],
        params['domain_index'],params['jdk_root'],given['actual_Code_receipt']['path'],params['symbol_prefix'],params['original_jar'])
    require(inputs==given and read(proof['outputs']['model'])==model,'Complete original archive/constructor Source reprojection')
    require(checked(proof['manifest']).read_bytes()==raw and checked(proof['outputs']['data_assembly']).read_bytes()==data.encode()
        and checked(proof['outputs']['service_assembly']).read_bytes()==service.encode(),'Whole Manifest/data/service output replay')
    require(proof['Source_epoch']==model['Source_epoch']and proof['source_archive']==model['source_archive']
        and proof['symbols']==model['symbols']and proof['root_cells']==0 and proof['root_slot_indices']==[1,2,3],
        'Manifest Source cohort/symbol/root contract')
    return proof,model

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--definition-source',type=Path,default=DEFAULT_DEFINITION)
    parser.add_argument('--pd-model',type=Path,default=DEFAULT_PD)
    parser.add_argument('--domain-index',type=int,help='Default51; inferred from the actual PD model with --original-jar')
    parser.add_argument('--jdk-root',type=Path,default=DEFAULT_JDK)
    parser.add_argument('--code-receipt',type=Path,default=DEFAULT_CODE)
    parser.add_argument('--symbol-prefix',default='boom_class_archive_manifest')
    parser.add_argument('--original-jar',type=Path,help='Exact original server-lock runtime classpath JAR; no new dependency is fetched')
    parser.add_argument('--output',type=Path,required=True)
    print(json.dumps(prepare(**vars(parser.parse_args()))))
