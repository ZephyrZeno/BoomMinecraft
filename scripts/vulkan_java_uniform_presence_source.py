"""Source projection of original client gfn b/c/f presence and real faz types."""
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
sp=importlib.util.spec_from_file_location('uniform_presence_shared_client_Source',ROOT/'scripts/vulkan_java_matrix_source.py')
M=importlib.util.module_from_spec(sp);sys.modules[sp.name]=M;sp.loader.exec_module(M)
need,artifact,checked,module,save=M.need,M.artifact,M.checked,M.module,M.save
PREFIX='boom_vulkan_java_uniform_presence_'
TEMPLATE=ROOT/'native/providers/vulkan_java_uniform_presence_read_v1.asm.inc'
ABI=ROOT/'native-config/vulkan_java_uniform_presence_abi.json'
EXPORTS=(PREFIX+'read_v1',PREFIX+'pool_v1',PREFIX+'heap_cell_v1',PREFIX+'layout_36567_v1',PREFIX+'layout_35094_v1')
IMPORTS=('boom_field_address','boom_heap_contains','boom_object_check','boom_runtime_type')
FIELDS=(('b',20,152427,80,40,43,47,51),('c',21,152428,88,55,58,62,66),('f',24,152431,112,70,73,77,83))


def label(kind,cid):return PREFIX+kind+'_'+str(cid)+'_v1'


def layout(parsed,cid):
    declarations=[dict(owner=cid,index=i,name=f['name'],descriptor=f['descriptor'],access=f['access']) for i,f in enumerate(parsed.fields) if not f['access']&8]
    refs=[f for f in declarations if f['descriptor'][0] in '[L'];scalars=[f for f in declarations if f not in refs]
    offset=0;fields=[]
    for field in refs+scalars:
        width=8 if field in refs else {'I':4,'F':4,'J':8,'D':8,'Z':1,'B':1,'S':2,'C':2}[field['descriptor']]
        offset=(offset+width-1)&-width
        fields.append(dict(member=field,offset=offset,reference=field in refs,storage_bytes=width));offset+=width
    return dict(payload_bytes=offset,reference_prefix=len(refs),fields=fields)


def project(facts,resolved):
    need(facts['namespace']['input_fingerprint']==M.NAMESPACE and facts['namespace']['side']=='client','Exact original client Source cohort')
    I=module('uniform_presence_original_Class',ROOT/'scripts/verify-translation-ir.py')
    jar=facts['original_Classes']['gfn']['archive']
    with zipfile.ZipFile(checked(jar)) as archive:blobs={name:archive.read(name+'.class') for name in ('gfn','faz','far')}
    classes={name:I.Source(raw) for name,raw in blobs.items()}
    for name,raw in blobs.items():
        need(hashlib.sha256(raw).hexdigest()==facts['original_Classes'][name]['Class']['sha256'] and classes[name].name==name,'Complete original client '+name+' bytes')
    need(classes['gfn'].parent=='java/lang/Object' and classes['faz'].parent=='far' and classes['far'].parent=='java/lang/Object' and
        not [f for f in classes['far'].fields if not f['access']&8] and facts['original_Object_prefix']['fields']==[], 'Full actual superclass instance-field closure is empty before the declared gfn/faz layouts')
    layouts={36567:layout(classes['gfn'],36567),35094:layout(classes['faz'],35094)}
    need(layouts[36567]=={**{k:facts['source_layouts']['gfn'][k] for k in ('payload_bytes','reference_prefix')},'fields':facts['source_layouts']['gfn']['physical_fields']} and
        (layouts[35094]['payload_bytes'],layouts[35094]['reference_prefix'],len(layouts[35094]['fields']))==(45,4,8),'Complete naturally packed client layouts, not selected field offsets alone')
    gfn=classes['gfn'];entry=facts['gfn']['original_entry'];method=gfn.methods[entry['declared_slot']];code=gfn.code(method)['bytes'];ops={o['pc']:o for o in I.stream(code)}
    need(entry['client_ClassID']==36567 and entry['client_method_UID']==298413 and entry['declared_slot']==18 and hashlib.sha256(code).hexdigest()==entry['Code']['sha256'],'Exact original UID298413 slot18 full Code')
    field_maps=[];operation=[]
    for name,index,fid,offset,first,branch,second,setter in FIELDS:
        field=gfn.fields[index];member=dict(owner='gfn',name=name,descriptor='Lfaz;')
        need((field['name'],field['descriptor'],field['access'])==(name,'Lfaz;',17) and
            ops[first]['opcode']==ops[second]['opcode']==180 and gfn.member(ops[first]['operand']['Constant'])==gfn.member(ops[second]['operand']['Constant'])==member and
            ops[branch]['opcode']==198 and ops[branch]['operand']['Branch']==ops[setter]['next'] and ops[setter]['opcode']==182,'Original first read/IFNULL/second read/setter field identity')
        expected_descriptor='([F)V' if name=='f' else '(Lorg/joml/Matrix4f;)V'
        need(gfn.member(ops[setter]['operand']['Constant'])==dict(owner='faz',name='a',descriptor=expected_descriptor,interface=False),'Original exact matrix/color setter')
        original,=[row for row in facts['FMAP_fields'] if row['owner']=='gfn' and row['member']['name']==name]
        physical,=[row for row in layouts[36567]['fields'] if row['member']['index']==index]
        need(original['FMAP_id']==fid and original['storage_bytes']==8 and original['reference'] and original['original_receiver_rows']==[dict(receiver_class=36567,offset=offset)] and
            physical['offset']==offset and physical['reference'] and physical['storage_bytes']==8,'Exact actual one-receiver reference FMAP32 and independently derived packed layout')
        field_maps.append(dict(name=name,id=fid,member=original['member'],rows=original['original_receiver_rows'],storage_bytes=8,reference=True))
        operation.append(dict(field=name,FMAP_id=fid,first_read=ops[first],IFNULL=ops[branch],second_read=ops[second],setter=ops[setter]))
    need(ops[80]['opcode']==184 and gfn.member(ops[80]['operand']['Constant'])==dict(owner='com/mojang/blaze3d/systems/RenderSystem',name='getShaderColor',descriptor='()[F',interface=False),'Actual ColorModulator value source at original PC80 remains separate')
    meta,=[value for key,value in resolved.items() if key.endswith('runtime-metadata\\index.zip') or key.endswith('runtime-metadata/index.zip')]
    types={};wanted={36567,35094}
    with zipfile.ZipFile(checked(meta)) as archive:
        while wanted-types.keys():
            missing=wanted-types.keys();tokens=[('"id":'+str(cid)+',').encode() for cid in missing]
            with archive.open('types.jsonl') as stream:
                for line in stream:
                    if any(token in line[:35] for token in tokens):
                        row=json.loads(line);types[row['id']]=row
            need(missing<=types.keys(),'All exact TYPE dependencies exist')
            for cid in missing:
                row=types[cid];wanted.update(row['ancestors'])
                if row['parent_component'] is not None:wanted.add(row['parent_component'])
        with archive.open('runtime.jsonl') as stream:
            rows=[json.loads(line) for line in stream if any(('"type_id":'+str(cid)+',').encode() in line for cid in layouts)]
    need(len(rows)==2 and types[36567]['name']=='gfn' and types[35094]['name']=='faz' and
        types[35094]['source_sha256']==hashlib.sha256(blobs['faz']).hexdigest(),'Original exact gfn/faz TYPE identities')
    for row in rows:
        physical=layouts[row['type_id']]
        need(row['kind']==0 and row['payload_bytes']==physical['payload_bytes'] and row['reference_prefix']==physical['reference_prefix'],'Actual complete layout equals locked RTYP row')
    return dict(schema='vulkan_java_uniform_presence_source_slice_v1',namespace=facts['namespace'],
        original_Classes={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in blobs.items()},
        original_Object_prefix=facts['original_Object_prefix'],original_entry=dict(**entry,Code_hex=code.hex()),operations=operation,
        layouts=layouts,TYPEs=[types[cid] for cid in sorted(types)],runtime_rows=sorted(rows,key=lambda row:row['type_id']),field_maps=field_maps,
        mask_bits=dict(b=1,c=2,f=4),required_mask=7,other_gfn_receivers_or_faz_subclasses_admitted=False,
        Java_constructor_or_original_getter_executed=False,registry_thread_root_scope_or_GUI_admitted=False),[artifact(I.__file__),artifact(checked(jar)),meta]


def metadata(contract):
    lines=['.const','ALIGN 8','vup_readonly_begin LABEL BYTE']
    for row in contract['TYPEs']:
        parent='OFFSET '+label('type',row['parent_component']) if row['parent_component'] is not None else '0'
        ancestors='OFFSET '+label('ancestors',row['id']) if row['ancestors'] else '0'
        lines+=['ALIGN 8',label('type',row['id'])+f" DWORD 054595045h,1,{row['kind']},{row['marker_flags']}",f' QWORD {parent},{ancestors}',f" DWORD {len(row['ancestors'])},0"]
        if row['ancestors']:lines+=[label('ancestors',row['id'])+' LABEL QWORD']+[' QWORD OFFSET '+label('type',cid) for cid in row['ancestors']]
    for cid,shape in contract['layouts'].items():
        lines+=['ALIGN 8','PUBLIC '+label('layout',cid),label('layout',cid)+f" DWORD 04F424A43h,2\n QWORD {shape['payload_bytes']}\n DWORD {shape['reference_prefix']},{len(shape['fields'])}"]
    lines+=['ALIGN 8','vup_runtime_rows LABEL BYTE']
    for row in contract['runtime_rows']:
        cid=row['type_id'];lines+=[' QWORD OFFSET '+label('layout',cid)+',OFFSET '+label('type',cid),f' DWORD {cid},0',f" QWORD {row['payload_bytes']}",f" DWORD {row['reference_prefix']},0"]
    for row in contract['field_maps']:
        fid=row['id'];lines+=['ALIGN 8',label('record',fid)+' DWORD 0464D4150h,1,1,8,1,0',' QWORD OFFSET '+label('rows',fid),label('rows',fid)+f" DWORD {row['rows'][0]['receiver_class']},{row['rows'][0]['offset']}"]
    lines+=['ALIGN 8','vup_fmap_table LABEL QWORD']+[' QWORD OFFSET '+label('fmap',row['id']) for row in contract['field_maps']]
    lines+=['vup_identity LABEL BYTE']
    for digest in (M.NAMESPACE,contract['original_Classes']['gfn']['sha256'],M.FACTS_SHA):lines+=[' BYTE '+','.join(str(b) for b in bytes.fromhex(digest))]
    lines+=['ALIGN 8','PUBLIC '+PREFIX+'pool_v1',PREFIX+'pool_v1 DWORD 031504A56h,1,128,3',
        ' QWORD OFFSET '+PREFIX+'heap_cell_v1,OFFSET vup_runtime_map',' QWORD OFFSET '+label('type',36567)+',OFFSET '+label('type',35094),
        ' QWORD OFFSET vup_fmap_table,OFFSET vup_identity',' QWORD OFFSET '+label('layout',36567)+',OFFSET '+label('layout',35094),
        ' QWORD OFFSET vup_readonly_begin,OFFSET vup_readonly_end',' QWORD OFFSET vup_writable_begin,OFFSET vup_writable_end',
        f" QWORD {contract['namespace']['type_capacity']},0",'vup_readonly_end LABEL BYTE','.data','ALIGN 8','vup_writable_begin LABEL BYTE',
        'PUBLIC '+PREFIX+'heap_cell_v1',PREFIX+'heap_cell_v1 QWORD 0',f"vup_runtime_map DWORD 052545950h,2,2,{contract['namespace']['type_capacity']}",
        ' QWORD OFFSET vup_runtime_rows,0,OFFSET vup_runtime_slots',' DWORD 15,0','vup_runtime_slots QWORD 16 DUP(0)','vup_writable_end LABEL BYTE','.code']
    for row in contract['field_maps']:
        fid=row['id'];fn=label('fmap',fid);lines+=[fn+' PROC PRIVATE',' lea r8,'+label('record',fid),' lea r9,vup_runtime_map',' jmp boom_field_address',fn+' ENDP']
    return '\n'.join(lines)+'\n'


def audit(text):
    need(set(re.findall(r'^PUBLIC (\w+)$',text,re.M))==set(EXPORTS) and sorted(re.findall(r'^EXTERN (\w+):PROC$',text,re.M))==list(IMPORTS),'Exact public/import envelope')
    need(re.findall(r'^(\w+) PROC FRAME$',text,re.M)==[EXPORTS[0]] and [name for name,attrs in re.findall(r'^(\w+) PROC([^\n]*)$',text,re.M) if 'PRIVATE' not in attrs.split()]==[EXPORTS[0]],'One real public FRAME; all FMAPPROCs explicitly PRIVATE')
    guard='\n cmp DWORD PTR [rbx],0\n jne vup_done\n cmp QWORD PTR [rbx+16],0\n jne vup_done'
    for name in ('boom_heap_contains','boom_object_check','boom_runtime_type'):need(text.count('call '+name)==text.count('call '+name+guard),'Whole Context guards after every helper')
    need('call QWORD PTR [rax+r14*8]'+guard in text and 'cmp r14d,3\n jb vup_field' in text and
        text.index('cmp r14d,3')<text.index('mov DWORD PTR [rsp+32],r15d'),'Three actual FMAP reads and no partial result escapes')
    need(text.count(' DWORD 0464D4150h,1,1,8,1,0')==3 and text.count(' jmp boom_field_address')==3,'Three exact reference-field FMAP32 records')
    need(not re.search(r'^\s*(?:INCLUDE|INCLUDELIB|movss|addss|mulss|call\s+boom_(?:java|class_ensure))\b',text,re.M|re.I),'No hidden dependency, FP or Java initialization call')
    return dict(verified=True,exports=list(EXPORTS),imports=list(IMPORTS),FRAME_count=1,private_FMAPPROCs=3,required_mask=7,nonzero_fields_have_actual_faz_type=True,registry_thread_or_root_scope_granted=False)


def validate(value):
    proof=json.loads(checked(value).read_bytes());need(proof['schema']=='vulkan_java_uniform_presence_Source_verification_v1' and proof['verified'] and proof['Source_only'] and proof['inputs_before_after_equal'],'Completed Source proof')
    for item in proof['inputs']:checked(item)
    facts,_,resolved=M.source_inputs(checked(proof['facts']),checked(proof['retained_inputs']));contract,_=project(facts,resolved)
    text=TEMPLATE.read_text(encoding='utf8').replace('; @SOURCE_METADATA@',metadata(contract))
    need(json.loads(json.dumps(contract))==json.loads(checked(proof['contract']).read_bytes()) and checked(proof['assembly']).read_bytes()==checked(proof['canonical_assembly']).read_bytes()==text.encode() and audit(text)==proof['Source_checks'],'Whole raw Class/layout/TYPE/RTYP/FMAPPROC/complete TU replay')
    return proof,contract


def prepare(args):
    out=args.output.resolve();need(out.is_relative_to(ROOT/'.boom') and not out.exists(),'Fresh ignored Source output')
    facts,inputs,resolved=M.source_inputs(args.facts,args.retained_inputs);contract,direct=project(facts,resolved)
    inputs+=direct+[artifact(__file__),artifact(M.__file__),artifact(TEMPLATE),artifact(ABI)]
    text=TEMPLATE.read_text(encoding='utf8');need(text.count('; @SOURCE_METADATA@')==1,'One explicit metadata seam')
    text=text.replace('; @SOURCE_METADATA@',metadata(contract));checks=audit(text)
    for item in inputs:checked(item)
    out.mkdir(parents=True);cref=save(out/'contract.json',contract);aref=save(out/'actual.asm',text);bref=save(out/'canonical.asm',text)
    return save(out/'verification.json',dict(schema='vulkan_java_uniform_presence_Source_verification_v1',verified=True,Source_only=True,
        contract=cref,assembly=aref,canonical_assembly=bref,ABI=artifact(ABI),Source_checks=checks,facts=artifact(args.facts),retained_inputs=artifact(args.retained_inputs),
        inputs=inputs,inputs_before_after_equal=True,ML_LINK_Native_JVM_GPU_executed=False,registry_thread_roots_or_GUI_admitted=False,full_game_ready=False))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--facts',type=Path,default=ROOT/'.boom/vulkan-client-value-source-v713-a/client-values-facts-a.json')
    parser.add_argument('--retained-inputs',type=Path,default=ROOT/'.boom/vulkan-client-value-source-v713-a/retained-inputs-a.json')
    print(json.dumps(prepare(parser.parse_args())),flush=True)
