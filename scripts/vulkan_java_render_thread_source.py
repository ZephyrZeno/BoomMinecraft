"""Prepare the client Java Thread identity slice; never creates a client VM."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sp = importlib.util.spec_from_file_location('render_thread_shared_client_Source', ROOT/'scripts/vulkan_java_matrix_source.py')
M = importlib.util.module_from_spec(sp); sys.modules[sp.name] = M; sp.loader.exec_module(M)
need, artifact, checked, module, save = M.need, M.artifact, M.checked, M.module, M.save
PREFIX = 'boom_vulkan_java_render_thread_'
TEMPLATE = ROOT/'native/providers/vulkan_java_render_thread_v1.asm.inc'
ABI = ROOT/'native-config/vulkan_java_render_thread_abi.json'
EXPORTS = (PREFIX+'is_current_v1', PREFIX+'pool_v1', PREFIX+'heap_cell_v1', PREFIX+'registry_cell_v1',
           PREFIX+'static_cell_address_v1', PREFIX+'layout_4708_v1', PREFIX+'layout_4591_v1')
IMPORTS = ('boom_heap_contains', 'boom_object_check', 'boom_runtime_type', 'boom_threads_current')
METHODS = {
    'initRenderThread': (232312, '()V', 'b20066c6000dbb006859126ab7006dbfb80073b30066b1'),
    'isOnRenderThread': (232313, '()Z', 'b80073b20066a6000704a7000403ac'),
    'assertOnRenderThread': (232316, '()V', 'b8007a9a0007b8007fbfb1'),
    'constructThreadException': (232317, '()Ljava/lang/IllegalStateException;', 'bb0068591282b7006db0'),
    'getShaderColor': (232376, '()[F', 'b800dfb201c6b0')}


def label(kind, cid):
    return PREFIX+kind+'_'+str(cid)+'_v1'


def packed_layout(parsed, cid):
    declarations = [dict(owner=cid, index=i, name=field['name'], descriptor=field['descriptor'], access=field['access'])
                    for i, field in enumerate(parsed.fields) if not field['access'] & 8]
    refs = [f for f in declarations if f['descriptor'][0] in '[L']
    widths = {'J':8, 'D':8, 'I':4, 'F':4, 'S':2, 'C':2, 'Z':1, 'B':1}
    scalars = sorted((f for f in declarations if f not in refs), key=lambda f:-widths[f['descriptor']])
    offset, fields = 0, []
    for field in refs+scalars:
        width = 8 if field in refs else widths[field['descriptor']]
        offset = (offset+width-1) & -width
        fields.append(dict(member=field, offset=offset, reference=field in refs, storage_bytes=width))
        offset += width
    return dict(payload_bytes=offset, reference_prefix=len(refs), fields=fields)


def project(facts, resolved, thread_class):
    need(facts['namespace']['side']=='client' and facts['namespace']['input_fingerprint']==M.NAMESPACE,
         'Locked client namespace, never a borrowed server heap/layout')
    I = module('render_thread_original_Class', ROOT/'scripts/verify-translation-ir.py')
    owner = 'com/mojang/blaze3d/systems/RenderSystem'
    jar = facts['original_Classes'][owner]['archive']
    with zipfile.ZipFile(checked(jar)) as z:
        render_blob = z.read(owner+'.class')
    need(hashlib.sha256(render_blob).hexdigest()==facts['original_Classes'][owner]['Class']['sha256'], 'Entire locked original RenderSystem Class')
    catalogue, = [ref for key, ref in resolved.items() if key.endswith('classes.jsonl')]
    records = {}
    with checked(catalogue).open(encoding='utf8') as stream:
        for line in stream:
            row = json.loads(line)
            if row['id'] in (27944, 4708): records[row['id']] = row
            if len(records)==2: break
    need(set(records)=={27944, 4708}, 'Original declared client IDs for RenderSystem and Thread')
    thread_ref = artifact(thread_class)
    object_ref = artifact(Path(thread_class).with_name('Object.class'))
    blobs = {owner:render_blob, 'java/lang/Thread':checked(thread_ref).read_bytes(), 'java/lang/Object':checked(object_ref).read_bytes()}
    classes = {name:I.Source(raw) for name, raw in blobs.items()}
    thread, obj, render = classes['java/lang/Thread'], classes['java/lang/Object'], classes[owner]
    need(hashlib.sha256(blobs[thread.name]).hexdigest()==records[4708]['origin']['sha256']
         and hashlib.sha256(blobs[obj.name]).hexdigest()==facts['original_Object_prefix']['origin']['sha256']
         and thread.parent==obj.name and not obj.parent and not [f for f in obj.fields if not f['access']&8],
         'Complete original bootstrap superclass prefix and client Thread Class bytes')
    need(render.fields[4]==dict(name='renderThread', descriptor='Ljava/lang/Thread;', access=10, constant_value=None),
         'Actual original private static renderThread declaration4')
    declarations = {}
    for name, (uid, desc, expected) in METHODS.items():
        index, method = next((i,m) for i,m in enumerate(render.methods) if (m['name'],m['descriptor'])==(name,desc))
        raw = render.code(method)['bytes']; ops = list(I.stream(raw))
        need(records[27944]['method_ids'][index]==uid and raw.hex()==expected, 'Entire original Code and declared UID '+name)
        for op in ops:
            if op['opcode'] in (178,179,180,181,182,183,184,185):
                op['member'] = render.member(op['operand'].get('Constant',op['operand'].get('Interface',{}).get('constant',0)))
        declarations[name] = dict(UID=uid, declared_slot=index, descriptor=desc, access=method['access'],
                                  Code_hex=raw.hex(), Code_bytes=len(raw), Code_SHA256=hashlib.sha256(raw).hexdigest(), instructions=ops)
    query = declarations['isOnRenderThread']['instructions']
    need(query[0]['member']==dict(owner='java/lang/Thread',name='currentThread',descriptor='()Ljava/lang/Thread;',interface=False)
         and query[1]['member']==dict(owner=owner,name='renderThread',descriptor='Ljava/lang/Thread;')
         and query[2]['opcode']==166 and query[2]['operand']==dict(Branch=13), 'Original identity compares Java references, in currentThread-before-static order')
    native_slot, native = next((i,m) for i,m in enumerate(thread.methods) if m['name']=='currentThread')
    need(records[4708]['method_ids'][native_slot]==44098 and native['descriptor']=='()Ljava/lang/Thread;'
         and native['access']==0x109 and thread.code(native) is None, 'Exact original native Thread.currentThread declaration')
    meta, = [ref for key, ref in resolved.items() if key.endswith('runtime-metadata\\index.zip') or key.endswith('runtime-metadata/index.zip')]
    state, = [ref for key, ref in resolved.items() if key.endswith('class-state\\index.zip') or key.endswith('class-state/index.zip')]
    static, = [ref for key, ref in resolved.items() if key.endswith('class-state\\0000.asm') or key.endswith('class-state/0000.asm')]
    types, wanted = {}, {4708, 4591}
    with zipfile.ZipFile(checked(meta)) as z:
        while wanted-types.keys():
            missing = wanted-types.keys(); tokens = [('\"id\":'+str(cid)+',').encode() for cid in missing]
            for line in z.open('types.jsonl'):
                if any(token in line[:35] for token in tokens):
                    row=json.loads(line); types[row['id']]=row
            need(missing<=types.keys(), 'Complete original TYPE dependency closure')
            for cid in missing:
                wanted.update(types[cid]['ancestors'])
                if types[cid]['parent_component'] is not None: wanted.add(types[cid]['parent_component'])
        runtime = [json.loads(line) for line in z.open('runtime.jsonl') if any(('\"type_id\":'+str(cid)+',').encode() in line for cid in (4708,4591))]
    layouts = {4708:packed_layout(thread,4708),4591:packed_layout(obj,4591)}
    need((layouts[4708]['payload_bytes'], layouts[4708]['reference_prefix'])==(145,14) and len(runtime)==2, 'Whole original client Thread layout, not guessed field offsets')
    layout_ref, = [ref for key, ref in resolved.items() if key.endswith('layouts.jsonl')]
    with checked(layout_ref).open(encoding='utf8') as stream:
        actual = next(json.loads(line) for line in stream if json.loads(line)['class_id']==4708)
    need(actual['source_sha256']==records[4708]['origin']['sha256'] and
         actual['candidate']=={'class':4708,**layouts[4708]}, 'Every original Thread field/width/offset equals the complete locked client layout')
    for row in runtime:
        cid=row['type_id']; shape=layouts[cid]
        need(row['tag_symbol']=='boom_layout'+str(cid) and row['kind']==0 and row['shift']==0
             and (row['payload_bytes'],row['reference_prefix'])==(shape['payload_bytes'],shape['reference_prefix'])
             and types[cid]['source_sha256']==hashlib.sha256(blobs[types[cid]['name']]).hexdigest(), 'Original complete TYPE/RTYP/Class/layout identity')
    with zipfile.ZipFile(checked(state)) as z:
        state_row = next(json.loads(line) for line in z.open('classes.jsonl') if json.loads(line)['class_id']==27944)
    need(state_row['source_sha256']==hashlib.sha256(render_blob).hexdigest()
         and state_row['fields'][4]==dict(index=4,name='renderThread',descriptor='Ljava/lang/Thread;',access=10,reference=True,
             declared_storage_bytes=8,constant=None,initial_bits=0,string_constant=None), 'Exact static source directory; reference initially null')
    root_index, color_index, roots, active = None, None, 0, False
    with checked(static).open() as stream:
        for line in stream:
            if line.strip()=='boom_batch_class_roots LABEL QWORD': active=True; continue
            if not active: continue
            if line.startswith('boom_s27944_4 '): root_index=roots
            if line.startswith('boom_s27944_19 '): color_index=roots
            if line.startswith('boom_batch_class_root_count QWORD '):
                need(roots==int(line.split()[-1])==120673, 'Entire original static reference root-bank dimension'); break
            if line.endswith('QWORD ?\n'): roots+=1
    need(root_index==62484 and color_index==62496, 'Original static cell positions derived from complete reference bank')
    runtime_sources = [artifact(ROOT/path) for path in ('native/runtime/thread_registry.asm','native/runtime/thread_natives.asm','native/runtime/vm_thread_bootstrap.asm')]
    return dict(schema='vulkan_java_render_thread_source_slice_v1',namespace=facts['namespace'],
        original_Classes={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in blobs.items()},
        methods=declarations,Thread_currentThread=dict(UID=44098,declared_slot=native_slot,access=native['access'],descriptor=native['descriptor']),
        original_static=dict(owner=27944,declared_slot=4,name='renderThread',descriptor='Ljava/lang/Thread;',access=10,
            symbol='boom_s27944_4',root_bank='boom_batch_class_roots',root_index=root_index,root_bank_cells=roots,
            source=static,instance_FMAP=False,initial_bits=0,production_root_span_admitted=False),
        layouts=layouts,TYPEs=[types[cid] for cid in sorted(types)],runtime_rows=sorted(runtime,key=lambda row:row['type_id']),
        actual_identity_service='boom_threads_current: current FLS record.registry match then Java rootObject40',
        reader_scope='Explicit same-heap exact-platform-Thread identity kernel; not original Java entry/class-init/static-root admission',
        production_client_heap_registry_static_root_bound=False,Java_constructor_assert_getter_executed=False,
        new_Java_IDs=0,GUI_GPU_or_full_game_admitted=False), [artifact(I.__file__),artifact(checked(jar)),thread_ref,object_ref,meta,state,static,
            layout_ref,artifact(ROOT/'src/compiler/hierarchy.rs'),*runtime_sources]


def metadata(contract):
    lines=['.const','ALIGN 8','vrt_readonly_begin LABEL BYTE']
    for row in contract['TYPEs']:
        parent='OFFSET '+label('type',row['parent_component']) if row['parent_component'] is not None else '0'
        ancestors='OFFSET '+label('ancestors',row['id']) if row['ancestors'] else '0'
        lines+=['ALIGN 8',label('type',row['id'])+f" DWORD 054595045h,1,{row['kind']},{row['marker_flags']}",
                f' QWORD {parent},{ancestors}',f" DWORD {len(row['ancestors'])},0"]
        if row['ancestors']: lines += [label('ancestors',row['id'])+' LABEL QWORD']+[' QWORD OFFSET '+label('type',cid) for cid in row['ancestors']]
    for cid, shape in contract['layouts'].items():
        lines+=['ALIGN 8','PUBLIC '+label('layout',cid),label('layout',cid)+f" DWORD 04F424A43h,2\n QWORD {shape['payload_bytes']}\n DWORD {shape['reference_prefix']},{len(shape['fields'])}"]
    lines+=['ALIGN 8','vrt_runtime_rows LABEL BYTE']
    for row in contract['runtime_rows']:
        cid=row['type_id']; lines+=[' QWORD OFFSET '+label('layout',cid)+',OFFSET '+label('type',cid),f' DWORD {cid},0',f" QWORD {row['payload_bytes']}",f" DWORD {row['reference_prefix']},0"]
    lines+=['vrt_identity LABEL BYTE']
    for digest in (M.NAMESPACE,contract['original_Classes']['com/mojang/blaze3d/systems/RenderSystem']['sha256'],M.FACTS_SHA):
        lines+=[' BYTE '+','.join(str(b) for b in bytes.fromhex(digest))]
    lines+=['ALIGN 8','PUBLIC '+PREFIX+'pool_v1',PREFIX+'pool_v1 DWORD 031544A56h,1,128,4708',
        ' QWORD OFFSET '+PREFIX+'heap_cell_v1,OFFSET '+PREFIX+'registry_cell_v1',
        ' QWORD OFFSET '+PREFIX+'static_cell_address_v1,OFFSET vrt_runtime_map',
        ' QWORD OFFSET '+label('type',4708)+',OFFSET '+label('layout',4708),' QWORD OFFSET vrt_identity,OFFSET vrt_readonly_begin',
        ' QWORD OFFSET vrt_readonly_end,OFFSET vrt_writable_begin',' QWORD OFFSET vrt_writable_end,123645',
        ' QWORD 62484,0','vrt_readonly_end LABEL BYTE','.data','ALIGN 8','vrt_writable_begin LABEL BYTE']
    for name in ('heap_cell_v1','registry_cell_v1','static_cell_address_v1'):
        lines+=['PUBLIC '+PREFIX+name,PREFIX+name+' QWORD 0']
    lines+=['vrt_runtime_map DWORD 052545950h,2,2,123645',' QWORD OFFSET vrt_runtime_rows,0,OFFSET vrt_runtime_slots',
            ' DWORD 15,0','vrt_runtime_slots QWORD 16 DUP(0)','vrt_writable_end LABEL BYTE']
    return '\n'.join(lines)+'\n'


def audit(text):
    need(set(re.findall(r'^PUBLIC (\w+)$',text,re.M))==set(EXPORTS)
         and sorted(re.findall(r'^EXTERN (\w+):PROC$',text,re.M))==list(IMPORTS), 'Exact identity public/import scope')
    need(re.findall(r'^(\w+) PROC FRAME$',text,re.M)==[EXPORTS[0]], 'One real identity FRAME')
    guard='\n cmp DWORD PTR [rbx],0\n jne vrt_done\n cmp QWORD PTR [rbx+16],0\n jne vrt_done'
    for name in IMPORTS:
        need(text.count('call '+name)>0 and text.count('call '+name)==text.count('call '+name+guard), 'Both Context guards after every '+name)
    need(text.index('call boom_threads_current') < text.index('mov rsi,QWORD PTR [r14]') < text.index('cmp rdi,rsi')
         and 'cmp rdi,rsi\n sete al\n mov DWORD PTR [rsp+32],eax' in text, 'Only actual Java reference equality can publish true')
    need('cmp QWORD PTR [rsi+8],r13' in text and 'mov edx,20' in text and text.count(' QWORD 0')>=3, 'Same-heap registry and initially unbound bindings')
    need(not re.search(r'\b(?:GetCurrentThreadId|INCLUDE|INCLUDELIB|boom_class_ensure32|boom_object_new|boom_thread_native_dispatch)\b',text), 'No OS-ID identity, hidden inputs, allocation or Java entry substitute')
    return dict(verified=True,exports=list(EXPORTS),imports=list(IMPORTS),FRAME_count=1,
        actual_FLS_Java_oop_comparison=True,no_Java_or_static_writes=True,production_client_binding_admitted=False)


def validate(value):
    proof=json.loads(checked(value).read_bytes())
    need(proof['schema']=='vulkan_java_render_thread_Source_verification_v1' and proof['verified'] and proof['Source_only'] and proof['inputs_before_after_equal'], 'Completed identity Source proof')
    for ref in proof['inputs']: checked(ref)
    facts,_,resolved=M.source_inputs(checked(proof['facts']),checked(proof['retained_inputs']))
    contract,_=project(facts,resolved,checked(proof['Thread_Class']))
    text=TEMPLATE.read_text(encoding='utf8').replace('; @SOURCE_METADATA@',metadata(contract))
    need(json.loads(json.dumps(contract))==json.loads(checked(proof['contract']).read_bytes()) and
         checked(proof['assembly']).read_bytes()==checked(proof['canonical_assembly']).read_bytes()==text.encode() and audit(text)==proof['Source_checks'], 'Complete original methods/metadata/actual+canonical TU replay')
    return proof,contract


def prepare(args):
    out=args.output.resolve();need(out.is_relative_to(ROOT/'.boom') and not out.exists(), 'Fresh ignored identity Source output')
    facts,inputs,resolved=M.source_inputs(args.facts,args.retained_inputs)
    contract,direct=project(facts,resolved,args.thread_class)
    inputs+=direct+[artifact(__file__),artifact(M.__file__),artifact(TEMPLATE),artifact(ABI)]
    text=TEMPLATE.read_text(encoding='utf8');need(text.count('; @SOURCE_METADATA@')==1,'One explicit metadata seam')
    text=text.replace('; @SOURCE_METADATA@',metadata(contract));checks=audit(text)
    abi=json.loads(ABI.read_bytes());need(abi['source_domain']['Thread_CID']==4708 and abi['original_static_field']['root_index']==contract['original_static']['root_index'], 'Exact client ABI and source static root')
    for ref in inputs:checked(ref)
    out.mkdir(parents=True)
    return save(out/'verification.json',dict(schema='vulkan_java_render_thread_Source_verification_v1',verified=True,Source_only=True,
        contract=save(out/'contract.json',contract),assembly=save(out/'actual.asm',text),canonical_assembly=save(out/'canonical.asm',text),
        ABI=artifact(ABI),Source_checks=checks,facts=artifact(args.facts),retained_inputs=artifact(args.retained_inputs),Thread_Class=artifact(args.thread_class),
        inputs=inputs,inputs_before_after_equal=True,ML_LINK_Native_JVM_GPU_executed=False,production_client_binding_admitted=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--thread-class',type=Path,required=True,help='Original client-plan java.base/java/lang/Thread.class; sibling Object.class is also verified')
    p.add_argument('--facts',type=Path,default=ROOT/'.boom/vulkan-client-value-source-v713-a/client-values-facts-a.json')
    p.add_argument('--retained-inputs',type=Path,default=ROOT/'.boom/vulkan-client-value-source-v713-a/retained-inputs-a.json')
    print(json.dumps(prepare(p.parse_args())),flush=True)
