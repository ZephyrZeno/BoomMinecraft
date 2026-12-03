"""Source-owned client ColorModulator float[4] reader; no native execution."""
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
spec = importlib.util.spec_from_file_location('vulkan_color_shared_client_Source', ROOT/'scripts/vulkan_java_matrix_source.py')
M = importlib.util.module_from_spec(spec); sys.modules[spec.name] = M; spec.loader.exec_module(M)
artifact, checked, module, need, save = M.artifact, M.checked, M.module, M.need, M.save
TEMPLATE = ROOT/'native/providers/vulkan_java_color_read_v1.asm.inc'
ABI = ROOT/'native-config/vulkan_java_color_abi.json'
PREFIX = 'boom_vulkan_java_color_'
EXPORTS = (PREFIX+'read_v1', PREFIX+'pool_v1', PREFIX+'heap_cell_v1')
IMPORTS = ('boom_array_length','boom_array_load','boom_heap_contains','boom_runtime_type')


def project(facts, resolved):
    need(facts['namespace']['input_fingerprint'] == M.NAMESPACE and facts['namespace']['side'] == 'client', 'Exact locked client namespace, never server offsets')
    color = facts['shaderColor']; owner = 'com/mojang/blaze3d/systems/RenderSystem'
    I = module('vulkan_color_original_Class', ROOT/'scripts/verify-translation-ir.py')
    archive_ref = facts['original_Classes'][owner]['archive']
    with zipfile.ZipFile(checked(archive_ref)) as archive:
        blobs = {name:archive.read(name+'.class') for name in (owner,'gfn')}
    classes = {name:I.Source(raw) for name,raw in blobs.items()}
    for name,raw in blobs.items():
        need(hashlib.sha256(raw).hexdigest() == facts['original_Classes'][name]['Class']['sha256'] and classes[name].name == name, 'Original complete client Class bytes')
    cls = classes[owner]
    field = cls.fields[color['declared_slot']]
    need(field == dict(name='shaderColor',descriptor='[F',access=26,constant_value=None) and color['static'] and not color['has_instance_FMAP'], 'Original private static final array, not an instance field offset')
    getter = cls.methods[color['actual_getter']['declared_slot']]
    code = cls.code(getter)['bytes']; ops = list(I.stream(code))
    need((getter['name'],getter['descriptor'],getter['access']) == ('getShaderColor','()[F',9) and
        hashlib.sha256(code).hexdigest() == color['actual_getter']['Code']['sha256'] and [o['opcode'] for o in ops] == [184,178,176] and
        cls.member(ops[0]['operand']['Constant']) == dict(owner=owner,name='assertOnRenderThread',descriptor='()V',interface=False) and
        cls.member(ops[1]['operand']['Constant']) == dict(owner=owner,name='shaderColor',descriptor='[F'), 'Original assert/getstatic/areturn getter, full Code identity')
    init = next(m for m in cls.methods if m['name']=='<clinit>')
    init_code = cls.code(init)['bytes']; init_ops = list(I.stream(init_code))
    stores = [j for j,o in enumerate(init_ops) if o['opcode']==179 and cls.member(o['operand']['Constant']) == dict(owner=owner,name='shaderColor',descriptor='[F')]
    need(len(stores)==1, 'One original static shaderColor assignment')
    j = stores[0]; creation = init_ops[j-18:j+1]
    expected = [7,188] + [op for lane in range(4) for op in (89,3+lane,12,81)] + [179]
    need([o['opcode'] for o in creation] == expected and creation[1]['operand'] == dict(PrimitiveArray=6), 'Original clinit really creates length4 float array and initializes four lanes')
    entry = facts['gfn']['original_entry']; gfn = classes['gfn']; method = gfn.methods[entry['declared_slot']]
    gcode = gfn.code(method)['bytes']; gops = {o['pc']:o for o in I.stream(gcode)}
    need(hashlib.sha256(gcode).hexdigest() == entry['Code']['sha256'] and gops[80]['opcode']==184 and gops[83]['opcode']==182 and
        gfn.member(gops[80]['operand']['Constant']) == dict(owner=owner,name='getShaderColor',descriptor='()[F',interface=False) and
        gfn.member(gops[83]['operand']['Constant']) == dict(owner='faz',name='a',descriptor='([F)V',interface=False), 'Original gfn ColorModulator getter-to-array-upload provenance')
    meta_ref, = [value for key,value in resolved.items() if key.endswith('runtime-metadata\\index.zip') or key.endswith('runtime-metadata/index.zip')]
    direct = color['float_array_TYPE']; wanted = {direct['id'],direct['parent_component']}
    with zipfile.ZipFile(checked(meta_ref)) as archive:
        with archive.open('types.jsonl') as stream:
            types = [json.loads(line) for line in stream if any(('"id":'+str(cid)+',').encode() in line[:35] for cid in wanted)]
        with archive.open('runtime.jsonl') as stream:
            runtime = [json.loads(line) for line in stream if ('"type_id":'+str(direct['id'])+',').encode() in line]
    byid = {row['id']:row for row in types}
    need(set(byid)==wanted and byid[60282]==direct and byid[123642]['kind']==0 and byid[123642]['name']=='F' and
        len(runtime)==1 and runtime[0]==color['float_array_RTYP'], 'Exact actual client [F/primitiveF TYPE closure and RTYP row')
    need((runtime[0]['primitive_tag'],runtime[0]['reference_prefix'],runtime[0]['kind'],runtime[0]['shift']) == (262,0,1,2) and
        color['array_length_required']==4 and color['lane_bytes']==4, 'Genuine primitive float storage and exact4/16B contract')
    contract = dict(schema='vulkan_java_color_source_slice_v1', namespace=facts['namespace'], uniform='ColorModulator',
        output_lane_order=[0,1,2,3],output_bytes=16,existing_667_input_offset=144,
        TYPEs=sorted(types,key=lambda row:row['id']),runtime_row=runtime[0],
        original_Classes={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in blobs.items()},
        original_static_field=dict(client_ClassID=color['client_ClassID'],declared_slot=color['declared_slot'],**field,static_symbol=color['static_cell']),
        original_getter=dict(**color['actual_getter'],Code_hex=code.hex(),instructions=ops),
        original_array_creation=dict(Code_sha256=hashlib.sha256(init_code).hexdigest(),instructions=creation,length=4,kind=6,bytes=16),
        original_color_call=dict(gfn_UID=entry['client_method_UID'],gfn_slot=entry['declared_slot'],Code_sha256=hashlib.sha256(gcode).hexdigest(),getter_PC=80,setter_PC=83),
        static_root_provenance=color['original_static_root_bank'],no_new_Java_IDs=True,no_server_offsets=True,
        getter_or_render_thread_or_static_root_admitted=False,original_Java_executed=False,GUI_or_Vulkan_admitted=False)
    return contract,[artifact(I.__file__),artifact(checked(archive_ref)),meta_ref]


def metadata(contract):
    def name(cid): return PREFIX+'type_'+str(cid)+'_v1'
    lines=['.const','ALIGN 8','vjc_readonly_begin LABEL BYTE']
    for row in contract['TYPEs']:
        need(not row['ancestors'], 'This exact primitive-array closure has no ancestor array')
        parent='OFFSET '+name(row['parent_component']) if row['parent_component'] is not None else '0'
        lines += ['ALIGN 8',name(row['id'])+f" DWORD 054595045h,1,{row['kind']},{row['marker_flags']}",f' QWORD {parent},0',' DWORD 0,0']
    row=contract['runtime_row']
    lines += ['ALIGN 8','vjc_runtime_row LABEL BYTE',f" QWORD {row['primitive_tag']},OFFSET {name(row['type_id'])}",
        f" DWORD {row['type_id']},{row['kind']}",f" QWORD {row['payload_bytes']}",f" DWORD {row['reference_prefix']},{row['shift']}",
        'vjc_source_identity LABEL BYTE']
    for digest in (M.NAMESPACE,contract['original_Classes']['com/mojang/blaze3d/systems/RenderSystem']['sha256'],M.FACTS_SHA):
        lines += [' BYTE '+','.join(str(b) for b in bytes.fromhex(digest))]
    lines += ['ALIGN 8','PUBLIC '+PREFIX+'pool_v1',PREFIX+'pool_v1 DWORD 031434A56h,1,128,4',
        ' QWORD OFFSET '+PREFIX+'heap_cell_v1,OFFSET vjc_runtime_map',
        ' QWORD OFFSET '+name(row['type_id'])+',OFFSET vjc_source_identity',
        ' QWORD OFFSET vjc_readonly_begin,OFFSET vjc_readonly_end',
        ' QWORD OFFSET vjc_writable_begin,OFFSET vjc_writable_end',
        f" DWORD {contract['namespace']['type_capacity']},{row['type_id']},{row['primitive_tag']},6",' DWORD 4,4',' QWORD 0,0,0',
        'vjc_readonly_end LABEL BYTE','.data','ALIGN 8','vjc_writable_begin LABEL BYTE','PUBLIC '+PREFIX+'heap_cell_v1',PREFIX+'heap_cell_v1 QWORD 0',
        f"vjc_runtime_map DWORD 052545950h,2,1,{contract['namespace']['type_capacity']}",
        ' QWORD OFFSET vjc_runtime_row,0,OFFSET vjc_runtime_slots',' DWORD 15,0','vjc_runtime_slots QWORD 16 DUP(0)','vjc_writable_end LABEL BYTE']
    return '\n'.join(lines)+'\n'


def audit(text):
    need(re.findall(r'^PUBLIC (\w+)$',text,re.M)==[EXPORTS[1],EXPORTS[2],EXPORTS[0]],'Exactly owned pool/heap-cell/reader exports')
    need(sorted(re.findall(r'^EXTERN (\w+):PROC$',text,re.M))==list(IMPORTS),'Exactly four real ASM validation/array imports')
    need(re.findall(r'^(\w+) PROC(?: PRIVATE)? FRAME$',text,re.M)==[EXPORTS[0]] and
        re.findall(r'^(\w+) PROC[^\n]*$',text,re.M)==[EXPORTS[0]],'One actual public FRAME, no accidental default-public helpers')
    guard='\n cmp DWORD PTR [rbx],0\n jne vjc_done\n cmp QWORD PTR [rbx+16],0\n jne vjc_done'
    for name in IMPORTS: need('call '+name+guard in text,'Full first Context guard after '+name)
    need('call boom_array_length'+guard+'\n cmp rax,4\n jne vjc_bad' in text and
        'mov r8d,6\n mov r9,rbx\n call boom_array_load' in text and 'cmp r14d,4\n jb vjc_lane' in text,'Exact length4 and four primitive float loads')
    need(not re.search(r'^\s*(?:movss|movaps|movups|addss|mulss|subss|divss|fld|fst|INCLUDE|INCLUDELIB)\b',text,re.M|re.I),'No FP/finite/clamp or hidden dependency')
    copy=text.index(' mov QWORD PTR [rdi],rax')
    need(text.index('cmp r14d,4')<copy and text.count(' mov QWORD PTR [rdi],rax')==text.count(' mov QWORD PTR [rdi+8],rax')==1,'Only completed private capture can publish16B')
    need('cmp QWORD PTR [rbx+16],0'+guard.split('cmp QWORD PTR [rbx+16],0')[1] in text,'Whole pending QWORD guard exists')
    return dict(verified=True,exports=list(EXPORTS),imports=list(IMPORTS),FRAME_count=1,private_capture_bytes=16,
        exact_array_length=4,raw_32bit_lanes=True,static_getter_or_thread_called=False,FP_or_clamp=False)


def validate(source_ref):
    proof=json.loads(checked(source_ref).read_bytes())
    need(proof['schema']=='vulkan_java_color_Source_verification_v1' and proof['verified'] and proof['Source_only'] and proof['inputs_before_after_equal'],'Frozen color Source proof')
    for value in proof['inputs']: checked(value)
    facts,_,resolved=M.source_inputs(checked(proof['facts']),checked(proof['retained_inputs']))
    contract,_=project(facts,resolved)
    text=TEMPLATE.read_text(encoding='utf8').replace('; @SOURCE_METADATA@',metadata(contract))
    need(json.loads(json.dumps(contract))==json.loads(checked(proof['contract']).read_bytes()) and
        checked(proof['assembly']).read_bytes()==checked(proof['canonical_assembly']).read_bytes()==text.encode() and audit(text)==proof['Source_checks'], 'Complete raw-Class/TYPE/RTYP/whole actual+canonical Source replay')
    return proof,contract


def prepare(args):
    output=args.output.resolve();need(output.is_relative_to(ROOT/'.boom') and not output.exists(),'Fresh project ignored Source output')
    facts,inputs,resolved=M.source_inputs(args.facts,args.retained_inputs)
    contract,direct=project(facts,resolved)
    inputs += direct+[artifact(__file__),artifact(M.__file__),artifact(TEMPLATE),artifact(ABI)]
    text=TEMPLATE.read_text(encoding='utf8');need(text.count('; @SOURCE_METADATA@')==1,'One explicit Source metadata seam')
    text=text.replace('; @SOURCE_METADATA@',metadata(contract));checks=audit(text)
    need(json.loads(ABI.read_bytes())['source_domain']['float_array_TYPE']==contract['runtime_row']['type_id'],'Exact ABI/client cohort')
    for value in inputs:checked(value)
    output.mkdir(parents=True)
    cref=save(output/'contract.json',contract);aref=save(output/'actual.asm',text);bref=save(output/'canonical.asm',text)
    return save(output/'verification.json',dict(schema='vulkan_java_color_Source_verification_v1',verified=True,Source_only=True,
        contract=cref,assembly=aref,canonical_assembly=bref,ABI=artifact(ABI),Source_checks=checks,
        facts=artifact(args.facts),retained_inputs=artifact(args.retained_inputs),inputs=inputs,inputs_before_after_equal=True,
        ML_LINK_Native_JVM_GPU_executed=False,getter_static_root_or_render_thread_admitted=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--facts',type=Path,default=ROOT/'.boom/vulkan-client-value-source-v713-a/client-values-facts-a.json')
    p.add_argument('--retained-inputs',type=Path,default=ROOT/'.boom/vulkan-client-value-source-v713-a/retained-inputs-a.json')
    p.add_argument('--output',type=Path,required=True)
    print(json.dumps(prepare(p.parse_args())),flush=True)
