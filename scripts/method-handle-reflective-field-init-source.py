"""Original reflective Field -> MemberName metadata, without target execution.

The linked normal Field Row96 and UFMP Field64 remain the authorities. This
producer adds neither field rows nor RMN objects. Methods, Constructors and null
arguments retain the previous reflective initialization callback unchanged.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT/'native/providers/mhn_reflective_field_init.asm.inc'
POOL = 'boom_mhn_reflective_field_init_pool'
SERVICE = 'boom_mhn_reflective_field_init_service'
ROUTE = 'boom_mhn_accessible_init_external'
OLD_ROUTE = 'boom_mhn_reflective_init_external'
MAGIC = 0x4946484d


def load(name):
    spec = importlib.util.spec_from_file_location('reflective_field_'+name,
                                                 ROOT/'scripts'/(name+'.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


A = load('original-source-delta')
I = load('verify-translation-ir')
U = ROOT/'native/providers/unsafe_reflected_fields.asm.inc'
need = A.require


def project(classes, class_files, layouts, original_fields, normal_fields):
    """Join original class bytes/layouts and the retained full reflection model."""
    wanted = {'java/lang/reflect/Field', 'java/lang/invoke/MemberName',
              'java/lang/invoke/MethodHandleNatives'}
    by_name = {c['name']:c for c in classes}
    need(set(by_name) == wanted and len(classes) == 3, 'Three original core Classes required')
    need(set(class_files) == {c['id'] for c in classes}, 'Exact core Classfile set required')
    raw = {}
    for name, cls in by_name.items():
        origin = cls['origin']; blob = class_files[cls['id']]
        need(origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base'
             and not origin.get('generated') and hashlib.sha256(blob).hexdigest() == origin['sha256'],
             'Original bootstrap Class source differs')
        parsed = I.Source(blob)
        need(parsed.name == name and parsed.access == cls['access'] and
             [{k:f[k] for k in ('name', 'descriptor', 'access')} for f in parsed.fields] == cls['fields']
             and len(parsed.methods) == len(cls['method_ids']), 'Original Class declaration differs')
        raw[name] = parsed
    native = by_name['java/lang/invoke/MethodHandleNatives']
    parsed = raw[native['name']]
    matches = [(uid, m) for uid, m in zip(native['method_ids'], parsed.methods)
               if (m['name'], m['descriptor']) == ('init', '(Ljava/lang/invoke/MemberName;Ljava/lang/Object;)V')]
    need(len(matches) == 1 and matches[0][1]['access'] == 0x108
         and parsed.code(matches[0][1]) is None, 'Exact original MHN.init native required')
    native_uid, native_declaration = matches[0]
    shapes = {r['class_id']:r for r in layouts}
    field = by_name['java/lang/reflect/Field']; member = by_name['java/lang/invoke/MemberName']
    expected = {
        field['id']:[('clazz', 'Ljava/lang/Class;', 8, True), ('slot', 'I', 4, False),
                     ('modifiers', 'I', 4, False), ('type', 'Ljava/lang/Class;', 8, True),
                     ('trustedFinal', 'Z', 1, False)],
        member['id']:[('clazz', 'Ljava/lang/Class;', 8, True), ('method', 'Ljava/lang/invoke/ResolvedMethodName;', 8, True),
                      ('flags', 'I', 4, False)]}
    fields = list(original_fields)
    need(len({r['id'] for r in fields}) == len(fields), 'Duplicate original Field64 ID')
    projected = {}
    for cls in (field, member):
        row = shapes[cls['id']]; shape = row['candidate']
        need(row['diagnostic'] is None and shape and row['source_sha256'] == cls['origin']['sha256'],
             'Original packed layout required')
        values = {}
        for name, desc, width, ref in expected[cls['id']]:
            matches = [f for f in shape['fields'] if f['member']['owner'] == cls['id']
                       and (f['member']['name'], f['member']['descriptor']) == (name, desc)]
            need(len(matches) == 1, 'Original field layout missing: '+name)
            f = matches[0]; declaration = cls['fields'][f['member']['index']]
            originals = [u for u in fields if (u['class_id'], u['field_index']) ==
                         (cls['id'], f['member']['index'])]
            need(len(originals) == 1, 'Original Field64 missing: '+name)
            u = originals[0]
            need(all(u[k] == declaration[k] == f['member'][k] for k in ('name', 'descriptor', 'access'))
                 and u['class_sha256'] == cls['origin']['sha256']
                 and u['storage_bytes'] == f['storage_bytes'] == width
                 and u['reference'] == f['reference'] == ref, 'Original field ABI differs: '+name)
            offset = f['offset']; prefix = shape['reference_prefix']*8
            need(type(offset) is int and offset >= 0 and offset+width <= shape['payload_bytes']
                 and (offset % 8 == 0 and offset+width <= prefix if ref else offset >= prefix),
                 'Original reference/scalar storage range differs')
            values[name] = dict(offset=offset, width=width, reference=ref, field_id=u['id'])
        intervals = [(v['offset'], v['offset']+v['width']) for v in values.values()]
        need(all(max(a, c) >= min(b, d) for i, (a, b) in enumerate(intervals)
                 for c, d in intervals[i+1:]), 'Overlapping original fields')
        projected[cls['name']] = values
    need(normal_fields['schema'] == 1 and normal_fields['row_bytes'] == 96
         and normal_fields['range_bytes'] == 16 and normal_fields['pool_bytes'] == 192
         and normal_fields['field_class'] == field['id']
         and normal_fields['Field_layout'] == shapes[field['id']], 'Retained full normal Field model differs')
    records = normal_fields['records']; ranges = normal_fields['ranges']; digest = hashlib.sha256(); seen = set()
    need(len(ranges) == normal_fields['type_capacity'] and all(r['type_id'] == i for i,r in enumerate(ranges)),
         'Complete original reflection ranges required')
    for index, r in enumerate(records):
        key = r['owner'], r['slot']; rr = ranges[r['owner']]
        need(key not in seen and rr['first'] <= index < rr['first']+rr['count']
             and index == rr['first']+r['slot'], 'Duplicate/out-of-range/non-dense reflection field')
        seen.add(key)
        need(r['modifiers'] == r['access'] & 0x50df and type(r['trusted_final']) is bool
             and r['unavailable'] == (r['field_type'] is None), 'Original field flags/type status differ')
        digest.update(json.dumps([r[k] for k in ('owner','slot','modifiers','field_type','unavailable','trusted_final','UFMP_field')],separators=(',',':')).encode()+b'\n')
    return dict(verified=True, schema='MHFI128_original_Field_v1', ABI=1, bytes=128, magic=MAGIC,
                native=dict(method=native_uid, class_id=native['id'], Class_SHA256=native['origin']['sha256'],
                            name='init', descriptor=native_declaration['descriptor'], access=0x108),
                core_classes={n:dict(class_id=c['id'], source_sha256=c['origin']['sha256']) for n,c in by_name.items()},
                Field_layout=shapes[field['id']], MemberName_layout=shapes[member['id']], fields=projected,
                reflection_type_capacity=normal_fields['type_capacity'], reflection_rows=len(records),
                complete_reflection_key_SHA256=digest.hexdigest(), modifier_mask=0x50df,
                field_kind_flags=0x40000, trusted_final_flag=0x200000, additional_oop_roots=[],
                no_RMN_allocation=True, queried_holder_initialization=False,
                original_name_type_and_resolution_unchanged=True, old_Method_and_Constructor_callback_unchanged=True,
                full_game_ready=False)


def helpers():
    source = U.read_text('utf8')
    begin = source.index('urf_record PROC'); end = source.index('urf_record ENDP', begin)+len('urf_record ENDP')
    original = source[begin:end]; text = original.replace('urf_', 'mfhi_')
    need(text.replace('mfhi_', 'urf_') == original, 'Exact UFMP row helper inverse required')
    return '.const\nmfhi_widths BYTE 1,1,2,2,4,8,4,8,8\n.code\n'+text+'\n', dict(original_SHA256=hashlib.sha256(original.encode()).hexdigest(),namespace_only_inverse=True)


def render(model):
    need(model['verified'] and model['schema'] == 'MHFI128_original_Field_v1'
         and (model['magic'],model['ABI'],model['bytes']) == (MAGIC,1,128)
         and (model['modifier_mask'],model['field_kind_flags'],model['trusted_final_flag']) == (0x50df,0x40000,0x200000)
         and model['additional_oop_roots'] == [], 'Qualified original Field init model required')
    f = model['fields']['java/lang/reflect/Field']; layout = model['Field_layout']['candidate']
    member = model['fields']['java/lang/invoke/MemberName']; ml = model['MemberName_layout']['candidate']
    cid = model['core_classes']['java/lang/reflect/Field']['class_id']
    data = f'''.const
ALIGN 8
PUBLIC {POOL}
{POOL} DWORD 04946484Dh,1,128,0
 QWORD OFFSET boom_mhn_field_pool,OFFSET boom_normal_field_pool,OFFSET boom_layout{cid},0
 DWORD {f['clazz']['offset']},{f['slot']['offset']},{f['modifiers']['offset']},{f['type']['offset']}
 DWORD {f['trustedFinal']['offset']},{layout['payload_bytes']},{layout['reference_prefix']},{cid}
 DWORD 050DFh,040000h,0200000h,0
 DWORD {member['clazz']['offset']},{member['method']['offset']},{member['flags']['offset']},{ml['payload_bytes']}
 DWORD {ml['reference_prefix']},{model['core_classes']['java/lang/invoke/MemberName']['class_id']},0,0
'''
    shared, inverse = helpers(); body = data+shared+KERNEL.read_text('utf8')
    defined = set(re.findall(r'(?m)^\s*(\w+) (?:PROC|LABEL|DWORD|QWORD|BYTE|WORD|EQU)\b', body))
    symbols = set(re.findall(r'\b(?:boom_\w+|mhf_pool_valid|mhf_check_object)\b', body))
    calls = set(re.findall(r'(?m)^\s*(?:call|jmp) (\w+)$', body))
    imports = ''.join('EXTERN '+n+':'+('PROC' if n in calls else 'QWORD' if n == 'boom_heap_ptr' else 'BYTE')+'\n' for n in sorted(symbols-defined))
    return 'option casemap:none\n'+imports+body+'\nEND\n', inverse


def route(source, native_uid):
    need(native_uid == 47021 and source.count('EXTERN '+OLD_ROUTE+':PROC') == 1
         and source.count('OFFSET '+OLD_ROUTE) == 1 and source.count(OLD_ROUTE) == 2,
         'Exact previous MHN.init callback import and sole row required')
    pattern = (r'(?m)^ DWORD '+str(native_uid)+r',\d+,1,1\n'
               r' QWORD OFFSET boom_m'+str(native_uid)+r'_native,OFFSET '+OLD_ROUTE+r',OFFSET boom_trace_method'+str(native_uid)+r'\n')
    need(len(re.findall(pattern, source)) == 1, 'Native callback must be the original init row')
    text = source.replace('EXTERN '+OLD_ROUTE+':PROC', 'EXTERN '+ROUTE+':PROC').replace('OFFSET '+OLD_ROUTE,'OFFSET '+ROUTE)
    need(text.replace(ROUTE,OLD_ROUTE) == source, 'Every other original routing byte must remain exact')
    return text
