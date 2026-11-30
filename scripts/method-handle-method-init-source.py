"""Project original reflective Method metadata for static MHN.init.

The normal-method catalogue, canonical Class mirrors and the existing RMN owner
remain authoritative. No Java is selected or executed, and metadata initialization
does not make a method callable. Constructor initialization stays in its original
callback. Instance methods and Fields retain an explicit unsupported boundary.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tomllib


def installed_root():
    for root in Path(__file__).resolve().parents:
        cargo = root / 'Cargo.toml'
        if cargo.is_file() and (root / 'scripts/verify-translation-ir.py').is_file():
            with cargo.open('rb') as f:
                if tomllib.load(f).get('package', {}).get('name') == 'boom-minecraft':
                    return root
    raise ValueError('Installed compiler root unavailable')


ROOT = installed_root()
POOL = 'boom_mhn_method_init_pool'
MAGIC = 0x494d484d
CORE_NAMES = ('java/lang/reflect/Method', 'java/lang/invoke/MemberName',
              'java/lang/invoke/ResolvedMethodName', 'java/lang/invoke/MethodHandle',
              'java/lang/invoke/VarHandle')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def project(*, classes, class_files, method_layout, original_fields,
            type_capacity, method_capacity, source_epoch, namespace_token):
    """Join a small set of locked original Classfiles and actual layout facts.

    classes contains the five CORE_NAMES original records; class_files maps their
    numeric IDs to raw Classfile bytes. Layout/Field64 records are explicit inputs
    from the same namespace. Existing NMTH/MHRM pool and object admission is a
    separate caller obligation; this function never fabricates or copies rows.
    """
    require(type(type_capacity) is int and type(method_capacity) is int and
            0 < type_capacity < 2**32 and 0 < method_capacity < 2**32,
            'Explicit current type/method capacities required')
    require(all(type(v) is int and 0 < v < 2**64 for v in (source_epoch, namespace_token)),
            'Explicit source epoch and namespace required')
    classes = list(classes)
    require(len(classes) == len(CORE_NAMES) and len({c['id'] for c in classes}) == len(classes),
            'Five unique original core Class identities required')
    by_name = {c['name']: c for c in classes}
    require(set(by_name) == set(CORE_NAMES), 'Original Method/MemberName/RMN/MH/VarHandle Classes required')
    require(set(class_files) == {c['id'] for c in classes}, 'Exact original Classfile set required')
    I = module('method_init_original_IR', 'verify-translation-ir.py')
    F = module('method_init_original_annotations', 'verify-batch-frames.py')
    originals = {}; all_uids = set(); sigpoly = []; sigpoly_facts = []
    for cls in classes:
        ident = cls['id']; origin = cls['origin']; raw = class_files[ident]
        require(type(ident) is int and 0 <= ident < type_capacity and
                origin['loader'] == 'bootstrap' and origin['source_id'] == 'jdk:java.base' and
                not origin.get('generated'), 'Original bootstrap java.base Class required')
        require(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == origin['sha256'],
                'Original Class SHA differs')
        source = I.Source(raw); owner, annotated = F.original_methods(raw)
        require(source.name == owner == cls['name'] and source.access == cls['access'],
                'Original Class name/access differs')
        require([(r['name'], r['descriptor'], r['access']) for r in source.fields] ==
                [(r['name'], r['descriptor'], r['access']) for r in cls['fields']],
                'Original Class field declarations differ')
        ids = cls['method_ids']
        require(len(ids) == len(source.methods) == len(annotated) and
                all(type(v) is int and 0 <= v < method_capacity for v in ids) and
                len(set(ids)) == len(ids) and not (set(ids) & all_uids),
                'Duplicate or invalid original Method UID')
        if ids:
            require(ids == list(range(ids[0], ids[0]+len(ids))), 'Original Class method interval differs')
        all_uids.update(ids); originals[ident] = source
        for slot, (uid, declaration, annotation) in enumerate(zip(ids, source.methods, annotated)):
            require(all(declaration[k] == annotation[k] for k in ('name', 'descriptor', 'access')),
                    'Original annotation declaration differs')
            if 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;' not in annotation['annotations']:
                continue
            require(cls['name'] in ('java/lang/invoke/MethodHandle', 'java/lang/invoke/VarHandle') and
                    declaration['access'] & 0x180 == 0x180 and source.code(declaration) is None,
                    'Only original native varargs MH/VarHandle sigpoly declarations may stay unresolved')
            sigpoly.append(uid)
            sigpoly_facts.append(dict(method=uid, holder=ident, declared_slot=slot,
                name=declaration['name'], descriptor=declaration['descriptor'], access=declaration['access'],
                annotations=annotation['annotations'], Class_SHA256=origin['sha256']))
    method = by_name['java/lang/reflect/Method']; mid = method['id']
    rmn = by_name['java/lang/invoke/ResolvedMethodName']
    require(originals[rmn['id']].fields == [], 'RMN must remain the original zero-field Class')
    require(method_layout['class'] == mid and type(method_layout['payload_bytes']) is int and
            type(method_layout['reference_prefix']) is int and
            method_layout['payload_bytes'] >= method_layout['reference_prefix']*8,
            'Original Method packed normal layout required')
    fields = list(original_fields)
    require(len({r['id'] for r in fields}) == len(fields), 'Duplicate original Field64 ID')
    expected = (('clazz', 'Ljava/lang/Class;', 8, True), ('slot', 'I', 4, False),
                ('modifiers', 'I', 4, False), ('root', 'Ljava/lang/reflect/Method;', 8, True))
    projected = {}
    for name, desc, width, reference in expected:
        declarations = [(i, r) for i, r in enumerate(method['fields'])
                        if (r['name'], r['descriptor']) == (name, desc)]
        require(len(declarations) == 1, 'Original Method field declaration missing: '+name)
        slot, declaration = declarations[0]
        shapes = [r for r in method_layout['fields'] if r['member']['owner'] == mid and
                  r['member']['index'] == slot]
        records = [r for r in fields if r['class_id'] == mid and r['field_index'] == slot]
        require(len(shapes) == len(records) == 1, 'Original layout/Field64 declaration missing: '+name)
        shape, record = shapes[0], records[0]
        require(all(shape['member'][k] == value for k, value in
                    (('name', name), ('descriptor', desc), ('access', declaration['access']))) and
                all(record[k] == value for k, value in (('name', name), ('descriptor', desc),
                    ('access', declaration['access']), ('class_sha256', method['origin']['sha256']))),
                'Original Method field source differs: '+name)
        require(shape['storage_bytes'] == record['storage_bytes'] == width and
                shape['reference'] == record['reference'] == reference and
                type(shape['offset']) is int and shape['offset'] >= 0 and
                shape['offset']+width <= method_layout['payload_bytes'], 'Original field width/ref/offset differs')
        if reference:
            require(shape['offset'] % 8 == 0 and shape['offset']+8 <= method_layout['reference_prefix']*8,
                    'Original reference field outside GC prefix')
        else:
            require(shape['offset'] >= method_layout['reference_prefix']*8,
                    'Original scalar field overlaps GC prefix')
        require(type(record['address_map']) is int and record['address_map'] >= 0,
                'Original Method FMAP unavailable')
        projected[name] = dict(offset=shape['offset'], width=width, reference=reference,
                               field_id=record['id'], FMAP_symbol='boom_field_map'+str(record['address_map']))
    intervals = [(r['offset'], r['offset']+r['width']) for r in projected.values()]
    require(all(max(a, c) >= min(b, d) for i, (a, b) in enumerate(intervals)
                for c, d in intervals[i+1:]), 'Original Method field offsets overlap')
    return dict(schema='MHMI96_v1_original_source', ABI=1, bytes=96, magic=MAGIC,
        core_classes={name:dict(class_id=cls['id'], source_sha256=cls['origin']['sha256'])
                      for name, cls in by_name.items()}, Method_layout=method_layout, fields=projected,
        type_capacity=type_capacity, method_capacity=method_capacity,
        source_epoch=source_epoch, namespace_token=namespace_token,
        signature_polymorphic_UIDs=sorted(sigpoly), signature_polymorphic_declarations=sigpoly_facts,
        recognized_modifier_mask=0x1dff,
        symbols=dict(pool=POOL, MHRM='boom_mhn_method_pool', NMTH='boom_normal_method_pool',
                     Method_layout='boom_layout'+str(mid)),
        metadata_only=True, new_oop_roots=[], target_holder_initialized=False,
        original_Constructor_callback_unchanged=True, nonstatic_and_Field_supported=False,
        original_name_type_resolution_preserved=True)


def render_rom(model):
    require((model['schema'], model['magic'], model['ABI'], model['bytes']) ==
            ('MHMI96_v1_original_source', MAGIC, 1, 96), 'Unknown Method-init ROM ABI')
    require(model['recognized_modifier_mask'] == 0x1dff and model['new_oop_roots'] == [] and
            model['metadata_only'] is True and model['target_holder_initialized'] is False,
            'Method metadata-only publication contract differs')
    symbols = model['symbols']; fields = model['fields']; ids = model['signature_polymorphic_UIDs']
    require(symbols == dict(pool=POOL, MHRM='boom_mhn_method_pool', NMTH='boom_normal_method_pool',
                Method_layout='boom_layout'+str(model['core_classes']['java/lang/reflect/Method']['class_id'])),
            'Existing Method runtime namespace differs')
    require(ids == sorted(set(ids)) and all(type(v) is int and 0 <= v < model['method_capacity'] for v in ids),
            'Signature-polymorphic UID list differs')
    require(ids == sorted(r['method'] for r in model['signature_polymorphic_declarations']),
            'Signature-polymorphic source declarations differ')
    label = POOL+'_sigpoly'
    text = 'option casemap:none\n'
    text += ''.join('EXTERN '+symbols[k]+':BYTE\n' for k in ('MHRM', 'NMTH', 'Method_layout'))
    text += '.const\nALIGN 8\nPUBLIC '+POOL+'\n'+POOL+' DWORD 0494D484Dh,1,96,0\n'
    text += ' QWORD OFFSET '+symbols['MHRM']+',OFFSET '+symbols['NMTH']+',OFFSET '+symbols['Method_layout']+',0\n'
    text += ' DWORD '+','.join(str(fields[n]['offset']) for n in ('clazz','slot','modifiers','root'))
    text += ','+str(model['core_classes']['java/lang/reflect/Method']['class_id'])+',0\n'
    text += ' QWORD '+('OFFSET '+label if ids else '0')+'\n DWORD '+str(len(ids))+',7679\n QWORD 0\n'
    if ids:
        text += 'ALIGN 4\n'+label+' LABEL DWORD\n'
        for i in range(0, len(ids), 16):
            text += ' DWORD '+','.join(map(str, ids[i:i+16]))+'\n'
    return (text+'END\n').encode()


def shared_helpers(source):
    """Namespace-only copies of existing checked helpers; reject any other edit."""
    result = []; inverses = []
    for name in ('mhmm_pool_valid','mhmm_check_object','mhmm_class_source_ok'):
        begin = source.index(name+' PROC'); end = source.index(name+' ENDP',begin)+len(name+' ENDP')
        original = source[begin:end]; projected = original.replace('mhmm_', 'mhmi_')
        require(projected.replace('mhmi_', 'mhmm_') == original, 'Original shared helper inverse differs')
        result.append(projected)
        inverses.append(dict(name=name, original_SHA256=hashlib.sha256(original.encode()).hexdigest(),
                             exact_source_inverse=True))
    return '\n\n'.join(result)+'\n', inverses


def render_runtime(model, *, fragment=None, original_helpers=None):
    """Render one new code/ROM unit; do not rebuild the old ctor or RMN owner."""
    if fragment is None:
        fragment = (ROOT/'native/providers/mhn_method_init.asm.inc').read_text(encoding='utf-8')
    if original_helpers is None:
        original_helpers = (ROOT/'native/providers/mhn_static_method_resolve.asm.inc').read_text(encoding='utf-8')
    require(isinstance(fragment, str) and 'boom_mhn_reflective_init_external PROC FRAME' in fragment,
            'Explicit reflective Method init fragment required')
    rom = render_rom(model).decode(); require(rom.endswith('END\n'), 'ROM terminator differs')
    embedded = rom[:-4]; require(embedded+'END\n' == rom, 'ROM source inverse differs')
    helpers, inverse = shared_helpers(original_helpers)
    procs = {'boom_heap_contains','boom_object_check','boom_java_class_typeid','boom_class_ensure32',
             'boom_object_new','boom_mhn_method_owner_enter','boom_mhn_method_owner_leave',
             'boom_mhn_method_owner_intern','boom_mhn_constructor_init_external',
             'boom_mhn_method_scratch_acquire','boom_mhn_method_scratch_set','boom_mhn_method_scratch_release'}
    imports = ''.join('EXTERN '+n+':PROC\n' for n in sorted(procs))+'EXTERN boom_heap_ptr:BYTE\n'
    assembly = 'OPTION CASEMAP:NONE\n'+imports+embedded+'\n.code\n'+helpers+'\n'+fragment+'\nEND\n'
    return assembly, dict(shared_helpers=inverse, standalone_ROM_source_inverse=True,
        original_Constructor_callback='boom_mhn_constructor_init_external',
        original_Constructor_and_owner_sources_changed=False,
        inputs_strongly_rooted_across_RMN_initialization_callback=True,
        scratch_pair_uses_existing_owner_root_bank=True, additional_oop_roots=[])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); output = args.output.resolve()
    require(any(output.is_relative_to(ROOT/n) for n in ('.boom','target','dist')) and not output.exists(),
            'Fresh ignored project output required')
    model = json.loads(args.model.read_text(encoding='utf-8'))
    text, inverse = render_runtime(model)
    output.mkdir()
    (output/'actual.asm').write_text(text,encoding='utf-8',newline='\n')
    (output/'source-inverse.json').write_text(json.dumps(inverse,indent=2)+'\n',encoding='utf-8')


if __name__ == '__main__':
    main()
