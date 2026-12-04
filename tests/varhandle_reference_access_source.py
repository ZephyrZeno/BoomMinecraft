"""Re-read original classes and reject mismatched reference-access bindings.

The inputs are the ignored original-Class projection and compiled Source pair.
No game, JVM, compiler or native service is executed by this test.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def check(value, message):
    if not value:
        raise ValueError(message)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    api = load('reference_access_source_test', ROOT / 'scripts/varhandle-reference-access-source.py')
    archives = load('reference_access_original_archive_test', ROOT / 'scripts/original-source-delta.py')
    inputs = {}

    def pin(path):
        row = artifact(path)
        inputs[row['path'].casefold()] = row
        return Path(row['path'])

    def read(row):
        archives.checked(row)
        pin(row['path'])
        return json.loads(Path(row['path']).read_bytes())

    for path in (__file__, sys.executable, api.__file__, archives.__file__, api.KERNEL,
                 ROOT / 'scripts/verify-translation-ir.py', ROOT / 'scripts/verify-batch-frames.py'):
        pin(path)
    intake = json.loads(pin(args.inspection).read_bytes())
    model = json.loads(pin(args.model).read_bytes())
    selection, summary = read(intake['source']), read(intake['summary'])
    classes = [json.loads(line) for line in pin(archives.checked(intake['classes'])).open(encoding='utf8')]
    originals = {}

    def original(cid):
        if cid not in originals:
            cls = classes[cid]
            check(cls['id'] == cid, 'Original dense Class identity')
            blob, backing = archives.original_class(summary, cls)
            for row in backing:
                archives.checked(row)
                pin(row['path'])
            originals[cid] = (cls, blob)
        return originals[cid]

    facts = {r['Class']['name']: r for r in intake['facts']}
    holder, enum = (facts[n]['Class'] for n in ('java/lang/invoke/VarHandle', 'java/lang/invoke/VarHandle$AccessMode'))
    holder_blob, enum_blob = original(holder['id'])[1], original(enum['id'])[1]
    modes = api.modes(holder, holder_blob, enum, enum_blob)
    check(modes == model['operations'], 'All eight modes from native annotations and real enum constructor Code')
    passed = ['all_eight_original_modes_and_ordinals']
    rejected = []

    def reject(name, operation):
        try:
            operation()
        except ValueError:
            rejected.append(name)
            return
        raise ValueError('Unexpected acceptance: ' + name)

    unprovided = {r['label'] for r in model['sites']}
    coordinates = {}
    for row in model['sites']:
        cls = classes[row['caller_class']]
        for descriptor, ident in zip(row['arguments'], (row['receiver_type'], row['value_or_return_type'])):
            coordinates[cls['origin']['loader'], descriptor] = ident
        if row['result'] != 'V':
            coordinates[cls['origin']['loader'], row['result']] = row['value_or_return_type']
    resolve = lambda loader, descriptor: coordinates[loader, descriptor]
    actual = []
    for cid in sorted({r['caller_class'] for r in model['sites']}):
        cls, blob = original(cid)
        actual.extend(api.sites(cls, blob, selection, modes, resolve, unprovided))
    check(actual == model['sites'] and len(actual) == 25, 'Every original CP, Code occurrence and nominal type retained')
    check(any(r['label'] == 'boom_batch_call_6839_13_182' for r in actual), 'Real stopped Node constructor included')
    passed.append('all_25_original_shared_CP_sites_and_selected_Code')
    first = model['sites'][0]
    cls, blob = original(first['caller_class'])
    check(api.sites(cls, blob, selection, modes, resolve, set()) == [], 'Already provided CP sites excluded')
    passed.append('provided_site_exclusion')
    dispatch = model['dispatch']
    for row in dispatch:
        target = row['original_target']
        owner = facts[target['owner']]['Class']
        parsed = api.original(*original(owner['id']))
        check(api.provided(owner, parsed, target['name'], target['descriptor'], selection) == target,
              'Dispatch retains exact original static Java implementation')
    passed.append('all_12_original_static_Java_dispatch_targets')

    fields, maps = {}, {}
    for row in dispatch:
        for field in row['source_fields'].values():
            member, unsafe = field['physical']['member'], field['UFMP']
            original(member['owner'])
            fields[member['owner'], member['index']] = unsafe
            maps.setdefault(unsafe['address_map'], dict(reference=field['physical']['reference'], rows=[]))
            entries = maps[unsafe['address_map']]['rows']
            if field['FMAP_receiver'] not in entries:
                entries.append(field['FMAP_receiver'])
    for name in (api.READ_ONLY, api.READ_WRITE):
        fact = facts[name]
        projected = api.family(*original(fact['Class']['id']), fact['layout'], originals, fields, maps)
        expected = next(r for r in dispatch if r['runtime_class'] == fact['Class']['id'])
        check(projected['fields'] == expected['source_fields'] and projected['layout'] == expected['layout'],
              'Inherited original declaration, physical layout and field-address table agree')
    passed.append('both_normal_families_and_all_inherited_field_bindings')

    snapshot = copy.deepcopy(model)
    emitted = api.render(model)
    check(model == snapshot, 'Renderer preserves caller model')
    for role, path in (('sites', args.compiled_sites), ('runtime', args.compiled_runtime)):
        check(emitted[role].encode('utf8') == pin(path).read_bytes(), 'Whole compiled assembly Source equality: ' + role)
    check('boom_varhandle_reference_access_dispatch LABEL BYTE' in emitted['runtime'], 'Data dispatch label distinct from code loop')
    passed.append('whole_compiled_Source_pair_and_immutable_input')
    valid = [
        ('(Ljava/lang/Object;)Ljava/lang/Object;', False, (['Ljava/lang/Object;'], 'Ljava/lang/Object;')),
        ('([I)V', False, (['[I'], 'V')),
        ('([[Ljava/lang/Object;)[[I', False, (['[[Ljava/lang/Object;'], '[[I')),
        ('(Ljava/lang/Object;[J)V', True, (['Ljava/lang/Object;', '[J'], 'V')),
    ]
    for descriptor, write, expected in valid:
        check(api.shape(descriptor, write) == expected, 'Reference/array/void shape ' + descriptor)
    for descriptor, write in (('(I)Ljava/lang/Object;', False), ('(Ljava/lang/Object;)I', False),
                              ('(Ljava/lang/Object;I)V', True), ('(Ljava/lang/Object;)V', True),
                              ('(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;', True),
                              ('(Ljava/lang/Object;I)Ljava/lang/Object;', False)):
        check(api.shape(descriptor, write) is None, 'Primitive/indexed/arity/result shapes deferred')
    passed.append('reference_array_void_and_deferred_primitive_indexed_shapes')

    changed = bytearray(blob)
    changed[-1] ^= 1
    reject('changed_original_Class', lambda: api.original(cls, bytes(changed)))
    foreign = copy.deepcopy(holder)
    foreign['origin']['loader'] = 'application'
    reject('wrong_mode_loader', lambda: api.modes(foreign, holder_blob, enum, enum_blob))
    annotation = b'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'
    check(holder_blob.count(annotation) == 1, 'Unique real native annotation')
    changed = holder_blob.replace(annotation, annotation.replace(b'$P', b'$X'))
    changed_holder = copy.deepcopy(holder)
    changed_holder['origin']['sha256'] = hashlib.sha256(changed).hexdigest()
    reject('missing_real_polymorphic_annotation', lambda: api.modes(changed_holder, changed, enum, enum_blob))
    check(enum_blob.count(b'getVolatile') == 1, 'Unique real enum mode name')
    changed_enum = enum_blob.replace(b'getVolatile', b'getVolatilx')
    changed_class = copy.deepcopy(enum)
    changed_class['origin']['sha256'] = hashlib.sha256(changed_enum).hexdigest()
    reject('changed_enum_constructor_mode', lambda: api.modes(holder, holder_blob, changed_class, changed_enum))
    target = dispatch[0]['original_target']
    owner, owner_blob = original(facts[target['owner']]['Class']['id'])
    raw = api.original(owner, owner_blob)
    wrong_method = dict(selection['selected_methods'][str(target['uid'])], code_sha256='0' * 64)
    wrong = dict(selection, selected_methods=dict(selection['selected_methods'], **{str(target['uid']): wrong_method}))
    reject('selected_Code_digest_changed', lambda: api.provided(owner, raw, target['name'], target['descriptor'], wrong))
    bodies = dict(selection['selected_function_sha256'])
    bodies.pop(target['symbol'] + '_body')
    wrong = dict(selection, selected_function_sha256=bodies)
    reject('selected_assembly_body_missing', lambda: api.provided(owner, raw, target['name'], target['descriptor'], wrong))
    fact = facts[api.READ_WRITE]
    family_class, family_blob = original(fact['Class']['id'])
    layout = copy.deepcopy(fact['layout'])
    next(f for f in layout['candidate']['fields'] if f['member']['name'] == 'fieldType')['offset'] += 8
    reject('physical_and_field_map_offset_disagree', lambda: api.family(family_class, family_blob, layout, originals, fields, maps))
    wrong = copy.deepcopy(fields)
    key = next(k for k, v in wrong.items() if v['descriptor'] == 'Ljava/lang/Class;')
    wrong[key]['storage_bytes'] = 4
    reject('UFMP_reference_storage_width_changed', lambda: api.family(family_class, family_blob, fact['layout'], originals, wrong, maps))
    passed.append('original_declaration_Code_and_physical_binding_rejections')
    for row in inputs.values():
        check(artifact(row['path']) == row, 'Source test input unchanged')
    return dict(verified=True, passed_groups=passed, group_count=len(passed), rejected_cases=rejected,
                rejected_count=len(rejected), original_shared_CP_sites=25, original_dispatch_rows=12,
                inputs=list(inputs.values()), inputs_before_after_equal=True,
                Native_or_JVM_executed=False, full_game_ready=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('inspection', 'model', 'compiled-sites', 'compiled-runtime', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    args.output.mkdir(parents=True)
    path = args.output / 'verification.json'
    with path.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(artifact(path)), flush=True)
