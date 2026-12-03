"""Pure original-Class and typed-emission regression tests; no compiler or runtime."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def check(value, message):
    if not value:
        raise ValueError(message)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def ref(path):
    path = Path(path).resolve()
    blob = path.read_bytes()
    return dict(path=str(path), digest=dict(size=len(blob), sha256=hashlib.sha256(blob).hexdigest()))


def run(args):
    inputs = {}
    def pin(path):
        row = ref(path)
        inputs[row['path']] = row
        return Path(row['path'])
    pin(__file__)
    pin(sys.executable)
    api = load('bytearray_get_source_test_API', pin(args.api))
    ir = load('bytearray_get_source_test_IR', pin(args.root / 'scripts/verify-translation-ir.py'))
    frames = load('bytearray_get_source_test_annotations', pin(args.root / 'scripts/verify-batch-frames.py'))
    intake = json.loads(pin(args.classes).read_text(encoding='utf-8'))
    model = json.loads(pin(args.model).read_text(encoding='utf-8'))
    fragment = pin(args.fragment).read_text(encoding='utf-8')
    rows = {r['Class']['id']: r for r in intake['classes']}
    used = {model['caller']['id'], model['native_declaration']['class_id']} | {f['runtime_class'] for f in model['families']}
    originals = {}
    for cid in used:
        row = rows[cid]
        path = pin(row['Classfile']['path'])
        check(ref(path)['digest'] == row['Classfile']['digest'], 'Frozen actual original Class bytes')
        originals[cid] = (copy.deepcopy(row['Class']), path.read_bytes())
    caller, caller_blob = originals[model['caller']['id']]
    holder, holder_blob = originals[model['native_declaration']['class_id']]
    passed = []
    rejected = []
    def reject(name, operation):
        try:
            operation()
        except ValueError:
            rejected.append(name)
            return
        raise ValueError('Unexpected acceptance: ' + name)

    projected = api.sites(caller, caller_blob, holder, holder_blob, I=ir, frames=frames)
    expected_sites = [{k: v for k, v in row.items() if k != 'result_type'} for row in model['sites']]
    check(projected['sites'] == expected_sites and projected['native_declaration'] == model['native_declaration'], 'Every actual shared CP occurrence and declaration retained')
    check(len(projected['sites']) == 6 and sum(len(r['occurrences']) for r in projected['sites']) == 9, 'Actual six shared CP/nine PC product')
    passed.append('actual_original_shared_sites_and_polymorphic_declaration')
    for family in model['families']:
        cls, blob = originals[family['runtime_class']]
        actual = api.family(cls, blob, I=ir)
        for key, value in actual.items():
            if key in ('original_target', 'original_index'):
                check(all(family[key][k] == v for k, v in value.items()), 'Actual original method source facts')
            else:
                check(family[key] == value, 'Actual original family facts')
    passed.append('all_six_original_get_index_Unsafe_endian_and_bitcast_projections')
    before = copy.deepcopy(model)
    emitted = api.render(model, fragment)
    check(model == before, 'Pure renderer must not mutate caller model')
    for role, path in [('sites', args.compiled_sites), ('service', args.compiled_service)]:
        check(emitted[role].encode('utf-8') == pin(path).read_bytes(), 'Complete emitted ASM differs from Root machine Source B: ' + role)
    passed.append('whole_emitted_pair_byte_equal_to_compiled_Source_B_and_model_immutable')

    changed = bytearray(caller_blob)
    changed[-1] ^= 1
    reject('original_Class_digest_changed', lambda: api.sites(caller, bytes(changed), holder, holder_blob, I=ir, frames=frames))
    foreign = copy.deepcopy(caller)
    foreign['origin']['loader'] = 'application'
    reject('wrong_source_loader', lambda: api.sites(foreign, caller_blob, holder, holder_blob, I=ir, frames=frames))
    foreign = copy.deepcopy(caller)
    foreign['origin']['source_id'] = 'unrelated:module'
    reject('wrong_source_module', lambda: api.sites(foreign, caller_blob, holder, holder_blob, I=ir, frames=frames))
    annotation = b'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'
    check(holder_blob.count(annotation) == 1, 'Unique real annotation literal')
    mutated_holder = holder_blob.replace(annotation, annotation.replace(b'$P', b'$X'))
    changed_holder = copy.deepcopy(holder)
    changed_holder['origin']['sha256'] = hashlib.sha256(mutated_holder).hexdigest()
    reject('actual_Class_without_PolymorphicSignature', lambda: api.sites(caller, caller_blob, changed_holder, mutated_holder, I=ir, frames=frames))
    first = model['families'][0]
    cls, blob = originals[first['runtime_class']]
    index_code = bytes.fromhex(first['original_index']['Code_hex'])
    check(blob.count(index_code) == 1, 'Unique actual index Code')
    wrong_index = bytearray(index_code)
    wrong_index[3] = 5
    changed_blob = blob.replace(index_code, bytes(wrong_index))
    changed_class = copy.deepcopy(cls)
    changed_class['origin']['sha256'] = hashlib.sha256(changed_blob).hexdigest()
    reject('actual_index_width_changed_after_rehash', lambda: api.family(changed_class, changed_blob, I=ir))
    floating = next(f for f in model['families'] if f['result_descriptor'] == 'F')
    cls, blob = originals[floating['runtime_class']]
    code = bytes.fromhex(floating['original_target']['Code_hex'])
    check(blob.count(code) == 1, 'Unique actual floating getter Code')
    changed_code = bytearray(code)
    changed_code[40:42] = floating['original_Unsafe_call']['CP'].to_bytes(2, 'big')
    changed_blob = blob.replace(code, bytes(changed_code))
    changed_class = copy.deepcopy(cls)
    changed_class['origin']['sha256'] = hashlib.sha256(changed_blob).hexdigest()
    reject('actual_FP_bitcast_replaced_by_another_Unsafe_call', lambda: api.family(changed_class, changed_blob, I=ir))
    passed.append('actual_Class_source_domain_and_instruction_mutations')

    mutations = [
        ('type_capacity_zero', ['type_capacity'], 0),
        ('type_capacity_overflow', ['type_capacity'], 1 << 32),
        ('source_epoch_bool', ['source_epoch'], True),
        ('namespace_token_overflow', ['namespace_token'], 1 << 64),
        ('coordinate_type_alias', ['byte_array_type'], model['int_type']),
        ('family_type_at_capacity', ['families', 0, 'runtime_class'], model['type_capacity']),
        ('family_duplicate_runtime_class', ['families', 1, 'runtime_class'], model['families'][0]['runtime_class']),
        ('wrong_result_wire', ['families', 0, 'result_wire'], 6),
        ('bool_result_wire', ['families', 0, 'result_wire'], True),
        ('wrong_access_width', ['families', 0, 'width_bytes'], 8),
        ('wrong_normal_entry', ['families', 0, 'normal_entry'], 'boom_m1'),
        ('wrong_receiver_name', ['families', 0, 'runtime_class_name'], 'java/lang/invoke/VarHandleInts$FieldInstanceReadWrite'),
        ('wrong_exact_mapper', ['families', 0, 'exact_field_address'], 'boom_field_map1'),
        ('wrong_exact_layout_offset', ['families', 0, 'exact_source_field', 'receiver', 'offset'], 25),
        ('wrong_exact_storage_width', ['families', 0, 'exact_source_field', 'layout_field', 'storage_bytes'], 8),
        ('wrong_original_access', ['families', 0, 'original_target', 'access'], 9),
        ('duplicate_site_label', ['sites', 1, 'label'], model['sites'][0]['label']),
        ('wrong_site_CP_label', ['sites', 0, 'constant'], 14),
        ('wrong_site_mode', ['sites', 0, 'access_mode'], 'GET_VOLATILE'),
        ('wrong_site_shape', ['sites', 0, 'callsite_descriptor'], '([BJ)C'),
        ('wrong_site_result_type', ['sites', 0, 'result_type'], model['int_type']),
        ('wrong_site_argv', ['sites', 0, 'argv_slots'], 4),
        ('missing_actual_Code_occurrence', ['sites', 0, 'occurrences'], []),
        ('assembly_symbol_injection', ['symbols', 'WMT_ctor'], 'boom_m49551\nEND'),
        ('role_symbol_alias', ['symbols', 'WMT_ctor'], model['symbols']['heap_cell']),
    ]
    for name, path, value in mutations:
        mutant = copy.deepcopy(model)
        target = mutant
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        snapshot = copy.deepcopy(mutant)
        reject(name, lambda: api.render(mutant, fragment))
        check(mutant == snapshot, 'Reject must not mutate caller input')
    passed.append('typed_namespace_layout_site_and_symbol_rejections')
    for row in inputs.values():
        check(ref(row['path']) == row, 'Input changed during pure tests')
    return dict(verified=True, scope='Pure Source/library tests only', passed_groups=passed,
        rejected_cases=rejected, rejected_count=len(rejected), actual_families=6, actual_shared_CP_sites=6,
        actual_source_PCs=9, whole_compiled_Source_pair_byte_equal=True,
        inputs=list(inputs.values()), inputs_before_after_equal=True,
        ML_LINK_Native_Guest_JVM_Git=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--api', type=Path)
    parser.add_argument('--fragment', type=Path)
    parser.add_argument('--classes', required=True, type=Path, help='Ignored original-Class intake JSON')
    parser.add_argument('--model', required=True, type=Path, help='Source-projected typed model JSON')
    parser.add_argument('--compiled-sites', required=True, type=Path)
    parser.add_argument('--compiled-service', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    args.root = args.root.resolve()
    args.api = args.api or args.root / 'scripts/varhandle-bytearray-get-source.py'
    args.fragment = args.fragment or args.root / 'native/providers/varhandle_bytearray_get.asm.inc'
    result = run(args)
    args.output.mkdir(parents=True)
    output = args.output / 'verification.json'
    with output.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, indent=2); stream.write('\n')
    print(json.dumps(ref(output)))


if __name__ == '__main__':
    main()
