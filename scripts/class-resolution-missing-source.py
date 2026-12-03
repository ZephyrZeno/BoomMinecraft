"""Verify original exception Code and emit an unqualified, composable ASM bridge.

This tool does not prove a complete classpath negative or bind a running VM. It
cannot enable the RLCM qualification gates. Default output is immutable Source
evidence; --verify-existing replays it without changing any output.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
ART = ROOT / '.boom'
KERNEL = ROOT / 'native/providers/class_resolution_missing.asm.inc'
ABI = ROOT / 'native-config/class-resolution-missing-abi.json'
SERVICE = 'boom_class_resolution_missing'
POOL = 'boom_class_resolution_missing_pool'
LOADER_KEYS = {'bootstrap': 0, 'platform': 1, 'vanilla-application': 2}
JAVA = [
    ('java/lang/ClassNotFoundException', '<init>', '(Ljava/lang/String;)V'),
    ('java/lang/NoClassDefFoundError', '<init>', '(Ljava/lang/String;)V'),
    ('java/lang/Throwable', 'initCause', '(Ljava/lang/Throwable;)Ljava/lang/Throwable;'),
    ('java/lang/Throwable', 'getCause', '()Ljava/lang/Throwable;'),
]


def require(value, message):
    if not value:
        raise ValueError(message)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


P = module('missing_resolution_original_Class', ROOT / 'scripts/verify-translation-ir.py')


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return {'path': str(path), 'digest': {'size': path.stat().st_size, 'sha256': digest}}


def checked(record):
    actual = artifact(record['path'])
    require(all(actual['digest'][key] == record['digest'][key] for key in ('size', 'sha256')),
            'Input changed: ' + record['path'])
    return Path(actual['path'])


def encoded(value):
    return (json.dumps(value, indent=2, ensure_ascii=True) + '\n').encode('utf-8')


def original_facts(catalog, image, inputs):
    names = {json.loads(line)['name']: json.loads(line) for line in catalog.open(encoding='utf-8')}
    cache, methods, pending = {}, {}, list(JAVA)

    def source(name):
        if name not in cache:
            row = names[name]
            require(row['origin']['loader'] == 'bootstrap' and row['origin']['source_id'] == 'jdk:java.base',
                    'Exception callbacks must be original bootstrap java.base classes')
            path = (image / row['origin']['jar_entry']).resolve()
            require(path.is_relative_to(image), 'Original Class escaped explicit image directory')
            ref = artifact(path)
            require(ref['digest']['sha256'] == row['origin']['sha256'], 'Original Class hash differs: ' + name)
            raw = P.Source(path.read_bytes())
            require(raw.name == name and raw.parent == (row['superclass'] or '') and
                    len(raw.methods) == len(row['method_ids']), 'Original Class/catalog identity differs: ' + name)
            inputs['Class/' + name] = ref
            cache[name] = row, raw
        return cache[name]

    source('java/lang/String')
    while pending:
        key = pending.pop(0)
        if key in methods:
            continue
        owner, name, descriptor = key
        row, raw = source(owner)
        hits = [(slot, method) for slot, method in enumerate(raw.methods)
                if (method['name'], method['descriptor']) == (name, descriptor)]
        require(len(hits) == 1, 'Original Java callback is not unique: ' + str(key))
        slot, method = hits[0]
        code = raw.code(method)
        require(code is not None and not method['access'] & 0x508, 'Original instance Java Code required: ' + str(key))
        refs = []
        for ins in P.stream(code['bytes']):
            operand = ins['operand']
            if isinstance(operand, dict) and 'Constant' in operand:
                index = operand['Constant']
                if raw.cp[index][0] in (9, 10, 11):
                    member = raw.member(index)
                    refs.append(dict(pc=ins['pc'], opcode=ins['opcode'], constant=index, member=member))
                    # Follow only original constructor ancestry, never unrelated
                    # exception-building branches or virtual application calls.
                    if ins['opcode'] == 183 and member['name'] == '<init>' and member['owner'] == raw.parent:
                        pending.append((member['owner'], member['name'], member['descriptor']))
        methods[key] = dict(owner=owner, class_id=row['id'], method_id=row['method_ids'][slot], slot=slot,
                            name=name, descriptor=descriptor, access=method['access'],
                            original_Class_SHA256=row['origin']['sha256'],
                            Code_hex=code['bytes'].hex(), Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(),
                            max_stack=code['max_stack'], max_locals=code['max_locals'],
                            handlers=code['handlers'], member_references=refs,
                            normal_entry='boom_m' + str(row['method_ids'][slot]),
                            normal_entry_machine_bound=False)
    cnfe, ncdfe, init, cause = [methods[key] for key in JAVA]
    require(cnfe['Code_hex'].startswith('2a2b01b7') and cnfe['Code_hex'].endswith('b1') and
            len(bytes.fromhex(cnfe['Code_hex'])) == 7,
            'Original CNFE(String) must delegate with a real null cause')
    require(ncdfe['Code_hex'].startswith('2a2bb7') and ncdfe['Code_hex'].endswith('b1') and
            len(bytes.fromhex(ncdfe['Code_hex'])) == 6,
            'Original NCDFE(String) superclass delegation differs')
    require(init['access'] == 0x21 and cause['access'] == 0x21,
            'Use original public synchronized initCause/getCause normal entries')
    init_fields = [ref for ref in init['member_references'] if ref['opcode'] == 181]
    require(len(init_fields) == 1 and init_fields[0]['member'] == {
        'owner': 'java/lang/Throwable', 'name': 'cause', 'descriptor': 'Ljava/lang/Throwable;'},
        'Original initCause must perform its own cause field write')
    throwable_string = methods.get(('java/lang/Throwable', '<init>', '(Ljava/lang/String;)V'))
    require(throwable_string is not None and any(ref['opcode'] == 181 and ref['member'] == init_fields[0]['member']
                                                for ref in throwable_string['member_references']),
            'Original NCDFE ancestry must retain the Throwable cause-initialization path')
    return dict(original_java=sorted(methods.values(), key=lambda item: item['method_id']),
                callbacks=dict(CNFE_String=cnfe, NCDFE_String=ncdfe, Throwable_initCause=init,
                               Throwable_getCause=cause),
                classes={name: {'class_id': row['id'], 'origin': row['origin'],
                                'declared_fields': raw.fields}
                         for name, (row, raw) in sorted(cache.items())})


def deferred_facts(path, catalog, inputs):
    data = json.loads(path.read_text(encoding='utf-8-sig'))
    require(data.get('schema') == 'finite_original_deferred_linkage_Source_v1' and data.get('verified') and
            data.get('source_only') and data.get('inputs_before_after_equal'),
            'Verified original deferred Source receipt required')
    inputs['deferred_verification'] = artifact(path)
    by_id = {row['id']: row for line in catalog.open(encoding='utf-8') if (row := json.loads(line))}
    originals = {}
    for item in data['class_sources']:
        row = by_id[item['class_id']]
        raw_path = checked(item['raw_Class'])
        inputs['deferred_Class/' + str(row['id'])] = artifact(raw_path)
        require(row['origin'] == item['origin'], 'Deferred Class original origin differs')
        raw = P.Source(raw_path.read_bytes())
        require(raw.name == row['name'] and len(raw.methods) == len(row['method_ids']),
                'Deferred Class/catalog identity differs')
        originals[row['id']] = row, raw
    calls, all_bindings = [], set()
    for method in data['methods']:
        row, raw = originals[method['class_id']]
        slot = row['method_ids'].index(method['method_id'])
        original = raw.methods[slot]
        code = raw.code(original)
        require(code is not None and (original['name'], original['descriptor'], original['access']) ==
                (method['name'], method['descriptor'], method['access']) and
                list(code['bytes']) == method['original_Code'] and
                hashlib.sha256(code['bytes']).hexdigest() == method['original_Code_SHA256'],
                'Deferred original Code/UID differs')
        assembly = checked(method['assembly'])
        inputs['deferred_ASM/' + str(method['method_id'])] = artifact(assembly)
        text = assembly.read_text(encoding='utf-8-sig')
        bindings = {binding['label']: binding for binding in method['bindings']
                    if binding['kind'] == 'missing_class_resolution'}
        all_bindings.update(bindings)
        for label in re.findall(r'^\s*call (boom_batch_missing_class_\d+_\d+_\d+)\s*$', text, re.M):
            require(label in bindings and re.search(r'^EXTERN ' + re.escape(label) + r':PROC\s*$', text, re.M),
                    'Emitted missing-Class call lacks original binding/extern')
            binding = bindings[label]
            require(binding['caller_class'] == row['id'] and binding['caller_method'] == method['method_id'] and
                    binding['implemented'] is False, 'Deferred missing-Class binding identity differs')
            matches = [ins for ins in P.stream(code['bytes']) if ins['opcode'] == binding['opcode'] and
                       ins['operand'] == {'Constant': binding['constant']}]
            require(matches and row['origin']['loader'] in LOADER_KEYS,
                    'Deferred missing-Class opcode/loader not Source-qualified')
            for ins in matches:
                target = raw.member(binding['constant'])
                require(target['owner'] == binding['protocol'] and target['descriptor'] == binding['descriptor'],
                        'Missing-Class target differs from original constant pool')
            calls.append(dict(label=label, caller_class=row['id'], caller_UID=method['method_id'],
                              original_PCs=[ins['pc'] for ins in matches], constant=binding['constant'],
                              opcode=binding['opcode'], internal_name=binding['protocol'],
                              initiating_loader_key=LOADER_KEYS[row['origin']['loader']],
                              original_Class_SHA256=row['origin']['sha256'],
                              original_Code_SHA256=method['original_Code_SHA256'],
                              negative_proof_qualified=False))
    require(calls, 'No actual emitted deferred missing-Class calls')
    unique = {call['label']: call for call in calls}
    require(len(unique) == len(calls), 'Repeated emitted call needs an explicit multi-site shim producer')
    return dict(source_method_count=len(data['methods']), actual_emitted_calls=sorted(calls, key=lambda item: item['label']),
                binding_inventory_only=sorted(all_bindings - unique.keys()),
                catalog_omission_used_as_negative_proof=False,
                closed_classpath_negative_proven=False, runtime_profile_bound=False)


def kernel_contract(text):
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith(';')]
    require([line for line in lines if line.startswith('PUBLIC ')] == ['PUBLIC ' + SERVICE], 'Bridge public envelope differs')
    require([line for line in lines if ' PROC' in line] == [SERVICE + ' PROC FRAME'] and
            [line for line in lines if line.endswith(' ENDP')] == [SERVICE + ' ENDP'], 'Bridge FRAME envelope differs')
    require(len([line for line in lines if line.startswith('push ')]) == 7 and
            'sub rsp,128' in lines and 'add rsp,128' in lines, 'Bridge Win64 frame alignment differs')
    calls = [index for index, line in enumerate(lines) if line.startswith('call ')]
    require(len(calls) == 11 and lines[calls[-1]] == 'call boom_exception_set32', 'Bridge call envelope differs')
    guard = ['cmp DWORD PTR [rbx],0', 'jne rlcm_done', 'cmp QWORD PTR [rbx+16],0', 'jne rlcm_done']
    require(all(lines[index + 1:index + 5] == guard for index in calls[:-1]), 'Every callback needs both Context guards')
    require(lines.index('cmp QWORD PTR [rbx+16],0') < lines.index('cmp DWORD PTR [rsi],04D434C52h'),
            'First pending guard must precede pool access')
    final = lines[calls[-1] + 1:]
    require(final[:6] == ['cmp eax,16', 'jne rlcm_done', 'cmp DWORD PTR [rbx],16', 'jne rlcm_done',
                          'cmp QWORD PTR [rbx+16],r15', 'jne rlcm_done'], 'Typed publication proof differs')
    require(text.count('mov QWORD PTR [rbx+4],rax') == 1 and
            text.count('mov DWORD PTR [rbx+12],eax') == 1 and
            text.count('mov QWORD PTR [rbx+24],rax') == 1 and
            all(line in final for line in ('mov QWORD PTR [rbx+4],rax', 'mov DWORD PTR [rbx+12],eax',
                                           'mov QWORD PTR [rbx+24],rax')),
            'Only successful typed publication may restore the old use-site origin')
    require(not re.search(r'\bmov (?:QWORD|DWORD|WORD|BYTE) PTR \[(?:r1[2345]|rsi|rdi)\b', text),
            'Bridge may not patch Java fields or immutable Source metadata')
    return dict(publics=[SERVICE], FRAMEs=1, nonvolatile_pushes=7, stack_allocation=128,
                calls=11, clean_callback_double_guards=10, publication_kind=16,
                Java_field_writes=False, EXVM_installed=False)


def prepare(catalog, image, deferred):
    inputs = {'tool': artifact(__file__), 'Class_parser': artifact(ROOT / 'scripts/verify-translation-ir.py'),
              'catalog': artifact(catalog), 'kernel': artifact(KERNEL), 'ABI': artifact(ABI)}
    for name in ('classes32.asm', 'objects.asm', 'java_properties.asm', 'exceptions.asm'):
        inputs['runtime/' + name] = artifact(ROOT / 'native/runtime' / name)
    original = original_facts(catalog, image, inputs)
    deferred_result = deferred_facts(deferred, catalog, inputs) if deferred else None
    kernel = KERNEL.read_text(encoding='utf-8-sig')
    contract = kernel_contract(kernel)
    require(json.loads(ABI.read_text(encoding='utf-8'))['admission']['production_profile_bound'] is False,
            'This producer does not grant production profile admission')
    rows, units, shims = [], [], []
    if deferred_result:
        keys = sorted({(call['initiating_loader_key'], call['internal_name'])
                       for call in deferred_result['actual_emitted_calls']})
        for key, name in keys:
            require(name and not any(char in name for char in '.;[\x00'), 'Only original scalar internal names are supported')
            internal = list(name.encode('utf-16-le', errors='surrogatepass'))
            binary = list(name.replace('/', '.').encode('utf-16-le', errors='surrogatepass'))
            internal = [internal[index] | internal[index + 1] << 8 for index in range(0, len(internal), 2)]
            binary = [binary[index] | binary[index + 1] << 8 for index in range(0, len(binary), 2)]
            require(0 < len(internal) == len(binary) <= 65535, 'Source missing name outside String-copy boundary')
            offset = len(units)
            units.extend(internal)
            binary_offset = len(units)
            units.extend(binary)
            rows.append(dict(internal_name=name, binary_name=name.replace('/', '.'),
                             internal_offset=offset, internal_length=len(internal),
                             binary_offset=binary_offset, binary_length=len(binary),
                             initiating_loader_key=key, negative_proof_qualified=0,
                             source_epoch=0, negative_proof_SHA256=None, reserved=0))
        shim_lines = ['option casemap:none', 'EXTERN ' + SERVICE + ':PROC', 'EXTERN ' + POOL + ':BYTE', '.code']
        for call in deferred_result['actual_emitted_calls']:
            index = keys.index((call['initiating_loader_key'], call['internal_name']))
            label = call['label']
            shim_lines.extend(['PUBLIC ' + label, label + ' PROC', ' lea rdx,' + POOL,
                               ' mov r8d,' + str(index), ' mov r9d,' + str(call['initiating_loader_key']),
                               ' jmp ' + SERVICE, label + ' ENDP'])
            shims.append(dict(label=label, row=index, preserves_caller_Context=True, tail_jump=True))
        shim_lines.append('END')
        shim_tu = '\n'.join(shim_lines) + '\n'
    else:
        shim_tu = None
    plan = dict(schema='class_resolution_missing_unqualified_bindings_v1', service=SERVICE, pool_symbol=POOL,
                original=original, deferred_Source=deferred_result, rows48=rows, UTF16_units=units, shims=shims,
                pool_bytes=192, pool_source_epoch=0, closed_source_profile_qualified=0,
                closed_source_profile_SHA256=None, pool_data_ASM_generated=False,
                qualified_pool_requires_new_closed_Source_proof_and_actual_VM_binding=True,
                Context24_may_remain_null=True,
                original_Java_entries_are_Source_candidates_not_machine_evidence=True,
                production_error_bridge_bound=False)
    outputs = {'service.asm': (kernel.rstrip() + '\nEND\n').encode('utf-8'), 'binding-plan.json': encoded(plan)}
    if shim_tu:
        outputs['deferred-shims.asm'] = shim_tu.encode('utf-8')
    for ref in inputs.values():
        checked(ref)
    return dict(schema='class_resolution_missing_Source_v1', verified=True, source_only=True,
                source_arguments=dict(catalog=str(catalog), original_image=str(image),
                                      deferred_verification=str(deferred) if deferred else None),
                inputs=inputs, inputs_before_after_equal=True, kernel_contract=contract,
                original_callback_UIDs={key: row['method_id'] for key, row in original['callbacks'].items()},
                negative_proof_qualified=False, production_profile_bound=False,
                ML_LINK_Native_JVM_GPU_executed=False, full_game_ready=False), outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog', type=Path)
    parser.add_argument('--original-image', type=Path)
    parser.add_argument('--deferred-verification', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify-existing', action='store_true')
    args = parser.parse_args()
    out = args.output.resolve()
    require(out.is_relative_to(ART) and out != ART, 'Output must be an isolated project .boom directory')
    if args.verify_existing:
        previous = json.loads((out / 'verification.json').read_text(encoding='utf-8-sig'))
        parameters = previous['source_arguments']
        catalog, image = Path(parameters['catalog']), Path(parameters['original_image'])
        deferred = Path(parameters['deferred_verification']) if parameters['deferred_verification'] else None
        require(not any((args.catalog, args.original_image, args.deferred_verification)),
                '--verify-existing replays the exact recorded input paths')
    else:
        require(args.catalog is not None and args.original_image is not None, '--catalog and --original-image are required')
        catalog, image = args.catalog.resolve(), args.original_image.resolve()
        deferred = args.deferred_verification.resolve() if args.deferred_verification else None
        require(not out.exists(), 'Immutable Source output already exists')
    result, outputs = prepare(catalog, image, deferred)
    if args.verify_existing:
        for name, content in outputs.items():
            require((out / name).read_bytes() == content, 'Source replay differs: ' + name)
        result['artifacts'] = {name: artifact(out / name) for name in outputs}
        require(previous == result, 'Existing Source receipt differs from fresh verification')
        print(json.dumps({'verified': True, 'read_only': True, 'verification': artifact(out / 'verification.json')}))
    else:
        out.mkdir(parents=True)
        for name, content in outputs.items():
            (out / name).write_bytes(content)
        result['artifacts'] = {name: artifact(out / name) for name in outputs}
        (out / 'verification.json').write_bytes(encoded(result))
        print(json.dumps({'verified': True, 'source_only': True, 'negative_qualified': False,
                          'verification': artifact(out / 'verification.json')}))


if __name__ == '__main__':
    main()
