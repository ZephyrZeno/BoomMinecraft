"""Rebind an assembly server's pinned VM paths to this checkout at build time.

Only files with the original digests can supply class-path or JDK inputs.
Keep the historical batch and its symbols immutable. The property data and
native module path are reassembled together, never patched in the PE.
"""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import zipfile


spec = spec_from_file_location('home_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('stage-jdk-runtime-resources')
PROPS = B._load('verify-batch-properties')
require, checked, read, write, artifact = B.require, B.checked, B.read, B.write, B.artifact
OWNER = 'main-jimage-owner'
PROPERTIES = 'vm-properties'
CACHE = B.PAIR.ROOT


def local(ref):
    physical = B.local(ref, CACHE)
    R.destination(physical['path'])
    return artifact(checked(physical))


def paths(profile, originals):
    """Preserve class-path order and multiplicity. Never fall back to another installation."""
    home = R.destination(B.PROVIDER.cache_path(profile['java_home'], CACHE))
    require(profile['library_path'] == profile['java_home'] and home.is_dir(), 'Unsupported VM library profile')
    refs = {}
    for ref in originals.values():
        if ref['path'].lower().endswith('.jar'):
            require(ref['path'] not in refs, 'Ambiguous original class-path entry')
            refs[ref['path']] = ref
    jars = profile['class_path'].split(';')
    require(jars and all(s in refs for s in jars) and originals[B.SERVER]['path'] == jars[0],
            'Unpinned server class path')
    inputs = [local(refs[s]) for s in jars]
    return dict(profile, java_home=str(home), library_path=str(home),
                class_path=';'.join(r['path'] for r in inputs)), inputs


def words(values):
    return ''.join(' WORD ' + ','.join(f'0{v:04X}h' for v in values[i:i+16]) + '\n'
                   for i in range(0, len(values), 16))


def rebind_owner(text, model, home):
    key = str(Path(model['java_home']) / 'lib/modules')
    old = R.utf16(key)
    require(model['exact_modules_key'] == key and model['exact_modules_UTF16'] == old,
            'Frozen JIMAGE key differs from java.home')
    target = str(Path(home) / 'lib/modules')
    new = R.utf16(target)
    require(0 < len(new) <= 32767 and '\0' not in target, 'Invalid modules path length')
    label = 'boom_main_jimage_modules_key LABEL WORD\n'
    count = ' mov QWORD PTR [mj_bootstrap_job+16],'
    changes = [(label + words(old) + ' WORD 0\n', label + words(new) + ' WORD 0\n'),
               (count + str(len(old)) + '\n', count + str(len(new)) + '\n')]
    result = text
    for before, after in changes:
        require(result.count(before) == 1, 'Missing unique native module binding')
        result = result.replace(before, after, 1)
    restored = result
    for before, after in reversed(changes):
        require(restored.count(after) == 1, 'Ambiguous native module inverse')
        restored = restored.replace(after, before, 1)
    require(restored == text, 'Changed native owner outside the two path fields')
    return result, dict(model, java_home=str(home), exact_modules_key=target, exact_modules_UTF16=new)


def rebind_properties(text, summary, profile, original, output):
    spec = summary['properties']
    shape = summary['string_literals']['source_layout']
    names = ['methods.jsonl', 'platform.jsonl', 'vm.jsonl', 'strings.jsonl', 'fallbacks.json']
    with zipfile.ZipFile(checked(original)) as archive:
        require(archive.namelist() == names and all(i.file_size <= 16 << 20 for i in archive.infolist()),
                'Unexpected properties archive')
        content = {n: archive.read(n) for n in names}
    rows = [json.loads(s) for s in content['platform.jsonl'].splitlines()]
    indices = {r['name']: r['index'] for r in rows}

    def produce(vm):
        fields = PROPS.model(indices, PROPS.vm_values(vm, vm['java_home']))
        require(len(fields[2]) == spec['canonical_strings'] and 2 * len(fields[2]) + 1 == spec['root_cells'],
                'VM property layout changed')
        return fields, PROPS.data(shape, spec['array_type'], *fields)

    previous, before = produce(spec['vm_profile'])
    current, after = produce(profile)
    for name, old, new in zip(names[1:4], previous[:3], current[:3], strict=True):
        require([json.loads(s) for s in content[name].splitlines()] == old, 'Wrong property input ' + name)
        content[name] = b''.join(json.dumps(row, separators=(',', ':')).encode('ascii') + b'\n' for row in new)
    require(json.loads(content['fallbacks.json']) == previous[3], 'Wrong fallback literals')
    content['fallbacks.json'] = json.dumps(current[3], separators=(',', ':')).encode('ascii')
    require(text.count(before) == 1, 'Frozen VM properties do not match the MASM unit')
    candidate = text.replace(before, after, 1)
    require(candidate.count(after) == 1 and candidate.replace(after, before, 1) == text,
            'Unexpected edits to the VM property procedures')
    with zipfile.ZipFile(output, 'x') as archive:
        for name in names:
            archive.writestr(zipfile.ZipInfo(name), content[name], compress_type=zipfile.ZIP_DEFLATED)
    index = artifact(output)
    R.verify_property_home(index, profile['java_home'])
    return candidate, index


def project(stage, parent, record, previous):
    """Resolve the exact retained owner and the original property unit before linking."""
    old = read(previous)
    prior = read(old['actual_build'])
    source = read(old['source_record'])
    model = read(old['model'])
    batch = source['base']['batch_summary']
    require(old['verified'] and old['linked'] and old['complete_nondebug_flags_symbols_aux_relocations_unwind_equal']
            and prior['objects'].count(old['object']) == parent['objects'].count(old['object']) == 1
            and source['verified'] and source['source'] == old['source'] and source['source_model'] == old['model']
            and batch == record['batch'], 'Different retained JIMAGE owner or original input')
    require(model['kind'] == 'native_main_jimage_process_owner_source', 'Wrong main owner ABI')
    summary = read(batch)
    frames, properties = summary['frames'], summary['properties']
    require(properties['vm_profile']['java_home'] == model['java_home']
            and R.same(frames['original_system_catalog'], model['original_system_catalog'])
            and R.same(properties['index'], model['original_properties_index']), 'Different VM property epoch')
    profile, jars = paths(properties['vm_profile'], frames['original_input_files'])
    catalog = local(frames['original_system_catalog'])
    module = model['original_modules_image']
    require(R.same(read(catalog)['image'], module) and checked(module).is_file(), 'Unverified modules source')
    local_module = R.artifact(R.destination(Path(profile['java_home']) / 'lib/modules'))
    require(local_module['digest'] == R.reference(module)['digest']
            and model['expected_modules_bytes'] == local_module['digest']['size'], 'Runtime modules differ')
    raw, = properties['units']
    obj = local(raw['object'])
    require(parent['objects'].count(obj) == 1 and not raw['assembler_diagnostic'], 'Missing retained properties')
    prop_source = local(raw['assembly'])
    prop_index = local(properties['index'])
    folder = stage.folder / 'home'
    folder.mkdir()
    original = checked(prop_source).read_text('ascii')
    props, index = rebind_properties(original, summary, profile, prop_index, folder / 'index.zip')
    code, model = rebind_owner(checked(old['source']).read_text('ascii'), model, profile['java_home'])
    prop_unit = stage.pair(PROPERTIES, props.encode('ascii'), old=obj)
    unit = stage.pair(OWNER, code.encode('ascii'), old=old['object'])
    updated = dict(raw, object=prop_unit['object'], assembly=prop_unit['assembly'], assembler_cache=None,
                   body_bytes=raw['body_bytes'] + len(props) - len(original))
    # This projection is a resource contract, never a replacement for the frozen compiler input.
    bound = write(folder / 'resources.json', dict(
        original_summary=batch, frames=dict(original_system_catalog=catalog),
        properties=dict(properties, units=[updated], vm_profile=profile, index=index)))
    model_ref = write(folder / 'model.json', dict(model, original_properties_index=index,
                                                original_system_catalog=catalog))
    recipe = write(folder / 'source.json', dict(verified=True, source_model=model_ref,
                   source=unit['assembly'], base=dict(batch_summary=bound), original=old['source_record']))
    receipt = dict(verified=True, previous=previous, object=unit['object'], source=unit['assembly'],
                   model=model_ref, source_record=recipe, properties=prop_unit['object'],
                   class_path=jars, runtime_modules=local_module, original_properties=prop_index,
                   original_property_source=prop_source, owner_pair=unit['pair'], property_pair=prop_unit['pair'],
                   linked=False, executed=False, full_game_ready=False)
    print('assembly resource bindings', len(jars), 'JARs', profile['java_home'], flush=True)
    return write(folder / 'verification.json', receipt)
