"""Prepare original JDK timezone files before an assembly image is started.

The accepted build and main-owner verification are explicit artifact references.
This build tool never executes Java, native game code, or any subprocess. It only
publishes missing lib/tzdb.dat and lib/tzmappings in the owner's frozen java.home.
Every launch gets a fresh receipt directory; existing correct resources are reused.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
import uuid
import zipfile


def installed_root():
    for candidate in Path(__file__).resolve().parents:
        if (candidate / 'Cargo.toml').is_file() and (candidate / 'src/startup.rs').is_file():
            return candidate
    raise ValueError('Installed BoomMinecraft project root unavailable')


ROOT = installed_root()
RESOURCES = ('lib/tzdb.dat', 'lib/tzmappings')
SCHEMA = 'boom-jdk-runtime-resources-v1'


def require(value, message):
    if not value:
        raise ValueError(message)


def absolute(path):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Absolute path without traversal required: ' + str(path))
    return Path(os.path.abspath(path))


def no_links(path):
    """Reject reparse points in all existing components, including file links."""
    path = absolute(path)
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        require(not stat.S_ISLNK(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & 0x400),
            'Symlink or junction is not allowed: ' + str(current))
    return path


def destination(path):
    path = absolute(path)
    base = ROOT / '.boom'
    require(path.is_relative_to(base) and path != base, 'Destination must be below this project .boom')
    no_links(path)
    require(path.resolve(strict=False).is_relative_to(base.resolve(strict=True)), 'Resolved destination escaped project .boom')
    return path


def artifact(path):
    path = no_links(path)
    with path.open('rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), 'Input must be a regular file: ' + str(path))
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(stream.fileno())
    # Windows Python 3.12 exposes change-time via fstat.st_ctime_ns but creation-
    # time via stat.st_ctime_ns. Compare ctime only between the two handle reads.
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    no_links(path)
    require(identity(before) == identity(after) == identity(path.stat()) and before.st_ctime_ns == after.st_ctime_ns,
        'File changed while hashing: ' + str(path))
    return dict(path=str(path), digest=dict(size=after.st_size, sha256=digest))


def reference(value):
    require(isinstance(value, dict) and isinstance(value.get('path'), str), 'Artifact reference path required')
    digest = value.get('digest')
    require(isinstance(digest, dict) and type(digest.get('size')) is int and digest['size'] >= 0 and
        isinstance(digest.get('sha256'), str) and re.fullmatch('[0-9a-f]{64}', digest['sha256']),
        'Artifact reference requires size and lowercase SHA256')
    return dict(path=str(absolute(value['path'])), digest={key: digest[key] for key in ('size', 'sha256')})


def checked(value):
    expected = reference(value)
    require(artifact(expected['path']) == expected, 'Artifact digest changed: ' + expected['path'])
    return Path(expected['path'])


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON key: ' + key)
        result[key] = value
    return result


def load(value):
    expected = reference(value)
    raw = checked(expected).read_bytes()
    require(len(raw) == expected['digest']['size'] and hashlib.sha256(raw).hexdigest() == expected['digest']['sha256'],
        'Artifact changed while reading JSON: ' + expected['path'])
    result = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(result, dict), 'JSON object required: ' + expected['path'])
    return result


def same(left, right):
    return reference(left) == reference(right)


def utf16(text):
    raw = text.encode('utf-16-le', 'surrogatepass')
    return [int.from_bytes(raw[index:index + 2], 'little') for index in range(0, len(raw), 2)]


def verify_property_home(index_ref, home):
    with zipfile.ZipFile(checked(index_ref)) as archive:
        names = archive.namelist()
        require(names.count('vm.jsonl') == names.count('strings.jsonl') == 1, 'Unambiguous frozen property ZIP members required')
        for name in ('vm.jsonl', 'strings.jsonl'):
            require(archive.getinfo(name).file_size <= 16 * 1024 * 1024, 'Frozen property ZIP member exceeds limit')
        pairs = [json.loads(line, object_pairs_hook=unique_object) for line in archive.open('vm.jsonl')]
        texts = {}
        for line in archive.open('strings.jsonl'):
            row = json.loads(line, object_pairs_hook=unique_object)
            require(row['id'] not in texts, 'Duplicate frozen property literal ID')
            texts[row['id']] = row['utf16']
        homes = [row for row in pairs if row['name'] == 'java.home']
        require(len(homes) == 1, 'Exactly one frozen java.home property required')
        row = homes[0]
        require(texts[row['key_literal']] == utf16('java.home') and texts[row['value_literal']] == utf16(home),
            'Frozen property java.home differs from owner model')


def snapshots(values):
    result = {}
    for value in values:
        row = reference(value)
        key = Path(row['path'])
        require(key not in result or result[key] == row, 'Conflicting input artifact references: ' + row['path'])
        checked(row)
        result[key] = row
    return list(result.values())


def inspect(build_ref, owner_verification_ref, output):
    """Validate source/current-graph bindings and all targets without writing."""
    output = destination(output)
    require(not os.path.lexists(output), 'Receipt output must be a fresh directory')
    build_ref, owner_verification_ref = reference(build_ref), reference(owner_verification_ref)
    build, verification = load(build_ref), load(owner_verification_ref)
    require(build.get('verified') is True and verification.get('verified') is True,
        'Verified current build and main-owner verification required')
    objects = [reference(row) for row in build['objects']]
    owner_object = reference(verification['object'])
    require(objects.count(owner_object) == 1, 'Main owner object is not uniquely bound to current build.objects')
    source_ref, model_ref = reference(verification['source_record']), reference(verification['model'])
    source, model = load(source_ref), load(model_ref)
    require(same(source['source_model'], model_ref) and same(source['source'], verification['source']),
        'Main-owner source/model verification bindings differ')
    require(model.get('schema') == 1 and model.get('kind') == 'native_main_jimage_process_owner_source',
        'Unsupported main-owner source model')
    base_ref = reference(source['base']['batch_summary'])
    summary = load(base_ref)
    catalog_ref = reference(model['original_system_catalog'])
    properties_ref = reference(model['original_properties_index'])
    modules_ref = reference(model['original_modules_image'])
    require(same(summary['frames']['original_system_catalog'], catalog_ref), 'Owner and source batch catalogs differ')
    require(same(summary['properties']['index'], properties_ref), 'Owner and source batch property indexes differ')
    catalog = load(catalog_ref)
    require(same(catalog['image'], modules_ref), 'Original catalog and owner modules image differ')
    home = model['java_home']
    require(isinstance(home, str) and '\0' not in home and PureWindowsPath(home).is_absolute() and
        str(PureWindowsPath(home)) == home, 'Exact source-declared Windows java.home required')
    runtime_home = destination(home)
    require(summary['properties']['vm_profile']['java_home'] == home, 'Source batch java.home differs from owner model')
    require(runtime_home.is_dir(), 'Frozen runtime home must already exist')
    target_modules = destination(runtime_home / 'lib/modules')
    require(str(target_modules) == model['exact_modules_key'] and
        model['exact_modules_UTF16'] == utf16(model['exact_modules_key']), 'Owner exact modules key/UTF16 differs')
    require(type(model['expected_modules_bytes']) is int and 28 <= model['expected_modules_bytes'] <= 0x7fffffff and
        model['expected_modules_bytes'] == modules_ref['digest']['size'], 'Owner modules byte count differs')
    source_modules = checked(modules_ref)
    require(source_modules.name == 'modules' and source_modules.parent.name == 'lib', 'Original JDK lib/modules path required')
    source_jdk = source_modules.parent.parent
    require(source_jdk != runtime_home, 'Source JDK and runtime homes must be distinct')
    require(not output.is_relative_to(runtime_home) and not output.is_relative_to(source_jdk),
        'Receipt output must remain outside source and runtime homes')
    runtime_modules = artifact(target_modules)
    require(runtime_modules['digest'] == modules_ref['digest'], 'Source and runtime lib/modules differ')
    verify_property_home(properties_ref, home)
    units = summary['properties']['units']
    require(isinstance(units, list) and units, 'Frozen property unit objects required')
    property_objects = [reference(row['object']) for row in units]
    require(all(objects.count(row) == 1 for row in property_objects), 'Frozen property objects are not bound to current build.objects')
    inputs = [build_ref, owner_verification_ref, source_ref, model_ref, verification['source'], owner_object,
        base_ref, catalog_ref, properties_ref, modules_ref, runtime_modules, *property_objects,
        artifact(source_jdk / 'release'), artifact(Path(__file__))]
    resources = []
    for relative in RESOURCES:
        source_resource = artifact(source_jdk / relative)
        require(source_resource['digest']['size'] > 0, 'Original JDK resource must not be empty: ' + relative)
        target = destination(runtime_home / relative)
        before = artifact(target) if os.path.lexists(target) else None
        require(before is None or before['digest'] == source_resource['digest'],
            'Existing different runtime resource will not be overwritten: ' + str(target))
        resources.append(dict(resource=relative, source=source_resource, target=str(target), before=before))
        inputs.append(source_resource)
    return dict(schema=SCHEMA, status='ready_to_prepare', current_build=build_ref,
        main_owner_verification=owner_verification_ref, main_owner_model=model_ref,
        original_system_catalog=catalog_ref, original_properties_index=properties_ref,
        original_modules_image=modules_ref, runtime_modules=runtime_modules,
        frozen_property_objects=property_objects, source_jdk_home=str(source_jdk), java_home=home,
        output=str(output), resources=resources, inputs=snapshots(inputs),
        source_resources_captured_from_locked_modules_home=True, game_executed=False, JVM_executed=False)


def write_json(path, value):
    path = destination(path)
    temporary = path.parent / ('.boom-jdk-receipt-' + uuid.uuid4().hex + '.tmp')
    owned = None
    try:
        with temporary.open('x', encoding='utf-8', newline='\n') as stream:
            info = os.fstat(stream.fileno())
            owned = (temporary, (info.st_dev, info.st_ino))
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        if owned is not None:
            cleanup_temp(owned)


def cleanup_temp(temporary):
    path, identity = temporary
    if not os.path.lexists(path):
        return
    info = path.lstat()
    require((info.st_dev, info.st_ino) == identity and stat.S_ISREG(info.st_mode) and
        not (getattr(info, 'st_file_attributes', 0) & 0x400), 'Temporary file ownership changed; retained: ' + str(path))
    path.unlink()


def copy_temp(row):
    target = destination(row['target'])
    temporary = target.parent / ('.boom-jdk-resource-' + uuid.uuid4().hex + '.tmp')
    owned = None
    try:
        with checked(row['source']).open('rb') as source, temporary.open('xb') as sink:
            info = os.fstat(sink.fileno())
            owned = (temporary, (info.st_dev, info.st_ino))
            shutil.copyfileobj(source, sink, 1024 * 1024)
            sink.flush()
            os.fsync(sink.fileno())
        require(artifact(temporary)['digest'] == row['source']['digest'], 'Temporary resource differs from original bytes')
        return owned
    except BaseException:
        if owned is not None:
            cleanup_temp(owned)
        raise


def publish_temp(temporary, row):
    target = destination(row['target'])
    require(artifact(temporary[0])['digest'] == row['source']['digest'], 'Temporary resource changed before publication')
    try:
        # Same-directory hardlink creation publishes complete bytes atomically and
        # cannot replace an existing path on Windows or POSIX. No os.replace fallback.
        os.link(temporary[0], target)
        created = True
    except FileExistsError:
        require(artifact(destination(target))['digest'] == row['source']['digest'],
            'Concurrent different runtime resource will not be overwritten: ' + str(target))
        created = False
    require(artifact(destination(target))['digest'] == row['source']['digest'], 'Published resource differs from original bytes')
    return created


def prepare(build_ref, owner_verification_ref, output):
    plan = inspect(build_ref, owner_verification_ref, output)
    output = destination(plan['output'])
    output.mkdir(parents=True, exist_ok=False)
    destination(output)
    temporaries, results = {}, []
    write_json(output / 'inputs-before.json', plan)
    try:
        for row in plan['resources']:
            if row['before'] is None:
                temporaries[row['resource']] = copy_temp(row)
        snapshots(plan['inputs'])
        # Validate every existing target again before publishing the first file.
        for row in plan['resources']:
            if row['before'] is not None:
                checked(row['before'])
        for row in plan['resources']:
            created = publish_temp(temporaries[row['resource']], row) if row['before'] is None else False
            target_after = artifact(destination(row['target']))
            require(target_after['digest'] == row['source']['digest'], 'Runtime resource differs from original bytes before receipt')
            results.append(dict(resource=row['resource'], source=row['source'], target=target_after,
                target_before=row['before'], created=created, reused=not created))
        after = snapshots(plan['inputs'])
        for row in results:
            require(artifact(destination(row['target']['path'])) == row['target'], 'Target changed before receipt publication')
        for temporary in temporaries.values():
            cleanup_temp(temporary)
        temporaries.clear()
        receipt = dict(schema=SCHEMA, verified=True, kind='source_bound_original_JDK_timezone_resources',
            current_build=plan['current_build'], main_owner_verification=plan['main_owner_verification'],
            main_owner_model=plan['main_owner_model'], original_system_catalog=plan['original_system_catalog'],
            original_properties_index=plan['original_properties_index'], source_jdk_home=plan['source_jdk_home'],
            java_home=plan['java_home'], frozen_property_objects=plan['frozen_property_objects'],
            source_owner_and_property_objects_bound_to_current_build=True,
            source_and_runtime_modules_byte_identity=True, inputs_before=plan['inputs'], inputs_after=after,
            inputs_before_after_equal=after == plan['inputs'], resources=results,
            created_resources=[row['resource'] for row in results if row['created']],
            reused_resources=[row['resource'] for row in results if row['reused']],
            atomic_per_file_publication='same_directory_exclusive_hardlink_then_owned_temporary_unlink',
            source_resource_lock_scope='fresh_before_after_hashes_from_original_locked_modules_JDK_home',
            preexisting_different_files_overwritten=False, VM_properties_or_Java_modified=False,
            subprocesses_started=False, native_or_JVM_executed=False, game_started=False, full_game_ready=False)
        write_json(output / 'receipt.json', receipt)
        return receipt
    except BaseException as error:
        write_json(output / 'first-failure.json', dict(schema=SCHEMA, verified=False,
            error=type(error).__name__, message=str(error), resources_completed_before_failure=results,
            success_receipt_created=False, existing_files_overwritten=False,
            retained_complete_targets_must_be_reverified_on_next_launch=True))
        raise
    finally:
        for temporary in temporaries.values():
            cleanup_temp(temporary)


def accepted_cli_ref(path, expected_sha256):
    require(re.fullmatch('[0-9a-f]{64}', expected_sha256) is not None, 'Explicit lowercase SHA256 acceptance required')
    value = artifact(path)
    require(value['digest']['sha256'] == expected_sha256, 'CLI accepted artifact SHA256 differs: ' + str(path))
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--build-sha256', required=True)
    parser.add_argument('--main-owner-verification', type=Path, required=True)
    parser.add_argument('--main-owner-verification-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--check-only', action='store_true')
    args = parser.parse_args()
    build = accepted_cli_ref(args.build, args.build_sha256)
    owner = accepted_cli_ref(args.main_owner_verification, args.main_owner_verification_sha256)
    if args.check_only:
        print(json.dumps(inspect(build, owner, args.output), ensure_ascii=False))
    else:
        receipt = prepare(build, owner, args.output)
        print(json.dumps(dict(receipt=artifact(args.output / 'receipt.json'),
            created=receipt['created_resources'], reused=receipt['reused_resources'])))


if __name__ == '__main__':
    main()
