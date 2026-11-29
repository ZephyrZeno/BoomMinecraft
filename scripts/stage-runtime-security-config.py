"""Stage the locked JDK's original java.security into a matching runtime home.

Only conf/security/java.security is copied. Existing different files are never
overwritten. Both runtime images must have the same actual lib/modules bytes;
release, modules and configuration inputs are freshly checked at both boundaries.
This prepares a file resource and changes no Java, VM properties or game state.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tomllib


def installed_root():
    for path in Path(__file__).resolve().parents:
        cargo = path / 'Cargo.toml'
        if cargo.is_file():
            with cargo.open('rb') as stream:
                if tomllib.load(stream).get('package', {}).get('name') == 'boom-minecraft':
                    return path.resolve(strict=True)
    raise ValueError('Installed project root unavailable')


ROOT = installed_root()
RESOURCE = Path('conf/security/java.security')


def require(value, message):
    if not value:
        raise ValueError(message)


def destination(path):
    """Check lexical and resolved containment and reject reparse components."""
    original = Path(path)
    require('..' not in original.parts, 'Destination traversal is not allowed')
    path = Path(os.path.abspath(original))
    roots = [ROOT / name for name in ('.boom', 'target', 'dist')]
    require(any(path.is_relative_to(base) for base in roots), 'Destination must be below project .boom, target or dist')
    current = ROOT
    for part in path.relative_to(ROOT).parts:
        current = current / part
        if current.exists() or current.is_symlink():
            info = current.lstat()
            require(not stat.S_ISLNK(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & 0x400),
                'Destination symlink or junction is not allowed: ' + str(current))
    resolved = path.resolve(strict=False)
    require(any(resolved.is_relative_to(base) for base in roots), 'Resolved destination escapes project output roots')
    return path


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), 'Input must be a regular file: ' + str(path))
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        after = os.fstat(stream.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    require(identity(before) == identity(after) == identity(path.stat()), 'File changed while hashing: ' + str(path))
    return dict(path=str(path), digest=dict(size=after.st_size, sha256=digest))


def write(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def stage(jdk_home, runtime_home, output, *, release_sha256, modules_sha256):
    runtime_home, output = destination(runtime_home), destination(output)
    require(runtime_home.is_dir(), 'Runtime home must already exist')
    require(not output.exists(), 'Receipt output must be a fresh directory')
    require(not output.is_relative_to(runtime_home) or not output.is_relative_to(runtime_home / 'conf'),
        'Receipt output must not occupy the configuration resource directory')
    for value in (release_sha256, modules_sha256):
        require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'Explicit lowercase SHA256 input lock required')
    jdk_home = Path(jdk_home).resolve(strict=True)
    require(jdk_home.is_dir() and jdk_home != runtime_home.resolve(), 'Use distinct source JDK and runtime homes')
    source_paths = [jdk_home / 'release', jdk_home / 'lib/modules', jdk_home / RESOURCE]
    require(all(path.resolve(strict=True).is_relative_to(jdk_home) for path in source_paths), 'Source JDK resource escapes its home')
    target_modules, target = destination(runtime_home / 'lib/modules'), destination(runtime_home / RESOURCE)
    require(target_modules.is_file(), 'Runtime lib/modules must exist before accepting configuration')
    source_before = [artifact(path) for path in source_paths]
    require(source_before[0]['digest']['sha256'] == release_sha256, 'Source JDK release differs from explicit lock')
    require(source_before[1]['digest']['sha256'] == modules_sha256, 'Source JDK modules differ from explicit lock')
    modules_before = artifact(target_modules)
    require(modules_before['digest'] == source_before[1]['digest'], 'Source and runtime lib/modules differ; configuration not staged')
    existing = artifact(target) if target.exists() else None
    require(existing is None or existing['digest'] == source_before[2]['digest'], 'Existing different java.security will not be overwritten')
    output.mkdir(parents=True, exist_ok=False)
    write(output / 'inputs-before.json', dict(source=source_before, runtime_modules=modules_before, existing_configuration=existing))
    created = False
    try:
        if existing is None:
            destination(target.parent).mkdir(parents=True, exist_ok=True)
            destination(target)
            with source_paths[2].open('rb') as source, target.open('xb') as sink:
                created = True
                shutil.copyfileobj(source, sink, length=1024 * 1024)
                sink.flush()
                os.fsync(sink.fileno())
        target_after = artifact(destination(target))
        source_after = [artifact(path) for path in source_paths]
        modules_after = artifact(destination(target_modules))
        require(source_after == source_before and modules_after == modules_before, 'Source/runtime inputs changed during staging')
        require(target_after['digest'] == source_before[2]['digest'], 'Staged java.security differs from original source bytes')
        if existing is not None:
            require(target_after == existing, 'Existing identical configuration changed during staging')
        receipt = dict(schema=1, verified=True, kind='matching_runtime_original_security_configuration',
            tool=artifact(__file__), source_jdk_home=str(jdk_home), runtime_home=str(runtime_home),
            expected_source_release_SHA256=release_sha256, expected_source_modules_SHA256=modules_sha256,
            source_inputs_before=source_before, source_inputs_after=source_after,
            runtime_modules_before=modules_before, runtime_modules_after=modules_after,
            source_and_runtime_modules_byte_identity=True, resource=str(RESOURCE).replace('\\', '/'),
            target=target_after, created_new_file=created, identical_existing_file_reused=existing is not None,
            source_and_target_boundaries_freshly_hashed=True, original_bytes_unmodified=True,
            VM_properties_or_Java_modified=False, additional_policy_or_cacerts_staged=False,
            Sources_SourceV_ML64_LINK_VM_executed=False)
        write(output / 'receipt.json', receipt)
        return receipt
    except BaseException as error:
        write(output / 'first-failure.json', dict(verified=False, error=repr(error), target=str(target), new_file_created=created,
            existing_file_overwritten=False, success_receipt_created=False))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('jdk-home', 'runtime-home', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--modules-sha256', required=True)
    args = parser.parse_args()
    result = stage(args.jdk_home, args.runtime_home, args.output,
        release_sha256=args.release_sha256, modules_sha256=args.modules_sha256)
    print(json.dumps(dict(receipt=artifact(args.output / 'receipt.json'), target=result['target'])))


if __name__ == '__main__':
    main()
