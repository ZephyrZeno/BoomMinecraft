"""Verify build-input JAR contents and export public signer facts using a supplied JDK.

This is an offline preparation tool, not a game runtime or certificate trust decision.
Every entry is read to EOF with JarFile verification enabled before its signers are read.
Outputs must use a fresh directory under this project's .boom or dist directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'java/tools/VerifyJarSigners.java'


def artifact(path):
    path = Path(path).resolve(strict=True)
    hashes = {name: hashlib.new(name) for name in ('sha1', 'sha256')}
    with path.open('rb') as stream:
        before = os.fstat(stream.fileno())
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            for value in hashes.values():
                value.update(chunk)
        after = os.fstat(stream.fileno())
    final = path.stat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
    if identity(before) != identity(after) or identity(after) != identity(final):
        raise ValueError(f'Input changed while being read: {path}')
    return {'path': str(path), 'digest': {'size': final.st_size,
            **{name: value.hexdigest() for name, value in hashes.items()}}}


def checked(ref):
    actual = artifact(ref['path'])
    digest = ref['digest']
    if not {'size', 'sha256'} <= digest.keys() <= {'size', 'sha1', 'sha256'}:
        raise ValueError('Unsupported artifact digest schema')
    if any(actual['digest'][key] != value for key, value in digest.items()):
        raise ValueError(f'Artifact changed: {ref["path"]}')
    return actual


def fresh_output(path):
    path = Path(path).resolve()
    roots = [(ROOT / name).resolve() for name in ('.boom', 'dist')]
    if not any(base.is_relative_to(ROOT) and path != base and path.is_relative_to(base)
               for base in roots):
        raise ValueError('Output must be a new directory below project .boom or dist')
    if path.exists():
        raise ValueError(f'Output already exists: {path}')
    return path


def write(path, value):
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def jdk_inputs(tool):
    """Pin the launcher, runtime image, configuration and VM binaries actually used."""
    home = tool.parent.parent
    required = [tool, home / 'release', home / 'lib/modules',
                home / 'conf/security/java.security']
    candidates = ['bin/java.dll', 'bin/jli.dll', 'bin/server/jvm.dll', 'bin/zip.dll',
                  'lib/libjava.so', 'lib/libjli.so', 'lib/server/libjvm.so', 'lib/libzip.so',
                  'lib/libjava.dylib', 'lib/libjli.dylib', 'lib/server/libjvm.dylib']
    return required + [home / name for name in candidates if (home / name).is_file()]


def execute(stage, command, out, env, timeout):
    started = time.monotonic()
    with (out / f'{stage}.stdout.txt').open('xb') as stdout, \
            (out / f'{stage}.stderr.txt').open('xb') as stderr:
        process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=stdout, stderr=stderr)
        print(json.dumps({'stage': stage, 'pid': process.pid, 'output': str(out)}), flush=True)
        timed_out = False
        while True:
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                timed_out = True
                process.kill()
                process.wait()
                break
            try:
                process.wait(timeout=min(30, remaining))
                break
            except subprocess.TimeoutExpired:
                print(json.dumps({'stage': stage, 'pid': process.pid, 'running': True,
                                  'elapsed_seconds': time.monotonic() - started}), flush=True)
    result = {'stage': stage, 'argv': command, 'pid': process.pid,
              'exit_code': process.returncode, 'timed_out': timed_out,
              'elapsed_seconds': time.monotonic() - started,
              'stdout': artifact(out / f'{stage}.stdout.txt'),
              'stderr': artifact(out / f'{stage}.stderr.txt')}
    write(out / f'{stage}-result.json', result)
    return result


def validate_result(raw, archive, verification):
    if raw.get('verified_crypto_entry_contents') is not True or \
            raw.get('trust_validation_performed') is not False or \
            Path(raw['archive_path']).resolve() != Path(archive['path']):
        raise ValueError('Invalid Java verification result')
    entries = raw['entries']
    if len({entry['name'] for entry in entries}) != len(entries):
        raise ValueError('Duplicate entry result')
    signers = raw['signers']
    for entry in entries:
        if not set(entry['signer_ids']) <= signers.keys() or \
                len(set(entry['signer_ids'])) != len(entry['signer_ids']):
            raise ValueError('Unknown or duplicate signer')
        if len(entry['sha256']) != 64 or entry['size'] < 0:
            raise ValueError('Invalid entry digest')
    cert_root = (verification / 'certificates').resolve()
    certificates = raw['certificates']
    certificate_inputs = []
    for ident, certificate in certificates.items():
        ref = certificate['der']
        if not Path(ref['path']).resolve().is_relative_to(cert_root) or \
                ident != ref['digest']['sha256']:
            raise ValueError('Invalid certificate artifact')
        certificate_inputs.append(checked(ref))
    for signer in signers.values():
        chains = [signer['certificate_chain']]
        if signer['timestamp'] is not None:
            chains.append(signer['timestamp']['certificate_chain'])
        for chain in chains:
            for ref in chain:
                ident = ref['digest']['sha256']
                if ident not in certificates or ref != certificates[ident]['der']:
                    raise ValueError('Unknown certificate in signer chain')
    counts = raw['counts']
    classes = [entry for entry in entries if entry['name'].endswith('.class')]
    non_dirs = [entry for entry in entries if not entry['directory']]
    expected = {'entries': len(entries), 'class_entries': len(classes),
                'signed_class_entries': sum(bool(e['signer_ids']) for e in classes),
                'signed_non_directory_entries': sum(bool(e['signer_ids']) for e in non_dirs),
                'unsigned_non_directory_entries': sum(not e['signer_ids'] for e in non_dirs),
                'uncompressed_bytes': sum(e['size'] for e in entries),
                'signers': len(signers), 'certificates': len(certificates)}
    if counts != expected:
        raise ValueError('Java result counts disagree with entry facts')
    return certificate_inputs


def verify(args):
    out = fresh_output(args.output)
    archive = artifact(args.jar)
    java, javac = Path(args.java).resolve(strict=True), Path(args.javac).resolve(strict=True)
    paths = [Path(__file__), SOURCE, Path(archive['path']), *jdk_inputs(java), *jdk_inputs(javac)]
    unique = {os.path.normcase(str(path.resolve())): path for path in paths}
    inputs = [artifact(path) for path in unique.values()]
    source = next(ref for ref in inputs if Path(ref['path']) == SOURCE)
    tools = {name: next(ref for ref in inputs if Path(ref['path']) == path)
             for name, path in [('java', java), ('javac', javac)]}
    out.mkdir(parents=True, exist_ok=False)
    classes = out / 'classes'
    classes.mkdir()
    environment = os.environ.copy()
    removed = [key for key in ('JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', '_JAVA_OPTIONS',
                               'JDK_JAVAC_OPTIONS', 'CLASSPATH') if key in environment]
    for key in removed:
        del environment[key]
    compile_command = [str(javac), '-proc:none', '-encoding', 'UTF-8', '-d', str(classes), str(SOURCE)]
    run_command = [str(java), '-cp', str(classes), 'VerifyJarSigners', archive['path'],
                   str(out / 'verification')]
    command = {'scope': 'offline_build_input_JAR_verification_not_game_runtime',
               'archive': archive, 'inputs': inputs, 'compile_argv': compile_command,
               'verify_argv': run_command, 'timeout_seconds_per_stage': args.timeout,
               'removed_environment_option_names': removed,
               'trust_validation_performed': False, 'network_access_requested': False}
    write(out / 'command.json', command)
    receipt = {'schema': 'offline-JarFile-verified-signers-v1',
               'scope': 'cryptographic_JAR_contents_and_public_signers_not_trust_or_AOT',
               'archive': archive, 'verifier_source': source, 'verifier_driver': artifact(__file__),
               'verifier_tools': tools, 'inputs': inputs, 'command': artifact(out / 'command.json'),
               'verified_crypto_entry_contents': False, 'trust_validation_performed': False}
    compiled = []
    exit_code = 1
    try:
        compile_result = execute('javac', compile_command, out, environment, args.timeout)
        receipt['compile_result'] = compile_result
        if compile_result['timed_out'] or compile_result['exit_code'] != 0:
            raise ValueError('Java verifier compilation did not complete successfully')
        compiled = [artifact(path) for path in sorted(classes.glob('*.class'))]
        if not compiled:
            raise ValueError('Java compiler produced no verifier class')
        run_result = execute('java', run_command, out, environment, args.timeout)
        receipt['run_result'] = run_result
        if run_result['timed_out']:
            raise ValueError('JAR verification timed out')
        exit_code = run_result['exit_code'] if run_result['exit_code'] in range(1, 126) else 1
        if run_result['exit_code'] != 0:
            failure = out / 'verification/failure.json'
            if failure.is_file():
                receipt['verification_failure'] = json.loads(failure.read_text(encoding='utf-8'))
                receipt['verification_failure_artifact'] = artifact(failure)
            raise ValueError(f'JAR verification rejected input (Java exit {run_result["exit_code"]})')
        raw_path = out / 'verification/verified-entries.json'
        raw = json.loads(raw_path.read_text(encoding='utf-8'))
        certificate_inputs = validate_result(raw, archive, out / 'verification')
        receipt.update(raw)
        receipt['raw_verifier_result'] = artifact(raw_path)
        receipt['certificate_DER_inputs'] = certificate_inputs
        exit_code = 0
    except (OSError, ValueError, KeyError, TypeError) as error:
        receipt['verified_crypto_entry_contents'] = False
        receipt['error'] = {'kind': type(error).__name__, 'message': str(error)}
        exit_code = exit_code or 1
    receipt['compiled_classes'] = compiled
    try:
        receipt['inputs_after'] = [checked(ref) for ref in inputs]
        receipt['compiled_classes_after'] = [checked(ref) for ref in compiled]
        receipt['all_inputs_unchanged_after_verification'] = True
    except (OSError, ValueError) as error:
        receipt['all_inputs_unchanged_after_verification'] = False
        receipt['verified_crypto_entry_contents'] = False
        receipt['input_identity_error'] = str(error)
        exit_code = 1
    write(out / 'receipt.json', receipt)
    print(json.dumps({'verified': receipt['verified_crypto_entry_contents'],
                      'exit_code': exit_code, 'receipt': artifact(out / 'receipt.json'),
                      'counts': receipt.get('counts')}), flush=True)
    return exit_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jar', required=True, type=Path)
    parser.add_argument('--java', required=True, type=Path)
    parser.add_argument('--javac', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--timeout', type=int, default=180, help='seconds per Java process (default 180)')
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    try:
        return verify(args)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    sys.exit(main())
