"""Project the actual Core lookup into an internal non-diagnostic ASM probe."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'native/runtime/class_loading.asm'
ABI = ROOT / 'native-config/class-loading-probe-abi.json'
HELPERS = ('class_loading_pool_valid', 'class_loading_binding_valid',
           'class_loading_target_valid', 'class_loading_error')


def need(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(value):
    need(artifact(value['path']) == value, 'Changed Source input: ' + value['path'])
    return Path(value['path'])


def save(path, value):
    with path.open('x', encoding='utf8') as stream:
        stream.write(value if isinstance(value, str) else json.dumps(value, indent=2)+'\n')
    return artifact(path)


def project(source):
    def proc(name):
        matches = re.findall(r'^'+name+r' PROC[^\n]*\n.*?^'+name+r' ENDP\n', source, re.M | re.S)
        need(len(matches) == 1, 'Exact complete Core procedure: '+name)
        return matches[0]
    original = '\n'.join(proc(name) for name in (*HELPERS, 'boom_class_loading_find'))
    old = 'clf_empty:\n test r14d,r14d\n jz clf_locked_unprovided\n jmp clf_unlock\n'
    new = 'clf_empty:\n ; Internal no-record only; caller still owes acquisition or a diagnostic.\n jmp clf_unlock\n'
    need(original.count(old) == 1, 'One coverage-dependent empty branch')
    body = original.replace(old, new, 1)
    renames = [('boom_class_loading_find', 'boom_class_loading_probe')]
    renames += [(name, 'clprobe_'+name.removeprefix('class_loading_')) for name in HELPERS]
    for before, after in renames:
        body = body.replace(before, after)
    restored = body
    for before, after in reversed(renames):
        restored = restored.replace(after, before)
    restored = restored.replace(new, old, 1)
    need(restored == original, 'Complete Source inverse of selected procedures')
    header = ('; Internal record probe derived from the exact admitted ASM Core.\n'
              '; A healthy empty record is not a Java/native negative result.\n'
              'option casemap:none\nEXTERN AcquireSRWLockShared:PROC\n'
              'EXTERN ReleaseSRWLockShared:PROC\nPUBLIC boom_class_loading_probe\n.code\n')
    assembly = header + body + '\nEND\n'
    need(re.findall(r'^PUBLIC (\w+)$', assembly, re.M) == ['boom_class_loading_probe'], 'One probe export')
    need(re.findall(r'^(\w+) PROC FRAME$', assembly, re.M) == ['boom_class_loading_probe'], 'One complete FRAME')
    need('AcquireSRWLockExclusive' not in assembly and 'ReleaseSRWLockExclusive' not in assembly, 'Shared-lock read only')
    return assembly, dict(verified=True, original_selected_procedures=original, projected_body=body,
                         reverse_namespace=renames, original_empty_branch=old, projected_empty_branch=new,
                         inverse_restores_every_selected_Source_byte=True)


def prepare(args):
    output = args.output.resolve()
    need(output.is_relative_to(ROOT/'.boom') and not output.exists(), 'Fresh ignored output')
    source_ref = artifact(SOURCE)
    core_ref = artifact(args.core_build)
    core = json.loads(checked(core_ref).read_bytes())
    need(core['verified'] and core['source'] == source_ref and core['FRAME_count'] == 3 and
         core['complete_actual_canonical_nondebug_COFF'] and core['actual_DLL_object_materialization'],
         'Exact admitted Core Source, not another implementation')
    inputs = [artifact(__file__), artifact(ABI), source_ref, core_ref, core['ABI'], core['actual_object']]
    for value in inputs:
        checked(value)
    assembly, inverse = project(SOURCE.read_text(encoding='utf8'))
    output.mkdir(parents=True)
    actual = save(output/'actual.asm', assembly)
    canonical = save(output/'canonical.asm', assembly)
    source_inverse = save(output/'Source-inverse.json', inverse)
    for value in inputs:
        checked(value)
    return save(output/'verification.json', dict(schema='class_loading_probe_Source_v1', verified=True,
        inputs=inputs, inputs_before_after_equal=True, assembly=actual, canonical_assembly=canonical,
        Source_inverse=source_inverse, FRAME_count=1, exports=['boom_class_loading_probe'],
        imports=['AcquireSRWLockShared', 'ReleaseSRWLockShared'],
        Source_only=True, Native_executed=False, Java_negative_coverage_granted=False, full_game_ready=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-build', type=Path, default=ROOT/'.boom/class-loading-core-component-v712-a/machine-a/build.json')
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args())))
