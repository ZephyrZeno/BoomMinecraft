"""Source-only admission of the paired scalar adapter's component build plan.

The plan and its SHA256 are explicit inputs. This suite reads existing small
COFF/PE files and exercises malformed import-library/Source/plan boundaries;
it never assembles, links, loads a DLL, or supplies a pretend Java heap.
"""
import argparse
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True


def require(value, message):
    if not value:
        raise ValueError(message)


def module(path):
    spec = importlib.util.spec_from_file_location('find_loaded_component_build_Source_tests', path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = value
    spec.loader.exec_module(value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    location = parser.add_mutually_exclusive_group(required=True)
    location.add_argument('--plan', type=Path)
    location.add_argument('--bridge', type=Path)
    parser.add_argument('--plan-sha256')
    parser.add_argument('--bridge-sha256')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    B = module(ROOT / 'scripts/class-loader-find-loaded-build.py')
    output = B.C.ignored(args.output)
    require(not output.exists(), 'Fresh immutable Source-test output')
    bridge_ref = None; previous_builder = None
    if args.bridge:
        require(args.bridge_sha256 and not args.plan_sha256, 'Exact immutable read-only bridge SHA256')
        bridge_ref = B.pin(args.bridge, args.bridge_sha256)
        bridge = B.bridge_context(bridge_ref)
        plan_ref = bridge['original_plan']; previous_builder = bridge['builder_upgrade']['retained_before']
    else:
        require(args.plan_sha256 and not args.bridge_sha256, 'Exact immutable machine-plan SHA256')
        plan_ref = B.pin(args.plan, args.plan_sha256)
    plan, _, engine = B.context(plan_ref, previous_builder)
    inputs = dict(B.live_plan_inputs(plan, previous_builder), plan=plan_ref, build_Source_test=B.artifact(__file__))
    if bridge_ref:
        inputs['verification_bridge'] = bridge_ref
        inputs.update({'bridge/' + key:value for key,value in bridge['inputs'].items()})
    require(B.snapshot(inputs) == inputs, 'Closed Source-only plan/test input set')
    output.mkdir(parents=True)
    rejected, positives, fixtures = [], [], {}

    def reject(name, call):
        try:
            call()
        except (ValueError, KeyError, struct.error, UnicodeError) as error:
            rejected.append(dict(case=name, exception=type(error).__name__, message=str(error)))
        else:
            raise ValueError('Accepted negative Source case: ' + name)

    def write(name, raw):
        path = output / name
        with path.open('xb') as stream:
            stream.write(raw)
        fixtures[name] = B.artifact(path)
        return fixtures[name]

    paths = plan['output_paths']
    require(plan['planned_process_counts'] == dict(ML=4, LINK=1) and len(plan['commands']) == 5 and
            all('ml64' in Path(row['argv'][0]).stem.casefold() for row in plan['commands'][:4]) and
            Path(plan['commands'][4]['argv'][0]).stem.casefold() == 'link', 'Exactly four paired ML and one component LINK commands')
    response = B.response_text(paths, plan['Core'], plan['inputs'])
    response_inputs = [line[1:-1] for line in response.splitlines() if line.startswith('"')]
    require(response_inputs == [paths['service_actual_object'], plan['Core']['actual_object']['path'],
                               plan['inputs']['runtime_import_library']['path'], plan['inputs']['kernel32_library']['path']] and
            all(paths[role + '_' + variant + '_object'] not in response for role, variant in
                (('native', 'actual'), ('native', 'canonical'), ('service', 'canonical'))) and
            [line[8:] for line in response.splitlines() if line.startswith('/EXPORT:')] == list(B.DLL_EXPORTS),
            'Native facade and canonical objects are excluded; only the two real objects and actual libraries enter LINK')
    require(Path(paths['link_response']).read_bytes() == response.encode(), 'Whole immutable LINK response replay')
    positives.append('four_ML_one_LINK_two_real_objects_native_facade_paired_only')

    for role in ('native', 'service'):
        source = Path(paths[role + '_actual_assembly']).read_text(encoding='utf-8')
        require(Path(paths[role + '_actual_assembly']).read_bytes() == Path(paths[role + '_canonical_assembly']).read_bytes(),
                'Complete paired Source equality')
        contract = plan['contracts'][role]
        apply = lambda text: B.source_contract(text, contract['exports'], contract['imports'], contract['framed_procedures'])
        require(apply(source) == contract, 'Exact independently replayed Source contract')
        for label, suffix in (
            ('extra_public', '\nPUBLIC invented_data\n'),
            ('extra_import', '\nEXTERN invented_data:BYTE\n'),
            ('extra_FRAME', '\ninvented PROC FRAME\n'),
            ('untracked_include', '\nINCLUDE untracked.inc\n'),
            ('untracked_library', '\nINCLUDELIB untracked.lib\n'),
            ('second_translation_unit', '\nEND\n')):
            reject(role + '_' + label, lambda suffix=suffix: apply(source + suffix))
    require(plan['contracts']['native']['FRAME_count'] == plan['contracts']['service']['FRAME_count'] == 1 and
            plan['contracts']['service']['imports'] == sorted((*B.RUNTIME_IMPORTS, 'boom_class_loading_find')),
            'Native and scalar service each have one FRAME; service only queries the Core')
    positives.append('whole_TU_Source_replay_one_FRAME_each_no_data_placeholder')

    for key, value in (
        ('planned_process_counts', dict(ML=6, LINK=1)),
        ('paired_units', 1),
        ('linked_new_units', ['native', 'service']),
        ('linked_retained_units', ['Core', 'fabricated_data']),
        ('native_facade_linked', True),
        ('native_facade_executed', True),
        ('placeholder_VM_data_created', True),
        ('real_heap_fixture_executed', True),
        ('original_game_started', True),
        ('schema', 'class_loading_component_pair_plan_v1')):
        changed = copy.deepcopy(plan)
        changed[key] = value
        reject('scope_' + key, lambda changed=changed: B.plan_scope(changed))
    reject('Core_receipt_is_not_native_Source_authority', lambda: B.source_authority(plan['inputs']['Core_build'], {}))
    bad_inputs = copy.deepcopy(plan['inputs'])
    bad_inputs['runtime_import_library']['path'] += '"\n/EXPORT:invented'
    reject('quoted_response_argument_injection', lambda: B.response_text(paths, plan['Core'], bad_inputs))
    positives.append('scope_rejects_facade_execution_Core_receipt_alias_and_placeholder_data')

    archive = B.checked(plan['inputs']['runtime_import_library']).read_bytes()
    found = B.import_library(archive, B.RUNTIME_IMPORTS, 'boom-runtime.dll')
    require(found == plan['runtime']['genuine_short_imports'], 'Actual runtime import-library records replay')
    positives.append('genuine_actual_AMD64_named_CODE_runtime_import_library')
    reject('archive_signature', lambda: B.import_library(b'?' + archive[1:], B.RUNTIME_IMPORTS, 'boom-runtime.dll'))
    reject('archive_truncation', lambda: B.import_library(archive[:-1], B.RUNTIME_IMPORTS, 'boom-runtime.dll'))
    reject('wrong_DLL_provider', lambda: B.import_library(archive, B.RUNTIME_IMPORTS, 'invented.dll'))
    for name, row in found.items():
        begin = row['member_offset']; member = begin + 60
        size = int(archive[begin + 48:begin + 58].strip()); end = member + size
        for label, offset, raw in (
            ('x86_machine', member + 6, struct.pack('<H', 0x14C)),
            ('data_import', member + 18, struct.pack('<H', 5)),
            ('ordinal_import', member + 18, struct.pack('<H', 0)),
            ('bad_payload_range', member + 12, struct.pack('<I', size)),
            ('unsupported_short_import_version', member + 4, struct.pack('<H', 1)),
            ('unterminated_DLL_name', end - 1, b'X')):
            changed = bytearray(archive); changed[offset:offset + len(raw)] = raw
            reject(name + '_' + label, lambda changed=changed: B.import_library(bytes(changed), B.RUNTIME_IMPORTS, 'boom-runtime.dll'))
        record = archive[begin:end + (size & 1)]
        reject(name + '_duplicate_import', lambda record=record: B.import_library(archive + record, B.RUNTIME_IMPORTS, 'boom-runtime.dll'))
        removed = archive[:begin] + archive[end + (size & 1):]
        reject(name + '_missing_import', lambda removed=removed: B.import_library(removed, B.RUNTIME_IMPORTS, 'boom-runtime.dll'))
    require(B.runtime_authority(plan['inputs'], engine) == plan['runtime'], 'Actual executable nonforwarded runtime exports and source/import-library identity')
    positives.append('actual_runtime_DLL_export_Source_and_import_library_join_without_loading')

    metadata = B.read(plan['inputs']['runtime_metadata'])
    for key, value in (('sha256', '0' * 64), ('java_runtime', True), ('c_runtime', True), ('rust_runtime', True)):
        changed = copy.deepcopy(metadata); changed[key] = value
        ref = write('wrong-runtime-' + key + '.json', json.dumps(changed).encode())
        changed_inputs = dict(plan['inputs'], runtime_metadata=ref)
        reject('runtime_metadata_' + key, lambda changed_inputs=changed_inputs: B.runtime_authority(changed_inputs, engine))
    key = next(key for key in plan['inputs'] if key.startswith('runtime_sources/'))
    changed_inputs = dict(plan['inputs']); del changed_inputs[key]
    reject('runtime_Source_missing_from_closure', lambda: B.runtime_authority(changed_inputs, engine))
    tracked = write('closure-fixture.bin', b'original')
    with Path(tracked['path']).open('ab') as stream:
        stream.write(b'changed')
    fixtures['closure-fixture.bin'] = B.artifact(tracked['path'])
    reject('changed_input_rejected_before_execution', lambda: B.checked(tracked))
    reject('unplanned_process_audit', lambda: sys.audit('subprocess.Popen', None, ['invented.exe'], None, None))
    reject('native_load_audit', lambda: sys.audit('ctypes.dlopen', 'invented.dll'))
    completed_check = None
    if Path(paths['build_receipt']).is_file():
        original_build = B.artifact(paths['build_receipt'])
        before = B.directory_snapshot(Path(plan['output']))
        readonly = [True]; writes, spawns = [], []
        def audit_completed(event, event_args):
            if not readonly[0]:
                return
            if event == 'open' and len(event_args) >= 3 and isinstance(event_args[2], int) and event_args[2] & (
                    os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                writes.append(str(event_args[0])); raise ValueError('Completed verification attempted a file write')
            if event in ('os.remove','os.rename','os.rmdir','os.mkdir'):
                writes.append(event); raise ValueError('Completed verification attempted a filesystem mutation')
            if event in ('subprocess.Popen','ctypes.dlopen','os.system','os.startfile','os.exec','os.posix_spawn'):
                spawns.append(event); raise ValueError('Completed verification attempted process/native execution')
        sys.addaudithook(audit_completed)
        old_run, old_save, old_argv = B.C.run, B.save, sys.argv
        def no_run(*unused_args, **unused_kwargs):
            spawns.append('C.run'); raise ValueError('Completed verification called the machine runner')
        def no_save(*unused_args, **unused_kwargs):
            writes.append('save'); raise ValueError('Completed verification called the artifact writer')
        B.C.run, B.save = no_run, no_save
        argv = ['class-loader-find-loaded-build.py', '--verify-existing']
        argv += ['--bridge', str(args.bridge), '--bridge-sha256', args.bridge_sha256] if bridge_ref else [
            '--plan', str(args.plan), '--plan-sha256', args.plan_sha256]
        stdout = io.StringIO()
        try:
            sys.argv = argv
            with contextlib.redirect_stdout(stdout):
                B.main()
        finally:
            readonly[0] = False
            B.C.run, B.save, sys.argv = old_run, old_save, old_argv
        result = json.loads(stdout.getvalue())
        require(result['result'] == original_build and result['read_only_verification'] and not result['executed_root_tools'] and
                not writes and not spawns and B.directory_snapshot(Path(plan['output'])) == before and
                B.artifact(paths['build_receipt']) == original_build,
                'Completed CLI --verify-existing returns the original build receipt with zero process launches or filesystem mutations')
        completed_check = dict(original_build=original_build, returned_build=result['result'],
            original_output_artifacts=len(before), complete_directory_before_after_equal=True,
            file_write_attempts=writes, process_or_native_attempts=spawns,
            original_plan_build_and_checkpoints_unchanged=True)
        positives.append('completed_CLI_verify_existing_returns_original_receipt_without_spawn_or_any_filesystem_write')
    require(B.snapshot(inputs) == inputs, 'Every existing Source/Core/COFF/runtime/tool input unchanged after Source checks')
    result = B.save(output / 'verification.json', dict(schema='class_loader_find_loaded_build_Source_tests_v1', verified=True,
        Source_only=True, plan=plan_ref, inputs=inputs, inputs_before_after_equal=True, positive_checks=positives,
        rejected=rejected, negative_case_count=len(rejected), fixture_artifacts=fixtures,
        completed_readonly_verification=completed_check,
        planned_process_counts=dict(ML=4, LINK=1), executed_process_counts=dict(ML=0, LINK=0),
        native_facade_paired_only=True, native_facade_linked=False, native_facade_executed=False,
        real_heap_fixture_executed=False, DLL_loaded=False, original_game_started=False, findings=[]))
    print(json.dumps(dict(result=result, negative_case_count=len(rejected), Source_only=True,
                          ML_LINK_Native_executed=False, original_game_started=False)))


if __name__ == '__main__':
    main()
