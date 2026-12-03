"""Source-only original client matrix reader checks; never loads native code."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('matrix713_Source', ROOT / 'scripts/vulkan_java_matrix_source.py')
S = importlib.util.module_from_spec(spec); sys.modules[spec.name] = S; spec.loader.exec_module(S)


def run(source_verification, receipt):
    proof_ref = S.artifact(source_verification)
    proof = json.loads(S.checked(proof_ref).read_bytes())
    S.need(proof['schema'] == 'vulkan_java_matrix_Source_verification_v1' and proof['verified'] and proof['Source_only'], 'Actual finite Source preparation')
    for ref in proof['inputs']:
        S.checked(ref)
    facts, inputs, resolved = S.source_inputs(S.checked(proof['facts']), S.checked(proof['retained_inputs']))
    contract, direct = S.project(facts, resolved)
    stored = json.loads(S.checked(proof['contract']).read_bytes())
    # JSON normalizes integer layout keys; compare the complete serialized value.
    S.need(json.loads(json.dumps(contract)) == stored, 'Entire current original-Class Source projection reproduced')
    actual = S.checked(proof['assembly']).read_text(encoding='utf8')
    canonical = S.checked(proof['canonical_assembly']).read_text(encoding='utf8')
    expected = S.TEMPLATE.read_text(encoding='utf8').replace('; @SOURCE_METADATA@', S.metadata(contract))
    S.need(actual == canonical == expected and S.audit(actual) == proof['Source_checks'], 'Whole actual/canonical TU byte reproduction')
    groups = ['22-frozen-facts-inputs-and-retained-byte-map', 'complete-original-Class-and-whole-ASM-replay']
    S.need((contract['layouts'][57383]['payload_bytes'], contract['layouts'][57383]['reference_prefix']) == (68, 0) and
        (contract['layouts'][57384]['payload_bytes'], contract['layouts'][57384]['reference_prefix']) == (80, 1), 'Complete base/subclass actual payload shapes')
    S.need([row['name'] for row in contract['field_maps']] == list(S.LANES), 'All16 original logical lane names')
    for i, row in enumerate(contract['field_maps']):
        S.need(row['id'] == 213392 + i and row['rows'] == [dict(receiver_class=57383, offset=i * 4), dict(receiver_class=57384, offset=8 + i * 4)], 'Original inherited FMAP offsets, not memcpy')
    groups.append('original-base-and-subclass-FMAP-and-layout-closure')
    dependencies = {row['id'] for row in contract['TYPEs']}
    for row in contract['TYPEs']:
        S.need(set(row['ancestors']) <= dependencies and (row['parent_component'] is None or row['parent_component'] in dependencies), 'No unresolved logical TYPE dependency')
    S.need(len(contract['runtime_rows']) == 3 and contract['wrong_type_fixture_only'] == 36567, 'Two admitted reader types plus one genuine negative fixture type')
    groups.append('closed-small-TYPE-RTYP-FMAP-symbol-domain')
    copy_at = actual.index('vjm_copy:')
    for guard in ('cmp QWORD PTR [rbx+16],0', 'cmp rdi,QWORD PTR [r12+88]', 'cmp rdi,QWORD PTR [r12+104]',
        'cmp rdi,rax', 'call boom_heap_contains', 'call boom_runtime_type', 'call QWORD PTR [r15+r14*8]'):
        S.need(actual.index(guard) < copy_at, 'Guard/helper precedes any native output publication')
    S.need(actual.count(' mov QWORD PTR [rsi],rax') == 1 and 'mov DWORD PTR [rsp+120],2' in actual, 'Single output loop and nonmutating invalid-output status')
    groups.append('complete-Context-and-native-output-alias-publication-boundaries')
    # These are expected bit lanes, not a Python implementation of heap/FMAPPROC.
    bits = [0x80000000, 0, 1, 0x7F800000, 0xFF800000, 0x7FC01234, 0x7F801234, 0xFFFFFFFF,
        0x3F800001, 0x40000003, 0x40400005, 0x40800007, 0x40A0000B, 0x40C0000D, 0x40E00011, 0x41000013]
    S.need(len(struct.pack('<16I', *bits)) == 64 and not any(op in actual for op in (' movss ', ' mulss ', ' addss ')), 'All32-bit patterns belong to the reader domain')
    groups.append('raw-binary32-any-bits-no-FP-or-finite-policy')
    rejected = []
    for label, before, after in (
        ('entry-partial-pending', 'cmp QWORD PTR [rbx+16],0\n jne vjm_done\n ; Output', 'cmp DWORD PTR [rbx+16],0\n jne vjm_done\n ; Output'),
        ('helper-partial-pending', 'call boom_runtime_type\n cmp DWORD PTR [rbx],0\n jne vjm_done\n cmp QWORD PTR [rbx+16],0', 'call boom_runtime_type\n cmp DWORD PTR [rbx],0\n jne vjm_done\n cmp DWORD PTR [rbx+16],0'),
        ('missing-subclass-prefix', ' DWORD 57384,8\n', ' DWORD 57384,0\n'),
        ('early-copy', 'cmp r14d,16\n jb vjm_lane', 'cmp r14d,1\n jb vjm_lane'),
        ('floating-arithmetic', ' mov eax,DWORD PTR [rax]', ' addss xmm0,xmm1'),
        ('extra-foreign-import', 'EXTERN boom_heap_contains:PROC', 'EXTERN host_read:PROC\nEXTERN boom_heap_contains:PROC'),
        ('changed-lane-identity', 'vjm_fmap_table LABEL QWORD', 'vjm_wrong_order LABEL QWORD')):
        mutant = actual.replace(before, after, 1)
        S.need(mutant != actual, 'Concrete mutation site ' + label)
        try:
            S.audit(mutant)
            S.need(mutant == expected, 'Entire Source identity changed')
        except ValueError:
            rejected.append(label)
        else:
            raise AssertionError('Accepted Source mutation ' + label)
    changed = copy_namespace = copy.deepcopy(facts)
    changed['namespace']['input_fingerprint'] = '0' * 64
    try:
        S.project(copy_namespace, resolved)
    except ValueError:
        rejected.append('server-or-foreign-namespace')
    else:
        raise AssertionError('Foreign namespace accepted')
    groups.append('eight-Source-contract-negative-mutations')
    refs = [proof_ref, S.artifact(__file__), *proof['inputs'], *direct]
    for ref in refs:
        S.checked(ref)
    return S.save(receipt, dict(verified=True, scope='original_client_matrix_Source_only', source_verification=proof_ref,
        groups=groups, group_count=len(groups), rejected_Source_mutations=rejected, inputs=refs, inputs_before_after_equal=True,
        real_heap_or_ASM_executed=False, Native_JVM_GPU_executed=False, original_Java_getters_or_GUI_admitted=False, full_game_ready=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.source_verification, args.receipt)), flush=True)
