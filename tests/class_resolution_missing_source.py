"""Source-only regression checks for the real NCDFE/CNFE bridge; no ASM runs."""
import argparse
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('missing_resolution_Source', ROOT / 'scripts/class-resolution-missing-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


def rejected(action, label):
    try:
        action()
    except (ValueError, FileNotFoundError):
        return dict(case=label, rejected=True)
    raise AssertionError('Source negative accepted: ' + label)


def replay(path):
    with patch.object(sys, 'argv', [str(S.ROOT / 'scripts/class-resolution-missing-source.py'),
                                   '--output', str(path), '--verify-existing']):
        with redirect_stdout(io.StringIO()):
            S.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    verification, receipt = args.source_verification.resolve(), args.receipt.resolve()
    S.require(receipt.is_relative_to(S.ART) and not receipt.exists(), 'Use a fresh immutable .boom receipt')
    source = json.loads(verification.read_text(encoding='utf-8-sig'))
    S.require(source['schema'] == 'class_resolution_missing_Source_v1' and source['verified'], 'Bridge Source receipt required')
    source_inputs = source['source_arguments']
    catalog, image = Path(source_inputs['catalog']), Path(source_inputs['original_image'])
    deferred = Path(source_inputs['deferred_verification']) if source_inputs['deferred_verification'] else None
    before = dict(source_receipt=S.artifact(verification), test=S.artifact(__file__),
                  inputs=source['inputs'], artifacts=source['artifacts'])
    for ref in source['inputs'].values():
        S.checked(ref)
    for ref in source['artifacts'].values():
        S.checked(ref)
    fresh, outputs = S.prepare(catalog, image, deferred)
    for name, expected in outputs.items():
        S.require(S.checked(source['artifacts'][name]).read_bytes() == expected, 'Full Source replay differs: ' + name)
    plan = json.loads(outputs['binding-plan.json'])
    S.require(not fresh['negative_proof_qualified'] and not fresh['production_profile_bound'] and
              plan['closed_source_profile_qualified'] == 0 and plan['closed_source_profile_SHA256'] is None and
              not plan['pool_data_ASM_generated'] and all(row['negative_proof_qualified'] == 0 and
              row['negative_proof_SHA256'] is None for row in plan['rows48']),
              'Partial Source facts must not create a qualified negative or a production Pool')
    groups = [dict(case='original_Class_Code_and_full_generated_TUs_replay', passed=True,
                   callback_UIDs=fresh['original_callback_UIDs'], unqualified_rows=len(plan['rows48']))]
    kernel = S.KERNEL.read_text(encoding='utf-8-sig')
    mutants = [
        ('pending_high_QWORD_guard', kernel.replace('cmp QWORD PTR [rbx+16],0', 'cmp DWORD PTR [rbx+16],0', 1)),
        ('callback_pending_guard', kernel.replace('call QWORD PTR [rsi+96]\n cmp DWORD PTR [rbx],0\n jne rlcm_done\n cmp QWORD PTR [rbx+16],0',
                                                 'call QWORD PTR [rsi+96]\n cmp DWORD PTR [rbx],0\n jne rlcm_done\n cmp DWORD PTR [rbx+16],0', 1)),
        ('unconditional_origin_restore', kernel.replace(' mov QWORD PTR [rbx+4],rax', ' mov QWORD PTR [rbx+4],rax\n mov QWORD PTR [rbx+4],rax', 1)),
        ('fake_Throwable_field_write', kernel.replace(' mov r15,rax', ' mov r15,rax\n mov QWORD PTR [r15+8],0', 1)),
        ('unframed_public_entry', kernel.replace(S.SERVICE + ' PROC FRAME', S.SERVICE + ' PROC', 1)),
    ]
    negatives = [rejected(lambda text=text: S.kernel_contract(text), label) for label, text in mutants]
    S.require(all(text != kernel for _, text in mutants), 'Negative Source mutation did not apply')
    groups.append(dict(case='full_pending_callback_origin_and_Java_field_guards', passed=True, negatives=list(negatives)))
    # A completed receipt must be verifiable without opening any write path.
    with patch.object(Path, 'write_bytes', side_effect=AssertionError('verify-existing wrote bytes')), \
            patch.object(Path, 'write_text', side_effect=AssertionError('verify-existing wrote text')), \
            patch.object(Path, 'mkdir', side_effect=AssertionError('verify-existing created a directory')):
        replay(verification.parent)
    groups.append(dict(case='completed_Source_verify_existing_is_read_only', passed=True))
    cases = receipt.parent / (receipt.stem + '-cases')
    S.require(not cases.exists(), 'Negative Source case directory already exists')
    cases.mkdir(parents=True)
    altered = cases / 'altered-original-image'
    original_string = plan['original']['classes']['java/lang/String']
    original_path = (image / original_string['origin']['jar_entry']).resolve()
    altered_path = altered / original_string['origin']['jar_entry']
    altered_path.parent.mkdir(parents=True)
    data = bytearray(original_path.read_bytes())
    data[-1] ^= 1
    altered_path.write_bytes(data)
    negatives.append(rejected(lambda: S.original_facts(catalog, altered, {}), 'original_Class_changed_not_catalog_negative'))
    if deferred:
        changed = json.loads(deferred.read_text(encoding='utf-8-sig'))
        changed['methods'][0]['original_Code'][0] ^= 1
        changed_path = cases / 'changed-deferred-Code.json'
        changed_path.write_bytes(S.encoded(changed))
        negatives.append(rejected(lambda: S.deferred_facts(changed_path, catalog, {}), 'deferred_Code_changed'))
    counterfeit = cases / 'counterfeit-admission'
    counterfeit.mkdir()
    for name in source['artifacts']:
        (counterfeit / name).write_bytes((verification.parent / name).read_bytes())
    changed_plan = json.loads((counterfeit / 'binding-plan.json').read_text(encoding='utf-8'))
    changed_plan['closed_source_profile_qualified'] = 1
    (counterfeit / 'binding-plan.json').write_bytes(S.encoded(changed_plan))
    changed_source = dict(source, artifacts={name: S.artifact(counterfeit / name) for name in source['artifacts']})
    (counterfeit / 'verification.json').write_bytes(S.encoded(changed_source))
    negatives.append(rejected(lambda: replay(counterfeit), 'self_asserted_negative_qualification'))
    groups.append(dict(case='Source_identity_and_no_partial_negative_admission', passed=True,
                       negatives=negatives[5:]))
    for ref in source['inputs'].values():
        S.checked(ref)
    for ref in source['artifacts'].values():
        S.checked(ref)
    S.require(before['source_receipt'] == S.artifact(verification) and before['test'] == S.artifact(__file__),
              'Source test inputs changed during verification')
    result = dict(schema='class_resolution_missing_Source_tests_v1', verified=True, source_only=True,
                  source_verification=before['source_receipt'], test=before['test'], groups=groups,
                  groups_passed=len(groups), negatives_rejected=len(negatives), inputs_before_after_equal=True,
                  ML_LINK_Native_JVM_GPU_executed=False, typed_pending_executed=False,
                  closed_classpath_negative_proven=False, production_profile_bound=False)
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_bytes(S.encoded(result))
    print(json.dumps({'verified': True, 'groups': len(groups), 'negatives': len(negatives), 'receipt': S.artifact(receipt)}))


if __name__ == '__main__':
    main()
