"""Actual original-site Source replay and narrow scalar Lambda regressions.

No assembler, guest code or JVM is executed. Controlled generated Class cases
are labelled as fixtures and cannot replace original-site eligibility replay.
"""
import argparse
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('scalar_capture_Source_tests', ROOT / 'scripts/normal-lambda-scalar-capture-source.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
S, SOURCE, ASM, need = P.S, P.SOURCE, P.ASM, P.need


def run(source_file, baseline_file, receipt):
    source_ref = S.artifact(source_file)
    proof = S.read(source_file)
    need(proof['schema'] == P.SCHEMA and proof['verified'] and proof['Source_only'], 'Actual Source proposal schema')
    for record in proof['inputs']:
        need(S.artifact(record['path']) == record, 'Pinned real Source input unchanged')
    for record in proof['outputs'].values():
        need(S.artifact(record['path']) == record, 'Pinned real output unchanged')
    sources = SOURCE.C.Sources(Path(proof['source_identity']['batch']), Path(proof['source_identity']['plan']))
    generated = S.read(proof['outputs']['generated_record']['path'])
    plan = generated['contract']
    namespace = S.read(proof['namespace']['path'])
    expected = SOURCE.primitive_site(sources, sources.classes[proof['request']['host_class']], proof['request']['constant'])
    need(expected == plan, 'Entire original Class/bootstrap/loader/module/target contract replay')
    identities = tuple(proof['proposed_identity_tail'][key] for key in ('type_id', 'first_method', 'first_field'))
    reproduced = P.generated_record(sources, expected, namespace, Path(generated['class_file']['path']), identities)
    need(reproduced == generated, 'All generated metadata joins actual Class and namespace tail')
    text, body_proof = ASM.body(generated, sources, None)
    need(body_proof == S.read(proof['outputs']['body_proof']['path']), 'Whole body proof replay')
    original_TU = Path(proof['outputs']['data_and_code_assembly']['path']).read_text()
    need(original_TU.endswith(text + '\nEND\n'), 'Whole generated ASM payload replay')
    need(body_proof['new_template_inverse']['full_QWORD_pending']
         and body_proof['new_template_inverse']['complete_template_inverse']
         and body_proof['actual_three_method_PC_mapping']['whole_PC_inverse'], 'Whole pending/PC inverse proofs')
    methods = {m['name']: m for m in generated['methods']}
    for method in generated['methods']:
        mid = method['id']
        entry = (' cmp DWORD PTR [rbx],0\n jne lambda_m' + str(mid) + '_exit\n'
                 ' cmp QWORD PTR [rbx+16],0\n jne lambda_m' + str(mid) + '_exit\n')
        need(entry in text, 'Full incoming kind/pending guard precedes entry and depth mutation')
        need('lambda_m' + str(mid) + '_save_first:' in text and 'lambda_m' + str(mid) + '_leave_checked:' in text,
             'Balanced trace cleanup retains the first whole Context32')
    need(' call boom_m' + str(plan['implementation_member']['method']) + '\n' in text,
         'Actual original normal implementation entry retained')
    independent = ASM.load('scalar_test_independent_bytecode', ROOT / 'scripts/verify-normal-lambda-exact-primitive-source.py')
    independent.semantics(Path(generated['class_file']['path']).read_bytes(), plan, generated)

    rejected = []
    def rejects(name, operation):
        try:
            operation()
        except (ValueError, AssertionError):
            rejected.append(name)
        else:
            raise AssertionError('Accepted controlled negative: ' + name)

    for name, mutate in (
        ('changed-original-capture-type', lambda g: g['contract']['captures'].__setitem__(0, 'I' if g['contract']['captures'][0] != 'I' else 'J')),
        ('wrong-scalar-field-width', lambda g: g['layout']['fields'][0].update(storage_bytes=4)),
        ('wrong-GC-reference-prefix', lambda g: g['layout'].update(reference_prefix=g['layout']['reference_prefix'] + 1)),
        ('wrong-original-normal-entry', lambda g: g['contract']['implementation_member'].update(method=0)),
    ):
        bad = copy.deepcopy(generated)
        mutate(bad)
        rejects(name, lambda: ASM.body(bad, sources, None))
    rejects('virtual-binding-for-static-target', lambda: ASM.body(generated, sources, dict(callee='host-pointer')))
    for name, mutate in (
        ('nonempty-reference-SAM-argument', lambda p: p.update(sam_arguments=['Ljava/lang/Object;'])),
        ('primitive-result', lambda p: p.update(sam_result='I')),
        ('unsupported-capture-descriptor', lambda p: p['captures'].__setitem__(0, 'Q')),
        ('nonstatic-handle', lambda p: p['implementation'].update(reference_kind=5)),
    ):
        bad = copy.deepcopy(plan)
        mutate(bad)
        need(not ASM.scalar_noarg_reference_domain(bad), 'No unrelated writer capability widening: ' + name)
        rejected.append(name)

    output = Path(receipt).resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source test receipt')
    output.parent.mkdir(parents=True, exist_ok=True)
    bad = copy.deepcopy(generated)
    blob = Path(bad['class_file']['path']).read_bytes()
    # Change a complete UTF8 field name, then reseal every generated Code hash.
    # Whole original Class semantics, rather than a recorded digest, rejects it.
    needle = b'\x01\x00\x02c0'
    need(blob.count(needle) >= 1, 'Actual first captured field declaration and references')
    blob = blob.replace(needle, b'\x01\x00\x02d0')
    path = output.parent / (output.stem + '-rehashed-wrong-field.class')
    need(not path.exists(), 'Fresh negative Class fixture')
    path.write_bytes(blob)
    bad['class_file'] = S.artifact(path)
    raw = SOURCE.I.Source(blob)
    for method, declaration in zip(bad['methods'], raw.methods):
        method['code_sha256'] = hashlib.sha256(raw.code(declaration)['bytes']).hexdigest()
    rejects('rehashed-generated-Class-capture-field-change', lambda: ASM.body(bad, sources, None))

    # Generate all scalar widths in one controlled Class. This validates typed
    # locals, stores/loads, category2 slots and references; it grants no original
    # host contract, IDs, root registration or machine acceptance to the fixture.
    fixture = copy.deepcopy(plan)
    fixture['captures'] = list(ASM.WIDTHS) + ['Ljava/lang/ClassLoader;']
    fixture['factory_descriptor'] = '(' + ''.join(fixture['captures']) + ')L' + fixture['interface']['name'] + ';'
    fixture['implementation_arguments'] = fixture['captures'][:]
    fixture['implementation']['descriptor'] = '(' + ''.join(fixture['captures']) + ')' + fixture['implementation_result']
    fixture['capture_layout'] = SOURCE.capture_layout(fixture['captures'])
    need(ASM.scalar_noarg_reference_domain(fixture), 'Only exact scalar captures in the new noarg domain')
    scalar_blob = SOURCE.generated_class(fixture)
    scalar_semantics = independent.semantics(scalar_blob, fixture)
    fixture_record = copy.deepcopy(generated)
    fixture_record['contract'] = fixture
    fixture_record['layout'] = dict(fixture['capture_layout'], fields=[dict(f, id=identities[2] + i)
        for i, f in enumerate(fixture['capture_layout']['fields'])])
    template = ASM._primitive_template(fixture_record, sources)
    for field in fixture_record['layout']['fields']:
        need(ASM.field_store(field) in template and ASM.field_load(field) in template, 'All exact width/bit-preserving scalar field operations')
    need(scalar_semantics['constructor_factory_SAM_max_locals'] == [12, 11, 1], 'J/D use two JVM local slots, normal argv stays one QWORD/value')

    # Replay every real old (I)Z record in the pinned original prefix. Both
    # complete ASM and proof must stay identical to the preserved old module.
    baseline = Path(baseline_file).resolve()
    old_text = baseline.read_text()
    old_scope = dict(__file__=ASM.__file__, __name__='scalar_test_old_published_writer')
    exec(compile(old_text, str(baseline), 'exec'), old_scope)
    old_tree, current_tree = ast.parse(old_text), ast.parse(Path(ASM.__file__).read_text())
    for name in ('primitive_body', '_primitive_template'):
        old = next(n for n in old_tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
        current = next(n for n in current_tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
        need(ast.get_source_segment(old_text, old) == ast.get_source_segment(Path(ASM.__file__).read_text(), current),
             'Complete published function remains byte-for-byte: ' + name)
    prefix = S.checked(namespace['normal_prefix'])
    old_records = S.read(prefix)['generated']
    comparisons = []
    for record in old_records:
        p = record['contract']
        if p['rule'] == ASM.RULE and p['sam_arguments'] == ['I'] and p['sam_result'] == 'Z':
            old, current = old_scope['body'](record, sources, None), ASM.body(record, sources, None)
            need(old == current, 'Complete existing ref/int(I)Z output and proof unchanged')
            comparisons.append(dict(type_id=record['type_id'], assembly_SHA256=hashlib.sha256(current[0].encode()).hexdigest()))
    need(comparisons, 'At least one actual old machine-domain regression record')
    inputs = [source_ref, S.artifact(__file__), S.artifact(baseline), S.artifact(prefix), *proof['inputs'],
              *proof['outputs'].values(), generated['class_file'], S.artifact(path)]
    need(all(S.artifact(item['path']) == item for item in inputs), 'All finite test inputs unchanged')
    result = dict(schema='exact_scalar_capture_noarg_reference_Lambda_Source_tests_v1', verified=True,
        source_verification=source_ref, inputs=inputs, inputs_before_after_equal=True,
        actual_original_contract_and_Class_and_ASM_replayed=True, full_pending_and_actual_three_method_PCs=True,
        rejected=rejected, rejected_count=len(rejected), old_I_Z_records_replayed=comparisons,
        old_I_Z_complete_ASM_and_proof_equal=True, all_scalar_Class_fixture=scalar_semantics,
        all_scalar_fixture_is_original_Source_admitted=False, namespace_or_runtime_admission=False,
        ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf8')
    return dict(verified=True, receipt=S.artifact(output), rejected=len(rejected), old_I_Z=len(comparisons))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source-verification', 'baseline-assembly', 'receipt'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.source_verification, args.baseline_assembly, args.receipt)), flush=True)
