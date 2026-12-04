"""Source-only regression checks for finite initialization/CINV graph projection."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('initializer_runtime_Source_tests', ROOT / 'scripts/class-initializer-runtime-source.py')
S = importlib.util.module_from_spec(spec); spec.loader.exec_module(S)
need = S.need


def checked(ref):
    data = Path(ref['path']).read_bytes(); digest = ref.get('digest', ref)
    need(len(data) == digest['size'] and hashlib.sha256(data).hexdigest() == digest['sha256'], 'Exact Source artifact digest')
    return data


def text(ref):
    return checked(ref).decode('utf-8').replace('\r\n', '\n')


def load(ref):
    return json.loads(checked(ref))


def whole_inverse(before, after, edits, prefix):
    need(after.startswith(prefix), 'Exact new EXTERN prefix')
    after = after[len(prefix):]; old_at = new_at = 0
    for row in edits:
        at, next_at = row['offset'], row['new_offset']
        need(at >= old_at and next_at >= new_at and
             before[old_at:at] == after[new_at:next_at] and
             before[at:at + len(row['before'])] == row['before'] and
             after[next_at:next_at + len(row['after'])] == row['after'], 'Whole Source exact forward/inverse segment')
        old_at = at + len(row['before']); new_at = next_at + len(row['after'])
    need(before[old_at:] == after[new_at:], 'Complete unchanged Source suffix')


def declarations(value):
    defined = set(re.findall(r'(?m)^(\w+)(?::|\s+(?:PROC|LABEL|DWORD|QWORD|BYTE|WORD)\b)', value))
    return defined | set(re.findall(r'^EXTERN (\w+):', value, re.M))


def symbols_closed(references, available):
    need(not (references - available), 'Every newly referenced symbol is declared or defined: ' + ','.join(sorted(references - available)))


def init_rows_equal(old, new, classes):
    for cid, (left, right) in enumerate(zip(old, new)):
        expected = f' QWORD OFFSET boom_class{cid},0\n' if cid in classes else left[1]
        need(right[1] == expected, 'Only Source-qualified initialization directory rows change')


def ctor_rows_equal(old, new, records, methods):
    for index, (left, right) in enumerate(zip(old, new)):
        if index not in records: expected = left[1]
        else:
            row = records[index]
            expected = f' QWORD OFFSET provider_cinvoke_site{index},0\n' if row['available'] and row['method'] in methods else ' QWORD 0,0\n'
        need(right[1] == expected, 'Exact constructor method qualification without class-wide promotion')


def no_unprovided_targets(targets, methods):
    need(not ({'boom_m' + str(uid) for uid in methods} & targets), 'Unprovided constructor must have no invented Code or diagnostic callback reference')


def root_bank_equal(assembly, records, span, primitives):
    marker = span['symbol'] + ' LABEL QWORD\n'; at = assembly.index(marker) + len(marker)
    region = assembly[at:assembly.index('\n.data\n', at)]
    cells = re.findall(r'(?m)^(\w+) QWORD \?$', region)
    roots = [row['failure_root_symbol'] for row in records]
    static = ['boom_s' + str(row['class_id']) + '_' + str(field['index'])
              for row in records for field in row['new_static_fields'] if not field['reference']]
    need(span['count'] == span['failure_roots'] == len(roots) and span['new_reference_static_cells'] == 0 and
         len(static) == primitives and cells == roots + static, 'Registered failure roots exclude trailing primitive static storage')


def run(source_file, receipt, constructor_qualification=None):
    proof_ref = S.A.artifact(source_file); proof = load(proof_ref)
    need(proof['schema'] == S.SCHEMA and proof['verified'] and proof['source_only'] and
         proof['inputs_before_after_equal'] and not proof['namespace_or_Java_ID_extension'] and
         not proof['ML_LINK_Native_JVM_Git_executed'] and not proof['full_game_ready'], 'Source-only current-graph contract')
    api_ref = S.A.artifact(S.__file__)
    need(api_ref in proof['inputs'], 'Runtime Source proof pins this exact producer')
    selection, inverse = load(proof['selection']), load(proof['Source_inverse'])
    initializer = load(proof['initializer_source']); original_selection = load(initializer['selection'])
    graph = load(proof['actual_parent']); namespace = load(proof['namespace'])
    need(proof['namespace'] == initializer['namespace'] == graph['namespace'] and
         selection['root_span'] == proof['required_Entry_root_registration'] == initializer['root_span'] and
         selection['primitive_static_cells'] == initializer['primitive_static_cells'], 'Exact namespace, current parent, root and primitive protocol')
    records = original_selection['records']; classes = {row['class_id'] for row in records}
    need(selection['StateQualified'] == sorted(classes) and selection['new_Java_IDs'] == 0 and
         not selection['namespace_extended'] and not selection['original_SourceV_changed'], 'Independent state qualification grants no method or namespace IDs')
    units = {row['role']: row for row in proof['units']}
    need(set(units) == {'selected-dispatch', 'remaining-original-diagnostics'}, 'Only two runtime Source roles')
    current = {row['role']: row for row in graph['changed_units']}
    for role, unit in units.items():
        need(unit['previous_object'] == current[role]['object'] and unit['original_assembly'] == current[role]['assembly'] and
             graph['objects'].count(unit['previous_object']) == 1, 'Replacement binds the exact current actual object/Source')
    old_dispatch = text(units['selected-dispatch']['original_assembly']); dispatch = text(units['selected-dispatch']['assembly'])
    old_diag = text(units['remaining-original-diagnostics']['original_assembly']); diag = text(units['remaining-original-diagnostics']['assembly'])
    whole_inverse(old_dispatch, dispatch, inverse['dispatch_edits'], inverse['dispatch_EXTERN_prefix'])
    whole_inverse(old_diag, diag, inverse['diagnostic_edits'], inverse['diagnostic_EXTERN_prefix'])
    ci_ref = current['normal-ConstructorInvoke-capacity']['assembly']; ci_text = text(ci_ref)
    capacity, headers = S.constructor_headers(ci_text)
    need(capacity == namespace['type_capacity'], 'Current complete CINV capacity')
    need('ci_pending:\n mov rax,QWORD PTR [rcx+8]\n test rax,rax\n jz ci_unlinked\n' in ci_text and
         'ci_unlinked:\n mov DWORD PTR [rbx],20\n jmp ci_zero\n' in ci_text, 'Actual retained CINV Source implements null/null rejection as kind20')
    model_ref, = [ref for ref in proof['inputs'] if Path(ref['path']).name == 'constructor-invocation.json']
    model = load(model_ref)
    need(inverse['original_CINV_count'] == len(model['records']) and inverse['current_CINV_count'] == len(headers) and
         inverse['retained_tail_records'] == len(headers) - len(model['records']), 'All original CINV indexes and retained derived tail')
    for header, row in zip(headers, model['records']):
        need(header == [row['owner'], row['slot'], row['method'], row['modifiers'], len(row['parameters']), int(row['available'])], 'Original complete Record32 join')
    affected = {index: row for index, row in enumerate(model['records']) if row['owner'] in classes}
    methods = set(selection['MethodQualified'])
    ready = [index for index, row in affected.items() if row['available'] and row['method'] in methods]
    pending = sorted(row['method'] for row in affected.values() if row['available'] and row['method'] not in methods)
    unavailable = [index for index, row in affected.items() if not row['available']]
    need(selection['affected_ctor_indices'] == list(affected) and selection['ready_ctor_indices'] == ready and
         selection['pending_ctor_methods'] == selection['unprovided_ctor_methods'] == pending and selection['unavailable_ctor_indices'] == unavailable and
         selection['unprovided_ctor_target_owners'] == {str(uid): [] for uid in pending} and
         selection['unprovided_constructor_policy'] == 'no diagnostic callback provided; native kind20' and
         methods == {row['method'] for row in selection['constructor_Code']}, 'Finite qualified constructors and explicit unprovided kind20 protocol')
    old_init = S.directory(old_dispatch, 'boom_java_class_initialization_map LABEL QWORD', capacity)[2]
    new_init = S.directory(dispatch, 'boom_java_class_initialization_map LABEL QWORD', capacity)[2]
    init_rows_equal(old_init, new_init, classes)
    old_ctor = S.directory(old_dispatch, 'boom_provider_constructor_selected_sites LABEL QWORD', len(headers))[2]
    new_ctor = S.directory(dispatch, 'boom_provider_constructor_selected_sites LABEL QWORD', len(headers))[2]
    ctor_rows_equal(old_ctor, new_ctor, affected, methods)
    touched = ''.join(row['after'] for row in inverse['dispatch_edits'])
    refs = set(re.findall(r'\b(?:boom_(?:class|layout|m|t)\d+|provider_cinvoke_(?:site|params)\d+)\b', touched))
    symbols = declarations(dispatch); symbols_closed(refs, symbols)
    targets = set(re.findall(r'\bboom_m\d+\b', dispatch)); no_unprovided_targets(targets, pending)
    for index in ready:
        row = affected[index]; params = 'OFFSET provider_cinvoke_params' + str(index) if row['parameters'] else '0'
        expected = (f'provider_cinvoke_site{index} DWORD 0564E4943h,1,{row["owner"]},{len(row["parameters"])},{int(row["noninstantiable"])},0\n'
                    f' QWORD OFFSET boom_layout{row["owner"]},OFFSET boom_class{row["owner"]},OFFSET boom_m{row["method"]},{params}\n'
                    f' DWORD {row["method"]},0\n')
        need(dispatch.count(expected) == 1, 'Exact original Site64 owner/method/parameters/noninstantiable metadata')
    init_asm = text(initializer['assembly']); root_bank_equal(init_asm, records, selection['root_span'], selection['primitive_static_cells'])
    appended, = [row['after'] for row in inverse['diagnostic_edits'] if row['role'] == 'complete_qualified_descriptor_storage_and_initializer_append']
    body = init_asm.removeprefix('option casemap:none\n').removesuffix('\nEND\n')
    body = re.sub(r'^EXTERN \w+:[^\n]+\n', '', body, flags=re.M)
    need(appended == '\n' + body and appended in diag, 'Complete qualified initializer descriptor/storage/work Source appended')
    retired = [row['class_id'] for row in inverse['diagnostic_edits'] if row['role'] == 'retired_initializer_diagnostic']
    need(retired == sorted(row['class_id'] for row in records if row['has_initialization_work']), 'Only real-work diagnostic thunks are retired')
    diag_refs = set(re.findall(r'\bboom_\w+\b', appended)); symbols_closed(diag_refs, declarations(diag))
    for row in records:
        cid = row['class_id']; work = row['has_initialization_work']
        descriptor = (f'boom_class{cid} DWORD 0434C4153h,2,0,0\n' +
                      (f' QWORD OFFSET boom_batch_initialize_{cid}\n' if work else ' QWORD 0\n') + f' DWORD {cid},0\n')
        need(init_asm.count(descriptor) == 1, 'New state0 descriptor binds real work or healthy NULL, never seeded state2')
    inputs = [proof_ref, api_ref, S.A.artifact(__file__), proof['selection'], proof['Source_inverse'], proof['initializer_source'],
              initializer['selection'], initializer['assembly'], proof['actual_parent'], proof['namespace'], ci_ref, model_ref]
    for unit in units.values(): inputs.extend([unit['original_assembly'], unit['assembly']])
    if constructor_qualification:
        q_ref = S.A.artifact(constructor_qualification); review = load(q_ref)
        need(review['verified'] and review['Source_only'] and review['current_graph'] == proof['actual_parent'] and
             review['new_class_states'] == selection['StateQualified'] and review['qualified_real_site_indexes'] == ready and
             all(new_ctor[row['index']][1] == (' QWORD 0,0\n' if row['record']['method'] in pending
                 else row['next_directory'] + '\n') for row in review['records']), 'Independent actual-COFF constructor qualification preserved; absent callbacks use existing null tuple')
        inputs.append(q_ref)
    rejected = []
    def reject(name, action):
        try: action()
        except (ValueError, KeyError): rejected.append(name)
        else: raise AssertionError('Accepted controlled Source mutation: ' + name)
    bad = copy.deepcopy(inverse['dispatch_edits']); bad[0]['after'] = bad[0]['after'].replace('boom_class', 'boom_wrong_class')
    reject('alter-initializer-reference-in-complete-inverse', lambda: whole_inverse(old_dispatch, dispatch, bad, inverse['dispatch_EXTERN_prefix']))
    bad = list(new_init); cid = min(classes); bad[cid] = (bad[cid][0], ' QWORD 0,0\n')
    reject('drop-qualified-descriptor-mapping', lambda: init_rows_equal(old_init, bad, classes))
    if pending:
        uid = pending[0]; reject('unprovided-method-must-not-be-referenced', lambda: no_unprovided_targets(targets | {'boom_m' + str(uid)}, pending))
        index = next(index for index, row in affected.items() if row['method'] == uid)
        bad = list(new_ctor); bad[index] = (bad[index][0], f' QWORD OFFSET provider_cinvoke_site{index},0\n')
        reject('no-class-wide-promotion-of-unqualified-method', lambda: ctor_rows_equal(old_ctor, bad, affected, methods))
        bad = list(new_ctor); bad[index] = (bad[index][0], f' QWORD 0,OFFSET boom_m{uid}\n')
        reject('absent-diagnostic-callback-cannot-be-proposed', lambda: ctor_rows_equal(old_ctor, bad, affected, methods))
    bad_span = dict(selection['root_span'], count=selection['root_span']['count'] + 1)
    reject('primitive-or-extra-cell-is-not-a-failure-root', lambda: root_bank_equal(init_asm, records, bad_span, selection['primitive_static_cells']))
    need(all(S.A.artifact(ref['path']) == ref for ref in inputs), 'Source/test input refs before-after equal')
    output = receipt.resolve(); need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source test receipt')
    output.parent.mkdir(parents=True, exist_ok=True)
    result = dict(schema='original_initializer_runtime_Source_tests_v1', verified=True, Source_only=True, source_verification=proof_ref,
        inputs=inputs, inputs_before_after_equal=True, complete_two_TU_forward_and_inverse_replayed=True,
        all_original_directories_and_unrelated_Source_byte_equal=True, all_new_symbol_references_declared_or_defined=True,
        StateQualified=len(classes), real_constructor_sites=len(ready), unprovided_constructor_methods=pending,
        unprovided_constructor_policy=selection['unprovided_constructor_policy'], no_unprovided_Code_or_callback_references=True,
        unavailable_constructors=len(unavailable), unchanged_derived_tail=len(headers)-len(model['records']),
        retired_real_work_initializers=len(retired), NULL_initializer_descriptors=len(classes)-len(retired),
        root_span=selection['root_span'], primitive_static_cells=selection['primitive_static_cells'],
        rejected=rejected, rejected_count=len(rejected), ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    ref = S.A.save(output, result)
    print(json.dumps(dict(verified=True, receipt=ref, classes=len(classes), real_sites=len(ready), rejected=len(rejected))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--constructor-qualification', type=Path)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args(); run(args.source_verification, args.receipt, args.constructor_qualification)
