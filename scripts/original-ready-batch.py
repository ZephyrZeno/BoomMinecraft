"""Build incremental MASM sources for ordinary methods with resolved dependencies."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'ready_batch_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPLAY = load('original-selected-method-replay')
DIRECTORY = load('original-method-readiness-source')
DIAGNOSTICS = load('original-diagnostic-retirement-source')
FRAMES = load('original-stack-trace-delta-source')
require = DIRECTORY.need


def _check_literal_imports(sites, proof, methods, units):
    """Join original-class-literal-admission-source evidence to the replayed COFF imports."""
    if not sites:
        require(proof is None, 'Unexpected retained literal proof')
        return
    require(proof and proof['verified'] and proof['Source_only']
            and proof['requires_actual_retained_Class_owner_PE']
            and proof['new_functions'] == proof['new_Class_rows'] == proof['new_namespace_IDs'] == 0
            and proof['selected_original_sites'] == len(proof['sites']) == len(sites),
            'Qualified retained Class-literal sites required')
    qualified = {r['site']['label']: r for r in proof['sites']}
    require(qualified.keys() == sites.keys(), 'Literal cohort differs')
    imports = {u['UID']: set(u['imports']) for u in units}
    for label, site in sites.items():
        row = qualified[label]
        owner, cp, target = site['caller_class'], site['constant'], site['type_id']
        require(site == row['site'] and label == f'boom_batch_literal_load_{owner}_{cp}'
                and site['diagnostic'] is None and row['represented_type']['id'] == target
                and row['original_Class_row']['type_id'] == target
                and row['original_Class']['sha256'] == site['class_sha256'],
                'Retained Class literal differs from its original type or caller')
        callers = set()
        for method in methods:
            uid = method['UID']
            bindings = [b for b in method['bindings'] if b['label'] == label]
            require(bool(bindings) == (label in imports[uid]), 'Literal binding and COFF import differ')
            for binding in bindings:
                require(binding['kind'] == 'literal_resolution' and binding['opcode'] in (18, 19)
                        and binding['caller_class'] == method['Class'] == owner
                        and binding['caller_method'] == uid and uid in site['caller_methods']
                        and binding['constant'] == cp and binding['literal_type'] == target
                        and binding['descriptor'] == 'Ljava/lang/Class;'
                        and method['Class_SHA256'] == site['class_sha256']
                        and any(i['UID'] == uid and i['PCs'] and i['Code_SHA256'] == method['Code_SHA256']
                                for i in row['original_instructions']), 'Wrong original literal binding')
                callers.add(uid)
        require(callers and callers == set(row['selected_callers']), 'Incomplete literal caller coverage')


def plan(delta, machine, methods, *, retained_literals=None):
    """Separate internal calls, existing imports, pending entries and new definitions."""
    ids = delta['new_method_ids']
    require(ids and all(type(uid) is int and uid >= 0 for uid in ids)
            and ids == sorted(set(ids)) and sorted(m['UID'] for m in methods) == ids,
            'Unique original method group required')
    require(delta['verified_unchanged_prefix_and_explicit_additions']
            and delta['original_numeric_namespaces_unchanged']
            and not delta['new_Class_states'] and not delta['new_diagnostic_symbols']
            and not delta['new_static_reference_fields'] and not delta['new_static_scalar_fields']
            and delta['ordinary_root_cells_before'] == delta['ordinary_root_cells_after'],
            'Class, root or unresolved dependency needs a separate projection')
    additions = delta['source_map_additions']
    literals = additions.get('selected_Class_literals', {})
    allowed = {'selected_methods', 'selected_function_sha256'}
    if literals:
        allowed.add('selected_Class_literals')
    require({k for k, v in additions.items() if v} == allowed
            and {str(uid) for uid in ids} == additions['selected_methods'].keys()
            and additions['selected_function_sha256'] == delta['new_original_function_sha256'],
            'Expected only original method and assembly additions')
    require(all(m['name'] not in ('<init>', '<clinit>') and not m['access'] & 0x500 for m in methods),
            'Only ordinary Java methods may use this projection')
    require(machine['verified'] and machine['complete_COFF_equal'] and machine['all_imports_resolved']
            and not machine['absent_imports'] and not machine['diagnostic_imports']
            and machine['assembly_emitted'] == len(ids)
            and sorted(u['UID'] for u in machine['units']) == ids, 'Incomplete machine evidence')
    entries = {f'boom_m{uid}' for uid in ids}
    exports = entries | {name + '_body' for name in entries}
    require(exports == delta['new_original_function_sha256'].keys(), 'Unexpected code outside the batch')
    imports = set()
    for unit in machine['units']:
        name = 'boom_m' + str(unit['UID'])
        require(unit['complete_COFF_equal'] and sorted(unit['exports']) == [name, name + '_body'],
                'Expected an independently assembled entry and body')
        imports.update(unit['imports'])
    external = imports - exports
    require(sorted(external) == sorted(machine['available_imports']), 'Incomplete external import closure')
    _check_literal_imports(literals, retained_literals, methods, machine['units'])
    retired = sorted(machine['diagnostic_replacements_required'])
    require(retired == sorted(set(retired)) == sorted(delta['removed_diagnostic_symbols'])
            and set(retired) <= entries, 'Unexpected diagnostic replacements')
    return dict(methods=ids, exports=sorted(exports), imports=sorted(external),
                internal_calls=sorted(imports & exports), retired=retired,
                new_entries=sorted(entries - set(retired)))


def project(delta, machine, methods, selection, replayed, combined, *,
            directory_source, directory, diagnostics, frame_unit, contracts, retained_literals=None):
    """Produce one coherent change to the method directory, diagnostic bank and frame data."""
    batch = plan(delta, machine, methods, retained_literals=retained_literals)
    replay = REPLAY.verify(delta, methods, replayed, combined)
    text, model, promotion = DIRECTORY.project(directory_source, directory, selection, methods, combined)
    require(DIRECTORY.restore(text, model, promotion) == directory_source, 'Directory inverse differs')
    # The method-handle directory can have an empty row even when an ordinary
    # dispatch table already points at a diagnostic for this method.
    pending = {row['old_row'][5] for row in promotion['promoted'] if row['old_row'][3] == 2}
    require(pending <= set(batch['retired']), 'Pending call target would retain a diagnostic')
    provided = set(batch['exports'])
    existing = sorted(m[1] for m in DIAGNOSTICS.PUBLIC.finditer(diagnostics) if m[1] in provided)
    require(existing == batch['retired'], 'Diagnostic bank does not match the replacement list')
    remaining, retirement = DIAGNOSTICS.retire(diagnostics, existing, factories=set(), allowed_missing=set())
    require(DIAGNOSTICS.restore(remaining, retirement) == diagnostics, 'Diagnostic inverse differs')
    frame_plan, records = FRAMES.project(frame_unit, contracts)
    require([r['uid'] for r in records] == batch['methods'] and frame_plan['exact_complete_source_inverse']
            and frame_plan['detail']['new_rows'] - frame_plan['detail']['old_rows'] == len(methods),
            'Frame delta does not cover exactly the new methods')
    return dict(batch=batch, replay=replay, directory_source=text, directory=model, promotion=promotion,
                diagnostics=remaining, retirement=retirement, frame_plan=frame_plan, records=records)
