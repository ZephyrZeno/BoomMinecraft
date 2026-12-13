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


def plan(delta, machine, methods):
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
    require({k for k, v in additions.items() if v} == {'selected_methods', 'selected_function_sha256'}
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
    retired = sorted(machine['diagnostic_replacements_required'])
    require(retired == sorted(set(retired)) == sorted(delta['removed_diagnostic_symbols'])
            and set(retired) <= entries, 'Unexpected diagnostic replacements')
    return dict(methods=ids, exports=sorted(exports), imports=sorted(external),
                internal_calls=sorted(imports & exports), retired=retired,
                new_entries=sorted(entries - set(retired)))


def project(delta, machine, methods, selection, replayed, combined, *,
            directory_source, directory, diagnostics, frame_unit, contracts):
    """Produce one coherent change to the method directory, diagnostic bank and frame data."""
    batch = plan(delta, machine, methods)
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
