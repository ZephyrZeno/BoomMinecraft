"""Qualify original method batches that leave the runtime metadata unchanged.

Constructor/initializer selection, Class state, dispatch, literals, handlers,
native providers and array-clone additions require their own integration. This
path only admits ordinary original Java methods with the existing namespace.
It plans diagnostic retirement, emits no game implementation and runs no VM.
"""
from pathlib import Path
import importlib.util, json, re

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('code_only_original_delta', ROOT / 'scripts/original-source-delta.py')
A = importlib.util.module_from_spec(spec); spec.loader.exec_module(A)
require = A.require
ALLOWED_MAPS = frozenset(('selected_methods', 'selected_function_sha256'))


def shape(source, previous, current, namespace_ref, actual_parent_ref):
    require(source['verified'] and source['Source_only'] and source['namespace'] == namespace_ref
            and source['actual_parent'] == actual_parent_ref and source['all_old_source_facts_unchanged']
            and source['new_native_implementations'] is False, 'Exact original Source epoch required')
    delta = source['source_delta']
    require(delta['verified_unchanged_prefix_and_explicit_additions'] and delta['new_method_ids']
            and not delta['new_Class_states'] and not delta['new_static_reference_fields']
            and not delta['new_static_scalar_fields'] and not delta['new_diagnostic_symbols'],
            'Code-only path cannot add Class state, fields or new diagnostic obligations')
    additions = delta['source_map_added_counts']
    require(all(count == 0 for key, count in additions.items() if key not in ALLOWED_MAPS),
            'Dispatch, literals, handlers, providers and clone data need explicit consumers')
    uids = delta['new_method_ids']
    require(uids == sorted(set(uids)) and all(type(uid) is int and uid >= 0 for uid in uids),
            'Unique nonempty ordinary original method inventory required')
    methods = {uid: current['selected_methods'][str(uid)] for uid in uids}
    require(all(str(uid) not in previous['selected_methods'] and row['name'] not in ('<init>', '<clinit>')
                and re.fullmatch('[0-9a-f]{64}', row['code_sha256']) for uid, row in methods.items()),
            'Constructors and class initializers require explicit directory/state integration')
    functions = {name for uid in uids for name in ('boom_m' + str(uid), 'boom_m' + str(uid) + '_body')}
    require(set(delta['new_original_function_sha256']) == functions
            and set(source['code_projection']['exports']) == functions
            and additions['selected_methods'] == len(uids)
            and additions['selected_function_sha256'] == len(functions),
            'Every ordinary method must provide exactly its original entry and body')
    retired = delta['removed_diagnostic_symbols']
    require(len(retired) == len(set(retired)) and set(retired) <= {'boom_m' + str(uid) for uid in uids},
            'Only fulfilled original method stops can be retired')
    return dict(method_UIDs=uids, original_functions=sorted(functions),
                retire_diagnostic_symbols=retired, namespace_unchanged=True,
                constructors_or_initializers_admitted=False, runtime_metadata_changes=0)


def qualify(source_ref, namespace_ref, actual_parent_ref):
    source = json.loads(A.checked(source_ref).read_bytes())
    previous = json.loads(A.checked(source['previous_source']).read_bytes())
    current = json.loads(A.checked(source['new_source']).read_bytes())
    A.checked(namespace_ref); A.checked(actual_parent_ref)
    result = shape(source, previous, current, namespace_ref, actual_parent_ref)
    require(A.source_difference(previous, current) == source['source_delta'],
            'Complete old Source facts and explicit additions must independently replay')
    A.checked(source['assembly'])
    for ref in source['inputs']:
        A.checked(ref)
    return dict(verified=True, Source_only=True, original_Source=source_ref,
                namespace=namespace_ref, actual_parent=actual_parent_ref, **result,
                inputs=[source_ref, namespace_ref, actual_parent_ref, source['previous_source'],
                        source['new_source'], source['assembly'], A.artifact(__file__), *source['inputs']],
                provided_Java_Code_by_this_helper=0, Native_executed=False, full_game_ready=False)
