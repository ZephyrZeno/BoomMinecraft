"""Add original receiver constraints while retaining complete existing tables.

This Source profile does not replace or prune receiver tables. Every referenced
table must match the original cache and a retained assembly owner in the actual
object list. Whole-owner PE materialization remains a separate obligation.
"""
from pathlib import Path
import copy
import hashlib
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('retained_dispatch_original', 'original-dispatch-data-source.py')
H = load('retained_dispatch_source_projection', 'normal-lambda-initializer-source.py')
require = T.require

_constraints, SOURCE_INVERSE = H.project(T.project, [
    ("require(wanted and additions['selected_dispatch_sites']and additions['selected_dispatch_tables'],\n            'Nonempty original sites, complete tables and data required')",
     "require(wanted and additions['selected_dispatch_sites']and not additions['selected_dispatch_tables'],\n            'New original constraints with exclusively retained complete tables required')")], {})


def project(sources, current, delta, table_owners, actual_objects):
    require(delta.get('verified_unchanged_prefix_and_explicit_additions') is True,
            'Verified original Source extension required')
    additions = delta['source_map_additions']
    sites = additions['selected_dispatch_sites']
    wanted = additions['selected_dispatch_data_sha256']
    require(sites and wanted and not additions['selected_dispatch_tables'],
            'Only new sites and retained tables are admitted by this profile')
    require(set(wanted) == {'boom_batch_vconstraints_'+label for label in sites},
            'Exactly one original constraint fragment per new site required')
    tables = {str(row['table']) for row in sites.values()}
    require(set(table_owners) == tables, 'Complete unique retained table owner set required')
    require(isinstance(actual_objects, list) and actual_objects,
            'Explicit actual object list required for retained ownership')
    reader = T.D.Dispatch(sources.summary['dispatch'], T.B.Sources())
    records, inputs, targets = [], [], set()
    texts = {}
    for ident in sorted(tables, key=int):
        row = current['selected_dispatch_tables'].get(ident)
        require(row is not None and row == reader.table(int(ident)),
                'Retained complete original receiver table differs; pruning is forbidden')
        owner = table_owners[ident]
        symbol = 'boom_batch_vtable'+ident
        require(owner.get('complete_COFF_equal') is True and owner.get('role') and
                symbol in owner.get('exports', []) and actual_objects.count(owner['object']) == 1,
                'One current paired assembly owner must provide the retained table')
        assembly, obj = T.A.checked(owner['assembly']), T.A.checked(owner['object'])
        key = owner['assembly']['path']
        if key not in texts:
            texts[key] = assembly.read_text(encoding='utf8')
        canonical = T.D.table_source(row)
        prefix = '.const\nALIGN 8\nPUBLIC '+symbol+'\n'
        require(canonical.startswith(prefix), 'Canonical table section/alignment/export prefix required')
        body = canonical[len(prefix):]
        require(texts[key].count(body) == 1 and texts[key].count('PUBLIC '+symbol+'\n') == 1,
                'Exact complete retained table bytes and unique PUBLIC required')
        for item in row['rows']:
            if item['target'] is not None:
                targets.add(item['target'])
        if row['array_target'] is not None:
            targets.add(row['array_target'])
        records.append(dict(table_id=int(ident), symbol=symbol, original_table=copy.deepcopy(row),
            actual_owner_role=owner['role'],assembly=owner['assembly'],object=owner['object'],
            complete_original_table_Source_SHA256=hashlib.sha256(body.encode()).hexdigest(),
            canonical_section_alignment_and_export_prefix=prefix,
            actual_table_alignment_and_readonly_section_PE_required=True))
        inputs += [owner['assembly'],owner['object']]
    result = _constraints(sources, current, delta)
    require(result['tables'] == [] and len(result['sites']) == len(sites),
            'Only new constraints may be emitted; retained tables must not be regenerated')
    inputs += result['inputs']+[T.A.artifact(__file__),T.A.artifact(T.__file__),T.A.artifact(H.__file__)]
    unique = {ref['path']:ref for ref in inputs}
    for ref in unique.values():
        T.A.checked(ref)
    return dict(result,verified=True,retained_tables=records,new_tables=0,
        retained_target_Code_selection=[dict(UID=uid,original_Code_selected=str(uid) in current['selected_methods']) for uid in sorted(targets)],
        retained_unselected_target_UIDs=[uid for uid in sorted(targets) if str(uid) not in current['selected_methods']],
        retained_target_closure_newly_completed=False,retained_whole_owner_PE_required=True,
        complete_retained_table_Source_replayed=True,source_projection_inverse=SOURCE_INVERSE,
        inputs=list(unique.values()),Source_only=True,actual_runtime_graph_installed=False,
        Native_executed=False,full_game_ready=False)
