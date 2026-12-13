"""Replay retained Object dispatch tables with their generated receivers.

Source discovery uses the original table. The executable also has receivers
added by later Class definitions. Reconstruct those rows from the published
namespace, compare the entire retained assembly, then check every row again
at its linked address. No table is emitted by this path.
"""
import hashlib
import importlib.util
from pathlib import Path


def _load():
    path = Path(__file__).with_name('original-dispatch-retained-table-source.py')
    spec = importlib.util.spec_from_file_location('expanded_dispatch_retained', path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = _load()
T, require = BASE.T, BASE.require
SIGNATURES = {('equals', '(Ljava/lang/Object;)Z'), ('hashCode', '()I')}


def receivers(prefix, namespace):
    """Only ordinary layouts participate, including ordinary hidden lambdas."""
    records = prefix['generated'] + namespace['all_normal_additions'] + namespace['all_named_additions']
    for slot in namespace['all_slots']:
        profile = slot.get('definition_profile')
        if profile == 'caller-captured-reference-lambda':
            require('type' in slot and 'fields' in slot and 'static_field' not in slot,
                    'Missing ordinary hidden lambda layout')
            records.append(slot)
        elif profile == 'caller-sensitive-injected-invoker':
            require('type' not in slot and 'fields' in slot and 'static_field' not in slot,
                    'Invalid injected invoker layout')
        else:
            require('static_field' in slot and 'type' not in slot and 'fields' not in slot,
                    'Ambiguous hidden slot layout')
    ordered = sorted(records, key=lambda r: r['type_id'])
    previous = -1
    for record in ordered:
        cid = record['type_id']
        require(type(cid) is int and previous < cid < namespace['type_capacity']
                and cid == record['class_id'], 'Duplicate or invalid generated receiver')
        previous = cid
    return ordered


def extension(table, declaration, object_id, records):
    """Resolve only public Object identity methods using the retained class hierarchy."""
    signature = declaration['name'], declaration['descriptor']
    method = table['resolved_method']
    require(declaration['class_id'] == object_id and signature in SIGNATURES
            and not table['interface'] and table['array_target'] == method
            and table['array_error'] == 0, 'Expected an original Object identity method')
    targets = {row['receiver']: row['target'] for row in table['rows'] if row['error'] == 0}
    require(targets.get(object_id) == method, 'Original Object declaration missing')
    last = max(row['receiver'] for row in table['rows'])
    rows = []
    for record in records:
        cid = record['type_id']
        require(cid > last, 'Generated receivers must follow the entire original table')
        last = cid
        matches = [m for m in record['methods'] if (m['name'], m['descriptor']) == signature]
        if matches:
            require(len(matches) == 1, 'Duplicate generated method')
            override = matches[0]
            require(override['class_id'] == cid and override['access'] & 1
                    and not override['access'] & 0x50e and type(override['id']) is int
                    and override['id'] >= 0 and override['code_length'] > 0,
                    'Expected a public concrete instance override')
            target = override['id']
        else:
            parent = record['class_mirror']['superclass']
            target = targets.get(parent)
            require(target is not None, 'Missing inherited target on generated superclass')
        targets[cid] = target
        rows.append(dict(receiver=cid, target=target, error=0))
    return rows


def project(sources, current, delta, table_owners, actual_objects, prefix, namespace):
    """Compare the exact current assembly while keeping the cache check on the original rows."""
    records = receivers(prefix, namespace)
    root = sources.lookup('bootstrap', 'java/lang/Object')
    rows_by_table = {}

    def render(table):
        key = str(table['id'])
        declaration = current['selected_methods'].get(str(table['resolved_method']))
        rows = []
        if not table['interface'] and declaration and declaration['class_id'] == root['id']:
            rows = extension(table, declaration, root['id'], records)
        rows_by_table[key] = rows
        return T.D.table_source(dict(table, rows=table['rows'] + rows))

    run, inverse = BASE.H.project(BASE.project, [
        ('canonical = T.D.table_source(row)', 'canonical = render(row)'),
        ('complete_original_table_Source_SHA256=', 'complete_runtime_table_Source_SHA256='),
    ], dict(render=render))
    result = run(sources, current, delta, table_owners, actual_objects)
    require(set(rows_by_table) == set(table_owners), 'Incomplete retained receiver replay')
    for item in result['retained_tables']:
        original = item['original_table']
        text = T.D.table_source(original)
        prefix_text = item['canonical_section_alignment_and_export_prefix']
        require(text.startswith(prefix_text), 'Unexpected original header')
        item['complete_original_table_Source_SHA256'] = hashlib.sha256(
            text[len(prefix_text):].encode()).hexdigest()
        item['extension_rows'] = rows_by_table[str(item['table_id'])]
    result['inputs'].append(T.A.artifact(__file__))
    return dict(result, generated_receiver_count=sum(map(len, rows_by_table.values())),
                runtime_projection_inverse=inverse, linked_receiver_check_required=True)


def runtime_table(item):
    """Materialize precisely the source rows that the linked image must contain."""
    table = item['original_table']
    require(item['table_id'] == table['id'], 'Mismatched dispatch table identity')
    result = dict(table, rows=table['rows'] + item['extension_rows'])
    text = T.D.table_source(result)
    prefix = item['canonical_section_alignment_and_export_prefix']
    require(text.startswith(prefix) and hashlib.sha256(text[len(prefix):].encode()).hexdigest()
            == item['complete_runtime_table_Source_SHA256'], 'Retained dispatch data changed')
    return result
