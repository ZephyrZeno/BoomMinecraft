"""Recover original constructor dependencies from observed assembly fail-stops."""
import importlib.util
from pathlib import Path


path = Path(__file__).with_name('original-entry-call-batch.py')
spec = importlib.util.spec_from_file_location('constructor_dependencies', path)
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
require = B.require


def identify(linked, captures):
    """Use the first kind-20 write in each owned run, before outer frames overwrite it."""
    require(linked['verified'] and linked['all_stubs_original'] and len(captures) >= 2,
            'Linked pending constructor evidence and independent runs required')
    start, end = linked['helper_range']
    require(0 < start < end and start == linked['known']['boom_unselected_original_constructor_stop'],
            'Invalid constructor stop range')
    hits = {}
    for capture in captures:
        trace, execution = capture['timeline'], capture['execution']
        require(trace['verified'] and trace['actual_build'] == linked['actual_build']
                and trace['actual_PE'] == linked['actual_PE']
                and trace['all_observed_Context_kind_writes_retained']
                and not trace['code_or_Context_or_Java_fields_written'],
                'Expected the unchanged linked program')
        pid = execution['owned_pid']
        rows = trace['rows']
        require(type(pid) is int and pid > 0 and pid not in hits and execution['exit_event_seen']
                and not execution['timed_out'] and execution['error'] is None
                and not execution['code_or_data_written'] and execution['exit_code'] == 70
                and len(rows) == execution['hardware_write_hits']
                and all(row['ordinal'] == i for i, row in enumerate(rows)),
                'Repeated process or incomplete observation')
        first = next((r for r in rows if r['Context_fields']['kind'] == 20), None)
        require(first is not None, 'Missing kind-20 stop')
        ctx, ip = first['Context_fields'], first['instruction_pointer']
        require(ip['is_main'] and start < ip['RVA'] < end and ctx['pc'] == 0
                and type(ctx['method']) is int and ctx['method'] >= 0,
                'First failure was outside the constructor helper')
        hits[pid] = dict(pid=pid, ordinal=first['ordinal'], UID=ctx['method'], post_write_RVA=ip['RVA'])
    require(len({(v['UID'], v['post_write_RVA']) for v in hits.values()}) == 1,
            'Independent constructor observations disagree')
    return list(hits.values())


def discover(sources, selection, linked, model, captures, *, max_methods=None):
    """Validate the original declaration and expand its real invokespecial chain."""
    hits = identify(linked, captures)
    uid = hits[0]['UID']
    require(model['verified'] and model['diagnostic_only'] and model['provided_Java_methods'] == 0
            and model['Context_kind'] == 20 and model['Context_PC'] == 0
            and model['Context_UID_from_original_declaration'], 'Expected diagnostic constructor model')
    matches = [r for r in model['rows'] if r['UID'] == uid]
    require(len(matches) == 1, 'Missing or duplicate constructor declaration')
    row = matches[0]
    symbol = f'boom_m{uid}'
    require(row['symbol'] == symbol and not row['Java_implementation_supplied']
            and linked['known'].get(symbol, 0) >= linked['helper_range'][1],
            'Expected linked constructor stop')
    cls = sources.classes[row['Class']]
    slot = row['slot']
    require(cls['id'] == row['Class'] and type(slot) is int and 0 <= slot < len(cls['method_ids'])
            and cls['method_ids'][slot] == uid, 'Original constructor slot mismatch')
    item, _, code = B._method(sources, cls, slot, selection['selected_methods'])
    require(code and item['name'] == '<init>' and not item['access'] & 8
            and not item['already_selected_Code'] and item['descriptor'] == row['descriptor']
            and item['origin']['sha256'] == row['original_Class_SHA256']
            and item['Code_SHA256'] == row['original_Code_SHA256'],
            'Original constructor identity mismatch')
    batch = B.discover_roots(sources, selection, [item], max_methods=max_methods)
    return dict(batch, observed_constructor=item, constructor_writes=hits, execution_inferred=False)
