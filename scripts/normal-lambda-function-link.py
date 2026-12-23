"""Connect an unbound Guava Function to the selected interface and virtual tables.

This is an offline check on the actual assembly before and after table expansion.
Keep the original caller, concrete cast, interface receiver and implementation
entry as distinct identities. A successful projection authorizes no execution.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUNTIME = _load('normal-lambda-function-instance-runtime')
LINK = _load('original-callback-linked')
require = RUNTIME.require


def required_tables(records, selection, declarations):
    """Include all selected tables whose declared receiver is a supertype."""
    require(records and len({r['type_id'] for r in records}) == len(records),
            'Expected distinct generated Function classes')
    tables = selection['selected_dispatch_tables']
    result = {}
    for record in records:
        plan = record['contract']
        require(RUNTIME.domain(plan), 'Expected an unbound Guava Function')
        cid = record['type_id']
        members = plan['function_declarations']
        ancestors = set(record['type']['ancestors'])
        required = {members[k]['method'] for k in ('apply', 'parent')}
        seen = set()
        for key, table in tables.items():
            uid = table['resolved_method']
            decl = declarations.get(uid)
            if decl is None or decl['holder'] not in ancestors or decl['access'] & (0x2 | 0x8):
                continue
            tid = table['id']
            require(type(tid) is int and tid >= 0 and key == str(tid)
                    and decl['UID'] == uid, 'Original dispatch identity differs')
            if uid in required:
                require(table['interface'] and decl['name'] == plan['sam_name']
                        and decl['descriptor'] == plan['sam_descriptor'],
                        'Function implementation requires the erased interface signature')
                seen.add(uid)
            result.setdefault(tid, []).append(cid)
        require(seen == required, 'Both Guava and parent Function dispatch tables are required')
    return {tid: sorted(receivers) for tid, receivers in sorted(result.items())}


def verify_coverage(expected, changes):
    actual = {}
    for change in changes:
        tid = change['id']
        require(tid not in actual, 'Repeated Function dispatch table')
        actual[tid] = change['appended_receiver_types']
    require(expected and actual == expected, 'Incomplete or unexpected Function receiver coverage')


# Bind the existing table, source occurrence and call checks only for this rule.
# Other profiles can run in the same process without changing their contracts.
_profile = SimpleNamespace(
    M=RUNTIME.PROFILE, _supported=RUNTIME.domain,
    CAPTURED=SimpleNamespace(public_instance=RUNTIME.domain, route=RUNTIME.binding))
_project = RUNTIME.clone(LINK.project, META=_profile)


def project(sources, records, normal, selection, declarations, changes, inherited, before, after):
    expected = required_tables(records, selection, declarations)
    verify_coverage(expected, changes)
    for record in records:
        RUNTIME.PROFILE.member_layout(record)
    result = _project(sources, records, normal, selection, changes, inherited, before, after)
    require(len(result['targets']) == 3 * len(records)
            and {r['id'] for r in result['tables']} == set(expected),
            'Incomplete checked Function dispatch')
    return result
