"""Discover callback Code and deferred virtual calls from the same original roots."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-closure')
CALLBACKS = _load('original-captured-factories')
require = ENTRY.require


def _retained(sources, previous, pending, step):
    """A newly used site can reach an old diagnostic through an already selected table."""
    methods = step['methods']
    found = set()
    for label, site in step['selected_sites'].items():
        if site['opcode'] != 182 or label in previous['selected_dispatch_sites']:
            continue
        callers = methods.keys() & set(site['caller_methods'])
        table = previous['selected_dispatch_tables'].get(str(site['table']))
        if not callers or table is None:
            continue
        cid = site['caller_class']
        host = sources.classes[cid]
        require(site['label'] == label and site['class_sha256'] == host['origin']['sha256']
                and host['id'] == cid and all(methods[uid]['class_id'] == cid
                    and methods[uid]['source_sha256'] == site['class_sha256'] for uid in callers),
                'Different virtual caller in callback expansion')
        require(table == step['selected_tables'][site['table']] and not table['interface']
                and table['id'] == site['table'] and table['resolved_method'] == site['resolved_method'],
                'Retained virtual table changed')
        declared = set(host['method_ids'])
        for row in table['rows']:
            target = row['target']
            if (not row['error'] and target in declared and target not in methods
                    and str(target) not in previous['selected_methods'] and f'boom_m{target}' in pending):
                found.add(target)
    return sorted(found)


def _getter_targets(sources, previous, pending, methods, factories):
    """Include pending overrides reachable only through a public method reference."""
    found = set()
    for factory in factories.values():
        plan = factory['contract']
        if not CALLBACKS.public_getter(plan):
            continue
        member = plan['implementation_member']
        owner = sources.classes[member['class_id']]
        # A final getter may have no adapter. The direct walk already includes it.
        if (owner['access'] | member['access']) & 0x10:
            continue
        binding = CALLBACKS.route(sources, plan, previous, set(previous['selected_function_sha256']))
        table = binding['ordinary_dispatch']['table']
        require(not table['interface'] and table['resolved_method'] == member['method']
                and table == previous['selected_dispatch_tables'][str(table['id'])],
                'Different retained getter table')
        for row in table['rows']:
            uid = row['target']
            if not row['error'] and uid is not None and uid not in methods and str(uid) not in previous['selected_methods']:
                if f'boom_m{uid}' in pending:
                    found.add(uid)
    return found


def walk(sources, previous, roots, select, *, diagnostic_symbols, max_methods=4096):
    """Close Java dependencies without installing a generated callback.

    select returns an original-entry-closure step plus selected_sites and
    selected_tables from the very same traversal. Only previously recorded
    diagnostics present in the actual object bank can extend a retained table.
    """
    require(previous['dispatch_rows_pruned'] is False, 'Complete original dispatch required')
    pending = set(previous['unprovided_diagnostic_symbols']).intersection(diagnostic_symbols)
    expansion = CALLBACKS.Expansion(sources, previous, select, max_methods=max_methods)
    history = []

    def follow(ids):
        step = expansion(ids)
        retained = sorted(set(_retained(sources, previous, pending, step))
                          | _getter_targets(sources, previous, pending, step['methods'], expansion.factories))
        lazy = list(step['lazy_targets'])
        history.append(retained)
        lazy.extend(f'boom_m{uid}' for uid in retained if f'boom_m{uid}' not in step['lazy_targets'])
        return dict(step, lazy_targets=lazy)

    result = ENTRY.walk(roots, follow, max_methods=max_methods)
    proposal = expansion.proposal()
    require({row['symbol'] for row in proposal['raw_frontiers']} == proposal['factories'].keys()
            and not expansion.last['lazy_targets'], 'Unresolved original dependency')
    return dict(result, retained_virtual_targets=history, proposal=proposal,
                actual_graph_installed=False, full_game_ready=False)
