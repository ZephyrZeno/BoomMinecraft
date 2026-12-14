"""Rebuild Object dispatch for original methods with incoming calls and no new virtual sites."""
from hashlib import sha256
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'incoming_runtime_path', Path(__file__).with_name('original-runtime-call-path.py'))
RUNTIME = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RUNTIME)
EXPANDED = RUNTIME.BATCH.R.EXPANDED
require = RUNTIME.require


def _declaration(sources, selection, root, table, sites):
    uid = table['resolved_method']
    require(root['method_ids'].count(uid) == 1 and table['array_target'] == uid and table['array_error'] == 0,
            'Expected a unique Object method and matching array fallback')
    raw = sources.raw(root)
    index = root['method_ids'].index(uid)
    method = raw.methods[index]
    require(EXPANDED.VIRTUAL._object_target(selection, root, raw, method, uid),
            'Object provider differs from the original declaration')
    declaration = EXPANDED.object_declaration(sources, selection, root, uid)
    body = raw.code(method)
    if body is not None:
        require(declaration['code_sha256'] == sha256(body['bytes']).hexdigest(), 'Object Code changed')
    for site in sites:
        dispatch = site['dispatch']
        require(dispatch['resolved_owner'] == root['id'] and dispatch['resolved_index'] == index
                and dispatch['interface'] is table['interface'] and site['resolved_method'] == uid
                and site['descriptor'] == method['descriptor'], 'Object call site has another declaration')
    return declaration


def project(sources, selection, incoming, prefix, namespace):
    """Use the loaded class hierarchy to include every generated override and inherited target.

    The source caller list is validated before this step. New classes can
    inherit implementations even when the new bodies emit no dispatch data.
    """
    plan = RUNTIME.PATH.project(selection, incoming, [])
    root = sources.lookup('bootstrap', 'java/lang/Object')
    require(root and root['origin']['loader'] == 'bootstrap' and root['name'] == 'java/lang/Object'
            and not root['origin'].get('generated'), 'Original bootstrap Object required')
    records = EXPANDED.receivers(prefix, namespace)
    runtime, interfaces, declarations = {}, {}, set()
    for key, table in plan['tables'].items():
        callers = [site for site in plan['sites'].values() if site['table'] == table['id']]
        require(callers, 'Missing qualified caller')
        decl = _declaration(sources, selection, root, table, callers)
        uid = table['resolved_method']
        if table['interface']:
            interfaces[key] = uid
            continue
        require(uid not in declarations, 'Duplicate Object class table')
        declarations.add(uid)
        extra = EXPANDED.extension(table, decl, root['id'], records)
        require(len(extra) == len(records), 'Incomplete generated receiver inventory')
        runtime[key] = dict(table, rows=table['rows'] + extra)
    require(runtime and set(interfaces.values()) <= declarations,
            'An incoming interface must have its matching Object class table')
    result = RUNTIME.extend(plan, runtime, root['id'])
    if records:
        require(result['object_companions'].keys() == interfaces.keys()
                and all(result['generated_row_counts'].get(key) == len(records) for key in plan['tables']),
                'Missing runtime rows on an incoming table')
    return result
