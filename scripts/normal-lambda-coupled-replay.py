"""Recover the active callback tables after any number of constructor or lambda additions."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('callback_tables', Path(__file__).with_name('normal-lambda-coupled-tables.py'))
TABLES = module_from_spec(_spec)
_spec.loader.exec_module(TABLES)
check = TABLES.check
NAMESPACE = TABLES._load('normal-lambda-namespace-delta')


def history(current, namespace, read):
    """Walk backwards to the most recent change to original static storage."""
    seen, changes = set(), []
    while True:
        path = current['path']
        check(path not in seen, 'Cyclic callback history')
        seen.add(path)
        view = read(current)
        check(view['verified'] and view['namespace'] == namespace,
              'Callback history disagrees with its namespace')
        if view['added_static_cells'] > 0:
            return current, view, changes[::-1]
        check(view['added_static_cells'] == 0, 'Unexpected static storage reduction')
        changes.append((current, view))
        current = view['previous']
        namespace = read(namespace)['old_namespace']


def replay(models, base, changes, read, *, resolve_dispatch=None):
    """Append in source order and check every intermediate allocation directory."""
    inputs = []
    previous = base
    old = read(previous['namespace'])
    for ref, view in changes:
        namespace = read(view['namespace'])
        check(view['verified'] and view['added_static_cells'] == 0
              and namespace['old_namespace'] == previous['namespace']
              and view['static_cells'] == previous['static_cells'] == models['UFST']['root_cells'],
              'Callback history changed static storage or skipped a namespace')
        source = read(view['source'])
        check(source['verified'], 'Unverified callback member source')
        if 'namespace_delta' in source or 'namespace_delta' in view:
            ref_delta = source.get('namespace_delta')
            check(ref_delta and ref_delta == view.get('namespace_delta')
                  and source.get('namespace', view['namespace']) == view['namespace'],
                  'Different callback member source delta')
            delta = read(ref_delta)
            check(delta['base'] == previous['namespace'], 'Unexpected callback delta parent')
            # The predecessor was already read and checked in this traversal.
            rebuilt = NAMESPACE.restore(delta, lambda _: old)
            check(rebuilt == namespace and delta['result'] == view['namespace']['digest'],
                  'Callback delta disagrees with the linked namespace')
            inputs.append(ref_delta)
        else:
            check(source.get('namespace') == view['namespace'], 'Unexpected callback member source')
        tail = source['MHVR_delta']
        dispatch = view['dispatch']
        if 'path' not in dispatch:
            # Streamed builds retain the digest and materialize the source later.
            # The caller supplies the verified file for this exact history step.
            check(callable(resolve_dispatch) and set(dispatch) == {'size', 'sha256'},
                  'Missing assembly for streamed callback dispatch')
            materialized = resolve_dispatch(ref, dispatch.copy())
            check(materialized and materialized.get('path') and materialized.get('digest') == dispatch,
                  'Different assembly for streamed callback dispatch')
            dispatch = materialized
        models = TABLES.project_callbacks(models, namespace, old['runtime_rows'], read(tail),
                                          read(view['selection']), dispatch['digest']['sha256'])
        units = [u for u in view['units'] if u['role'] == 'unsafe-allocate-instance-readonly-pool-index']
        check(len(units) == 1 and units[0]['complete_COFF_equal']
              and sha256(TABLES.render('UAIP', models['UAIP']).encode()).hexdigest()
              == units[0]['projected_sha256'], 'Different callback allocation directory')
        inputs.extend([ref, view['source'], view['namespace'], view['selection'], tail,
                       dispatch, units[0]['object']])
        previous, old = view, namespace
    return models, old, inputs
