"""Reconcile selector-added class initializers before expanding virtual receivers.

A request for an instance method can add an entire class state. Its initializer
and statically reachable methods must be replayed from their actual Code, even
when the initial call walk only encountered the instance method.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'original_receiver_closure', Path(__file__).with_name('original-new-dispatch-closure.py'))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
B, require = R.B, R.require


def complete_initializers(sources, selection, initial, delta, *, max_methods=512):
    require(initial['verified'] and not initial['deferred_UIDs']
            and delta['verified_unchanged_prefix_and_explicit_additions'],
            'Complete initial batch and verified selection delta required')
    roots = initial['original_method_roots']
    ids = {r['UID'] for r in roots}
    expected = delta['new_method_ids']
    require(len(roots) == len(ids) and len(expected) == len(set(expected)) and
            ids.issubset(expected), 'Missing or duplicate original method')
    requested = [{k: v for k, v in r.items() if k not in ('loader', 'owner')} for r in roots]
    added, seen = [], set()
    for state in delta['new_Class_states']:
        cid = state['class_id']
        require(type(cid) is int and 0 <= cid < len(sources.classes) and cid not in seen,
                'Invalid or duplicate class state')
        seen.add(cid)
        cls = sources.classes[cid]
        require(cls['id'] == cid and cls['name'] == state['name']
                and cls['origin']['sha256'] == state['source_sha256'],
                'Class state does not match the original declaration')
        init = state['initializer']
        if init is None:
            continue
        uid = init['method']
        require(init['assembly_emitted'] is True and uid in expected and
                cls['method_ids'].count(uid) == 1, 'Missing original class initializer')
        slot = cls['method_ids'].index(uid)
        method, _, code = B._method(sources, cls, slot, selection['selected_methods'])
        require(method['name'] == '<clinit>' and method['descriptor'] == '()V'
                and method['access'] & 8 and code is not None
                and method['Code_SHA256'] == init['code_sha256'],
                'Invalid class initializer body')
        if uid not in ids:
            requested.append(method)
            added.append(uid)
    replay = B.discover_roots(sources, selection, requested, max_methods=max_methods)
    methods = replay['original_method_roots']
    require(not replay['deferred_UIDs'] and methods[:len(roots)] == roots
            and {r['UID'] for r in methods} == set(expected),
            'Selector additions are not explained by the original initializer call graph')
    return dict(replay, implicit_initializer_ids=added,
                initializer_method_ids=[r['UID'] for r in methods[len(roots):]])


def expand(sources, selection, initial, delta, lazy, *, max_methods=512):
    plan = complete_initializers(sources, selection, initial, delta, max_methods=max_methods)
    expanded = R.expand(sources, selection, plan, delta, lazy, max_methods=max_methods)
    return dict(expanded, implicit_initializer_ids=plan['implicit_initializer_ids'],
                initializer_method_ids=plan['initializer_method_ids'])
