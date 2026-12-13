"""Verify linked LambdaForm calls across intervening ordinary class additions."""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location(
    'linked_flow_history', Path(__file__).with_name('lookup-flow-history-source.py'))
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)
require, verify = H.require, H.verify


def _ordinary(io, build, namespace, current):
    """An ordinary class can change the namespace without adding call carriers."""
    require(current.get('new_normal_additions') and not current.get('native_capacity_binding')
            and current['slots'] == [] and current['new_HCD_slots'] == 0,
            'A missing hidden batch cannot be treated as an ordinary class addition')
    anchor = io.read(current['parent'])
    previous = current['old_namespace']
    require(anchor['verified'] and anchor['linked'] and anchor['inputs_before_after_equal']
            and anchor['namespace'] == previous, 'Unverified ordinary class boundary')
    pe = io.read(anchor['actual_PE'])
    parent = io.read(anchor['actual_build'])
    require(pe['verified'] and pe['actual_build'] == anchor['actual_build']
            and parent['verified'] and parent['Original_Game_Main_call_preserved']
            and not pe.get('diagnostic_only') and not parent.get('diagnostic_only')
            and pe['namespace'] == parent['namespace'] == previous,
            'The ordinary class boundary does not match the installed image')
    images = H.parent_edge(io, build, namespace, anchor['actual_build'])
    old = io.read(previous)
    require(all(current[k] == old[k] for k in ('templates', 'all_slots', 'all_named_additions'))
            and current['all_normal_additions'] == old['all_normal_additions'] + current['new_normal_additions'],
            'Ordinary class additions must preserve existing runtime identities')
    return dict(namespace=namespace, images=images, anchor=current['parent'],
                parent=anchor['actual_build'], previous=previous, PE=anchor['actual_PE'])


def inventory(io, build, reviews, base):
    """Reconstruct every namespace edge from the executable, newest first."""
    require(reviews, 'Missing call reviews')
    remaining = list(reversed(reviews))
    namespace = io.read(build)['namespace']
    batches, normal, inputs = [], [], []
    labels, callers, seen = set(), set(), set()
    while namespace != base:
        digest = namespace['digest']['sha256']
        require(digest not in seen, 'Cycle in namespace history')
        seen.add(digest)
        current = io.read(namespace)
        if not remaining or io.read(remaining[-1])['namespace'] != namespace:
            edge = _ordinary(io, build, namespace, current)
            normal.append(edge)
            inputs.extend([*edge['images'], namespace, edge['anchor'], edge['PE'], edge['parent'], edge['previous']])
            build, namespace = edge['parent'], edge['previous']
        else:
            part = H.inventory(io, build, [remaining.pop()], current['old_namespace'])
            batch, = part['batches']
            require(labels.isdisjoint(batch['labels']) and callers.isdisjoint(batch['callers']),
                    'A call label or receiver was reused across generations')
            labels.update(batch['labels'])
            callers.update(batch['callers'])
            batches.append(batch)
            inputs.extend(part['inputs'])
            build, namespace = part['base_build'], part['base_namespace']
        del current
    require(not remaining and batches and io.read(build)['namespace'] == base,
            'Missing, extra or out-of-order call review')
    return dict(batches=batches, ordinary=normal, labels=sorted(labels),
                base_build=build, base_namespace=base, inputs=inputs)
