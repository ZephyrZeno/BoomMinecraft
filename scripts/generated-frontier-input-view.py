"""Normalize repeated identical evidence pins without merging observations.

The result is a build-time view, never a replacement for the sealed frontier.
Distinct complete observations remain distinct, so the existing exact-capture
admission still rejects ambiguity. No guest state or runtime is changed.
"""
import copy


def normalized_view(frontier, original_frontier):
    if not isinstance(frontier, dict) or frontier.get('verified') is not True:
        raise ValueError('Verified original frontier required')
    if not isinstance(frontier.get('inputs'), list):
        raise ValueError('Explicit original input list required')
    pins = {}
    unique = []
    removed = 0
    for reference in frontier['inputs']:
        if not isinstance(reference, dict) or not isinstance(reference.get('path'), str):
            raise ValueError('Artifact reference required')
        if not isinstance(reference.get('digest'), dict):
            raise ValueError('Hash-pinned artifact required')
        key = reference['path'].casefold()
        if key in pins:
            if pins[key] != reference:
                raise ValueError('Conflicting references for one artifact path')
            removed += 1
        else:
            pins[key] = reference
            unique.append(reference)
    result = copy.deepcopy(frontier)
    result.update(inputs=copy.deepcopy(unique), original_sealed_frontier=copy.deepcopy(original_frontier),
                  identical_input_occurrences_removed=removed, build_time_input_view_only=True,
                  distinct_observations_not_merged=True, original_frontier_not_modified=True)
    return result
