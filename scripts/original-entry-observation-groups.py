"""Partition verified server-entry observations before resolving original bytecode.

The same image may stop at different missing methods. Keep the original receipts
for each path so every group can still pass the ordinary single-stop resolver.
"""
import json


def partition(observations):
    """Group by diagnostic and failure context, preserving all tags in observation order."""
    if not observations:
        raise ValueError('Expected server observations')
    groups, paths = {}, set()
    image = None
    for tag, obs in observations.items():
        if not (obs['verified'] and obs['natural_termination'] and not obs['timed_out']
                and obs['process_exit'] == 86 and obs['main_called'] and not obs['main_returned']
                and obs['Main_stages'] == [1, 1, 0] and obs['System_stages'] == [1, 1, 1]
                and not obs['full_game_ready'] and not obs['context_row_drops']):
            raise ValueError('Expected an unfinished diagnostic server entry')
        build = obs['actual_build'], obs['actual_PE']
        if not all(build) or (image is not None and image != build):
            raise ValueError('Cannot combine different native images')
        image = build
        path = obs['execution']['path'].replace('\\', '/').casefold()
        if not path or path in paths:
            raise ValueError('Repeated or missing execution path')
        paths.add(path)
        row = obs['first_diagnostic_row']
        if type(row) is not int or row <= 0 or obs['main_source_row'] != row:
            raise ValueError('Process and Main must report the same nonzero diagnostic')
        failures = obs['class_failures']
        if failures['failed'] != len(failures['rows']) or failures['active']:
            raise ValueError('Incomplete initializer failure list')
        key = row, json.dumps([obs['original_Context'], failures['rows']], sort_keys=True, allow_nan=False)
        groups.setdefault(key, []).append(tag)
    return list(groups.values())
