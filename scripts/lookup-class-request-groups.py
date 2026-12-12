"""Keep distinct LambdaForm requests separate even at the same native stop."""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location('group_retained_kernel',
                                             Path(__file__).with_name('lookup-retained-kernel-source.py'))
K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K)
require = K.require


def partition(records):
    """Group verified observations without treating process-local oops as identity."""
    require(records, 'At least one verified native request required')
    pids, groups = set(), {}
    for row in records:
        pid = row['pid']
        require(type(pid) is int and pid > 0 and pid not in pids, 'Separate native processes required')
        pids.add(pid)
        request = row['request']
        cls = request['classfile']
        lookup = request['lookup_class']
        digest = cls['digest']
        require(request['length'] == digest['size'] and request['offset'] == 0 and
                request['available'] and request['complete_original_arguments_observed'],
                'Whole observed class bytes required')
        identity = (digest['sha256'], digest['size'], request['name']['text'],
                    lookup['represented_type_id'], lookup['loader_index'], lookup['module_index'],
                    request['class_data']['type_id'], request['initialize'], request['definition_flags'])
        if identity not in groups:
            groups[identity] = dict(original_name=request['name']['text'], digest=digest,
                                    captures=[], original_classes=[], processes=[], stops=[])
        group = groups[identity]
        group['captures'].append(row['capture'])
        group['original_classes'].append(cls)
        group['processes'].append(pid)
        group['stops'].append(request['failure_context'])
    return list(groups.values())


def collect(io, target, clean_pe, captures):
    """Replay each diagnostic and bind every group to one clean and one observed image."""
    require(captures, 'No diagnostic input')
    pe = io.read(clean_pe)
    require(pe['verified'] and pe['actual_build'] == target and pe['complete_named_relocation_closure'],
            'Clean image does not match the target')
    observed = observed_pe = None
    records, inputs = [], [target, clean_pe, io.artifact(__file__)]
    for capture in captures:
        parent, pins, inverse = K.verify_record(io, target, capture)
        request = io.read(capture)
        receipt = io.read(request['actual_observation_proof'])
        if observed is None:
            observed, observed_pe = parent, receipt['actual_PE']
        require(parent == observed and observed_pe == receipt['actual_PE'] and
                io.read(parent)['clean_PE'] == clean_pe, 'Cannot pool requests across images')
        execution = io.read(receipt['execution'])
        records.append(dict(capture=capture, request=request, pid=execution['owned_PID']))
        inputs.extend(pins)
    groups = partition(records)
    for group in groups:
        first = io.checked(group['original_classes'][0]).read_bytes()
        require(all(io.checked(r).read_bytes() == first for r in group['original_classes']),
                'Members of a request group must be byte-identical')
    return dict(verified=True, groups=groups, actual_build=target, actual_PE=clean_pe, observed_build=observed,
                observed_PE=observed_pe, retained_kernel_projection=inverse, inputs=inputs,
                clean_class_bytes_claimed=False, compiled=False, full_game_ready=False)
