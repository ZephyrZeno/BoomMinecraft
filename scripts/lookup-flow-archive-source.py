"""Check the full class archive projection against the compiled template inventory."""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location('archive_flow_runtime',
                                               Path(__file__).with_name('lookup-flow-runtime-source.py'))
RUNTIME = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RUNTIME)
require = RUNTIME.require


def profiles(io, groups, namespace, compiled, plan):
    """Return a profile for each distinct template, even if all use the same family."""
    count = len(groups)
    require(count > 0 and count == plan['groups'] == len(compiled['groups'])
            and sum(len(g['slots']) for g in groups) == len(namespace['slots']) == plan['slots']
            and [s for g in groups for s in g['slots']] == namespace['slots'],
            'Expected every assigned slot in original group order')
    result = {}
    for group, item in zip(groups, compiled['groups']):
        index = group['template_index']
        source = group['group']
        local = io.read(source['namespace'])
        require(index not in result and index == item['template_index']
                and source['family'] == item['family'] and source['request_group'] == item['request_group']
                and local['class_file'] == group['class_file'] == item['class_file']
                and local['slots'] == group['slots'] and group['slots']
                and [s['type_id'] for s in group['slots']] == item['types']
                and all(s['template_index'] == index and s['definition_profile'] == source['profile']
                        for s in group['slots']), 'Wrong class, profile or slot range in archive group')
        result[index] = source['profile']
    return result


def archive_names(io, source_ref):
    """Resolve the newest recorded archive names, including later named proxies."""
    inputs = []
    while True:
        require(source_ref and source_ref not in inputs, 'Missing or cyclic archive history')
        source = io.read(source_ref)
        require(source.get('verified') is True, 'Unverified class archive source')
        inputs.append(source_ref)
        outputs = source['outputs']
        if 'archive_names' in outputs:
            names = outputs['archive_names']
            break
        if 'parent_family' in source:
            family_ref = source['parent_family']
            archive_ref = io.read(family_ref)['archive_Source']
            names = io.read(archive_ref)['outputs']['names']
            inputs.extend([family_ref, archive_ref])
            break
        source_ref = source.get('previous_Source') or source.get('previous_loading_Source')
    require(names, 'Missing recorded archive names')
    io.checked(names)
    return names, [*inputs, names]


def project(io, context, plan_ref):
    plan = io.read(plan_ref)
    compiled = io.read(plan['compilation'])
    prep = context['candidate_Source_proofs']['preparation']
    ns = context['master']
    require(plan['verified'] and compiled['verified'] and compiled['prepared'] == prep
            and plan['parent'] == compiled['actual_parent'] == context['actual_parent_ref']
            and plan['namespace'] == compiled['namespace'] == context['namespace_ref']
            and io.read(plan['namespace']) == ns, 'Class archive must extend the selected native build')
    groups = RUNTIME.partition(RUNTIME.view(io, prep))
    result = profiles(io, groups, ns, compiled, plan)
    inputs = [plan_ref, plan['compilation'], plan['namespace'], prep, io.artifact(__file__),
              io.artifact(RUNTIME.__file__), *(g['group']['namespace'] for g in groups)]
    for ref in inputs:
        io.checked(ref)
    return result, inputs
