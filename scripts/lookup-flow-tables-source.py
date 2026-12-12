"""Extend the physical hidden bank and basic signature sort table for the observed MH flows."""
from pathlib import Path
from types import SimpleNamespace
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('flow_tables_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('lookup-hidden-tables-source')
E = load('emit-lookup-flow-batch')
Bank = load('lookup-species-long-tables-source').Bank
M, F, H, require = E.M, E.F, E.H, E.require

_append, APPEND_INVERSE = H.project(T._append, [
    ("['java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH']",
     "['java/lang/invoke/LambdaForm$MH'] * len(templates)"),
    ("('invokeStatic' if index == retained else 'invoke')", "'invoke'"),
    ("both new families", "the complete selected MH batch")], {})


def append(bank, old, namespace, names):
    selected = namespace['source_families']
    require(selected and len(selected) == len(namespace['templates'])-len(old['templates'])
            and all(f in M.SUPPORT for f in selected), 'One known flow per appended template required')
    families = tuple(M.contract(f) for f in selected)
    run = M.B.clone(_append, E=SimpleNamespace(B=SimpleNamespace(FAMILIES=families)))
    return run(bank, old, namespace, names)


def validate(io, context, sources, batch, code, binding):
    groups = E.replay(io, context, sources, batch, binding)
    emission = io.read(code['emission'])
    require(code['verified'] and code['all_paired_COFF_equal'] and code['all_original_Code_CP_PC_preserved']
            and len(code['groups']) == len(groups) == len(emission['groups'])
            and code['namespace'] == batch['namespace'] == emission['namespace'],
            'One complete paired compilation per observed group required')
    units = []
    for local, original, row, result in zip(groups, batch['groups'], code['groups'], emission['groups'], strict=True):
        carrier = io.read(row['carrier'])
        machine = io.read(row['machine'])
        support = io.read(row['support'])
        source = io.read(row['Code'])
        prep = io.read(row['preparation'])
        require(all(row[k] == v for k, v in result.items()) and row['group'] == original
                and row['family'] == original['family'] and machine['verified'] and machine['complete_COFF_equal']
                and prep['original_local_preparation'] == original['preparation']
                and prep['batch'] == emission['batch'] and source['original_emission'] == row['emission']
                and machine['support_Source'] == row['support'] and machine['Code_Source'] == row['Code']
                and support['verified'] and source['verified'] and len(machine['units']) == 2
                and all(u['complete_COFF_equal'] and io.checked(u['assembly']).read_bytes() ==
                        io.checked(part['assembly']).read_bytes()
                        for part, u in zip((source, support), machine['units']))
                and row['carrier'] == machine['compiler_slots'] == support['compiler_slots'] == source['compiler_slots']
                and support['source'] == original['definition_source'] and local['parent'] == context['actual_parent_ref']
                and all(d['namespace'] == original['namespace'] and d['actual_parent'] == local['parent']
                        for d in (carrier, machine, support, source, prep)),
                'Code, initializer, compiler and assigned namespace must refer to the same original')
        E.support(row['family']).validate(sources, local, carrier, original['definition_source'])
        units.extend(machine['units'])
    require(units == code['units'] and len({u['role'] for u in units}) == len(units),
            'Every paired object must participate exactly once, in source order')


def project(io, context, preparation, code_ref, kernel_origin, output):
    code = io.read(code_ref)
    prep = io.read(preparation)
    recorded = io.read(prep['namespace'])['native_capacity_binding']
    binding = M.K.admit(io, context, kernel_origin, recorded['evidence'])
    require(prep['verified'] and prep['namespace'] == code['namespace']
            and prep['actual_parent'] == code['actual_parent'] == context['actual_parent_ref']
            and io.read(code['emission'])['batch'] == preparation and binding == recorded,
            'Source, machine and current capacity must agree')
    run, inverse = H.project(T.project, [
        ("E.replay(io, context, sources, batch)", "validate(io, context, sources, batch, support, binding)"),
        ("renderer = _Bank(io, context)", "renderer = Bank(io, binding)"),
        ("support_ref, support['emission'], emission['batch'], nsref",
         "support_ref, support['emission'], emission['batch'], *emission['inputs'], *api_sources, nsref"),
        ("final = support['final_table']",
         """require([slot['type_id'] for slot in ns['slots']] ==
            list(range(before['type_capacity'], ns['type_capacity'])), 'Dense new reference IDs required')
    extended = io.save(output/'reference-sorts.bin', old_sorts+bytes([1])*len(ns['slots']))
    final = dict(before, type_capacity=ns['type_capacity'], type_sort_table=extended)""")],
        dict(validate=validate, binding=binding, Bank=Bank, _append=append,
             api_sources=[io.artifact(__file__), io.artifact(M.__file__), io.artifact(E.__file__)]))
    ref = run(io, context, code_ref, output)
    return ref, dict(append=APPEND_INVERSE, project=inverse)
