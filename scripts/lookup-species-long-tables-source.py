"""Extend the physical hidden bank and basic signature sort table for Species_LI."""
from pathlib import Path
from types import SimpleNamespace
import importlib.util


def load(name):
    spec = importlib.util.spec_from_file_location('species_tables_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('lookup-hidden-tables-source')
S = load('lookup-species-long-support-source')
M, F = S.M, S.F
require, H = F.require, F.H
families = ((F, 'typed_reference_dataflow_source', S),)

# The previous two-family append also enforces disjoint type IDs, exact
# ClassData policy, static roots and executable method ranges. Keep those.
append, APPEND_INVERSE = H.project(T._append, [
    ("['java/lang/invoke/LambdaForm$DMH', 'java/lang/invoke/LambdaForm$MH']",
     "['java/lang/invoke/LambdaForm$MH']"),
    ("('invokeStatic' if index == retained else 'invoke')", "'invoke'"),
    ("both new families", "one qualified MH family")],
    dict(E=SimpleNamespace(B=SimpleNamespace(FAMILIES=families))))


class Bank(T.CAP.B.BoundBatch):
    def __init__(self, io, binding):
        self.io = io
        self.binding = binding
        self._build_views()


def validate(io, context, sources, prep, code, binding):
    group, = code['groups']
    carrier = io.read(group['carrier'])
    machine = io.read(group['machine'])
    support = io.read(group['support'])
    ns = io.read(prep['namespace'])
    require(code['verified'] and code['all_paired_COFF_equal'] and code['all_original_Code_CP_PC_preserved']
            and group['family'] == 'long' and io.read(group['preparation']) == prep
            and binding == ns['native_capacity_binding'] == prep['native_capacity_binding']
            and machine['verified'] and machine['complete_COFF_equal'] and code['units'] == machine['units']
            and len(machine['units']) == 2 and all(u['complete_COFF_equal'] for u in machine['units'])
            and machine['support_Source'] == group['support'] and machine['Code_Source'] == group['Code']
            and support['verified'] and all(io.checked(unit['assembly']).read_bytes() ==
                io.checked(io.read(group[key])['assembly']).read_bytes()
                for key, unit in zip(('Code', 'support'), machine['units']))
            and group['carrier'] == machine['compiler_slots'] == support['compiler_slots']
            and support['source'] == prep['definition_source'] and ns['parent'] == context['actual_parent_ref']
            and all(d['namespace'] == prep['namespace'] and d['actual_parent'] == ns['parent']
                    for d in (carrier, machine, support, code)), 'Exact paired original and initializer required')
    S.validate(sources, ns, carrier, prep['definition_source'])


def project(io, context, preparation, code_ref, kernel_origin, output):
    code = io.read(code_ref)
    prep = io.read(preparation)
    binding = M.RETAINED.admit(io, context, kernel_origin, prep['native_capacity_binding']['evidence'])
    require(prep['verified'] and prep['namespace'] == code['namespace']
            and prep['actual_parent'] == code['actual_parent'] == context['actual_parent_ref']
            and binding == prep['native_capacity_binding'], 'Source, machine and current capacity must agree')
    run, inverse = H.project(T.project, [
        ("emission = io.read(support['emission'])", "emission = io.read(compiled_ref)"),
        ("batch = io.read(emission['batch'])", "batch = support"),
        ("E.replay(io, context, sources, batch)", "validate(io, context, sources, batch, emission, binding)"),
        ("renderer = _Bank(io, context)", "renderer = Bank(io, binding)"),
        ("support_ref, support['emission'], emission['batch'], nsref",
         "support_ref, compiled_ref, *emission['inputs'], *api_sources, nsref"),
        ("final = support['final_table']",
         """require([slot['type_id'] for slot in ns['slots']] ==
            list(range(before['type_capacity'], ns['type_capacity'])), 'Dense new reference IDs required')
    extended = io.save(output/'reference-sorts.bin', old_sorts+bytes([1])*len(ns['slots']))
    final = dict(before, type_capacity=ns['type_capacity'], type_sort_table=extended)"""),
        ("[g['definition_source'] for g in batch['groups']]", "[batch['definition_source']]")],
        dict(compiled_ref=code_ref, validate=validate, binding=binding, Bank=Bank, _append=append,
             api_sources=[io.artifact(__file__), io.artifact(M.__file__), io.artifact(S.__file__)]))
    ref = run(io, context, preparation, output)
    return ref, dict(append=APPEND_INVERSE, project=inverse)
