"""Add separately source-qualified long MH flow to typed/spread batches.

The native capacity admission and all original family contracts remain exact.
Dispatch selects a qualifier; it never grants Code eligibility on its own.
"""
from pathlib import Path
import copy
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('long_hidden_retained_families', 'generated-mixed-hidden-batch-source.py')
PREP = load('long_hidden_preparer', 'generated-reference-long-prepare.py')
F, CAP, require = PREP.F, BASE.CAP, PREP.require
SCHEMAS = dict(BASE.SCHEMAS, long=F.SCHEMA)
require(len(set(SCHEMAS.values())) == 3, 'Separate typed, spread and long contracts required')


def family_for_schema(schema):
    matches = [name for name, value in SCHEMAS.items() if value == schema]
    require(len(matches) == 1, 'Unknown original hidden-Class source family')
    return matches[0]


def family_for_raw(raw):
    parameters, result = F.C.P.signature(raw.methods[0]['descriptor'])
    return 'long' if 'J' in [*parameters, result] else BASE.family_for_raw(raw)


class LongBatch(CAP.BoundBatch):
    def _build_views(self):
        super()._build_views()
        leaf, inverse = F.H.project(F.L.reserve, [
            ("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
            dict(F._reserve.__globals__, NATIVE_TEMPLATE_LIMIT=self.binding['template_limit']))
        original = CAP.clone(F.reserve, _reserve=leaf)

        def reserve(*args, **kwargs):
            result = original(*args, **kwargs)
            result['native_capacity_binding'] = copy.deepcopy(self.binding)
            result['native_capacity_reservation_Source_inverse'] = copy.deepcopy(inverse)
            return result

        self.F = CAP.shadow(F, reserve=reserve)
        core = CAP.clone(self.preparer._prepare, F=self.F, __file__=PREP.__file__)
        prepare = CAP.clone(PREP.prepare, F=self.F, _prepare=core)
        self.preparer = CAP.shadow(PREP, F=self.F, _prepare=core, prepare=prepare)
        self.batch = CAP.shadow(self.batch, F=self.F, M=self.preparer)
        self.batch.prepare = CAP.clone(self.batch.prepare, F=self.F, M=self.preparer)
        self.inverses['long_reservation'] = inverse


class MixedBatch(BASE.MixedBatch):
    def _build_views(self):
        super()._build_views()
        retained = self.F
        long = LongBatch(self.io, self.actual_context)
        require(long.binding == self.binding, 'All families require the same actual native capacity')
        self.families['long'] = long.F
        self.family_preparers['long'] = long.preparer

        def entry_shape(raw):
            return self.families[family_for_raw(raw)].entry_shape(raw)

        def qualify(sources, parent, capture):
            request = retained.N.read(capture)
            raw = retained.C.I.Source(retained.N.checked(request['classfile']).read_bytes())
            return self.families[family_for_raw(raw)].qualify(sources, parent, capture)

        def reserve(sources, parent, previous, capture, definition_source, metadata_view, *, capacity=8):
            proof = retained.N.read(definition_source)
            return self.families[family_for_schema(proof['schema'])].reserve(
                sources, parent, previous, capture, definition_source, metadata_view, capacity=capacity)

        self.F = CAP.shadow(retained, entry_shape=entry_shape, qualify=qualify, reserve=reserve)

        def prepare(io, context, output, parent_prototype, provenance_prototype, capacity=8):
            frontier = io.read(context['state']['next_source'])
            qualification = frontier['current_source_qualification']
            require(qualification['qualified'], 'An explicitly qualified original request is required')
            ref = qualification.get('Source', qualification.get('source'))
            require(ref is not None, 'Pinned original family proof required')
            proof = io.read(ref)
            return self.family_preparers[family_for_schema(proof['schema'])].prepare(
                io, context, output, parent_prototype, provenance_prototype, capacity)

        self.preparer = CAP.shadow(self.preparer, prepare=prepare)
        self.batch = CAP.shadow(self.batch, F=self.F, M=self.preparer)
        self.batch.prepare = CAP.clone(self.batch.prepare, F=self.F, M=self.preparer)
        validate = CAP.clone(self.runtime.validate, F=self.F, B=self.batch)
        original_load = self.runtime._project.__globals__['load']

        def runtime_load(name):
            return self.F if name == 'derived-lambdaform-reference-typed-source' else original_load(name)

        project = CAP.clone(self.runtime._project, load=runtime_load, validate_batch=validate)
        self.runtime = CAP.shadow(self.runtime, F=self.F, B=self.batch, validate=validate, _project=project)
        self.runtime.project_units = CAP.clone(
            self.runtime.project_units, F=self.F, B=self.batch, _project=project)
        self.inverses['long_reservation'] = long.inverses['long_reservation']

    def prepare(self, io, context, frontier_refs, output, parent_prototype, provenance_prototype, *, capacity=8):
        ref = CAP.BoundBatch.prepare(self, io, context, frontier_refs, output,
                                     parent_prototype, provenance_prototype, capacity=capacity)
        result = io.read(ref)
        result.update(source_families=[family_for_schema(io.read(group['definition_source'])['schema'])
                                      for group in result['groups']],
                      original_family_qualifiers_and_reservers_unchanged=True)
        result['inputs'] += [io.artifact(module.__file__) for module in (BASE, BASE.SPREAD, PREP, F)]
        result['inputs'].append(io.artifact(__file__))
        for pin in result['inputs']:
            io.checked(pin)
        return io.save(Path(output)/'long-mixed-batch-verification.json', result)

    def project_units(self, *args, **kwargs):
        plans, model = CAP.BoundBatch.project_units(self, *args, **kwargs)
        model['Source_APIs'] += [self.io.artifact(module.__file__)
                                for module in (BASE, BASE.SPREAD, PREP, F)]
        model['Source_APIs'].append(self.io.artifact(__file__))
        model['separate_original_family_contracts_replayed'] = True
        return plans, model
