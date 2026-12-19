"""Admit the selected caller of a shared entry factory and expand its target."""
from pathlib import Path
import importlib.util


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = _load('original-bound-lambda-batch')
F = _load('normal-lambda-entry-target-runtime')
require = F.require
PROTOCOL = BASE.PROTOCOL


def caller(plan, binding, methods):
    selected = None
    for row in F.instructions(plan):
        uid = row['method']
        if uid in methods:
            expected = dict(class_id=plan['host']['class_id'], name=row['name'], descriptor=row['descriptor'],
                            source_sha256=plan['host']['origin']['sha256'], code_sha256=row['code_sha256'])
            require(expected == methods[uid], 'Shared caller Code changed')
        if uid == binding['caller_method']:
            selected = row
    require(selected is not None, 'Binding does not belong to this original constant')
    return selected


qualify, QUALIFY_INVERSE = F.H.project(BASE.qualify, [
    ('instruction, = F.instructions(plan)', 'instruction = caller_for_binding(plan, binding, methods)'),
], dict(F=F, caller_for_binding=caller))


class Expansion(BASE.Expansion):
    """Keep every original frontier and never install a proposed provider."""
    __call__ = F.clone(BASE.Expansion.__call__, qualify=qualify)

    def proposal(self):
        proposal = super().proposal()
        for factory in proposal['factories'].values():
            caller(factory['contract'], factory['frontier']['binding'], self.last['methods'])
        return proposal
