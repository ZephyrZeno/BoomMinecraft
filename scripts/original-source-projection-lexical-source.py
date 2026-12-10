r"""Keep dependency scans on MASM statements, not across blank-line regions.

Only the two lexical anchors change from ``\s`` to horizontal whitespace.
Class/Code eligibility, complete procedure hashes and import policy stay in the
maintained producer. The function source has an exact inverse; no game Code or
runtime capability is provided by this helper.
"""
from pathlib import Path
import importlib.util
import types


def load(name):
    spec = importlib.util.spec_from_file_location(
        'projection_lexical_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = load('normal-lambda-initializer-source')
SESSION = load('original-source-projection-session')
EDITS = [
    (r"re.findall(r'(?m)^\s*(boom_\w+)(?::|\s+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE)\b)',body)",
     r"re.findall(r'(?m)^[ \t]*(boom_\w+)(?::|[ \t]+(?:PROC|LABEL|QWORD|DWORD|WORD|BYTE)\b)',body)"),
    (r"re.findall(r'(?m)^\s*(?:call|jmp)\s+(boom_\w+)\b',body)",
     r"re.findall(r'(?m)^[ \t]*(?:call|jmp)[ \t]+(boom_\w+)\b',body)")]


def project(function):
    return H.project(function, EDITS, {})


def project_code(api, summary, classes, current, delta):
    original = api.project_code
    producer, inverse = project(original)
    view = types.SimpleNamespace(checked=api.checked, original_class=api.original_class,
                                 project_code=producer)
    result, proof = SESSION.project_code(view, summary, classes, current, delta)
    if api.project_code is not original:
        raise ValueError('Published Source producer changed')
    return result, dict(proof, lexical_source_inverse=inverse,
                        original_projection_scope='lexically-qualified private view of original producer',
                        all_nonlexical_original_source_bytes_preserved=True,
                        only_horizontal_statement_anchors_changed=True,
                        original_Class_Code_and_full_procedure_checks_retained=True)
