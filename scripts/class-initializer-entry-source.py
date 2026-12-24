"""Append a verified initializer root bank to the actual native entry snapshot.

The initializer producer owns the bank. This consumer verifies its entire
rendered storage and appends one native span; it never changes Java IDs,
namespace history, bootstrap calls or the VM cookie.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import sys

_scope = importlib.util.spec_from_file_location('initializer_snapshot_scope',
                                               Path(__file__).with_name('assembly-root-scope.py'))
SCOPE = importlib.util.module_from_spec(_scope)
_scope.loader.exec_module(SCOPE)

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('initializer_entry_storage', ROOT / 'scripts/class-initializer-source.py')
S = importlib.util.module_from_spec(spec); spec.loader.exec_module(S)
A, need = S.A, S.need


def single(pattern, text):
    matches = list(re.finditer(pattern, text, re.M | re.S))
    need(len(matches) == 1, 'One native entry Source seam: ' + pattern[:80])
    return matches[0]


def root_model(text):
    directory = single(r'^boom_selected_provider_root_spans LABEL QWORD\n(.*?)^PUBLIC boom_selected_provider_root_span_count\n', text)
    rows = re.findall(r'^ QWORD OFFSET (\w+),(\d+)\n', directory[1], re.M)
    need(''.join(' QWORD OFFSET ' + symbol + ',' + count + '\n' for symbol, count in rows) == directory[1],
         'Complete fixed native Span16 directory')
    spans = [(symbol, int(count)) for symbol, count in rows]
    count = int(single(r'^boom_selected_provider_root_span_count QWORD (\d+)\n', text)[1])
    cells = int(single(r'^boom_selected_provider_root_cell_count QWORD (\d+)\n', text)[1])
    need(len(spans) == count and sum(n for _, n in spans) == cells, 'All selected native span and cell counts agree')
    proc = single(r'^boom_provider_native_roots_full_snapshot PROC FRAME\n.*?^boom_provider_native_roots_full_snapshot ENDP\n', text)[0]
    frame = int(single(r'^ sub rsp,(\d+)\n', proc)[1])
    need(proc.split('\n', 1)[1].startswith(SCOPE.snapshot_allocation(frame)),
         'Expected root snapshot stack probes and allocation')
    need(' .allocstack ' + str(frame) + '\n' in proc and ' add rsp,' + str(frame) + '\n' in proc and frame % 16 == 8,
         'Matching aligned snapshot allocation, unwind and restoration')
    full = int(single(r'^ mov edx,(\d+)\n', proc)[1])
    pattern = (r'^ lea rax,(\w+)\n mov QWORD PTR \[rsp\+(\d+)\],rax\n'
        r'(?: mov rax,QWORD PTR \[(\w+)\]\n mov QWORD PTR \[rsp\+(\d+)\],rax\n'
        r'| mov QWORD PTR \[rsp\+(\d+)\],(\d+)\n)')
    stack = []
    for index, match in enumerate(re.finditer(pattern, proc, re.M)):
        symbol, offset, dynamic, dynamic_offset, fixed_offset, fixed = match.groups()
        offset = int(offset)
        need(offset == 48 + index * 16 and int(dynamic_offset or fixed_offset) == offset + 8,
             'Contiguous complete stack Span16 pairs')
        stack.append(dict(symbol=symbol, pointer_offset=offset, count_offset=offset + 8,
                          count_symbol=dynamic, count=int(fixed) if fixed else None))
    need(len(stack) == full and 48 + full * 16 <= frame, 'Full snapshot table fits its real FRAME')
    selected = [(row['symbol'], row['count']) for row in stack[-count:]]
    need(selected == spans and all(row['count_symbol'] for row in stack[:-count]),
         'Selected spans follow and preserve the original dynamic root spans')
    return dict(selected_spans=count, selected_cells=cells, full_spans=full, frame=frame,
                directory=spans, stack=stack, procedure=proc)


def prepare(args):
    X = A.Inputs(); X.pin('producer', __file__); X.pin('initializer_producer', S.__file__)
    proof = X.read('initializer_Source', args.initializer_source)
    need(proof['schema'] == S.SCHEMA and proof['verified'] and proof['Source_only'], 'Original initializer Source profile')
    selection = X.read('initializer_selection', proof['selection'])
    text, _, roots, primitives = S.render(selection)
    need(X.pin('initializer_assembly', proof['assembly']).read_text() == text and
         proof['root_span']['count'] == len(roots) and proof['primitive_static_cells'] == len(primitives),
         'Entire bank, descriptors and original initializer Source replay; primitive cells excluded')
    need(all(row['source_state']['initializer'] is None for row in selection['records']), 'No Java clinit or initialized-state shortcut')
    image = X.read('actual_image', args.image)
    need(image['verified'] and image['Original_Game_Main_call_preserved'] and image['namespace'] == proof['namespace'],
         'Actual original-entry graph and same Java namespace')
    entries = [row for row in image['changed_units'] if row['role'] == 'entry']
    need(len(entries) == 1 and entries[0]['object'] in image['objects'], 'One actual retained entry owner')
    old_ref = entries[0]['assembly']; old = X.pin('actual_entry', old_ref).read_text()
    X.pin('actual_entry_object', entries[0]['object'])
    model = root_model(old)
    need(model['full_spans'] == image['root_span_count'], 'Actual snapshot and image root addendum agree')
    symbol, count = proof['root_span']['symbol'], len(roots)
    need(re.fullmatch(r'boom_\w+', symbol) and count > 0 and symbol not in old, 'Fresh owned strong-root span')
    candidate = 'EXTERN ' + symbol + ':BYTE\n' + old
    edits = []

    def edit(before, after):
        nonlocal candidate
        need(candidate.count(before) == 1, 'One exact original entry seam')
        candidate = candidate.replace(before, after, 1); edits.append(dict(before=before, after=after))

    edit('PUBLIC boom_selected_provider_root_span_count\n',
         ' QWORD OFFSET ' + symbol + ',' + str(count) + '\nPUBLIC boom_selected_provider_root_span_count\n')
    edit('boom_selected_provider_root_span_count QWORD ' + str(model['selected_spans']) + '\n',
         'boom_selected_provider_root_span_count QWORD ' + str(model['selected_spans'] + 1) + '\n')
    edit('boom_selected_provider_root_cell_count QWORD ' + str(model['selected_cells']) + '\n',
         'boom_selected_provider_root_cell_count QWORD ' + str(model['selected_cells'] + count) + '\n')
    edit(SCOPE.snapshot_allocation(model['frame']), SCOPE.snapshot_allocation(model['frame'] + 16))
    offset = 48 + model['full_spans'] * 16
    edit(' lea rcx,[rsp+48]\n mov edx,' + str(model['full_spans']) + '\n',
         ' lea rax,' + symbol + '\n mov QWORD PTR [rsp+' + str(offset) + '],rax\n'
         ' mov QWORD PTR [rsp+' + str(offset + 8) + '],' + str(count) + '\n'
         ' lea rcx,[rsp+48]\n mov edx,' + str(model['full_spans'] + 1) + '\n')
    edit(' add rsp,' + str(model['frame']) + '\n', ' add rsp,' + str(model['frame'] + 16) + '\n')
    restored = candidate.removeprefix('EXTERN ' + symbol + ':BYTE\n')
    for item in reversed(edits):
        need(restored.count(item['after']) == 1, 'One exact inverse seam')
        restored = restored.replace(item['after'], item['before'], 1)
    need(restored == old, 'Complete actual entry Source inverse')
    new_model = root_model(candidate)
    need(new_model['stack'][:-1] == model['stack'] and new_model['directory'][:-1] == model['directory'],
         'All old dynamic/static root pointers, counts and stack positions preserved')
    proc_pattern = r'^(\w+) PROC[^\n]*\n.*?^\1 ENDP\n'
    old_procs = {m[1]: m[0] for m in re.finditer(proc_pattern, old, re.M | re.S)}
    new_procs = {m[1]: m[0] for m in re.finditer(proc_pattern, candidate, re.M | re.S)}
    changed = [name for name in old_procs if old_procs[name] != new_procs.get(name)]
    need(old_procs.keys() == new_procs.keys() and changed == ['boom_provider_native_roots_full_snapshot'],
         'Only the root snapshot procedure changes; Main, bootstrap, seed and cookie remain exact')
    out = args.output.resolve(); need(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored entry Source output')
    out.mkdir(parents=True)
    asm = A.save(out / 'entry.asm', candidate)
    inverse = A.save(out / 'Source-inverse.json', dict(verified=True, original=old_ref, candidate=asm,
        prefix='EXTERN ' + symbol + ':BYTE\n', edits=edits, complete_Source_inverse=True, only_changed_PROCs=changed))
    X.unchanged()
    result = A.save(out / 'verification.json', dict(schema='initializer_native_root_entry_Source_v1', verified=True,
        Source_only=True, inputs=X.refs, assembly=asm, Source_inverse=inverse,
        full_root_spans=new_model['full_spans'], selected_root_spans=new_model['selected_spans'],
        selected_root_cells=new_model['selected_cells'], snapshot_frame_bytes=new_model['frame'],
        new_strong_root=dict(symbol=symbol, cells=count, bytes=count * 8),
        nonreference_static_cells_excluded=len(primitives), new_Java_IDs=0, namespace_modified=False,
        Original_Game_Main_call_preserved=True, bootstrap_and_VM_cookie_preserved=True,
        actual_root_bank_materialization_required=True, inputs_before_after_equal=True,
        ML_LINK_Native_Git_executed=False, full_game_ready=False))
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--initializer-source', type=Path, required=True)
    cli.add_argument('--image', type=Path, required=True)
    cli.add_argument('--output', type=Path, required=True)
    prepare(cli.parse_args())
