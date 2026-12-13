"""Check the original server entry and its linked constant argument."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-server-launch-source.py'
spec = importlib.util.spec_from_file_location('server_argv_checks', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
G = M.GAME


class Image:
    base = 0x140000000
    rva = 0x2800
    flags = 0x40000040

    def __init__(self):
        self.data = bytearray(struct.pack('<QII', self.base + self.rva + 16, 5, 0)
                              + 'nogui'.encode('utf-16-le'))

    def virtual_section(self, address, length):
        if address != self.rva or length != len(self.data):
            raise ValueError('Argument outside the section')
        return dict(flags=self.flags)

    def at(self, address, length):
        start = address - self.rva
        return bytes(self.data[start:start + length])


class ServerLaunch(unittest.TestCase):
    def setUp(self):
        origin = dict(loader=G.LOADER, source_id='server/versions/1.21.1/server-1.21.1.jar',
                      sha256='3' * 64)
        self.model = dict(kind='original_dedicated_server_main', symbol='boom_m18', method=18,
                          class_id=2, owner=dict(name=G.OWNER, class_id=2, origin=origin),
                          helper_symbol=G.HELPER, argument_rows_symbol=G.ARGUMENT_ROWS,
                          argv=G.arguments_model(['nogui'], M._Checks))
        self.selection = dict(selected_methods={})
        for key, uid, name, desc, access in [('main', 18, 'main', '([Ljava/lang/String;)V', 9),
                                             ('initializer', 20, '<clinit>', '()V', 8)]:
            digest = f'{uid:064x}'
            self.model[key] = dict(method=uid, symbol=f'boom_m{uid}', name=name, descriptor=desc,
                                   access=access, owner=G.OWNER, loader=G.LOADER, class_id=2,
                                   source_id=origin['source_id'], class_sha256=origin['sha256'],
                                   code_sha256=digest)
            self.selection['selected_methods'][str(uid)] = dict(
                class_id=2, name=name, descriptor=desc, source_sha256=origin['sha256'], code_sha256=digest)
        self.macros = ('VM_ENTRY_GAME_MAIN EQU 1\nORIGINAL_GAME_MAIN TEXTEQU <boom_m18>\n'
                       'GAME_MAIN_CLASS TEXTEQU <boom_class2>\nGAME_ARGC EQU 1\n'
                       'GAME_ARGV_TEXT_ROWS TEXTEQU <boom_game_argv_text_rows>\n'
                       'GAME_ARGV_ROOT TEXTEQU <boom_vm_thread_root_cells+40>\n')
        self.old = G.data(dict(argv=G.arguments_model(['--help'], M._Checks)))
        self.suffix = '\n' + M.HELPER.read_text('utf8') + '\n call boom_vm_call_game_main\n'
        self.source = self.macros + self.old + self.suffix
        self.symbols = {G.ARGUMENT_ROWS: Image.rva}

    def test_projection_changes_only_the_argument(self):
        before = deepcopy((self.model, self.selection))
        current, record = M.project(self.source, self.model, self.selection)
        self.assertEqual(current, self.macros + G.data(self.model) + self.suffix)
        self.assertEqual((self.model, self.selection), before)
        self.assertNotEqual(record['candidate_sha256'], record['previous_sha256'])
        self.assertFalse(record['full_game_ready'])

    def test_original_entry_is_required(self):
        for change in ('GAME_ARGC EQU 2', 'GAME_MAIN_CLASS TEXTEQU <boom_class4>',
                       'ORIGINAL_GAME_MAIN TEXTEQU <boom_m19>', 'GAME_ARGV_ROOT TEXTEQU <other>',
                       ' call boom_vm_call_game_main', self.old):
            with self.subTest(change=change), self.assertRaises(ValueError):
                M.project(self.source + change + '\n', self.model, self.selection)
        for fragment in ('call ORIGINAL_GAME_MAIN', 'DWORD 6,0', 'GAME_ARGC EQU 1'):
            with self.subTest(fragment=fragment), self.assertRaises(ValueError):
                M.project(self.source.replace(fragment, ''), self.model, self.selection)

    def test_both_original_methods_must_match(self):
        for uid in ('18', '20'):
            selection = deepcopy(self.selection)
            selection['selected_methods'][uid]['code_sha256'] = '0' * 64
            with self.assertRaises(ValueError):
                M.project(self.source, self.model, selection)
        self.model['owner']['origin']['generated'] = True
        with self.assertRaises(ValueError):
            M.project(self.source, self.model, self.selection)

    def test_launch_mode_is_explicit(self):
        for args in ([], ['--help'], ['nogui', '--help'], ['--nogui']):
            self.model['argv'] = G.arguments_model(args, M._Checks)
            with self.assertRaises(ValueError):
                M.project(self.source, self.model, self.selection)
            with self.assertRaises(ValueError):
                M.verify_linked(Image(), self.symbols, self.model)

    def test_every_linked_byte_is_checked(self):
        image = Image()
        self.assertEqual(M.verify_linked(image, self.symbols, self.model)['argument'], 'nogui')
        for index in range(len(image.data)):
            with self.subTest(index=index), self.assertRaises(ValueError):
                changed = Image()
                changed.data[index] ^= 1
                M.verify_linked(changed, self.symbols, self.model)

    def test_storage_constraints(self):
        image = Image()
        for flags in (0x80000040, 0x60000040):
            image.flags = flags
            with self.assertRaises(ValueError):
                M.verify_linked(image, self.symbols, self.model)
        with self.assertRaises(ValueError):
            M.verify_linked(Image(), {G.ARGUMENT_ROWS: Image.rva + 1}, self.model)


if __name__ == '__main__':
    unittest.main()
