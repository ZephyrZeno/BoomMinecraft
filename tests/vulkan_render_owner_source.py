"""Small independent ABI/source guards; GPU behavior is in the native suite."""
import ctypes as C
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('vulkan_owner_pure_source',ROOT/'scripts/vulkan-render-owner-source.py')
S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
U,Q,P=C.c_uint32,C.c_uint64,C.c_void_p

class Application(C.Structure):
    _fields_=[('sType',U),('pNext',P),('name',P),('version',U),('engine',P),('engineVersion',U),('apiVersion',U)]
class DeviceCreate(C.Structure):
    _fields_=[('sType',U),('pNext',P),('flags',U),('queueCount',U),('queues',P),('layers',U),('layerNames',P),('extensionCount',U),('extensions',P),('features',P)]
class ImageBarrier(C.Structure):
    _fields_=[('sType',U),('pNext',P),('srcAccess',U),('dstAccess',U),('oldLayout',U),('newLayout',U),('srcFamily',U),('dstFamily',U),('image',Q),('range',U*5)]
class PresentFence(C.Structure):
    _fields_=[('sType',U),('pNext',P),('swapchainCount',U),('fences',P)]
class Maintenance(C.Structure):
    _fields_=[('sType',U),('pNext',P),('feature',U)]

class VulkanOwnerSourceTests(unittest.TestCase):
    def test_x64_official_structure_alignment(self):
        self.assertEqual(C.sizeof(P),8)
        self.assertEqual((C.sizeof(Application),Application.apiVersion.offset),(48,44))
        self.assertEqual((C.sizeof(DeviceCreate),DeviceCreate.queues.offset,DeviceCreate.extensions.offset,DeviceCreate.features.offset),(72,24,56,64))
        self.assertEqual((C.sizeof(ImageBarrier),ImageBarrier.image.offset,ImageBarrier.range.offset),(72,40,48))
        self.assertEqual((C.sizeof(PresentFence),PresentFence.swapchainCount.offset,PresentFence.fences.offset),(32,16,24))
        self.assertEqual((C.sizeof(Maintenance),Maintenance.feature.offset),(24,16))

    def test_fragment_is_preserved_whole(self):
        raw=S.KERNEL.read_text(encoding='utf-8')
        self.assertEqual(S.assembly(),'option casemap:none\n'+raw+'\nEND\n')
        self.assertFalse(any(line.strip().upper()=='END'for line in raw.splitlines()))

    def test_embedded_END_is_rejected(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.boom')as directory:
            p=Path(directory)/'bad.inc';p.write_text('.code\nEND\n')
            with self.assertRaisesRegex(ValueError,'Fragment must not end'):S.assembly(p)

    def test_identity_change_rejected(self):
        with tempfile.TemporaryDirectory(dir=ROOT/'.boom')as directory:
            p=Path(directory)/'input';p.write_bytes(b'source identity A');ref=S.artifact(p)
            self.assertEqual(S.checked(ref),p.resolve())
            p.write_bytes(b'source identity B')
            with self.assertRaisesRegex(ValueError,'Input changed'):S.checked(ref)

    def test_output_boundary_and_freshness_before_tools(self):
        with patch.object(S,'execute',side_effect=AssertionError('tools must not run')):
            for p in(ROOT/'README.md',ROOT.parent/'vulkan-output-outside-project'):
                with self.assertRaisesRegex(ValueError,'Fresh project'):S.build(p)

    def test_API_is_native_owner_not_original_client_acceptance(self):
        self.assertEqual(S.EXPORTS,{'boom_vulkan_render_owner_'+n for n in('init','open','clear_read','present','pump','close')})
        self.assertEqual((S.ABI['owner_bytes'],S.ABI['window_owner_offset'],S.ABI['window_owner_bytes']),(4096,1920,192))
        self.assertTrue(S.ABI['swapchainMaintenance1']and S.ABI['maintenance1_present_fences'])
        self.assertTrue(S.ABI['Idle_is_not_present_completion'])
        for key in('software_fallback','ShowWindow','GLFW_ABI','JavaGC','original_GL_adaptation','game_rendering_integrated','full_game_ready'):
            self.assertFalse(S.ABI[key],key)

    def test_no_GL_or_C_game_bridge_import(self):
        self.assertEqual(S.IMPORTS,{'boom_win32_window_owner_'+n for n in('init','open','pump','close')}|
            {'GetCurrentThreadId','LoadLibraryExW','GetProcAddress','FreeLibrary','GetProcessHeap','HeapAlloc','HeapFree','GetClientRect'})
        raw=S.assembly()
        for bad in('EXTERN gl','EXTERN wgl','glfw','opengl32','ShowWindow','msvcrt','ucrtbase'):
            self.assertNotIn(bad,raw)
        self.assertNotIn('.data\n',raw.lower())

    def test_present_OOM_is_not_an_enqueued_fence(self):
        raw=S.assembly();start=raw.index('vkr_present_not_enqueued:');end=raw.index('vkr_present_wait_resource_fence:',start)
        body=raw[start:end]
        self.assertIn('mov DWORD PTR [rbx+r14*4+2368],0',body)
        self.assertIn('and DWORD PTR [rbx+256],NOT 4',body)
        self.assertNotIn('NOT 8',body)
        self.assertNotIn('call ',body)

if __name__=='__main__':unittest.main()
