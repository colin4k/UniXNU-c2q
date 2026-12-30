import struct
import unittest
from dynamic_regions import constraints


def report(props):
    cell = struct.pack('>I', 2)
    return constraints({'/': {'#address-cells': cell, '#size-cells': cell},
                        '/reserved-memory': {}, '/reserved-memory/test': props})


class Dynamic(unittest.TestCase):
    def test_high_address(self):
        props = {'size': struct.pack('>Q', 1024), 'reusable': b'',
                 'alloc-ranges': struct.pack('>QQQQ', 0, 1024, 2**33, 2048)}
        req = report(props)['requests'][0]
        self.assertEqual(req['windows_half_open'], [['0x0','0x400'],['0x200000000','0x200000800']])
        self.assertTrue(req['reusable'])
        self.assertIsNone(req['alignment'])

    def test_placeholder(self):
        self.assertEqual(report({'reg': bytes(16), 'size': bytes(8)})['unknown'], ['test'])

    def test_invalid(self):
        for props in [{'size': bytes(8)}, {'alignment': b'x'}, {'alloc-ranges': b''},
                      {'alloc-ranges': struct.pack('>QQ', 2**64-1, 2)}]:
            with self.assertRaises(ValueError):
                report({'size': struct.pack('>Q', 1), **props})
