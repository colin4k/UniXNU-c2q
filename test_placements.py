import unittest
from check_placements import check


class PlacementChecks(unittest.TestCase):
    def test_incomplete(self):
        result = check([[6<<30,8<<30]], {'camera_mem_region':[6<<30,7<<30]})
        self.assertEqual(len(result['unresolved']),12)
        self.assertFalse(result['boot_validated'])

    def test_invalid_camera(self):
        for start in (1<<30, (6<<30)+4096, (7<<30)+(32<<20)):
            with self.assertRaises(ValueError):
                check([[0,9<<30]], {'camera_mem_region':[start,start+(1<<30)]})
        with self.assertRaisesRegex(ValueError, 'Outside bank'):
            check([[6<<30, (6<<30)+1],[7<<30,8<<30]], {'camera_mem_region':[6<<30,7<<30]})

    def test_collisions(self):
        with self.assertRaisesRegex(ValueError,'hyp_region'):
            check([[0,4<<30]], {'adsp_region':[0x80000000,0x80c00000]})
        with self.assertRaisesRegex(ValueError,'Overlap'):
            check([[0,4<<30]], {'adsp_region':[0,12<<20], 'cdsp_region':[0,4<<20]})
