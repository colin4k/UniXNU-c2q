import unittest
from panel_modes import compare, OBSERVED


def panel(name, modes):
    return {f'/{name}/qcom,mdss-dsi-display-timings/{i}':
            {'qcom,mdss-dsi-panel-' + key: value.to_bytes(4, 'big')
             for key, value in zip(('width', 'height', 'framerate'), mode)}
            for i, mode in enumerate(modes)}


class PanelTests(unittest.TestCase):
    def test_separate_panels(self):
        a, b = sorted(OBSERVED)
        tree = panel('a', [a]) | panel('b', [b]) | panel('c', [(1440, 3200, 60)])
        self.assertEqual(compare(tree)['matches'], [])

    def test_ambiguous(self):
        result = compare(panel('a', OBSERVED) | panel('b', OBSERVED))
        self.assertEqual(result['matches'], ['/a', '/b'])
        self.assertFalse(result['runtime_confirmed'])

    def test_short_cell(self):
        tree = panel('a', OBSERVED)
        next(iter(tree.values()))['qcom,mdss-dsi-panel-width'] = b'\x05\xa0'
        self.assertEqual(compare(tree)['matches'], [])
