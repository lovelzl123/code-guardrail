"""checking 启发式检查器（JS/TS）单元测试（标准库 unittest，零依赖）。

运行: python -m unittest tests.test_heuristics -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import (MAX_FILE_LINES, MAX_FUNC_LINES, MAX_NESTING, MIN_DUP_BLOCK)
from heuristics import analyze_heuristic  # noqa: E402

SMALL_BODY_LINES = MAX_FUNC_LINES // 4
DEEP_NESTING = MAX_NESTING + 2


class TestHeuristics(unittest.TestCase):

    def rules(self, code, lang='js'):
        return {i.rule for i in analyze_heuristic(code, 'sample.js', lang=lang)}

    def assert_has(self, code, rule, lang='js'):
        self.assertIn(rule, self.rules(code, lang))

    def assert_not_has(self, code, rule, lang='js'):
        self.assertNotIn(rule, self.rules(code, lang))


class TestHeuristicBasics(TestHeuristics):

    def test_clean_js_no_errors(self):
        code = ('function computeTotal(items) {\n'
                '  let total = 0;\n'
                '  for (const item of items) {\n'
                '    if (item) {\n'
                '      total += item;\n'
                '    }\n'
                '  }\n'
                '  return total;\n'
                '}\n')
        errors = [i for i in analyze_heuristic(code, 'sample.js') if i.level == 'error']
        self.assertEqual(errors, [])

    def test_file_too_long(self):
        self.assert_has('// comment\n' * (MAX_FILE_LINES + 1), 'file_too_long')

    def test_brace_imbalance(self):
        self.assert_has('function f() {\n  return 1;\n', 'syntax_error')

    def test_unknown_lang_returns_empty(self):
        code = 'function f() {\n  return 1;\n}\n'
        self.assertEqual(analyze_heuristic(code, 'x.go', lang='go'), [])


class TestHeuristicFunctions(TestHeuristics):

    def test_function_too_long(self):
        code = 'function f() {\n' + '  let x = 1;\n' * (MAX_FUNC_LINES + 1) + '}\n'
        self.assert_has(code, 'function_too_long')

    def test_function_within_limit_ok(self):
        code = 'function f() {\n' + '  let x = 1;\n' * SMALL_BODY_LINES + '}\n'
        self.assert_not_has(code, 'function_too_long')

    def test_arrow_function_too_long(self):
        body = '  let x = 1;\n' * (MAX_FUNC_LINES + 1)
        code = 'const f = () => {\n' + body + '};\n'
        self.assert_has(code, 'function_too_long')


class TestHeuristicNesting(TestHeuristics):

    def test_deep_nesting(self):
        code = ('function f() {\n'
                + '  if (a) {\n' * DEEP_NESTING
                + '  }\n' * DEEP_NESTING + '}\n')
        self.assert_has(code, 'nesting_too_deep')


class TestHeuristicSmells(TestHeuristics):

    def test_magic_number(self):
        code = 'const discount = 0.9;\n'
        self.assert_has(code, 'magic_number')

    def test_magic_excludes_zero_one(self):
        code = 'let x = 0;\nlet y = 1;\n'
        self.assert_not_has(code, 'magic_number')

    def test_magic_excludes_const_def(self):
        code = 'const MAX_RETRIES = 100;\n'
        self.assert_not_has(code, 'magic_number')

    def test_bad_name(self):
        code = 'const tmp = 5;\n'
        self.assert_has(code, 'bad_name')

    def test_sql_concat(self):
        code = 'const sql = "SELECT * FROM t WHERE id = " + id;\n'
        self.assert_has(code, 'sql_concat')

    def test_dangerous_eval(self):
        self.assert_has('const result = eval(userInput);\n', 'dangerous_call')

    def test_dangerous_shell_true(self):
        code = 'child_process.exec(cmd, { shell: true });\n'
        self.assert_has(code, 'dangerous_call')

    def test_duplicate_block(self):
        code = 'const a = 1;\nconst b = 2;\nconst c = 3;\n' * MIN_DUP_BLOCK
        self.assert_has(code, 'duplicate_block')


if __name__ == '__main__':
    unittest.main()
