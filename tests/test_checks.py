"""checking 检查器单元测试（标准库 unittest，零依赖）。

运行: python -m unittest discover -s tests -v
或:   python -m unittest tests.test_checks -v
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from checks import (Config, MAX_CYCLOMATIC, MAX_FILE_LINES, MAX_FUNC_LINES,
                    MAX_NESTING, MIN_DUP_BLOCK, analyze_source)  # noqa: E402


class TestCheckers(unittest.TestCase):

    def issues(self, code, cfg=None):
        return analyze_source(code, 'test.py', cfg)

    def rules(self, code, cfg=None):
        return {issue.rule for issue in self.issues(code, cfg)}

    def assert_has(self, code, rule, cfg=None):
        self.assertIn(rule, self.rules(code, cfg))

    def assert_not_has(self, code, rule, cfg=None):
        self.assertNotIn(rule, self.rules(code, cfg))


class TestCleanCode(TestCheckers):

    def test_clean_code_has_no_errors(self):
        code = ('def compute_total(items):\n'
                '    total = 0\n'
                '    for item in items:\n'
                '        if item:\n'
                '            total += item\n'
                '    return total\n')
        errors = [i for i in self.issues(code) if i.level == 'error']
        self.assertEqual(errors, [])


class TestFunctionRules(TestCheckers):

    def test_function_too_long(self):
        code = 'def f():\n' + '    pass\n' * (MAX_FUNC_LINES + 1)
        self.assert_has(code, 'function_too_long')

    def test_nesting_too_deep(self):
        depth = MAX_NESTING + 1
        lines = ['def f(data):']
        for level in range(1, depth + 1):
            lines.append('    ' * level + 'if data:')
        lines.append('    ' * (depth + 1) + 'pass')
        self.assert_has('\n'.join(lines) + '\n', 'nesting_too_deep')

    def test_cyclomatic_too_high(self):
        code = 'def f(a):\n' + '    if a:\n        pass\n' * (MAX_CYCLOMATIC + 1)
        self.assert_has(code, 'cyclomatic_too_high')

    def test_file_too_long(self):
        code = 'x = 1\n' * (MAX_FILE_LINES + 1)
        self.assert_has(code, 'file_too_long')


class TestExceptionRules(TestCheckers):

    def test_swallowed_exception(self):
        code = ('try:\n'
                '    x = 1 / 0\n'
                'except:\n'
                '    pass\n')
        self.assert_has(code, 'swallowed_exception')

    def test_bare_except_warns(self):
        code = ('try:\n'
                '    x = 1 / 0\n'
                'except:\n'
                '    print("boom")\n')
        self.assert_has(code, 'bare_except')


class TestMagicNumberRules(TestCheckers):

    def test_magic_number_detected(self):
        code = 'discount = 0.9\n'
        self.assert_has(code, 'magic_number')

    def test_magic_excludes_range_args(self):
        code = 'for i in range(100):\n    pass\n'
        self.assert_not_has(code, 'magic_number')

    def test_magic_excludes_const_defs(self):
        code = 'MAX_RETRIES = 100\n'
        self.assert_not_has(code, 'magic_number')

    def test_magic_excludes_keyword_args(self):
        code = 'import json\npayload = json.dumps({"a": 1}, indent=2)\n'
        self.assert_not_has(code, 'magic_number')


class TestNameRules(TestCheckers):

    def test_bad_name_detected(self):
        code = 'def f():\n    tmp = 1\n    return tmp\n'
        self.assert_has(code, 'bad_name')

    def test_single_letter_loop_counter_allowed(self):
        code = 'total = 0\nfor i in range(10):\n    total += i\n'
        self.assert_not_has(code, 'bad_name')


class TestDuplicateRules(TestCheckers):

    def test_duplicate_function(self):
        code = ('def g(price):\n'
                '    if price > 100:\n'
                '        return price * 0.9\n'
                '    return price\n'
                'def h(price, threshold):\n'
                '    if price > threshold:\n'
                '        return price * 0.9\n'
                '    return price\n')
        self.assert_has(code, 'duplicate_function')

    def test_duplicate_block(self):
        code = 'a = 1\nb = 2\nc = 3\n' * MIN_DUP_BLOCK
        self.assert_has(code, 'duplicate_block')


class TestUsageRules(TestCheckers):

    def test_sql_concat(self):
        code = ('def insert(conn, val):\n'
                '    sql = "INSERT INTO t VALUES (" + str(val) + ")"\n'
                '    conn.execute(sql)\n')
        self.assert_has(code, 'sql_concat')

    def test_unused_import(self):
        self.assert_has('import os\nx = 1\n', 'unused_import')

    def test_unused_variable(self):
        code = 'def f():\n    unused_value = 1\n    return 0\n'
        self.assert_has(code, 'unused_variable')

    def test_unused_argument(self):
        code = 'def f(first, second):\n    return first\n'
        self.assert_has(code, 'unused_argument')

    def test_closure_use_not_unused(self):
        code = ('def outer(arg):\n'
                '    def inner():\n'
                '        return arg + 1\n'
                '    return inner\n')
        self.assert_not_has(code, 'unused_argument')

    def test_method_self_not_flagged(self):
        code = ('class Counter:\n'
                '    def increment(self):\n'
                '        return 1\n')
        self.assert_not_has(code, 'unused_argument')

    def test_mutable_default(self):
        code = 'def f(items=[]):\n    return items\n'
        self.assert_has(code, 'mutable_default')


class TestUndefinedRules(TestCheckers):

    def test_undefined_name(self):
        self.assert_has('y = missing_name + 1\n', 'undefined_name')

    def test_except_as_binding_is_defined(self):
        code = ('try:\n'
                '    x = 1 / 0\n'
                'except ZeroDivisionError as err:\n'
                '    print(err)\n')
        self.assert_not_has(code, 'undefined_name')


class TestSecurityRules(TestCheckers):

    def test_dangerous_eval(self):
        self.assert_has('x = eval(user_input)\n', 'dangerous_call')

    def test_dangerous_os_system(self):
        self.assert_has('import os\nos.system("rm -rf /")\n', 'dangerous_call')

    def test_dangerous_shell_true(self):
        code = 'import subprocess\nsubprocess.run(cmd, shell=True)\n'
        self.assert_has(code, 'dangerous_call')

    def test_subprocess_without_shell_ok(self):
        code = 'import subprocess\nsubprocess.run(cmd)\n'
        self.assert_not_has(code, 'dangerous_call')


class TestConfig(TestCheckers):

    def test_disable_rules(self):
        cfg = Config(rules=frozenset({'function_too_long'}))
        code = 'def f():\n' + '    pass\n' * (MAX_FUNC_LINES + 1)
        self.assert_has(code, 'function_too_long', cfg)
        self.assert_not_has('x = 42\n', 'magic_number', cfg)

    def test_suggestion_filled(self):
        code = 'def f(items=[]):\n    return items\n'
        issues = self.issues(code)
        suggestions = [i.suggestion for i in issues if i.rule == 'mutable_default']
        self.assertTrue(suggestions and suggestions[0])

    def test_exclude_paths(self):
        from check_code import iter_python_files
        with tempfile.TemporaryDirectory() as tmp_dir:
            os.makedirs(os.path.join(tmp_dir, 'tests'))
            open(os.path.join(tmp_dir, 'app.py'), 'w').close()
            open(os.path.join(tmp_dir, 'tests', 't.py'), 'w').close()
            cfg = Config(exclude=('tests/',))
            files = list(iter_python_files(tmp_dir, cfg))
            self.assertEqual(len(files), 1)
            self.assertTrue(files[0].endswith('app.py'))


if __name__ == '__main__':
    unittest.main()
