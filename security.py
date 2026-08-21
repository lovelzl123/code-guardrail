"""checking 安全检查器：动态执行/命令注入等危险调用检测。

Issue 类型来自 rules.py（避免与 checks.py 循环导入）。
"""

import ast

from rules import Issue

DANGEROUS_CALLS = ('eval', 'exec', 'os.system', 'pickle.loads',
                   'yaml.load', 'marshal.loads')
SUBPROCESS_FUNCS = ('subprocess.run', 'subprocess.call', 'subprocess.Popen')


def check_dangerous_calls(_cfg, tree, path, issues):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if name in DANGEROUS_CALLS:
            issues.append(Issue('warning', 'dangerous_call', path, node.lineno,
                                f'危险的动态执行/反序列化: {name}（不可信输入=RCE 入口）'))
        elif name in SUBPROCESS_FUNCS and _has_shell_true(node):
            issues.append(Issue('warning', 'dangerous_call', path, node.lineno,
                                f'shell=True 存在命令注入风险: {name}'))


def _call_name(node):
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return '.'.join(reversed(parts))


def _has_shell_true(node):
    return any(kw.arg == 'shell' and isinstance(kw.value, ast.Constant)
               and kw.value.value is True for kw in node.keywords)
