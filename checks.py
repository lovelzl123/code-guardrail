"""checking 红线检查器核心：Config/analyze_source 及全部 check_* 检查器。

阈值默认值在 Config，与 SKILL.md 红线表同步。
"""

import ast
from collections import Counter
from dataclasses import dataclass

from rules import ALL_RULES, FATAL_RULES, Issue, RULE_SUGGESTIONS
from security import check_dangerous_calls

# 阈值默认值（与 SKILL.md 红线表一一对应）
MAX_FUNC_LINES = 40
MAX_NESTING = 3
MAX_CYCLOMATIC = 10
MAX_FILE_LINES = 500
MIN_DUP_FUNC = 2
MIN_SIG_NODES = 8
DUP_BLOCK_SIZE = 3
MIN_DUP_BLOCK = 3
MAX_PREVIEW = 40

# 无信息量命名名单（对应命名规范）
BANNED_NAMES = {'tmp', 'data', 'info', 'result', 'temp', 'foo', 'bar', 'item', 'val'}
SINGLE_OK = {'i', 'j', 'k'}
SKIP_DIRS = {'.git', 'node_modules', '__pycache__', '.venv', 'venv'}
SQL_HINTS = ('SELECT ', 'INSERT INTO', 'UPDATE ', 'DELETE FROM',
             'CREATE TABLE', 'DROP TABLE', 'ALTER TABLE', 'EXEC ', 'EXECUTE ')


_BUILTINS = (frozenset(__builtins__) if isinstance(__builtins__, dict)
             else frozenset(name for name in dir(__builtins__)
                            if not name.startswith('_')))


@dataclass
class Config:
    """红线阈值。命令行参数覆盖时新建实例，不改全局状态。"""
    max_func_lines: int = MAX_FUNC_LINES
    max_nesting: int = MAX_NESTING
    max_cyclomatic: int = MAX_CYCLOMATIC
    max_file_lines: int = MAX_FILE_LINES
    min_dup_func: int = MIN_DUP_FUNC
    min_sig_nodes: int = MIN_SIG_NODES
    dup_block_size: int = DUP_BLOCK_SIZE
    min_dup_block: int = MIN_DUP_BLOCK
    rules: frozenset = frozenset(ALL_RULES)
    exclude: tuple = ()


# ---------- 文件级 ----------

def check_file_length(cfg, lines, path, issues):
    count = len(lines)
    if count > cfg.max_file_lines:
        issues.append(Issue('error', 'file_too_long', path, 1,
                            f'{count} 行 > {cfg.max_file_lines}'))


def check_functions(cfg, tree, path, issues):
    _each_function(tree, lambda fn: _check_one_function(cfg, fn, path, issues))


def _check_one_function(cfg, fn, path, issues):
    loc = fn.end_lineno - fn.lineno + 1
    if loc > cfg.max_func_lines:
        issues.append(Issue('error', 'function_too_long', path, fn.lineno,
                            f'{fn.name}: {loc} 行 > {cfg.max_func_lines}'))
    cyc = _cyclomatic(fn)
    if cyc > cfg.max_cyclomatic:
        issues.append(Issue('error', 'cyclomatic_too_high', path, fn.lineno,
                            f'{fn.name}: 圈复杂度 {cyc} > {cfg.max_cyclomatic}'))
    depth, at = _max_nesting(fn)
    if depth > cfg.max_nesting:
        issues.append(Issue('error', 'nesting_too_deep', path, at,
                            f'{fn.name}: 嵌套 {depth} 层 > {cfg.max_nesting}'))


def _cyclomatic(fn):
    """McCabe 圈复杂度：1 + 决策点（if/for/while/except/with/三元/布尔运算）。"""
    count = 1

    def walk(node):
        nonlocal count
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not fn:
            return  # 嵌套函数单独计
        if isinstance(node, ast.BoolOp):
            count += len(node.values) - 1
        elif isinstance(node, (ast.If, ast.For, ast.While, ast.ExceptHandler,
                               ast.With, ast.IfExp)):
            count += 1
        for child in ast.iter_child_nodes(node):
            walk(child)

    walk(fn)
    return count


def _max_nesting(fn):
    best, at = 0, fn.lineno

    def walk(node, cur):
        nonlocal best, at
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not fn:
            return
        nxt = cur
        if isinstance(node, (ast.If, ast.For, ast.While, ast.With, ast.Try)):
            nxt = cur + 1
            if nxt > best:
                best = nxt
                at = getattr(node, 'lineno', fn.lineno)
        for child in ast.iter_child_nodes(node):
            walk(child, nxt)

    walk(fn, 0)
    return best, at


# ---------- 坏味道级 ----------

def check_bare_except(_cfg, tree, path, issues):
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                issues.append(Issue('error', 'swallowed_exception', path, node.lineno,
                                    '裸 except: pass 吞异常（是罪），应精确捕获并记录'))
            else:
                issues.append(Issue('warning', 'bare_except', path, node.lineno,
                                    '裸 except 捕获所有异常，应精确捕获'))


def check_magic_numbers(_cfg, tree, path, issues):
    parents = _parent_map(tree)
    for node in ast.walk(tree):
        if (isinstance(node, ast.Constant)
                and isinstance(node.value, (int, float))
                and not isinstance(node.value, bool)
                and node.value not in (0, 1, -1)
                and not _is_range_arg(node, parents)
                and not _is_const_def(node, parents)
                and not _is_keyword_arg(node, parents)):
            issues.append(Issue('warning', 'magic_number', path, node.lineno,
                                f'魔法数字 {node.value}，应提取命名常量'))


def _parent_map(tree):
    pm = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            pm[child] = parent
    return pm


def _is_range_arg(node, parents):
    parent = parents.get(node)
    return (isinstance(parent, ast.Call)
            and isinstance(parent.func, ast.Name)
            and parent.func.id in ('range', 'len'))


def _is_const_def(node, parents):
    """数字是否位于全大写常量赋值的表达式内（沿祖先链向上查找）。"""
    current = parents.get(node)
    while current is not None:
        if isinstance(current, (ast.Assign, ast.AnnAssign)):
            targets = current.targets if isinstance(current, ast.Assign) else [current.target]
            if any(isinstance(target, ast.Name) and target.id.isupper()
                   for target in targets):
                return True
        current = parents.get(current)
    return False


def _is_keyword_arg(node, parents):
    parent = parents.get(node)
    return isinstance(parent, ast.keyword) and parent.value is node


def check_names(_cfg, tree, path, issues):
    seen = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _flag_name(node.name, node.lineno, '函数', path, issues, seen)
        if isinstance(node, ast.arg):
            _flag_name(node.arg, node.lineno, '参数', path, issues, seen)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            _flag_name(node.id, node.lineno, '变量', path, issues, seen)


def _flag_name(name, line, kind, path, issues, seen):
    if name in seen:
        return
    bad = (name != '_' and (name in BANNED_NAMES
                            or (len(name) == 1 and name not in SINGLE_OK)))
    if bad:
        seen.add(name)
        issues.append(Issue('warning', 'bad_name', path, line,
                            f'命名无信息量：{kind} "{name}"'))


def check_dup_functions(cfg, tree, path, issues):
    parents = _parent_map(tree)
    groups = {}
    for node in ast.walk(tree):
        # test_ 前缀的测试方法刻意短小同构（unittest 模式），跳过
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and not node.name.startswith('test_'):
            groups.setdefault(_body_signature(node, parents), []).append(node)
    for sig, fns in groups.items():
        if len(sig) >= cfg.min_sig_nodes and len(fns) >= cfg.min_dup_func:
            names = ', '.join(fn.name for fn in fns)
            issues.append(Issue('warning', 'duplicate_function', path, fns[0].lineno,
                                f'疑似重复函数（{len(fns)} 处同构）: {names}'))


def _body_signature(fn, parents):
    """结构签名：变量名/字面量/运算符归一，但保留被调用函数名（语义的一部分）。"""
    parts = []

    def walk(node):
        if isinstance(node, (ast.Constant, ast.operator, ast.cmpop,
                             ast.boolop, ast.unaryop)):
            parts.append('X')
            return
        if isinstance(node, ast.Name):
            parent = parents.get(node)
            if isinstance(parent, ast.Call) and parent.func is node:
                parts.append('N:' + node.id)
            else:
                parts.append('X')
            return
        if isinstance(node, ast.Attribute):
            parts.append('A:' + node.attr)
            for child in ast.iter_child_nodes(node):
                walk(child)
            return
        parts.append(type(node).__name__)
        for child in ast.iter_child_nodes(node):
            walk(child)

    for stmt in fn.body:
        walk(stmt)
    return tuple(parts)


def check_dup_blocks(cfg, lines, path, issues):
    stripped = [ln.strip() for ln in lines]
    counts = Counter()
    first_at = {}
    size = cfg.dup_block_size
    for i in range(len(stripped) - size + 1):
        blk = tuple(stripped[i:i + size])
        if all(blk):
            counts[blk] += 1
            first_at.setdefault(blk, i)
    for blk, num in counts.items():
        if num >= cfg.min_dup_block:
            issues.append(Issue('error', 'duplicate_block', path, first_at[blk] + 1,
                                f'重复代码块（{num} 处 ≥{cfg.min_dup_block}）: {blk[0][:MAX_PREVIEW]}...'))


def check_sql_concat(_cfg, tree, path, issues):
    for node in ast.walk(tree):
        if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)):
            continue
        left = node.left
        if not (isinstance(left, ast.Constant) and isinstance(left.value, str)
                and _looks_like_sql(left.value)):
            continue
        right = node.right
        if not (isinstance(right, ast.Constant) and isinstance(right.value, str)):
            issues.append(Issue('warning', 'sql_concat', path, node.lineno,
                                '字符串拼接 SQL/命令（注入风险），应参数化查询'))


def _looks_like_sql(text):
    upper = text.upper()
    return any(hint in upper for hint in SQL_HINTS)


def check_unused_imports(_cfg, tree, path, issues):
    imported = _collect_imports(tree)
    used = {node.id for node in ast.walk(tree)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    for name, line in imported.items():
        if name not in used:
            issues.append(Issue('warning', 'unused_import', path, line,
                                f'导入了未使用的名字 "{name}"'))


def _collect_imports(tree):
    imported = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _record_imports(imported, node.names, node.lineno, dotted=True)
        elif isinstance(node, ast.ImportFrom) and not _skip_from(node):
            _record_imports(imported, node.names, node.lineno, dotted=False)
    return imported


def _record_imports(imported, names, line, dotted):
    for alias in names:
        if dotted:
            name = alias.asname or alias.name.split('.')[0]
        else:
            name = alias.asname or alias.name
        imported[name] = line


def _skip_from(node):
    return node.module == '__future__' or any(alias.name == '*' for alias in node.names)


def check_undefined_names(_cfg, tree, path, issues):
    defined = _collect_defined(tree)
    for node in ast.walk(tree):
        if (isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and node.id not in defined
                and node.id not in _BUILTINS
                and not node.id.startswith('_')):
            issues.append(Issue('warning', 'undefined_name', path, node.lineno,
                                f'使用了可能未定义的 "{node.id}"'))


def _collect_defined(tree):
    defined = set()
    for node in ast.walk(tree):
        handler = _DEFINERS.get(type(node))
        if handler:
            handler(node, defined)
    return defined


def _def_from_decl(node, defined):
    defined.add(node.name)


def _def_from_import(node, defined):
    for alias in node.names:
        defined.add(alias.asname or alias.name.split('.')[0])


def _def_from_fromimport(node, defined):
    for alias in node.names:
        defined.add(alias.asname or alias.name)


def _def_from_store(node, defined):
    if isinstance(node.ctx, ast.Store):
        defined.add(node.id)


def _def_from_arg(node, defined):
    defined.add(node.arg)


def _def_from_scope(node, defined):
    defined.update(node.names)


def _def_from_except(node, defined):
    if node.name:
        defined.add(node.name)


_DEFINERS = {
    ast.FunctionDef: _def_from_decl,
    ast.AsyncFunctionDef: _def_from_decl,
    ast.ClassDef: _def_from_decl,
    ast.Import: _def_from_import,
    ast.ImportFrom: _def_from_fromimport,
    ast.Name: _def_from_store,
    ast.arg: _def_from_arg,
    ast.Global: _def_from_scope,
    ast.Nonlocal: _def_from_scope,
    ast.ExceptHandler: _def_from_except,
}


def check_mutable_defaults(_cfg, tree, path, issues):
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        defaults = (list(node.args.defaults)
                    + [value for value in node.args.kw_defaults if value])
        for default in defaults:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                issues.append(Issue('warning', 'mutable_default', path, node.lineno,
                                    f'{node.name}: 可变默认参数，改用 None 哨兵'))


def check_unused_vars(cfg, tree, path, issues):
    _each_function(tree, lambda fn: _check_func_unused(cfg, fn, path, issues))


def _each_function(tree, handler):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            handler(node)


def _check_func_unused(_cfg, fn, path, issues):
    stores, loads, skips, params = _func_name_sets(fn)
    unused = stores - loads - params - skips - {'_'}
    for name in sorted(unused):
        issues.append(Issue('warning', 'unused_variable', path, fn.lineno,
                            f'{fn.name} 中变量 "{name}" 赋值后从未被读取'))


def check_unused_arguments(cfg, tree, path, issues):
    _each_function(tree, lambda fn: _flag_unused_args(cfg, fn, path, issues))


def _flag_unused_args(_cfg, fn, path, issues):
    _, loads, skips, params = _func_name_sets(fn)
    unused = {param for param in params
              if param not in loads and param not in skips
              and not param.startswith('_')
              and param not in ('self', 'cls')}
    for name in sorted(unused):
        issues.append(Issue('warning', 'unused_argument', path, fn.lineno,
                            f'{fn.name}: 参数 "{name}" 从未被使用'))


def _func_name_sets(fn):
    """函数内 store/load/global 声明/参数 四组名字（不深入嵌套函数）。"""
    stores, loads, skips = set(), set(), set()
    args = fn.args
    params = {arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs}
    if args.vararg:
        params.add(args.vararg.arg)
    if args.kwarg:
        params.add(args.kwarg.arg)

    def walk(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not fn:
            _collect_nested_loads(node, loads)
            return
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                stores.add(node.id)
            elif isinstance(node.ctx, ast.Load):
                loads.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            skips.update(node.names)
        for child in ast.iter_child_nodes(node):
            walk(child)

    walk(fn)
    return stores, loads, skips, params


def _collect_nested_loads(node, loads):
    loads.update(sub.id for sub in ast.walk(node)
                 if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load))


# ---------- 聚合入口 ----------

def analyze_source(source, path, cfg=None):
    cfg = cfg or Config()
    issues = []
    lines = source.splitlines()
    check_file_length(cfg, lines, path, issues)
    try:
        tree = ast.parse(source)
    except SyntaxError as err:
        issues.append(Issue('error', 'syntax_error', path, err.lineno or 1,
                            f'语法错误: {err.msg}'))
        return issues
    check_functions(cfg, tree, path, issues)
    check_bare_except(cfg, tree, path, issues)
    check_magic_numbers(cfg, tree, path, issues)
    check_names(cfg, tree, path, issues)
    check_dup_functions(cfg, tree, path, issues)
    check_dup_blocks(cfg, lines, path, issues)
    check_sql_concat(cfg, tree, path, issues)
    check_unused_imports(cfg, tree, path, issues)
    check_unused_vars(cfg, tree, path, issues)
    check_undefined_names(cfg, tree, path, issues)
    check_mutable_defaults(cfg, tree, path, issues)
    check_unused_arguments(cfg, tree, path, issues)
    check_dangerous_calls(cfg, tree, path, issues)
    return _finalize(issues, cfg)


def _finalize(issues, cfg):
    kept = []
    for issue in issues:
        if issue.rule not in cfg.rules and issue.rule not in FATAL_RULES:
            continue
        if not issue.suggestion:
            issue.suggestion = RULE_SUGGESTIONS.get(issue.rule, '')
        kept.append(issue)
    return kept
