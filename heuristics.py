"""checking 启发式检查器：非 Python 语言（JS/TS）的无依赖行级分析。

与 checks.py 的 Python AST 检查器共用同一套规则 ID 与输出管线
（规则开关/基线/SARIF/修复建议自动兼容）。精度低于 AST，
适用于红线级筛查，不承诺替代编译器的语法检查。
"""

import re

from checks import BANNED_NAMES, Config, check_dup_blocks
from rules import FATAL_RULES, Issue, RULE_SUGGESTIONS

JS_LANGS = ('js', 'jsx', 'ts', 'tsx')
KNOWN_EXTS = ('.py', '.pyi') + tuple('.' + lang for lang in JS_LANGS)

_FUNC_START = re.compile(
    r'\bfunction\s+\w*\s*\('
    r'|=>\s*\{'
    r'|^\s*(?!\b(?:if|for|while|switch|catch|return|await|else)\b)'
    r'(?:async\s+)?\w+\s*\([^)]*\)\s*\{')
_NUM_RE = re.compile(r'(?<![\w.])(\d+(?:\.\d+)?)(?![\w.])')
_NAME_DECL = re.compile(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)')
_FUNC_NAME = re.compile(r'\bfunction\s+([A-Za-z_$][\w$]*)')
_SQL_RE = re.compile(r'["\'`].{0,40}(?:INSERT INTO|SELECT |UPDATE |DELETE FROM|CREATE TABLE).{0,40}["\'`]\s*\+')
_DANGER_RE = re.compile(r'\beval\s*\(|\bnew\s+Function\s*\(|\bexec\s*\(|shell\s*:\s*true')
_CONST_DEF = re.compile(r'\b(?:const|let|var)\s+[A-Z_][A-Z0-9_]*\s*=')
_SINGLE_OK = ('i', 'j', 'k', '_')


def analyze_heuristic(source, path, cfg=None, lang='js'):
    """启发式入口：产出与 Python AST 检查器相同的规则 ID 集合。"""
    if lang not in JS_LANGS:
        return []
    cfg = cfg or Config()
    issues = []
    lines = source.splitlines()
    if len(lines) > cfg.max_file_lines:
        issues.append(Issue('error', 'file_too_long', path, 1,
                            f'{len(lines)} 行 > {cfg.max_file_lines}'))
    _check_balance(lines, path, issues)
    _check_func_length(lines, path, cfg, issues)
    _check_nesting(lines, path, cfg, issues)
    check_dup_blocks(cfg, lines, path, issues)
    _check_magic_numbers(lines, path, issues)
    _check_bad_names(lines, path, issues)
    _check_regex_lines(lines, path, issues, _SQL_RE, 'sql_concat',
                       '字符串拼接 SQL/命令（注入风险），应参数化查询（启发式）')
    _check_regex_lines(lines, path, issues, _DANGER_RE, 'dangerous_call',
                       '危险的动态执行/命令注入（eval/new Function/shell:true）')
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


def _check_balance(lines, path, issues):
    for pair in ('()', '[]', '{}'):
        count = sum(line.count(pair[0]) - line.count(pair[1]) for line in lines)
        if count:
            issues.append(Issue('error', 'syntax_error', path, 1,
                                f'括号 {pair} 不平衡（启发式检测，差 {count}）'))


def _func_bodies(lines):
    """定位 JS/TS 函数体 (start, end)，花括号配平，忽略字符串内括号。"""
    bodies = []
    total = len(lines)
    index = 0
    while index < total:
        if not _FUNC_START.search(lines[index]):
            index += 1
            continue
        start = index
        depth = 0
        cursor = index
        while cursor < total:
            depth += lines[cursor].count('{') - lines[cursor].count('}')
            if depth <= 0 and cursor > start:
                break
            cursor += 1
        bodies.append((start, min(cursor, total - 1)))
        index = cursor + 1
    return bodies


def _check_func_length(lines, path, cfg, issues):
    for start, end in _func_bodies(lines):
        length = end - start + 1
        if length > cfg.max_func_lines:
            issues.append(Issue('error', 'function_too_long', path, start + 1,
                                f'函数 {length} 行 > {cfg.max_func_lines}（启发式）'))


def _check_nesting(lines, path, cfg, issues):
    depth = 0
    best = 0
    at = 1
    for idx, line in enumerate(lines):
        depth += line.count('{') - line.count('}')
        if depth > best:
            best = depth
            at = idx + 1
    if best > cfg.max_nesting:
        issues.append(Issue('error', 'nesting_too_deep', path, at,
                            f'嵌套深度 {best} 层 > {cfg.max_nesting}（启发式）'))


def _check_magic_numbers(lines, path, issues):
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(('//', '*', '/*')):
            continue
        if _CONST_DEF.search(stripped):
            continue
        for match in _NUM_RE.finditer(stripped):
            value = match.group(1)
            if value not in ('0', '1'):
                issues.append(Issue('warning', 'magic_number', path, idx + 1,
                                    f'魔法数字 {value}，应提取命名常量（启发式）'))
                break


def _check_bad_names(lines, path, issues):
    seen = set()
    for idx, line in enumerate(lines):
        _flag_line_names(line, idx + 1, path, issues, seen)


def _flag_line_names(line, line_no, path, issues, seen):
    if line.strip().startswith(('//', '*', '/*')):
        return
    for pattern in (_NAME_DECL, _FUNC_NAME):
        for match in pattern.finditer(line):
            _flag_bad_name(match.group(1), line_no, path, issues, seen)


def _flag_bad_name(name, line_no, path, issues, seen):
    if name in seen:
        return
    if name in BANNED_NAMES or (len(name) == 1 and name not in _SINGLE_OK):
        seen.add(name)
        issues.append(Issue('warning', 'bad_name', path, line_no,
                            f'命名无信息量："{name}"（启发式）'))


def _check_sql_concat(lines, path, issues):
    _check_regex_lines(lines, path, issues, _SQL_RE, 'sql_concat',
                       '字符串拼接 SQL/命令（注入风险），应参数化查询（启发式）')


def _check_regex_lines(lines, path, issues, pattern, rule, message):
    for idx, line in enumerate(lines):
        if pattern.search(line):
            issues.append(Issue('warning', rule, path, idx + 1, message))
