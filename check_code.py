#!/usr/bin/env python3
"""checking 红线量化检查器：命令行入口。

Python 用 AST 精确检查（checks.py），JS/TS 用零依赖启发式检查
（heuristics.py），两套解析器共用同一套规则 ID 与输出管线。

用法:
  python check_code.py <文件或目录> [--json] [--errors-only] [--sarif]
                       [--max-func-lines N] [--max-nesting N]
                       [--max-cyclomatic N] [--max-file-lines N]
                       [--disable rule1,rule2] [--enable rule1]
                       [--config pyproject.toml] [--baseline base.json]
                       [--lang auto|py|js|ts|jsx|tsx] [--changed]
  python check_code.py --selftest

error 级: 函数超长/嵌套过深/圈复杂度/文件超长/重复块/裸 except: pass/语法错误
warning 级: 重复函数/魔法数字/坏命名/SQL 拼接/未用导入/未用变量/
            未定义名字/可变默认参数/未用参数/危险动态执行
退出码: 0 = 无 error; 1 = 有 error; 2 = 参数错误。
"""

import argparse
import json
import os
import subprocess
import sys
from dataclasses import asdict

from checks import (MAX_CYCLOMATIC, MAX_FILE_LINES, MAX_FUNC_LINES,
                    MAX_NESTING, Config, Issue, SKIP_DIRS, analyze_source)
from heuristics import JS_LANGS, KNOWN_EXTS, analyze_heuristic
from rules import ALL_RULES

MAX_SARIF_DESC = 80
UTF8_BOM = b'\xef\xbb\xbf'


def main(argv=None):
    args = _parse_args(argv)
    if args.selftest:
        return 0 if _selftest() else 1
    if not args.path and not args.changed:
        sys.exit('需要 path（或 --changed / --selftest）')
    cfg = _build_config(args)
    issues, scanned = _scan(args.path, cfg, args.changed, args.lang)
    if args.baseline:
        issues = _apply_baseline(args.baseline, issues)
    _emit(issues, args, scanned)
    return 1 if any(i.level == 'error' for i in issues) else 0


def _parse_args(argv=None):
    ap = argparse.ArgumentParser(description='checking 红线量化检查器')
    ap.add_argument('path', nargs='?', help='文件或目录')
    ap.add_argument('--json', action='store_true', help='输出 JSON')
    ap.add_argument('--errors-only', action='store_true', help='只显示 error 级')
    ap.add_argument('--sarif', action='store_true',
                    help='输出 SARIF 2.1.0（GitHub Code Scanning）')
    ap.add_argument('--selftest', action='store_true', help='运行内置自测')
    ap.add_argument('--max-func-lines', type=int, default=None, help='函数行数红线')
    ap.add_argument('--max-nesting', type=int, default=None, help='嵌套深度红线')
    ap.add_argument('--max-cyclomatic', type=int, default=None, help='圈复杂度红线')
    ap.add_argument('--max-file-lines', type=int, default=None, help='单文件行数红线')
    ap.add_argument('--disable', default=None, help='禁用的规则（逗号分隔）')
    ap.add_argument('--enable', default=None, help='只运行这些规则（逗号分隔）')
    ap.add_argument('--config', default=None,
                    help='配置文件（默认 ./pyproject.toml 的 [tool.checking]）')
    ap.add_argument('--baseline', default=None,
                    help='基线文件：首跑生成，之后只报新增问题')
    ap.add_argument('--changed', action='store_true',
                    help='只检查 git 改动的 .py/.js/.ts 文件（当前目录的仓库）')
    ap.add_argument('--lang', default='auto',
                    choices=['auto', 'py', 'pyi'] + list(JS_LANGS),
                    help='强制语言（默认按扩展名自动判断）')
    return ap.parse_args(argv)


def _build_config(args):
    config_data = _load_config(args.config)
    return Config(
        max_func_lines=args.max_func_lines or config_data.get('max_func_lines') or MAX_FUNC_LINES,
        max_nesting=args.max_nesting or config_data.get('max_nesting') or MAX_NESTING,
        max_cyclomatic=args.max_cyclomatic or config_data.get('max_cyclomatic') or MAX_CYCLOMATIC,
        max_file_lines=args.max_file_lines or config_data.get('max_file_lines') or MAX_FILE_LINES,
        rules=_resolve_rules(args, config_data),
        exclude=tuple(config_data.get('exclude') or []),
    )


def _resolve_rules(args, config_data):
    enable = _split(args.enable) if args.enable else config_data.get('enable') or []
    disable = _split(args.disable) if args.disable else config_data.get('disable') or []
    rules = set(ALL_RULES) & set(enable) if enable else set(ALL_RULES)
    return frozenset(rules - set(disable))


def _split(text):
    return [part.strip() for part in text.split(',') if part.strip()]


def _load_config(explicit):
    try:
        import tomllib
    except ImportError:
        return {}
    candidates = [explicit] if explicit else [os.path.join(os.getcwd(), 'pyproject.toml')]
    for path in candidates:
        section = _parse_config_file(path, tomllib)
        if section:
            return section
    return {}


def _parse_config_file(path, tomllib):
    try:
        with open(path, 'rb') as fh:
            raw = fh.read()
        if raw.startswith(UTF8_BOM):
            raw = raw[len(UTF8_BOM):]
        config_data = tomllib.loads(raw.decode('utf-8'))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    section = config_data.get('tool', {}).get('checking')
    return section if isinstance(section, dict) else None


def iter_source_files(path, cfg=None):
    if os.path.isfile(path):
        if not _is_excluded(path, cfg):
            yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if not name.endswith(KNOWN_EXTS):
                continue
            full = os.path.join(root, name)
            if cfg and cfg.exclude and _is_excluded(full, cfg):
                continue
            yield full


def _is_excluded(path, cfg):
    if not cfg or not cfg.exclude:
        return False
    norm = path.replace('\\', '/')
    return any(pattern in norm for pattern in cfg.exclude)


def print_report(issues, scanned):
    for issue in issues:
        line = f'[{issue.level}] {issue.rule}: {issue.path}:{issue.line} {issue.msg}'
        if issue.suggestion:
            line += f'  → {issue.suggestion}'
        print(line)
    n_err = sum(1 for i in issues if i.level == 'error')
    n_warn = sum(1 for i in issues if i.level == 'warning')
    print(f'--- {scanned} 个文件: {n_err} error, {n_warn} warning' +
          ('（exit 1）' if n_err else '（通过）'))


def _scan(path, cfg, changed=False, lang='auto'):
    issues = []
    scanned = 0
    if changed:
        files = _changed_source_files()
    else:
        files = iter_source_files(path, cfg)
    for source_file in files:
        try:
            issues.extend(_analyze_file(source_file, cfg, lang))
            scanned += 1
        except OSError as err:
            issues.append(Issue('error', 'io_error', source_file, 1, str(err)))
    return issues, scanned


def _analyze_file(path, cfg, lang):
    with open(path, encoding='utf-8', errors='replace') as fh:
        source = fh.read()
    ext = os.path.splitext(path)[1].lstrip('.').lower()
    target = lang if lang != 'auto' else ext
    if target in ('py', 'pyi'):
        return analyze_source(source, path, cfg)
    if target in JS_LANGS:
        return analyze_heuristic(source, path, cfg, lang=target)
    return []


def _changed_source_files():
    """git 改动文件（工作区 + 暂存 + 未跟踪），仅已知源码扩展名。"""
    try:
        batches = [
            subprocess.run(['git', 'diff', '--name-only', '--diff-filter=ACM'],
                           capture_output=True, text=True, check=False),
            subprocess.run(['git', 'diff', '--cached', '--name-only', '--diff-filter=ACM'],
                           capture_output=True, text=True, check=False),
            subprocess.run(['git', 'ls-files', '--others', '--exclude-standard'],
                           capture_output=True, text=True, check=False),
        ]
    except FileNotFoundError:
        sys.exit('--changed 需要 git 命令')
    names = []
    for batch in batches:
        names.extend(batch.stdout.splitlines())
    unique = []
    for name in names:
        if name.strip().endswith(KNOWN_EXTS) and name not in unique:
            unique.append(name)
    return unique


def _emit(issues, args, scanned):
    if args.errors_only:
        issues = [i for i in issues if i.level == 'error']
    if args.sarif:
        print(json.dumps(_sarif_document(issues), ensure_ascii=False, indent=2))
    elif args.json:
        print(json.dumps([asdict(i) for i in issues], ensure_ascii=False, indent=2))
    else:
        print_report(issues, scanned)


def _sarif_document(issues):
    meta = {}
    for issue in issues:
        meta.setdefault(issue.rule, {'level': issue.level, 'msg': issue.msg})
    rules = [{'id': rid,
              'shortDescription': {'text': entry['msg'][:MAX_SARIF_DESC]},
              'defaultConfiguration': {'level': entry['level']}}
             for rid, entry in meta.items()]
    results = [{
        'ruleId': i.rule,
        'level': i.level,
        'message': {'text': i.msg},
        'locations': [{'physicalLocation': {
            'artifactLocation': {'uri': i.path.replace('\\', '/')},
            'region': {'startLine': i.line}}}],
    } for i in issues]
    return {
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
        'version': '2.1.0',
        'runs': [{
            'tool': {'driver': {'name': 'checking',
                                'informationUri': 'https://github.com/lovelzl123/code-guardrail',
                                'rules': rules}},
            'results': results,
        }],
    }


def _apply_baseline(path, issues):
    if not os.path.exists(path):
        snapshot = [[i.path, i.line, i.rule] for i in issues]
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(snapshot, fh, ensure_ascii=False, indent=1)
        print(f'基线已生成: {path}（记录 {len(issues)} 条现存问题，本次不报）')
        return []
    try:
        with open(path, encoding='utf-8') as fh:
            baseline = {tuple(entry) for entry in json.load(fh)}
    except (OSError, ValueError):
        print(f'警告: 基线文件无法读取，忽略: {path}')
        return issues
    return [i for i in issues if (i.path, i.line, i.rule) not in baseline]


# ---------- 自测 ----------

def _make_dirty_sample():
    """程序生成脏样本：覆盖全部检查项。"""
    src = ['import os', 'import json']
    src += ['os.system("rm -rf /")']
    src += ['def f(data):']
    src += ['    tmp = tmp + 1' for _ in range(MAX_FUNC_LINES + 1)]
    src += ['    if data:']
    src += ['        if data:']
    src += ['            if data and data:']
    src += ['                if data:']
    src += ['                    if data:']
    src += ['                        if data:']
    src += ['                            if data:']
    src += ['                                if data:']
    src += ['                                    pass']
    src += ['    try:']
    src += ['        x = 1 / 0']
    src += ['    except:']
    src += ['        pass']
    src += ['def g(price):']
    src += ['    if price > 100:']
    src += ['        return price * 0.9']
    src += ['    return price']
    src += ['def h(price, threshold):']
    src += ['    if price > threshold:']
    src += ['        return price * 0.9']
    src += ['    return price']
    src += ['def db_insert(conn, val):']
    src += ['    sql = "INSERT INTO t VALUES (" + str(val) + ")"']
    src += ['    conn.execute(sql)']
    src += ['def bad(items=[]):']
    src += ['    return items']
    src += ['def unused_arg(a, b):']
    src += ['    return a']
    src += ['y = missing_name + 1']
    return '\n'.join(src) + '\n'


def _selftest():
    ok = True
    clean = ('def compute_total(items):\n'
             '    total = 0\n'
             '    for item in items:\n'
             '        if item:\n'
             '            total += item\n'
             '    return total\n')
    clean_errs = [i for i in analyze_source(clean, 'clean.py') if i.level == 'error']
    if clean_errs:
        print('FAIL: 干净样本出现 error:', clean_errs)
        ok = False
    dirty = analyze_source(_make_dirty_sample(), 'dirty.py')
    found = {i.rule for i in dirty}
    want = {'function_too_long', 'nesting_too_deep', 'cyclomatic_too_high',
            'swallowed_exception', 'duplicate_block', 'magic_number',
            'bad_name', 'duplicate_function', 'sql_concat', 'unused_import',
            'unused_variable', 'undefined_name', 'mutable_default',
            'unused_argument', 'dangerous_call'}
    missing = want - found
    if missing:
        print('FAIL: 脏样本未检出:', sorted(missing))
        ok = False
    print('selftest:', 'PASS' if ok else 'FAIL')
    return ok


if __name__ == '__main__':
    sys.exit(main())
