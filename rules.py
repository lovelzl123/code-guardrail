"""checking 规则注册表：全部规则清单、修复建议与 Issue 类型（唯一权威来源）。

checks.py / security.py / check_code.py 都从这里取规则元数据与 Issue。
与 SKILL.md / README.md 的检查项表保持同步。
"""

from dataclasses import dataclass

# 全部可禁用规则（与各检查器产出的 rule 名一一对应）
ALL_RULES = (
    'function_too_long', 'cyclomatic_too_high', 'nesting_too_deep',
    'file_too_long', 'duplicate_block', 'swallowed_exception',
    'bare_except', 'duplicate_function', 'magic_number', 'bad_name',
    'sql_concat', 'unused_import', 'unused_variable', 'undefined_name',
    'mutable_default', 'unused_argument', 'dangerous_call',
)

# 不可禁用（文件读失败/语法错误必须报）
FATAL_RULES = ('syntax_error', 'io_error')

# 每条规则的修复建议（集中维护，输出/README 共用）
RULE_SUGGESTIONS = {
    'function_too_long': '拆分为多个 ≤40 行的子函数',
    'cyclomatic_too_high': '把分支拆成函数或查表，降低决策密度',
    'nesting_too_deep': '用卫语句提前 return，减少嵌套层级',
    'file_too_long': '按职责拆成多个文件',
    'duplicate_block': '提取公共函数/常量',
    'swallowed_exception': '精确捕获异常并记录错误上下文，不要静默吞掉',
    'bare_except': '精确捕获（如 except ValueError），避免吞掉全部异常',
    'duplicate_function': '提取公共函数，参数化差异部分',
    'magic_number': '提取为命名常量',
    'bad_name': '改为能表达意图的名字',
    'sql_concat': '用参数化查询：cursor.execute(sql, (params,))',
    'unused_import': '删除该导入',
    'unused_variable': '删除该赋值，或确认是不是拼写错误',
    'undefined_name': '检查拼写、导入与作用域',
    'mutable_default': '改用 None 哨兵：def f(x=None): if x is None: x = []',
    'unused_argument': '删除参数，或加 _ 前缀表示有意忽略',
    'dangerous_call': '避免 eval/exec/os.system/shell=True；用安全替代（参数化、白名单）',
}


@dataclass
class Issue:
    level: str
    rule: str
    path: str
    line: int
    msg: str
    suggestion: str = ''
