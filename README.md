# checking

> 零依赖的 Python 代码质量检查器 + AI 编程守则：**从源头减少屎山代码与 bug**。12 类 AST 级静态检查，CI 就绪。

[![CI](https://github.com/lovelzl123/code-guardrail/actions/workflows/ci.yml/badge.svg)](https://github.com/lovelzl123/code-guardrail/actions/workflows/ci.yml)

- **零依赖**：只用 Python 标准库（`ast`/`tomllib`/`unittest`），Python 3.11+
- **16 项检查**：7 类 error（红线）+ 9 类 warning（坏味道），全部 AST 级
- **每条检查带修复建议**：`→ 用参数化查询：cursor.execute(sql, (params,))`
- **配置化**：`pyproject.toml` 的 `[tool.checking]` 节，团队统一规范
- **规则开关**：`--disable` / `--enable` 按项目裁剪
- **基线模式**：`--baseline`，老项目渐进式治理，不一次性爆几百个 error
- **SARIF 输出**：GitHub Code Scanning 原生支持，PR 行内标注
- **git 增量**：`--changed` 只查改动的文件
- **多语言**：Python 用 AST 精确检查；JS/TS 用零依赖启发式检查（同一套规则 ID，基线/SARIF/规则开关自动兼容）
- **先对齐再动手**：grilling 澄清机制，动手前追问需求细节（治"做出来不是你要的"）
- **共享语言**：CONTEXT.md 术语表模式，治 AI 术语漂移与啰嗦
- **Dogfooding**：检查器检查自己，0 error 0 warning；内置自测 + 47 个单元测试

---

## 快速开始

```bash
# 检查单个文件
python check_code.py 文件.py

# 检查整个目录
python check_code.py 项目目录/

# 只跑 error 级（忽略 warning）
python check_code.py 项目目录/ --errors-only

# 检查 JS/TS（启发式，自动按扩展名识别）
python check_code.py app.js src/

# 强制按某语言检查
python check_code.py 文件 --lang js

# 内置自测（确认检查器健康）
python check_code.py --selftest
```

**退出码**：`0` = 无 error 通过；`1` = 有 error（可用于 CI 门禁）；`2` = 参数错误。

## 检查项一览

### error 级（违反红线，必须修）

| 检查项 | 红线 | 修复建议 |
| --- | --- | --- |
| `function_too_long` | 函数 > 40 行 | 拆分为多个 ≤40 行的子函数 |
| `nesting_too_deep` | 嵌套 > 3 层 | 用卫语句提前 return |
| `cyclomatic_too_high` | 圈复杂度 > 10 | 分支拆成函数或查表 |
| `file_too_long` | 文件 > 500 行 | 按职责拆文件 |
| `duplicate_block` | 同 3 行块 ≥ 3 处 | 提取公共函数/常量 |
| `swallowed_exception` | 裸 `except: pass` | 精确捕获并记录错误上下文 |
| `syntax_error` / `io_error` | 无法解析/读取 | （不可禁用） |

### warning 级（坏味道提示）

`duplicate_function` 疑似重复函数 · `magic_number` 魔法数字 · `bad_name` 无信息量命名（tmp/data/单字母）· `bare_except` 裸 except · `sql_concat` 字符串拼接 SQL（注入风险）· `unused_import` 未使用导入 · `unused_variable` 赋值后从未读取 · `undefined_name` 使用可能未定义的名称（NameError 风险）· `mutable_default` 可变默认参数（`def f(x=[])`）· `unused_argument` 未使用的函数参数 · `dangerous_call` eval/exec/os.system/shell=True 动态执行（RCE 风险）

---

## 配置（`pyproject.toml`）

在项目根目录放一个 `pyproject.toml`（Python 3.11+ 自动读取，无需安装任何东西），团队统一红线：

```toml
[tool.checking]
max_func_lines = 40
max_nesting = 3
max_cyclomatic = 10
max_file_lines = 500

# 按路径子串排除文件
exclude = ["tests/", "migrations/"]

# 规则开关
disable = ["magic_number"]
# enable = ["sql_concat", "mutable_default"]
```

**优先级**：命令行参数 > 配置文件 > 内置默认值。

## 命令行参数

| 参数 | 说明 |
| --- | --- |
| `--json` | JSON 输出 |
| `--sarif` | SARIF 2.1.0 输出（GitHub Code Scanning） |
| `--errors-only` | 只显示 error 级 |
| `--changed` | 只查 git 改动的源码文件（工作区+暂存+未跟踪） |
| `--lang auto\|py\|js\|ts\|jsx\|tsx` | 强制语言（默认按扩展名自动判断） |
| `--disable r1,r2` | 禁用规则（逗号分隔） |
| `--enable r1` | 只运行这些规则 |
| `--config PATH` | 配置文件（默认 `./pyproject.toml`） |
| `--baseline FILE` | 基线模式（见下） |
| `--max-func-lines N` 等 | 临时覆盖红线阈值 |
| `--selftest` | 内置自测 |

## 多语言支持（JS/TS 启发式）

- **Python**：AST 精确检查（未用变量/未定义名字/圈复杂度等都是精确计算）。
- **JS/TS**：零依赖启发式（`heuristics.py`）——函数超长/嵌套深度/重复块/文件超长/魔法数字/坏命名/SQL 拼接/危险调用（eval/shell:true）/括号配平。**与 Python 共用同一套规则 ID**，所以规则开关、基线、SARIF、修复建议全部自动兼容。

启发式模式的已知局限（它不解析 AST）：
- 字符串/模板字符串/正则里的括号、数字可能误报（例如测试文件里的 JSX 模板）；
- 检测不到未用变量/未定义名字（需要真实类型分析）；
- 对压缩/构建产物（`lib/*.js`）噪声较大——建议 `exclude = ["lib/"]`。

## 老项目渐进治理（基线模式）

5 万行的老项目第一次跑会爆几百个 error，团队直接弃用——基线模式解决这个：

```bash
# 第一次：生成基线（记录现存问题，本次不报，exit 0）
python check_code.py . --baseline=checking-baseline.json

# 之后：只报新增问题（旧问题不再报）
python check_code.py . --baseline=checking-baseline.json
```

基线按 `(文件, 行号, 规则)` 三元组记录；旧问题随重构逐步从基线中移除。建议把基线文件提交进仓库，让新增代码必须达标。

## CI 集成（GitHub Actions + Code Scanning）

仓库自带 `.github/workflows/ci.yml`：自测 → 单测 → 自检 → 生成并上传 SARIF。PR 的 "Files changed" 页面会显示行内检查结果：

```
⚠️ nesting_too_deep: 嵌套 5 层 > 3
```

```yaml
- run: python check_code.py . --sarif > sarif.json || true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: sarif.json
```

## checking v2 新增：从需求到交付

v2 融合工程化 AI 工作流（借鉴成熟的 agent skills 生态），守则从"写码质量"升级为"需求到交付"：

| 新增机制 | 作用 | 治什么 |
| --- | --- | --- |
| **grilling 追问式澄清**（〇节） | 动手前先向用户提 3-5 个澄清问题（目标/边界/验收/约束），复述确认再开写 | "AI 做出来不是你要的"——AI 编程第一失败模式 |
| **CONTEXT.md 共享语言术语表**（六节） | 项目根维护术语表：术语 + 定义 + 避免用词 + 歧义裁决 | AI 术语漂移、用 20 个词说清 1 个词的事 |
| **需求到交付流程骨架**（七节） | 需求 → 澄清 → 设计 → 写码 → 自检（检查器）→ 审查 → 交付 | 澄清缺失=方向错、设计缺失=返工、自检缺失=屎山进场 |
| **独立修 Bug 流程**（五节） | 复现 → 最小化 → 定位根因 → 修复 → 回归测试 | 修 bug 与重构混淆、只堵症状不修根因 |

守则完整结构（`SKILL.md`）：〇澄清 / 一设计 / 二红线 / 三自查 / 四屎山 / 五修Bug / 六术语 / 七流程 / 八检查器 / 九沟通。Codex 版见根目录 `AGENTS.md`。

## 作为 AI 编程守则使用（DSH Desktop）

`SKILL.md` 是给 AI 的编程守则（写码前设计 → 写码中硬约束 → 写码后自查清单 → 屎山识别与安全重构 → 修 Bug 五步）。DSH Desktop 用户把整个目录复制到：

```
~/.dsh/skills/checking/
```

新开会话后，对 AI 说「写代码 / 修 bug / 重构 / 审查代码 / checking」即自动加载；AI 写完后让它跑 `python check_code.py --changed` 自检。

## 给其他 AI 编程工具使用（Codex / Claude Code）

- **检查器通用**：任何 AI 都能跑（终端命令），写码后执行 `python check_code.py --changed` 即可。
- **守则适配**：仓库根自带 `AGENTS.md`（Codex 自动读取的项目指令），复制到你的项目根目录即可让 Codex 遵守同一套规范。Claude Code 用 `CLAUDE.md`，把 `AGENTS.md` 内容改名即可。

## 开发

```bash
python check_code.py --selftest   # 内置自测
python -m unittest discover -s tests -v   # 单元测试
python check_code.py . --errors-only      # dogfooding：检查器检查自己
```

结构：`check_code.py`（CLI/入口）· `checks.py`（Python AST 检查器）· `heuristics.py`（JS/TS 启发式）· `rules.py`（规则注册表）· `tests/`（47 个单元测试）· `SKILL.md`（AI 守则）

## License

[MIT](LICENSE)
