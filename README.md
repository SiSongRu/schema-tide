# 连接器审查

上线前看清一个 Agent 连接器会拿到什么权限、接触哪些敏感字段、把数据送到哪里。把连接器声明、网关路由、OpenAPI 契约和调用记录关联起来，输出可追查的审查结果。

[交互演示 HTML](docs/index.html) · [候选连接器](examples/candidate.json) · [MIT](LICENSE)

下载并用浏览器打开 `docs/index.html`，可直接切换样例。

## 跑一次

```sh
python3 connector_review.py examples examples/approved.json
python3 connector_review.py examples examples/candidate.json --json
```

已批准的工单连接器只需要读取权限。候选版增加了导出工具，契约显示它能返回限制级字段，配置中的目的地未获批准，权限清单还多申请了一个样例工具用不到的权限。

| 材料 | 提供的线索 |
| :-- | :-- |
| [连接器声明](examples/candidate.json) | 工具、申请权限、访问主体、目的地 |
| [网关路由](examples/gateway.json) | 接口负责人、所需权限、批准范围 |
| [OpenAPI 契约](examples/contract.json) | 响应字段及其敏感级别 |
| [调用记录](examples/traffic.jsonl) | 样例中实际出现的调用及日志行号 |

字段来自契约，调用记录用于核对数据流是否出现过。退出码 `0` 表示通过，`1` 表示需要审查，`2` 表示输入错误。也可单独比较两版 OpenAPI 契约。

```sh
python3 api_data_diff.py examples/before.json examples/after.json --html review.html
```

Python 3.10+ · `python3 -m unittest -v`
