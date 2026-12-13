# API 数据流审计

把网关路由、OpenAPI 契约、调用日志和应用权限清单关联起来。审查时可以追到接口负责人、访问主体、敏感字段和数据接收方，再用日志核对这条路径是否实际出现过。

[交互演示 HTML](docs/index.html) · [项目总览图](https://github.com/SiSongRu/agent-release-check/blob/main/docs/overview.png) · [待审配置](examples/candidate.json) · [MIT](LICENSE)

```sh
python3 api_data_flow.py examples examples/approved.json
python3 api_data_flow.py examples examples/candidate.json --json
```

样例中的客服系统原先只能读取工单。新配置增加对外导出，使限制级字段进入未审批的数据流，还申请了一个没有对应工具的权限。报告逐条列出接口、权限、字段与日志依据。

| 文件 | 用途 |
| --- | --- |
| [权限清单](examples/candidate.json) | 声明工具、权限、访问主体和接收方 |
| [网关配置](examples/gateway.json) | 给出接口负责人和批准范围 |
| [OpenAPI 契约](examples/contract.json) | 声明响应字段的分类分级 |
| [网关日志](examples/traffic.jsonl) | 核对哪些调用确实发生过 |

报告区分契约上可能流出的字段与日志里观察到的调用。退出码 `0` 表示通过，`1` 表示需要审查，`2` 表示输入错误。另可用 `python3 api_data_diff.py examples/before.json examples/after.json --html review.html` 比较两版契约。

Python 3.10+ · `python3 -m unittest -v`
