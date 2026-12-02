# Pod 日志边车发版前预演

平台侧发版前检查: 给 Pod 注入日志边车后, 它还能否通过准入校验被创建。
本服务在本地完整预演「注入 → 并发校验 → 裁定」链路, 并附带一个只读的
日志采集规则审计接口。

## 启动

```bash
docker compose up --build
# 打开 http://localhost:8000/docs , 对 POST /rehearse 或 POST /audit/log-collection
# 点 "Try it out" 直接试跑
```

无 Docker 时也可本地跑: `pip install -r requirements.txt && uvicorn app.main:app --port 8000`

自测: `PYTHONPATH=. python -m unittest tests/test_log_collection.py -v`

## 接口一: `POST /rehearse`

`POST /rehearse` 接收:

| 字段 | 说明 |
| --- | --- |
| `pod` | 原始 Pod 清单 |
| `cpu_limit_millicores` | 全部容器 CPU requests 之和的上限(毫核) |
| `timeout_ms` | 总时限(毫秒), **从发起注入调用起算** |
| `sidecar_cpu_request_millicores` | 注入边车的 CPU request, 默认 100 |
| `callback_behavior.{inject,cost_label,cpu}` | 内置回调的故障注入: `delay_ms` 延迟 / `fail` 返回 500 |

流程: 调内置 HTTP 回调 `/callbacks/inject` 注入边车 → 用**同一份新清单**并发调
`/callbacks/validate/cost-label`(cost-center 标签非空)与
`/callbacks/validate/cpu`(CPU requests 合计 ≤ 上限)。

## 裁定规则

| 情况 | 结果 |
| --- | --- |
| 任一校验器明确拒绝 | 拒收 |
| 注入回调故障/超时 | 拒收 |
| CPU 校验回调故障/超时 | 拒收 |
| 成本标签校验回调故障/超时 | **仅记告警**, 不影响裁定 |

届时未完成的回调按故障处理, 迟到结果被丢弃、不改变裁定。
响应含 `steps`(各步状态/耗时/明细)、`reasons`、`warnings`, 通过时附 `final_manifest`。

## 实测场景速查

- 边车导致超额: `sidecar_cpu_request_millicores: 150`, app 请求 `400m`, 上限 `500` → 合计 550m, CPU 校验拒绝
- 成本标签校验超时: `timeout_ms: 300` + `callback_behavior.cost_label.delay_ms: 2000` → 告警但放行
- CPU 校验超时: `timeout_ms: 300` + `callback_behavior.cpu.delay_ms: 2000` → 拒收

## 接口二: `POST /audit/log-collection`(只读)

同一个日志文件可能经边车容器内的两条挂载路径(同卷别名)被采集两次。本接口
帮值班员在「保留全部必留规则」的前提下, 找出可以停用的采集规则。

请求字段:

| 字段 | 说明 |
| --- | --- |
| `pod` | 提交的 Pod 清单(含日志边车容器及其 `volumeMounts` / `volumes`) |
| `sidecar_container` | 日志边车容器名, 默认 `log-sidecar` |
| `app_logs` | `[{container, paths}]`, 各应用容器要采集的日志绝对路径(应用容器内视角) |
| `rules` | 采集规则, 最多 16 条: `{name, path, required}` |

语义约定:

- 只处理 `emptyDir` 卷上的**目录**挂载(`volumeMounts`), 支持 `subPath`;
- 应用容器内的日志路径落在多层挂载点之下时, **以最深的挂载点为准**
  (最深层若不是 emptyDir, 不会回落到更浅的 emptyDir);
- 文件身份 = **(卷名, 卷内路径)**; 不同应用容器经不同挂载路径看到同一卷同一
  卷内路径时, 视为同一个文件;
- 规则里的 `*` 匹配任意字符但**不跨目录**(`/`), 其余字符按字面匹配, 模式按整条路径匹配;
- 一个保留规则命中一个边车路径算一次采集; 同一文件即使被两条边车路径
  (例如 `/collect/api/x.log` 与 `/alias/api/x.log`)命中, 也**计为采集两次**;
- 边车中候选路径若被更深的挂载点遮蔽, 则该路径不算可见。

响应要点:

- `feasible: true` 时: `kept_rules`(含必留与为凑成"恰好一次"而必须保留的规则)、
  `disabled_rules`(可停用规则清单) 与 `files`(每个文件的 `file_id`、来源、
  边车可见路径、规则命中明细、`kept_rule` / `kept_path`);
- `feasible: false` 时: `issues`(`uncollected` 漏采 / `required_rule_conflict`
  必留冲突 / `not_visible_to_sidecar` 边车不可见 / `no_exact_assignment`
  无法恰好一次 / 路径无 emptyDir 挂载等), 并在 `files` 中给出逐文件命中明细;
- 保留集合取"规则条数最少"的方案, 同规模时取输入顺序靠前者。

