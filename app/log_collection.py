"""日志采集规则审计的纯逻辑实现.

输入为 Pod 清单、各应用容器要采集的日志绝对路径、以及最多 16 条采集规则.
输出在"保留全部必留规则"的前提下, 让每个提交文件恰好被采集一次的规则保留方案;
无解时输出逐文件的规则命中明细, 便于排查漏采与冲突.

关键语义:
  * 只处理 emptyDir 卷的目录挂载, 支持 subPath;
  * 应用容器 / 边车容器内, 路径落在多层挂载点下时以最深的挂载点为准;
  * 文件身份 = (卷名, 卷内路径);
  * 规则模式是边车容器内的绝对路径, ``*`` 匹配任意字符但不跨目录(``/``);
  * 一个保留规则命中一个边车路径记为一次采集; 同一文件经两条边车路径命中,
    即使两条路径指向同一文件, 也计为采集两次.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

MAX_RULES = 16


class AuditInputError(ValueError):
    """提交的 Pod 清单或审计请求结构非法."""


# --------------------------------------------------------------------------- #
# 路径与挂载点
# --------------------------------------------------------------------------- #
def _normalize_abs(raw: Any, label: str, allow_root: bool = False) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise AuditInputError(f"{label} 必须是非空绝对路径")
    value = raw.strip()
    if not value.startswith("/"):
        raise AuditInputError(f"{label} 必须是绝对路径: {value!r}")
    if any(seg == ".." for seg in value.split("/")):
        raise AuditInputError(f"{label} 不能包含 '..': {value!r}")
    normalized = posixpath.normpath(value)
    if normalized in ("", ".", "/"):
        if allow_root and normalized == "/":
            return "/"
        raise AuditInputError(f"{label} 不能是根目录: {value!r}")
    return normalized


def _normalize_subpath(raw: Any, label: str) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise AuditInputError(f"{label} 必须是字符串")
    value = raw.strip()
    if value.startswith("/"):
        raise AuditInputError(f"{label} 必须是卷内相对路径: {value!r}")
    if any(seg == ".." for seg in value.split("/")):
        raise AuditInputError(f"{label} 不能包含 '..': {value!r}")
    normalized = posixpath.normpath(value)
    return "" if normalized in ("", ".") else normalized


def _split(path: str) -> tuple[str, ...]:
    return tuple(part for part in path.split("/") if part)


def _starts_with(prefix: tuple[str, ...], full: tuple[str, ...]) -> bool:
    return len(full) >= len(prefix) and full[: len(prefix)] == prefix


def _join_abs(base: str, rel: tuple[str, ...]) -> str:
    if not rel:
        return base
    return ("/" if base == "/" else base + "/") + "/".join(rel)


def _join_volume_path(sub_path: str, rel: tuple[str, ...]) -> str:
    if sub_path and rel:
        return sub_path + "/" + "/".join(rel)
    if sub_path:
        return sub_path
    return "/".join(rel)


@dataclass(frozen=True)
class _Mount:
    index: int
    volume_name: str
    mount_path: str
    mount_components: tuple[str, ...]
    sub_path: str
    empty_dir: bool
    volume_defined: bool


def _deepest_mount(mounts: Iterable[_Mount], path: str) -> Optional[_Mount]:
    components = _split(path)
    best: Optional[_Mount] = None
    for mount in mounts:
        if not _starts_with(mount.mount_components, components):
            continue
        if best is None or (
            len(mount.mount_components), mount.index
        ) > (len(best.mount_components), best.index):
            best = mount
    return best


def _parse_mounts(
    container: dict, volumes: dict[str, dict], container_name: str
) -> list[_Mount]:
    raw_mounts = container.get("volumeMounts") or []
    if not isinstance(raw_mounts, list):
        raise AuditInputError(f"容器 {container_name!r} 的 volumeMounts 必须是列表")
    mounts: list[_Mount] = []
    for index, raw in enumerate(raw_mounts):
        if not isinstance(raw, dict):
            raise AuditInputError(
                f"容器 {container_name!r} 的第 {index} 个 volumeMount 必须是对象"
            )
        volume_name = raw.get("name")
        if not isinstance(volume_name, str) or not volume_name.strip():
            raise AuditInputError(
                f"容器 {container_name!r} 的第 {index} 个 volumeMount 缺少卷名"
            )
        mount_path = _normalize_abs(
            raw.get("mountPath"),
            f"容器 {container_name!r} 的 volumeMount[{index}].mountPath",
            allow_root=True,
        )
        sub_path = _normalize_subpath(
            raw.get("subPath"),
            f"容器 {container_name!r} 的 volumeMount[{index}].subPath",
        )
        volume = volumes.get(volume_name)
        empty_dir = isinstance(volume, dict) and "emptyDir" in volume
        mounts.append(
            _Mount(
                index=index,
                volume_name=volume_name.strip(),
                mount_path=mount_path,
                mount_components=_split(mount_path),
                sub_path=sub_path,
                empty_dir=empty_dir,
                volume_defined=isinstance(volume, dict),
            )
        )
    return mounts


@dataclass
class _SourceResolution:
    volume: Optional[str] = None
    path_in_volume: Optional[str] = None
    issue: Optional[str] = None
    detail: Optional[str] = None


def _resolve_source(mounts: list[_Mount], app_path: str) -> _SourceResolution:
    """把应用容器内的绝对路径解析为 (emptyDir 卷名, 卷内路径)."""
    deepest = _deepest_mount(mounts, app_path)
    if deepest is None:
        return _SourceResolution(
            issue="no_mount",
            detail=f"{app_path} 不在应用容器的任何 volumeMount 之下",
        )
    if not deepest.volume_defined:
        return _SourceResolution(
            issue="undefined_volume",
            detail=(
                f"最深的挂载点 {deepest.mount_path} 引用了未定义的卷 "
                f"{deepest.volume_name!r}"
            ),
        )
    if not deepest.empty_dir:
        return _SourceResolution(
            issue="not_empty_dir_mount",
            detail=(
                f"最深挂载点 {deepest.mount_path} 挂载的卷 {deepest.volume_name!r} "
                "不是 emptyDir, 按最深层规则不再回落到更浅的挂载点"
            ),
        )

    relative = _split(app_path)[len(deepest.mount_components) :]
    if not relative:
        if deepest.sub_path:
            path_in_volume = deepest.sub_path
        else:
            return _SourceResolution(
                issue="mount_root",
                detail=(
                    f"{app_path} 等于挂载点本身且没有 subPath, "
                    "无法识别为卷内文件"
                ),
            )
    else:
        path_in_volume = _join_volume_path(deepest.sub_path, relative)
    return _SourceResolution(
        volume=deepest.volume_name, path_in_volume=path_in_volume
    )


@dataclass
class _Exposure:
    paths: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _expose_in_sidecar(
    sidecar_mounts: list[_Mount], volume_name: str, path_in_volume: str
) -> _Exposure:
    """计算边车容器内能看到该卷内文件的绝对路径.

    同一卷可在边车中挂载多次(别名), 每个别名给出一个路径.
    候选路径若被边车中更深的挂载点遮蔽, 则不算可见.
    """
    exposure = _Exposure()
    identity = _split(path_in_volume)
    referencing = [m for m in sidecar_mounts if m.volume_name == volume_name]
    if not referencing:
        exposure.notes.append(f"边车容器未挂载卷 {volume_name!r}")
        return exposure

    for mount in referencing:
        if not mount.empty_dir:
            exposure.notes.append(
                f"边车挂载 {mount.mount_path} 对应的卷 {volume_name!r} 不是 emptyDir"
            )
            continue
        if mount.sub_path:
            sub_components = _split(mount.sub_path)
            if not _starts_with(sub_components, identity):
                exposure.notes.append(
                    f"边车挂载 {mount.mount_path} 的 subPath {mount.sub_path!r} "
                    f"不包含卷内路径 {path_in_volume!r}"
                )
                continue
            relative = identity[len(sub_components) :]
        else:
            relative = identity

        candidate = _join_abs(mount.mount_path, relative)
        deepest = _deepest_mount(sidecar_mounts, candidate)
        if deepest is None or deepest.index != mount.index:
            shadowed = (
                f"{deepest.mount_path} (卷 {deepest.volume_name!r})"
                if deepest is not None
                else "无"
            )
            exposure.notes.append(
                f"候选边车路径 {candidate} 被更深的挂载点 {shadowed} 遮蔽"
            )
            continue
        exposure.paths.append(candidate)

    exposure.paths = sorted(set(exposure.paths))
    return exposure


# --------------------------------------------------------------------------- #
# 规则
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Rule:
    index: int
    name: str
    pattern: str
    required: bool
    regex: re.Pattern[str]

    def matches(self, path: str) -> bool:
        return self.regex.fullmatch(path) is not None


def _compile_rule_pattern(pattern: str) -> re.Pattern[str]:
    """把规则模式编译为正则: 只有 ``*`` 是通配符, 且不跨目录."""
    parts: list[str] = []
    for char in pattern:
        if char == "*":
            parts.append("[^/]*")
        else:
            parts.append(re.escape(char))
    return re.compile("".join(parts))


def _parse_rules(raw_rules: Any) -> list[_Rule]:
    if not isinstance(raw_rules, list):
        raise AuditInputError("rules 必须是列表")
    if len(raw_rules) > MAX_RULES:
        raise AuditInputError(f"采集规则最多 {MAX_RULES} 条, 收到 {len(raw_rules)} 条")
    rules: list[_Rule] = []
    names: set[str] = set()
    for index, raw in enumerate(raw_rules):
        if not isinstance(raw, dict):
            raise AuditInputError(f"第 {index + 1} 条规则必须是对象")
        name = raw.get("name")
        if not isinstance(name, str) or not name.strip():
            raise AuditInputError(f"第 {index + 1} 条规则缺少非空名称")
        name = name.strip()
        if name in names:
            raise AuditInputError(f"规则名称重复: {name!r}")
        names.add(name)
        pattern = _normalize_abs(raw.get("path"), f"规则 {name!r} 的 path")
        required = bool(raw.get("required", False))
        rules.append(
            _Rule(
                index=index,
                name=name,
                pattern=pattern,
                required=required,
                regex=_compile_rule_pattern(pattern),
            )
        )
    return rules


# --------------------------------------------------------------------------- #
# 审计结果
# --------------------------------------------------------------------------- #
@dataclass
class _Hit:
    rule: _Rule
    sidecar_path: str


@dataclass
class _FileRecord:
    file_id: str
    sources: list[dict[str, str]]
    volume: Optional[str] = None
    path_in_volume: Optional[str] = None
    sidecar_paths: list[str] = field(default_factory=list)
    shadow_notes: list[str] = field(default_factory=list)
    hits: list[_Hit] = field(default_factory=list)
    issue: Optional[str] = None
    detail: Optional[str] = None

    @property
    def required_hit_count(self) -> int:
        return sum(1 for hit in self.hits if hit.rule.required)


def _rule_decision(
    rule: _Rule, kept: bool, reason: str, matched_files: int
) -> dict[str, Any]:
    return {
        "name": rule.name,
        "path": rule.pattern,
        "required": rule.required,
        "kept": kept,
        "reason": reason,
        "matched_files": matched_files,
    }


def _file_result(record: _FileRecord, kept_rule: Optional[_Rule] = None,
                 kept_path: Optional[str] = None) -> dict[str, Any]:
    return {
        "file_id": record.file_id,
        "volume": record.volume,
        "path_in_volume": record.path_in_volume,
        "sources": record.sources,
        "sidecar_paths": record.sidecar_paths,
        "hits": [
            {
                "rule": hit.rule.name,
                "pattern": hit.rule.pattern,
                "required": hit.rule.required,
                "sidecar_path": hit.sidecar_path,
            }
            for hit in record.hits
        ],
        "required_hit_count": record.required_hit_count,
        "kept_rule": kept_rule.name if kept_rule else None,
        "kept_path": kept_path,
        "issue": record.issue,
        "detail": record.detail,
    }


def _issue_detail(record: _FileRecord) -> str:
    if record.issue == "not_visible_to_sidecar":
        notes = record.shadow_notes or ["边车容器中没有能暴露该文件的 emptyDir 挂载"]
        return "边车容器中无可见路径: " + "; ".join(notes)
    if record.issue == "uncollected":
        return "没有任何采集规则命中该文件的任一边车路径"
    if record.issue == "required_rule_conflict":
        required_hits = [h for h in record.hits if h.rule.required]
        pairs = ", ".join(
            f"{h.rule.name}@{h.sidecar_path}" for h in required_hits
        )
        return (
            f"必留规则已命中 {len(required_hits)} 次且无法停用: {pairs}"
        )
    if record.issue == "no_exact_assignment":
        if not record.hits:
            return "没有可命中的规则"
        summary = ", ".join(
            f"{h.rule.name}@{h.sidecar_path}" for h in record.hits
        )
        return (
            f"必留规则命中 {record.required_hit_count} 次; 全部命中: {summary}; "
            "无法在保留全部必留规则的前提下组成恰好一次的采集组合"
        )
    return record.detail or ""


def audit_log_collection(
    *,
    pod: dict,
    app_logs: list[dict],
    rules: list[dict],
    sidecar_container_name: str,
) -> dict[str, Any]:
    """执行日志采集规则审计, 返回可 JSON 序列化的结果."""
    if not isinstance(pod, dict):
        raise AuditInputError("pod 必须是对象")
    spec = pod.get("spec")
    if not isinstance(spec, dict):
        raise AuditInputError("pod.spec 必须是对象")
    containers = spec.get("containers")
    if not isinstance(containers, list) or not containers:
        raise AuditInputError("pod.spec.containers 必须是非空列表")

    container_map: dict[str, dict] = {}
    for index, container in enumerate(containers):
        if not isinstance(container, dict) or not isinstance(
            container.get("name"), str
        ) or not container["name"].strip():
            raise AuditInputError(f"pod.spec.containers[{index}] 缺少容器名")
        container_map[container["name"].strip()] = container

    if not isinstance(sidecar_container_name, str) or not sidecar_container_name.strip():
        raise AuditInputError("sidecar_container_name 必须是非空字符串")
    sidecar_name = sidecar_container_name.strip()
    if sidecar_name not in container_map:
        raise AuditInputError(f"Pod 中找不到边车容器 {sidecar_name!r}")

    raw_volumes = spec.get("volumes") or []
    if not isinstance(raw_volumes, list):
        raise AuditInputError("pod.spec.volumes 必须是列表")
    volumes: dict[str, dict] = {}
    for index, volume in enumerate(raw_volumes):
        if not isinstance(volume, dict) or not isinstance(volume.get("name"), str):
            raise AuditInputError(f"pod.spec.volumes[{index}] 缺少卷名")
        volumes[volume["name"].strip()] = volume

    parsed_rules = _parse_rules(rules)
    if not isinstance(app_logs, list) or not app_logs:
        raise AuditInputError("app_logs 必须是非空列表")

    mount_cache: dict[str, list[_Mount]] = {}

    def mounts_for(name: str) -> list[_Mount]:
        if name not in mount_cache:
            mount_cache[name] = _parse_mounts(container_map[name], volumes, name)
        return mount_cache[name]

    warnings: list[str] = []
    sidecar_mounts = mounts_for(sidecar_name)

    # ---- 收集来源路径并归并文件身份 ----------------------------------------- #
    grouped: dict[tuple[str, str], _FileRecord] = {}
    unmapped: list[_FileRecord] = []

    for entry_index, entry in enumerate(app_logs):
        if not isinstance(entry, dict):
            raise AuditInputError(f"app_logs[{entry_index}] 必须是对象")
        container_name = entry.get("container")
        if not isinstance(container_name, str) or not container_name.strip():
            raise AuditInputError(f"app_logs[{entry_index}] 缺少应用容器名")
        container_name = container_name.strip()
        if container_name not in container_map:
            raise AuditInputError(
                f"Pod 中找不到应用容器 {container_name!r}"
            )
        paths = entry.get("paths")
        if not isinstance(paths, list) or not paths:
            raise AuditInputError(
                f"应用容器 {container_name!r} 的 paths 必须是非空列表"
            )
        container_mounts = mounts_for(container_name)
        for raw_path in paths:
            app_path = _normalize_abs(
                raw_path, f"应用容器 {container_name!r} 的日志路径"
            )
            resolution = _resolve_source(container_mounts, app_path)
            source = {"container": container_name, "path": app_path}
            if resolution.issue is not None:
                unmapped.append(
                    _FileRecord(
                        file_id=f"{container_name}:{app_path}",
                        sources=[source],
                        issue=resolution.issue,
                        detail=resolution.detail,
                    )
                )
                continue

            key = (resolution.volume or "", resolution.path_in_volume or "")
            record = grouped.get(key)
            if record is None:
                record = _FileRecord(
                    file_id=f"{resolution.volume}:{resolution.path_in_volume}",
                    sources=[],
                    volume=resolution.volume,
                    path_in_volume=resolution.path_in_volume,
                )
                grouped[key] = record
            if source not in record.sources:
                record.sources.append(source)

    # ---- 计算边车可见路径与规则命中 ----------------------------------------- #
    for record in grouped.values():
        assert record.volume is not None and record.path_in_volume is not None
        exposure = _expose_in_sidecar(
            sidecar_mounts, record.volume, record.path_in_volume
        )
        record.sidecar_paths = exposure.paths
        record.shadow_notes = exposure.notes
        if not record.sidecar_paths:
            record.issue = "not_visible_to_sidecar"
            continue
        for rule in parsed_rules:
            for sidecar_path in record.sidecar_paths:
                if rule.matches(sidecar_path):
                    record.hits.append(_Hit(rule=rule, sidecar_path=sidecar_path))

    # ---- 硬性无解检查 ------------------------------------------------------- #
    records: list[_FileRecord] = unmapped + list(grouped.values())
    hard_issues: list[str] = []
    for record in records:
        if record.issue is not None:
            hard_issues.append(record.issue)
            continue
        if not record.hits:
            record.issue = "uncollected"
        elif record.required_hit_count > 1:
            record.issue = "required_rule_conflict"
        if record.issue is not None:
            hard_issues.append(record.issue)

    # 按文件身份排序(未映射来源按应用容器/路径排序), 便于阅读与稳定输出.
    records.sort(
        key=lambda r: (
            r.volume or "",
            r.path_in_volume or "",
            r.file_id,
        )
    )

    rule_match_files: dict[int, int] = {}
    for rule in parsed_rules:
        rule_match_files[rule.index] = sum(
            1 for record in grouped.values()
            if any(hit.rule.index == rule.index for hit in record.hits)
        )

    warnings.extend(
        (
            f"必留规则 {rule.name!r} 未命中任何提交文件, 仍按要求保留"
            if rule.required
            else f"规则 {rule.name!r} 未命中任何提交文件"
        )
        for rule in parsed_rules
        if rule_match_files[rule.index] == 0
    )

    def finalize_infeasible(reason: str) -> dict[str, Any]:
        for record in records:
            if record.issue is not None and record.detail is None:
                record.detail = _issue_detail(record)
        return {
            "feasible": False,
            "reason": reason,
            "issues": sorted(set(hard_issues)),
            "kept_rules": [],
            "disabled_rules": [],
            "files": [_file_result(record) for record in records],
            "warnings": warnings,
        }

    if hard_issues:
        issue_text = ", ".join(sorted(set(hard_issues)))
        return finalize_infeasible(
            f"无解: 存在无法通过停用规则修复的问题 ({issue_text}); "
            "各文件的规则命中明细见 files"
        )

    # ---- 在可选规则中搜索最少的保留集合 ------------------------------------- #
    mapped_records = list(grouped.values())
    required_counts = [
        record.required_hit_count for record in mapped_records
    ]
    optional_rules = [rule for rule in parsed_rules if not rule.required]
    hit_counts: dict[int, dict[int, int]] = {}
    for file_index, record in enumerate(mapped_records):
        hit_counts[file_index] = {
            rule.index: sum(
                1 for hit in record.hits if hit.rule.index == rule.index
            )
            for rule in optional_rules
        }

    # 还剩多少文件没被任何"已选规则 + 尚未决定的规则"覆盖: 用于可行性剪枝.
    best_key: Optional[tuple[int, tuple[int, ...]]] = None
    best_selected: Optional[list[_Rule]] = None

    def search(
        position: int, selected: list[_Rule], counts: list[int],
        supply: list[int],
    ) -> None:
        nonlocal best_key, best_selected
        if any(count > 1 for count in counts):
            return
        if best_key is not None and len(selected) > best_key[0]:
            return
        if any(count == 0 and supply[i] == 0 for i, count in enumerate(counts)):
            return
        if position == len(optional_rules):
            if all(count == 1 for count in counts):
                key = (len(selected), tuple(rule.index for rule in selected))
                if best_key is None or key < best_key:
                    best_key = key
                    best_selected = list(selected)
            return

        rule = optional_rules[position]
        # 先尝试保留, 让搜索尽早找到小集合, 同时仍会枚举所有并列方案.
        added = [
            hit_counts[i].get(rule.index, 0) for i in range(len(mapped_records))
        ]
        if all(counts[i] + added[i] <= 1 for i in range(len(mapped_records))):
            search(
                position + 1,
                selected + [rule],
                [counts[i] + added[i] for i in range(len(mapped_records))],
                [supply[i] - 1 if added[i] > 0 else supply[i]
                 for i in range(len(mapped_records))],
            )
        search(
            position + 1,
            selected,
            counts,
            [supply[i] - 1 if added[i] > 0 else supply[i]
             for i in range(len(mapped_records))],
        )

    initial_supply = [
        sum(
            1
            for rule in optional_rules
            if hit_counts[i].get(rule.index, 0) > 0
        )
        for i in range(len(mapped_records))
    ]
    search(0, [], required_counts, initial_supply)
    if best_selected is None:
        for record in records:
            if record.issue is None:
                record.issue = "no_exact_assignment"
        return finalize_infeasible(
            "无解: 在保留全部必留规则的前提下, 无法让每个提交文件都恰好采集一次; "
            "各文件的规则命中明细与必留命中次数见 files"
        )

    kept_rule_ids = {rule.index for rule in parsed_rules if rule.required}
    kept_rule_ids.update(rule.index for rule in best_selected)

    kept_decisions = []
    disabled_decisions = []
    for rule in parsed_rules:
        if rule.index in kept_rule_ids:
            kept_decisions.append(
                _rule_decision(
                    rule,
                    kept=True,
                    reason="必留规则" if rule.required else "用于让每个文件恰好采集一次",
                    matched_files=rule_match_files[rule.index],
                )
            )
        else:
            disabled_decisions.append(
                _rule_decision(
                    rule,
                    kept=False,
                    reason="非必留, 停用后每个提交文件仍恰好采集一次",
                    matched_files=rule_match_files[rule.index],
                )
            )

    # 对每个文件找出恰好那一条保留命中.
    file_results: list[dict[str, Any]] = []
    for record in records:
        if record.issue is not None:  # 理论上此时不会发生
            file_results.append(_file_result(record))
            continue
        kept_hits = [
            hit for hit in record.hits if hit.rule.index in kept_rule_ids
        ]
        if len(kept_hits) != 1:
            # 防御性分支: 求解器已保证 count == 1.
            raise AuditInputError(
                f"内部错误: 文件 {record.file_id} 的保留命中数为 {len(kept_hits)}"
            )
        hit = kept_hits[0]
        file_results.append(_file_result(record, hit.rule, hit.sidecar_path))

    # 保持 files 与 records 的排序一致
    return {
        "feasible": True,
        "reason": (
            f"可行: 保留 {len(kept_decisions)} 条规则"
            f"(其中必留 {sum(1 for r in parsed_rules if r.required)} 条), "
            f"可停用 {len(disabled_decisions)} 条; "
            "每个提交文件恰好命中一条保留采集路径"
        ),
        "issues": [],
        "kept_rules": kept_decisions,
        "disabled_rules": disabled_decisions,
        "files": file_results,
        "warnings": warnings,
    }
