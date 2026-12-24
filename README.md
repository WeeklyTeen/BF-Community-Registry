# BF Community Registry (`WeeklyTeen/BF-Community-Registry`)

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

[**战地风云社区启动器（BF Community Launcher）**](https://github.com/WeeklyTeen/BF-Community-Launcher) 的官方去中心化**纯模组索引仓库**。

> **零二进制原则**：本仓库**只存放轻量 JSON 清单与自动化校验脚本**（`mods/<mod-id>/manifest.json` 与自动汇总的 `index.json`），不存放任何 `.dll`、`.exe` 或 `.zip` 模组文件。实际模组压缩包托管在各位作者自己的公开 GitHub Releases 中。

## 开发者如何上架或更新模组？

无需手写 JSON！打开 **BF Community Launcher → 模组管理 → 开发者发布工坊**，点击 **「一键复制首次接入与上传模组 Agent 提示词」**（或 **「发布新版本提示词」**），粘贴给你的 AI Agent（Antigravity / Codex / Cursor 等），即可全自动完成：

1. 生成标准 `bf1mod.json`（推荐 `plugin_dll` 模式，通过启动器内置的 `dsound.dll` 通用插件链加载，零槽位冲突）
2. 打包 `.zip` 并计算 64 位大写 `SHA-256` 与精确字节数 `sizeBytes`
3. 将 `.zip` 发布到你自己的公开 GitHub Release
4. Fork 本仓库、写入 `mods/<mod-id>/manifest.json`，并在本地先跑通：
   ```bash
   python3 scripts/validate_pr.py --repo-root . --pr-author <你的GitHub用户名> --changed-files mods/<mod-id>/manifest.json
   ```
5. 自动向本仓库发起 PR

## 两级安全校验与合并机制

每次 PR 都会触发 [auto-validate-and-merge.yml](.github/workflows/auto-validate-and-merge.yml) 执行严格自动化校验：

- **单模组范围约束**：社区 PR 仅允许新增或修改自己名下的单个 `mods/<mod-id>/manifest.json`。
- **GitHub 作者所有权锁**：首次上架时锁定 `authorGithub`；后续更新仅原 `authorGithub` 或 `maintainers[]` 成员有权修改，彻底防止劫持他人模组。
- **同仓 GitHub Release 闭环 + 512 MiB 上限**：`download.url` 必须与 `repoUrl` 属于同一个公开 GitHub 仓库的 Release `.zip`（保障国内镜像加速并防止链接劫持）。
- **现场下载比对 SHA-256 + ZIP 内容检查**：CI 实时拉取压缩包验证字节数与 `SHA-256`，拦截 `../` 路径穿越与覆盖 `bf1.exe` / `EAAntiCheat*` / `dsound.dll` 等核心文件，并核实清单声明的 `entry` / `files[].src` 真实存在于 ZIP 内。
- **两级合并策略**：
  1. **新模组首次上架**：CI 全部通过后自动评论完整核验报告并打上 `ready-for-review` 标签，等待仓库维护者人工确认点击 Merge，合并后自动重建根目录 `index.json`。
  2. **已入库模组后续版本更新**：由原作者（`authorGithub` / `maintainers[]`）提交的更新 PR 通过全部校验后，**全自动 Squash Merge 并即时刷新 `index.json`**，全球启动器用户立即收到更新提示。

## 许可协议

本仓库（JSON Schema、校验与构建脚本及索引文件）采用 [**MIT + NO CLAUDE License (`MITNC-1.0`)**](LICENSE)（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。各收录模组本体遵循其作者各自仓库声明的开源或分发许可。
