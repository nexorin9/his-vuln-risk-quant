"""等保合规文档生成器 - 将结构化风险结论转换为符合等保2.0格式的Markdown文档。

弱LLM辅助：仅用于文案润色，非核心判别链。
"""

import os
import textwrap
from typing import Optional
from dataclasses import dataclass

from his_vuln_risk_quant.src.models.risk import RiskMatrixEntry, PatchPlan


@dataclass
class ComplianceConclusion:
    """等保合规结论段落"""
    cve_id: str
    risk_level: str
    cvss_range: str
    patch_timeline: str
    business_impact: str
    conclusion: str
    recommendation: str
    is_ai_polished: bool = False


class ComplianceDocGenerator:
    """将量化风险矩阵转换为等保2.0合规文档生成器"""

    # CVSS评分区间映射
    CVSS_RANGES = {
        (9.0, 10.0): "极高",
        (7.0, 8.9): "高",
        (4.0, 6.9): "中",
        (0.0, 3.9): "低",
    }

    # 修复时限映射
    PATCH_TIMELINES = {
        "IMMEDIATE": "立即",
        "WITHIN_WEEK": "一周内",
        "WITHIN_MONTH": "一月内",
        "ACCEPTABLE": "可接受",
    }

    # 业务影响等级映射
    BUSINESS_IMPACT_LEVELS = {
        "HIGH": "高",
        "MEDIUM": "中",
        "LOW": "低",
    }

    def __init__(self, llm_api_key: Optional[str] = None, llm_model: str = "gpt-3.5-turbo"):
        """初始化合规文档生成器

        Args:
            llm_api_key: OpenAI API密钥，若为None则使用降级路径
            llm_model: 使用的LLM模型
        """
        self.llm_api_key = llm_api_key or os.getenv("LLM_API_KEY")
        self.llm_model = llm_model
        self._llm_available = bool(self.llm_api_key)

    def _get_cvss_range(self, cvss_score: float) -> str:
        """获取CVSS评分区间描述"""
        for (low, high), desc in self.CVSS_RANGES.items():
            if low <= cvss_score <= high:
                return desc
        return "未知"

    def _get_business_impact_desc(self, risk_score: float) -> str:
        """获取业务影响等级描述"""
        if risk_score >= 7.0:
            return self.BUSINESS_IMPACT_LEVELS["HIGH"]
        elif risk_score >= 4.0:
            return self.BUSINESS_IMPACT_LEVELS["MEDIUM"]
        else:
            return self.BUSINESS_IMPACT_LEVELS["LOW"]

    def _build_plain_conclusion(self, entry: RiskMatrixEntry, patch_plan: Optional[PatchPlan]) -> ComplianceConclusion:
        """构建纯文本结论（降级路径）"""
        cvss_range = self._get_cvss_range(entry.cvss_base_score)
        patch_timeline = self.PATCH_TIMELINES.get(entry.patch_urgency, "待定")
        business_impact = self._get_business_impact_desc(entry.aggregate_risk_score)

        # 构建合规结论
        if entry.severity == "HIGH":
            conclusion = f"该漏洞（{entry.cve_id}）CVSS评分{entry.cvss_base_score}，属于{cvss_range}风险等级，涉及系统受影响程度{business_impact}。"
            if entry.patch_urgency == "IMMEDIATE":
                recommendation = "建议立即启动应急响应流程，制定补丁计划并在最短时间内完成修复。"
            elif entry.patch_urgency == "WITHIN_WEEK":
                recommendation = "建议在一周内完成风险评估和补丁部署，并上报安全管理部门。"
            else:
                recommendation = "建议制定修复计划，纳入季度安全整改任务。"
        elif entry.severity == "MEDIUM":
            conclusion = f"该漏洞（{entry.cve_id}）CVSS评分{entry.cvss_base_score}，属于{cvss_range}风险等级。"
            recommendation = "建议在月度安全巡检中予以关注，按计划纳入补丁管理。"
        else:
            conclusion = f"该漏洞（{entry.cve_id}）CVSS评分{entry.cvss_base_score}，属于{cvss_range}风险等级，风险可控。"
            recommendation = "建议在常规补丁周期中安排修复，持续监控即可。"

        # 检查补丁计划是否超时
        if patch_plan and patch_plan.is_overdue():
            conclusion += "【注意】该漏洞补丁计划已超时，需尽快处理。"
            recommendation = "建议立即启动应急响应，优先安排修复资源。"

        return ComplianceConclusion(
            cve_id=entry.cve_id,
            risk_level=entry.severity,
            cvss_range=cvss_range,
            patch_timeline=patch_timeline,
            business_impact=business_impact,
            conclusion=conclusion,
            recommendation=recommendation,
            is_ai_polished=False
        )

    def _polish_with_llm(self, conclusion: ComplianceConclusion, risk_details: str) -> ComplianceConclusion:
        """使用LLM润色结论（非核心判别链）"""
        if not self._llm_available:
            return conclusion

        try:
            import httpx

            prompt = textwrap.dedent(f"""
            请将以下等保合规结论进行专业化润色，使其更符合国内医院信息安全文档风格。
            要求：正式、简洁、合规，不添加虚构信息。

            漏洞编号：{conclusion.cve_id}
            风险等级：{conclusion.risk_level}
            CVSS区间：{conclusion.cvss_range}
            修复时限：{conclusion.patch_timeline}
            业务影响：{conclusion.business_impact}
            当前结论：{conclusion.conclusion}
            处置建议：{conclusion.recommendation}
            风险详情：{risk_details}

            请输出润色后的结论和处置建议，用中文逗号、句号。
            """).strip()

            with httpx.Client(timeout=30.0) as client:
                response = client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.llm_api_key}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": self.llm_model,
                        "messages": [
                            {"role": "system", "content": "你是一位专业的医疗信息安全顾问，负责起草等保合规文档。"},
                            {"role": "user", "content": prompt}
                        ],
                        "max_tokens": 500,
                        "temperature": 0.3
                    }
                )

            if response.status_code == 200:
                data = response.json()
                polished = data["choices"][0]["message"]["content"]

                # 简单解析LLM输出（假设格式：结论。\n建议：...）
                lines = polished.split("\n")
                if lines:
                    new_conclusion = lines[0].strip()
                    new_recommendation = ""
                    for line in lines[1:]:
                        if "建议" in line or "处置" in line:
                            new_recommendation = line.strip()
                            break

                    return ComplianceConclusion(
                        cve_id=conclusion.cve_id,
                        risk_level=conclusion.risk_level,
                        cvss_range=conclusion.cvss_range,
                        patch_timeline=conclusion.patch_timeline,
                        business_impact=conclusion.business_impact,
                        conclusion=new_conclusion if new_conclusion else conclusion.conclusion,
                        recommendation=new_recommendation if new_recommendation else conclusion.recommendation,
                        is_ai_polished=True
                    )
        except Exception:
            pass

        return conclusion

    def _format_entry_markdown(
        self,
        entry: RiskMatrixEntry,
        conclusion: ComplianceConclusion
    ) -> str:
        """将单个条目格式化为Markdown"""
        md = textwrap.dedent(f"""
        ### {entry.cve_id}

        | 项目 | 内容 |
        |------|------|
        | CVSS评分 | {entry.cvss_base_score}（{conclusion.cvss_range}） |
        | 风险等级 | {entry.severity} |
        | 业务影响 | {conclusion.business_impact} |
        | 暴露时长 | {entry.exposure_days} 天 |
        | 修复紧迫度 | {conclusion.patch_timeline} |
        | 影响子系统 | {', '.join(entry.subsystem_risks.keys()) or '未知'} |

        **合规结论**：
        {conclusion.conclusion}

        **处置建议**：
        {conclusion.recommendation}
        """).strip()

        if conclusion.is_ai_polished:
            md += "\n\n> *本结论经AI辅助润色，仅供参考，以人工审核为准。*"

        return md

    def generate(
        self,
        risk_matrix: list[RiskMatrixEntry],
        patch_plans: Optional[list[PatchPlan]] = None
    ) -> str:
        """生成等保合规文档

        Args:
            risk_matrix: 量化风险矩阵条目列表
            patch_plans: 补丁计划列表（可选）

        Returns:
            Markdown格式的等保合规文档
        """
        if not risk_matrix:
            return "# 等保合规评估报告\n\n**无风险数据可评估。**\n"

        # 构建补丁计划映射
        patch_plan_map = {}
        if patch_plans:
            for pp in patch_plans:
                patch_plan_map[pp.cve_id] = pp

        # 生成文档标题
        doc = "# 等保2.0安全评估报告\n\n"
        doc += "> 本报告依据《信息安全技术 网络安全等级保护基本要求》（GB/T 22239-2019）生成。\n\n"

        # 统计摘要
        high_count = sum(1 for e in risk_matrix if e.severity == "HIGH")
        medium_count = sum(1 for e in risk_matrix if e.severity == "MEDIUM")
        low_count = sum(1 for e in risk_matrix if e.severity == "LOW")

        doc += textwrap.dedent(f"""
        ## 一、评估概述

        本次共评估 **{len(risk_matrix)}** 个安全漏洞，涉及 **{len(set(e for s in risk_matrix for e in s.subsystem_risks.keys()))}** 个子系统。

        ### 风险等级分布

        | 风险等级 | 数量 | 占比 |
        |----------|------|------|
        | 高危（HIGH） | {high_count} | {high_count*100//len(risk_matrix) if risk_matrix else 0}% |
        | 中危（MEDIUM） | {medium_count} | {medium_count*100//len(risk_matrix) if risk_matrix else 0}% |
        | 低危（LOW） | {low_count} | {low_count*100//len(risk_matrix) if risk_matrix else 0}% |

        ## 二、漏洞详情及处置建议
        """).strip() + "\n\n"

        # 按风险等级分组输出
        for severity in ["HIGH", "MEDIUM", "LOW"]:
            entries = [e for e in risk_matrix if e.severity == severity]
            if not entries:
                continue

            severity_title = {"HIGH": "高危漏洞", "MEDIUM": "中危漏洞", "LOW": "低危漏洞"}[severity]
            doc += f"### {severity_title}\n\n"

            for entry in entries:
                patch_plan = patch_plan_map.get(entry.cve_id)
                conclusion = self._build_plain_conclusion(entry, patch_plan)

                # 生成风险详情字符串供LLM使用
                risk_details = f"子系统风险分：{entry.subsystem_risks}，综合风险分：{entry.aggregate_risk_score}，优先级：{entry.priority_rank}"

                # 如有LLM且可用，尝试润色
                if self._llm_available:
                    conclusion = self._polish_with_llm(conclusion, risk_details)

                doc += self._format_entry_markdown(entry, conclusion) + "\n\n"

        # 附录
        doc += textwrap.dedent("""
        ## 三、附录说明

        1. **CVSS评分区间**：9.0-10.0为极高，7.0-8.9为高，4.0-6.9为中，0.0-3.9为低。
        2. **修复紧迫度**：IMMEDIATE=立即处理，WITHIN_WEEK=一周内，WITHIN_MONTH=一月内，ACCEPTABLE=可接受。
        3. **业务影响等级**：根据子系统综合风险分划分，高风险分（≥7.0）为高影响，中（4.0-6.9）为中影响，低为低影响。
        4. **免责声明**：本报告仅供参考，实际处置应结合单位实际情况并遵循专业安全评估。

        ---
        *报告生成时间：{generated_at}*
        """).format(generated_at=__import__('datetime').datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

        return doc

    def generate_summary(
        self,
        risk_matrix: list[RiskMatrixEntry]
    ) -> str:
        """生成简要版合规文档（不含LLM润色）"""
        if not risk_matrix:
            return "无风险数据。"

        lines = ["## 等保合规摘要\n"]
        for entry in risk_matrix[:10]:  # 最多10条
            cvss_range = self._get_cvss_range(entry.cvss_base_score)
            patch_timeline = self.PATCH_TIMELINES.get(entry.patch_urgency, "待定")
            lines.append(
                f"- **{entry.cve_id}**：CVSS {entry.cvss_base_score}（{cvss_range}），"
                f"风险{entry.severity}，修复紧迫度{patch_timeline}"
            )

        if len(risk_matrix) > 10:
            lines.append(f"\n*（共{len(risk_matrix)}条风险，此处展示前10条）*")

        return "\n".join(lines)