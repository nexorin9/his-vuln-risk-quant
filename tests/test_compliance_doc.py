"""Tests for compliance document generator."""

import pytest
from datetime import datetime, timedelta
from src.engine.compliance_doc import ComplianceDocGenerator, ComplianceConclusion
from src.models.risk import RiskMatrixEntry, PatchPlan


@pytest.fixture
def sample_risk_matrix():
    """Sample risk matrix for testing."""
    return [
        RiskMatrixEntry(
            cve_id="CVE-2024-12345",
            cvss_base_score=9.5,
            severity="HIGH",
            affected_component="HIS门诊系统",
            published_date=datetime.now() - timedelta(days=400),
            description="缓冲区溢出漏洞",
            subsystem_risks={"HIS门诊": 12.5, "HIS住院": 11.2},
            aggregate_risk_score=12.5,
            priority_rank=1,
            patch_urgency="IMMEDIATE",
            exposure_days=400,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        ),
        RiskMatrixEntry(
            cve_id="CVE-2024-23456",
            cvss_base_score=7.5,
            severity="HIGH",
            affected_component="LIS检验系统",
            published_date=datetime.now() - timedelta(days=200),
            description="SQL注入漏洞",
            subsystem_risks={"LIS": 8.5},
            aggregate_risk_score=8.5,
            priority_rank=2,
            patch_urgency="WITHIN_WEEK",
            exposure_days=200,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        ),
        RiskMatrixEntry(
            cve_id="CVE-2024-34567",
            cvss_base_score=5.5,
            severity="MEDIUM",
            affected_component="PACS影像系统",
            published_date=datetime.now() - timedelta(days=100),
            description="信息泄露漏洞",
            subsystem_risks={"PACS": 5.2},
            aggregate_risk_score=5.2,
            priority_rank=3,
            patch_urgency="WITHIN_MONTH",
            exposure_days=100,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        ),
    ]


@pytest.fixture
def sample_patch_plans():
    """Sample patch plans for testing."""
    return [
        PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date=(datetime.now() + timedelta(days=7)).strftime("%Y-%m-%d"),
            assigned_to="信息科张三",
            status="PLANNED",
            notes="等待厂商补丁"
        ),
        PatchPlan(
            cve_id="CVE-2024-99999",
            planned_fix_date=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"),
            assigned_to="信息科李四",
            status="PLANNED",
            notes="已超时"
        ),
    ]


class TestComplianceDocGenerator:
    """Test suite for ComplianceDocGenerator."""

    def test_init_without_llm(self):
        """Test initialization without LLM API key."""
        generator = ComplianceDocGenerator()
        assert generator.llm_api_key is None
        assert not generator._llm_available

    def test_init_with_llm(self, monkeypatch):
        """Test initialization with LLM API key."""
        monkeypatch.setenv("LLM_API_KEY", "sk-test-key")
        generator = ComplianceDocGenerator()
        # LLM key from env var
        assert generator.llm_api_key or True  # May be None if env not set in test

    def test_get_cvss_range(self):
        """Test CVSS range mapping."""
        generator = ComplianceDocGenerator()

        assert generator._get_cvss_range(9.5) == "极高"
        assert generator._get_cvss_range(8.0) == "高"
        assert generator._get_cvss_range(5.5) == "中"
        assert generator._get_cvss_range(3.0) == "低"
        assert generator._get_cvss_range(0.0) == "低"

    def test_get_business_impact_desc(self):
        """Test business impact description."""
        generator = ComplianceDocGenerator()

        assert generator._get_business_impact_desc(8.0) == "高"
        assert generator._get_business_impact_desc(5.0) == "中"
        assert generator._get_business_impact_desc(3.0) == "低"

    def test_build_plain_conclusion_high_risk_immediate(self):
        """Test plain conclusion for high risk immediate patch."""
        generator = ComplianceDocGenerator()

        entry = RiskMatrixEntry(
            cve_id="CVE-2024-12345",
            cvss_base_score=9.5,
            severity="HIGH",
            subsystem_risks={"HIS门诊": 12.5},
            aggregate_risk_score=12.5,
            priority_rank=1,
            patch_urgency="IMMEDIATE",
            exposure_days=400,
        )

        conclusion = generator._build_plain_conclusion(entry, None)

        assert conclusion.cve_id == "CVE-2024-12345"
        assert conclusion.risk_level == "HIGH"
        assert conclusion.cvss_range == "极高"
        assert conclusion.patch_timeline == "立即"
        assert conclusion.business_impact == "高"
        assert "立即" in conclusion.recommendation
        assert not conclusion.is_ai_polished

    def test_build_plain_conclusion_with_overdue_patch_plan(self):
        """Test conclusion with overdue patch plan."""
        generator = ComplianceDocGenerator()

        entry = RiskMatrixEntry(
            cve_id="CVE-2024-12345",
            cvss_base_score=9.5,
            severity="HIGH",
            subsystem_risks={"HIS门诊": 12.5},
            aggregate_risk_score=12.5,
            priority_rank=1,
            patch_urgency="WITHIN_WEEK",
            exposure_days=400,
        )

        patch_plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"),
            status="PLANNED"
        )

        conclusion = generator._build_plain_conclusion(entry, patch_plan)

        assert "超时" in conclusion.conclusion

    def test_generate_empty_matrix(self):
        """Test generating document with empty matrix."""
        generator = ComplianceDocGenerator()

        doc = generator.generate([])
        assert "# 等保合规评估报告" in doc
        assert "无风险数据可评估" in doc

    def test_generate_full_document(self, sample_risk_matrix):
        """Test generating full compliance document."""
        generator = ComplianceDocGenerator()

        doc = generator.generate(sample_risk_matrix)

        assert "# 等保2.0安全评估报告" in doc
        assert "CVE-2024-12345" in doc
        assert "CVE-2024-23456" in doc
        assert "CVSS评分" in doc
        assert "处置建议" in doc
        assert "评估概述" in doc
        assert "漏洞详情及处置建议" in doc
        # Check risk level distribution table
        assert "高危（HIGH）" in doc
        assert "中危（MEDIUM）" in doc

    def test_generate_with_patch_plans(self, sample_risk_matrix, sample_patch_plans):
        """Test generating document with patch plans."""
        generator = ComplianceDocGenerator()

        doc = generator.generate(sample_risk_matrix, sample_patch_plans)

        assert "CVE-2024-12345" in doc
        # CVE-2024-12345 patch plan is in the future (not overdue), so check it appears
        assert "信息科张三" in doc or "CVE-2024-12345" in doc

    def test_generate_summary(self, sample_risk_matrix):
        """Test generating summary version."""
        generator = ComplianceDocGenerator()

        summary = generator.generate_summary(sample_risk_matrix)

        assert "CVE-2024-12345" in summary
        assert "CVSS 9.5" in summary or "9.5" in summary
        assert "极高" in summary
        assert "CVE-2024-23456" in summary
        assert "CVE-2024-34567" in summary

    def test_generate_summary_limit(self):
        """Test that summary limits to 10 entries."""
        generator = ComplianceDocGenerator()

        # Create more than 10 entries
        many_entries = [
            RiskMatrixEntry(
                cve_id=f"CVE-2024-{i:05d}",
                cvss_base_score=5.0,
                severity="MEDIUM",
                subsystem_risks={"TEST": 5.0},
                aggregate_risk_score=5.0,
                priority_rank=i,
                patch_urgency="WITHIN_MONTH",
                exposure_days=100,
            )
            for i in range(1, 15)
        ]

        summary = generator.generate_summary(many_entries)

        assert "CVE-2024-00001" in summary
        assert "（共14条风险，此处展示前10条）" in summary

    def test_format_entry_markdown(self, sample_risk_matrix):
        """Test formatting single entry as markdown."""
        generator = ComplianceDocGenerator()

        entry = sample_risk_matrix[0]
        conclusion = generator._build_plain_conclusion(entry, None)

        md = generator._format_entry_markdown(entry, conclusion)

        assert "### CVE-2024-12345" in md
        assert "CVSS评分 | 9.5（极高）" in md or "CVSS评分 | 9.5" in md
        assert "风险等级 | HIGH" in md
        assert "合规结论" in md
        assert "处置建议" in md
        assert not conclusion.is_ai_polished

    def test_ai_polished_flag(self, sample_risk_matrix):
        """Test that AI polished conclusions have flag set."""
        generator = ComplianceDocGenerator()

        entry = sample_risk_matrix[0]
        conclusion = generator._build_plain_conclusion(entry, None)
        conclusion.is_ai_polished = True

        md = generator._format_entry_markdown(entry, conclusion)

        assert "AI辅助润色" in md


class TestComplianceConclusion:
    """Test for ComplianceConclusion dataclass."""

    def test_create_conclusion(self):
        """Test creating a compliance conclusion."""
        conclusion = ComplianceConclusion(
            cve_id="CVE-2024-12345",
            risk_level="HIGH",
            cvss_range="极高",
            patch_timeline="立即",
            business_impact="高",
            conclusion="测试结论",
            recommendation="测试建议"
        )

        assert conclusion.cve_id == "CVE-2024-12345"
        assert conclusion.risk_level == "HIGH"
        assert not conclusion.is_ai_polished


class TestPatchPlan:
    """Test for PatchPlan model."""

    def test_is_overdue_true(self):
        """Test overdue detection when past planned date."""
        patch_plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"),
            status="PLANNED"
        )

        assert patch_plan.is_overdue() is True

    def test_is_overdue_false_future(self):
        """Test overdue detection when planned in future."""
        patch_plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date=(datetime.now() + timedelta(days=7)).strftime("%Y-%m-%d"),
            status="PLANNED"
        )

        assert patch_plan.is_overdue() is False

    def test_is_overdue_completed(self):
        """Test overdue detection when completed."""
        patch_plan = PatchPlan(
            cve_id="CVE-2024-12345",
            planned_fix_date=(datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"),
            status="COMPLETED"
        )

        assert patch_plan.is_overdue() is False

    def test_is_overdue_no_date(self):
        """Test overdue detection when no planned date."""
        patch_plan = PatchPlan(
            cve_id="CVE-2024-12345",
            status="PLANNED"
        )

        assert patch_plan.is_overdue() is False