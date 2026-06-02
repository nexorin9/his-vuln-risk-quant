"""HIS Vuln Risk Quant - CLI tool using Typer + Rich."""

import json
import sys
from pathlib import Path
from typing import Optional

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint

# Package root setup
PACKAGE_ROOT = Path(__file__).parent
ROUND_ROOT = PACKAGE_ROOT.parent

if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))
if str(ROUND_ROOT) not in sys.path:
    sys.path.insert(0, str(ROUND_ROOT))

load_dotenv(PACKAGE_ROOT / ".env")

from his_vuln_risk_quant.src.models.cve import CVEList, CVEInput
from his_vuln_risk_quant.src.models.asset import AssetInventory, AssetInput
from his_vuln_risk_quant.src.engine.risk_quantifier import RiskQuantifier
from his_vuln_risk_quant.src.report.json_exporter import JsonExporter
from his_vuln_risk_quant.src.report.html_exporter import HtmlExporter
from his_vuln_risk_quant.src.report.csv_exporter import CsvExporter
from his_vuln_risk_quant.src.engine.compliance_doc import ComplianceDocGenerator
from his_vuln_risk_quant.src.config import AppConfig, load_config, save_config
from his_vuln_risk_quant.src.audit.logger import get_audit_logger

app = typer.Typer(
    name="his-vuln-risk-quant",
    help="HIS漏洞风险量化引擎：输入CVE列表+医院资产清单，输出分系统量化风险报告",
    add_completion=False,
)
console = Console()


def load_cve_list(cve_path: str) -> CVEList:
    """Load CVE list from JSON file."""
    with open(cve_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "cves" in data:
        cve_inputs = [CVEInput(**cve) for cve in data["cves"]]
    elif isinstance(data, list):
        cve_inputs = [CVEInput(**cve) for cve in data]
    else:
        raise ValueError("Invalid CVE JSON format")
    return CVEList(cves=cve_inputs)


def load_asset_inventory(asset_path: str) -> AssetInventory:
    """Load asset inventory from JSON file."""
    with open(asset_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "assets" in data:
        asset_inputs = [AssetInput(**asset) for asset in data["assets"]]
    elif isinstance(data, list):
        asset_inputs = [AssetInput(**asset) for asset in data]
    else:
        raise ValueError("Invalid asset JSON format")
    return AssetInventory(assets=asset_inputs)


def risk_level_color(risk_score: float) -> str:
    """Return color name based on risk score."""
    if risk_score >= 7.0:
        return "bold red"
    elif risk_score >= 4.0:
        return "bold yellow"
    else:
        return "bold green"


def display_risk_table(matrix: list, result) -> None:
    """Display risk matrix as a Rich table."""
    table = Table(title="漏洞风险矩阵", show_lines=True)
    table.add_column("优先级", style="cyan", width=6)
    table.add_column("CVE ID", style="magenta")
    table.add_column("CVSS", justify="right", width=6)
    table.add_column("风险分", justify="right", width=8)
    table.add_column("暴露天数", justify="right", width=8)
    table.add_column("修复紧迫度", width=12)
    table.add_column("影响子系统", style="blue")

    for entry in matrix:
        color_style = risk_level_color(entry.aggregate_risk_score)
        subsystems = ", ".join(f"{k}: {v}" for k, v in entry.subsystem_risks.items())
        table.add_row(
            f"[{color_style}]{entry.priority_rank}[/]",
            entry.cve_id,
            f"[{color_style}]{entry.cvss_base_score}[/]",
            f"[{color_style}]{entry.aggregate_risk_score}[/]",
            str(entry.exposure_days),
            entry.patch_urgency,
            subsystems,
        )

    console.print(table)
    console.print(f"\n[bold]统计:[/bold] 高危 {result.high_risk_count}, 中危 {result.medium_risk_count}, 低危 {result.low_risk_count}, 平均暴露 {result.avg_exposure_days} 天")


@app.command()
def quantify(
    cve: str = typer.Option(..., "--cve", "-c", help="CVE列表JSON文件路径"),
    assets: str = typer.Option(..., "--assets", "-a", help="资产清单JSON文件路径"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出JSON报告路径（可选）"),
    use_compliance: bool = typer.Option(False, "--compliance", help="同时生成等保合规文档"),
    db_path: Optional[str] = typer.Option(None, "--db", help="SQLite数据库路径"),
) -> None:
    """量化漏洞风险：输入CVE列表+资产清单，输出风险矩阵报告。"""
    import time
    audit = get_audit_logger()
    start_time = time.time()
    success = True
    try:
        console.print("[bold blue]正在加载数据...[/bold blue]")
        cve_list = load_cve_list(cve)
        asset_inventory = load_asset_inventory(assets)
        console.print(f"已加载 {len(cve_list.cves)} 个CVE，{len(asset_inventory.assets)} 个资产")

        console.print("[bold blue]正在计算风险矩阵...[/bold blue]")
        quantifier = RiskQuantifier()
        result = quantifier.quantify(cve_list, asset_inventory)

        display_risk_table(result.matrix, result)

        if output:
            exporter = JsonExporter(db_path=db_path)
            json_content = exporter.export(result)
            with open(output, "w", encoding="utf-8") as f:
                f.write(json_content)
            console.print(f"[bold green]报告已保存到 {output}[/bold green]")

        if use_compliance:
            console.print("\n[bold blue]正在生成等保合规文档...[/bold blue]")
            doc_gen = ComplianceDocGenerator()
            compliance_doc = doc_gen.generate(result, [])
            console.print(Panel(compliance_doc[:500] + "..." if len(compliance_doc) > 500 else compliance_doc,
                              title="等保合规文档（预览）", border_style="green"))

    except Exception as e:
        success = False
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)
    finally:
        duration_ms = int((time.time() - start_time) * 1000)
        audit.log_cli_command(
            command="quantify",
            args={"cve": cve, "assets": assets, "output": output, "use_compliance": use_compliance},
            duration_ms=duration_ms,
            success=success,
        )


@app.command()
def report(
    report_id: str = typer.Argument(..., help="报告ID"),
    db_path: str = typer.Option("./data/vuln_quant.db", "--db", help="SQLite数据库路径"),
) -> None:
    """查看历史报告摘要。"""
    import time
    audit = get_audit_logger()
    start_time = time.time()
    success = True
    try:
        exporter = JsonExporter(db_path=db_path)
        report_data = exporter.load_from_db(int(report_id))

        console.print(Panel(
            f"[bold]报告ID:[/bold] {report_id}\n"
            f"[bold]生成时间:[/bold] {report_data['report_metadata']['generated_at']}\n"
            f"[bold]CVE数量:[/bold] {report_data['summary']['total_cves']}\n"
            f"[bold]高危:[/bold] {report_data['summary']['high_risk_count']}  "
            f"[bold]中危:[/bold] {report_data['summary']['medium_risk_count']}  "
            f"[bold]低危:[/bold] {report_data['summary']['low_risk_count']}",
            title="报告摘要",
            border_style="cyan"
        ))

    except Exception as e:
        success = False
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)
    finally:
        duration_ms = int((time.time() - start_time) * 1000)
        audit.log_cli_command(
            command="report",
            args={"report_id": report_id, "db_path": db_path},
            duration_ms=duration_ms,
            success=success,
        )


@app.command()
def export(
    report_id: str = typer.Argument(..., help="报告ID"),
    format: str = typer.Option("json", "--format", "-f", help="导出格式: json/html/csv/md"),
    output: str = typer.Option(..., "--output", "-o", help="输出文件路径"),
    db_path: str = typer.Option("./data/vuln_quant.db", "--db", help="SQLite数据库路径"),
) -> None:
    """导出报告为指定格式。"""
    import time
    audit = get_audit_logger()
    start_time = time.time()
    success = True
    try:
        exporter = JsonExporter(db_path=db_path)
        report_data = exporter.load_from_db(int(report_id))

        # Reconstruct result for exporters
        from his_vuln_risk_quant.src.models.risk import RiskQuantificationResult, RiskMatrixEntry
        from datetime import datetime

        matrix = []
        for vuln in report_data["vulnerability_list"]:
            entry = RiskMatrixEntry(
                cve_id=vuln["cve_id"],
                cvss_base_score=vuln["cvss_base_score"],
                severity=vuln["severity"],
                affected_component=vuln.get("affected_component"),
                published_date=datetime.fromisoformat(vuln["published_date"]) if vuln.get("published_date") else None,
                description=vuln.get("description"),
                subsystem_risks=vuln["subsystem_risks"],
                aggregate_risk_score=vuln["aggregate_risk_score"],
                priority_rank=vuln["priority_rank"],
                patch_urgency=vuln["patch_urgency"],
                exposure_days=vuln["exposure_days"],
                cvss_vector=vuln.get("cvss_vector"),
            )
            matrix.append(entry)

        result = RiskQuantificationResult(
            matrix=matrix,
            total_cves=report_data["summary"]["total_cves"],
            high_risk_count=report_data["summary"]["high_risk_count"],
            medium_risk_count=report_data["summary"]["medium_risk_count"],
            low_risk_count=report_data["summary"]["low_risk_count"],
            avg_exposure_days=report_data["summary"]["avg_exposure_days"],
        )

        if format == "json":
            json_exp = JsonExporter()
            content = json_exp.export(result)
            with open(output, "w", encoding="utf-8") as f:
                f.write(content)
        elif format == "html":
            html_exp = HtmlExporter()
            content = html_exp.export(result)
            with open(output, "w", encoding="utf-8") as f:
                f.write(content)
        elif format == "csv":
            csv_exp = CsvExporter()
            content = csv_exp.export(result)
            with open(output, "w", encoding="utf-8-sig") as f:
                f.write(content)
        elif format == "md":
            doc_gen = ComplianceDocGenerator()
            content = doc_gen.generate(result, [])
            with open(output, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            console.print(f"[bold red]不支持的格式:[/bold red] {format}")
            raise typer.Exit(code=1)

        console.print(f"[bold green]报告已导出到 {output}[/bold green]")

    except Exception as e:
        success = False
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)
    finally:
        duration_ms = int((time.time() - start_time) * 1000)
        audit.log_cli_command(
            command="export",
            args={"report_id": report_id, "format": format, "output": output, "db_path": db_path},
            duration_ms=duration_ms,
            success=success,
        )


@app.command()
def batch_quantify(
    cve_dir: str = typer.Option(..., "--cve-dir", help="CVE JSON文件目录"),
    assets: str = typer.Option(..., "--assets", "-a", help="资产清单JSON文件路径"),
    output_dir: str = typer.Option("./data/output", "--output-dir", "-o", help="输出目录"),
) -> None:
    """批量量化：批量处理多个CVE JSON文件。"""
    import os
    from rich.progress import Progress, SpinnerColumn, TextColumn

    try:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        cve_files = list(Path(cve_dir).glob("*.json"))
        if not cve_files:
            console.print(f"[bold red]目录中未找到CVE JSON文件:[/bold red] {cve_dir}")
            raise typer.Exit(code=1)

        asset_inventory = load_asset_inventory(assets)
        quantifier = RiskQuantifier()
        exporter = JsonExporter()

        console.print(f"[bold blue]找到 {len(cve_files)} 个CVE文件[/bold blue]")

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("批量处理中...", total=len(cve_files))

            for cve_file in cve_files:
                try:
                    cve_list = load_cve_list(str(cve_file))
                    result = quantifier.quantify(cve_list, asset_inventory)
                    json_content = exporter.export(result)
                    output_file = Path(output_dir) / f"{cve_file.stem}_report.json"
                    with open(output_file, "w", encoding="utf-8") as f:
                        f.write(json_content)
                    progress.update(task, advance=1)
                except Exception as e:
                    console.print(f"[yellow]文件 {cve_file.name} 处理失败: {e}[/yellow]")
                    progress.update(task, advance=1)

        console.print(f"[bold green]批量处理完成，结果保存在 {output_dir}[/bold green]")

    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


# Config sub-app
config_app = typer.Typer(help="配置管理", add_completion=False)
app.add_typer(config_app, name="config")


def get_config_path(config_file: Optional[str] = None) -> Path:
    """Get config file path."""
    if config_file:
        return Path(config_file)
    # config.yaml is in the project root (parent of his_vuln_risk_quant/)
    return ROUND_ROOT.parent / "config.yaml"


@config_app.command("set-weight")
def config_set_weight(
    subsystem: str = typer.Argument(..., help="子系统名称"),
    weight: float = typer.Argument(..., help="业务影响权重 (0.0-1.0)"),
    config_file: Optional[str] = typer.Option(None, "--config", help="配置文件路径"),
) -> None:
    """设置指定子系统的业务影响权重。"""
    try:
        config_path = get_config_path(config_file)
        config = load_config(config_path)
        old_weight = config.get_business_weight(subsystem)
        config.set_business_weight(subsystem, weight)
        save_config(config, config_path)
        console.print(f"[bold green]已更新 {subsystem} 权重: {old_weight} -> {weight}[/bold green]")
    except FileNotFoundError:
        console.print(f"[bold red]配置文件不存在:[/bold red] {config_path}")
        raise typer.Exit(code=1)
    except ValueError as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


@config_app.command("list-subsystems")
def config_list_subsystems(
    config_file: Optional[str] = typer.Option(None, "--config", help="配置文件路径"),
) -> None:
    """列出当前配置的所有子系统及权重。"""
    try:
        config_path = get_config_path(config_file)
        config = load_config(config_path)

        table = Table(title="子系统业务影响权重", show_lines=True)
        table.add_column("子系统", style="cyan")
        table.add_column("权重", justify="right", style="magenta")

        for subsystem, weight in sorted(config.business_weights.items()):
            table.add_row(subsystem, f"{weight:.2f}")

        console.print(table)
    except FileNotFoundError:
        console.print(f"[bold red]配置文件不存在:[/bold red] {config_path}")
        raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


@config_app.command("show")
def config_show(
    config_file: Optional[str] = typer.Option(None, "--config", help="配置文件路径"),
) -> None:
    """显示当前完整配置。"""
    try:
        config_path = get_config_path(config_file)
        config = load_config(config_path)

        console.print(Panel(
            f"[bold]CVSS 阈值:[/bold]\n"
            f"  高危: {config.cvss_thresholds.get('high', 'N/A')}\n"
            f"  中危: {config.cvss_thresholds.get('medium', 'N/A')}\n"
            f"  低危: {config.cvss_thresholds.get('low', 'N/A')}\n\n"
            f"[bold]修复时限:[/bold]\n"
            f"  紧急: {config.patch_deadlines.get('critical', 'N/A')} 天\n"
            f"  高危: {config.patch_deadlines.get('high', 'N/A')} 天\n"
            f"  中危: {config.patch_deadlines.get('medium', 'N/A')} 天\n\n"
            f"[bold]暴露时长系数:[/bold]\n"
            f"  0-30天: {config.exposure_coefficient.get('days_0_30', 'N/A')}\n"
            f"  31-90天: {config.exposure_coefficient.get('days_31_90', 'N/A')}\n"
            f"  91+天: {config.exposure_coefficient.get('days_91_plus', 'N/A')}\n\n"
            f"[bold]数据库:[/bold] {config.database.get('path', 'N/A')}\n"
            f"[bold]审计日志:[/bold] {config.audit.get('path', 'N/A')}",
            title="当前配置",
            border_style="cyan"
        ))

        # Show business weights separately
        config_list_subsystems(config_file)
    except FileNotFoundError:
        console.print(f"[bold red]配置文件不存在:[/bold red] {config_path}")
        raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


@config_app.command("import")
def config_import(
    source: str = typer.Argument(..., help="源配置文件路径"),
    config_file: Optional[str] = typer.Option(None, "--config", help="目标配置文件路径"),
) -> None:
    """导入配置文件（从指定路径读取并写入当前配置）。"""
    try:
        source_path = Path(source)
        target_path = get_config_path(config_file)
        config = load_config(source_path)
        save_config(config, target_path)
        console.print(f"[bold green]配置已从 {source} 导入到 {target_path}[/bold green]")
    except FileNotFoundError:
        console.print(f"[bold red]源配置文件不存在:[/bold red] {source}")
        raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


@config_app.command("export")
def config_export(
    target: str = typer.Argument(..., help="目标配置文件路径"),
    config_file: Optional[str] = typer.Option(None, "--config", help="源配置文件路径"),
) -> None:
    """导出配置文件（将当前配置写入指定路径）。"""
    try:
        source_path = get_config_path(config_file)
        target_path = Path(target)
        config = load_config(source_path)
        config.save(target_path)
        console.print(f"[bold green]配置已导出到 {target}[/bold green]")
    except FileNotFoundError:
        console.print(f"[bold red]配置文件不存在:[/bold red] {source_path}")
        raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


@app.command()
def interactive(
    assets: str = typer.Option(..., "--assets", "-a", help="资产清单JSON文件路径"),
) -> None:
    """交互式quantify模式：逐项输入CVE，支持批量粘贴。"""
    from rich.prompt import Prompt, Confirm

    console.print("[bold blue]交互式漏洞风险量化[/bold blue]")
    console.print("提示：输入CVE编号（如CVE-2021-44228），每行一个。完成输入后按回车。\n")

    try:
        asset_inventory = load_asset_inventory(assets)
        console.print(f"已加载资产清单：{len(asset_inventory.assets)} 个资产\n")

        cve_inputs = []
        while True:
            line = Prompt.ask("[cyan]输入CVE编号（留空结束）[/cyan]")
            if not line.strip():
                break

            # Parse line as CVE input (using defaults for missing fields)
            try:
                cve_input = CVEInput(
                    cve_id=line.strip(),
                    cvss_base_score=7.5,  # Default
                    description=f"Manually entered: {line.strip()}",
                )
                cve_inputs.append(cve_input)
                console.print(f"[green]已添加: {line.strip()}[/green]")
            except Exception as e:
                console.print(f"[yellow]解析失败: {e}[/yellow]")

        if not cve_inputs:
            console.print("[yellow]未输入任何CVE[/yellow]")
            return

        cve_list = CVEList(cves=cve_inputs)
        console.print(f"\n正在量化 {len(cve_list.cves)} 个CVE...\n")

        quantifier = RiskQuantifier()
        result = quantifier.quantify(cve_list, asset_inventory)
        display_risk_table(result.matrix, result)

        if Confirm.ask("是否保存报告到数据库？"):
            exporter = JsonExporter()
            json_content = exporter.export(result)
            console.print(f"[green]报告已保存[/green]")

    except Exception as e:
        console.print(f"[bold red]错误:[/bold red] {e}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()