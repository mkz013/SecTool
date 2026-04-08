# sectool_core/tui.py
from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.live import Live
from rich.text import Text
from rich import box
import threading
from datetime import datetime
from .active_attack import ActiveScanner
console = Console()

# Global storage for live updates
live_sessions = []
current_analysis = None




def print_notification(url, analysis):
    """Print real-time notification when Burp sends data"""
    console.print()

    # Determine color based on priority
    if analysis.get('priority') == 'high':
        color = "red"
        icon = "🔴"
    elif analysis.get('priority') == 'medium':
        color = "yellow"
        icon = "🟡"
    else:
        color = "green"
        icon = "🟢"

    # Create panel
    content = f"[bold]{icon} New Request Analyzed[/bold]\n"
    content += f"[dim]{url[:80]}[/dim]\n\n"

    # Support both old and new analysis keys
    sql = analysis.get('server_analysis', analysis.get('sql_analysis', {}))
    if sql.get('vulnerable'):
        content += f"[red]⚠️ Server Injection Potential: {sql.get('db_type', sql.get('vuln_type', 'Unknown'))}[/red]\n"

    xss = analysis.get('xss_analysis', {})
    if xss.get('vulnerable'):
        content += f"[yellow]⚠️ XSS Potential: {len(xss.get('reflections', []))} reflections[/yellow]\n"

    content += f"\n[dim]→ Type 'target' (or 'target {analysis.get('session_id', 'latest')}') to launch active modules[/dim]"

    console.print(Panel(content, border_style=color, title="SecTool Alert"))


def show_main_dashboard():
    """Display main dashboard with sessions and quick stats"""
    from .storage import StorageManager
    storage = StorageManager()
    sessions = storage.get_sessions()

    console.clear()
    console.print(Panel.fit(
        "[bold blue]🔒 SecTool - Burp Integration Assistant[/bold blue]\n"
        "[dim]Right-click any request in Burp → Send to SecTool[/dim]",
        border_style="blue"
    ))
    console.print()

    # Stats table
    stats_table = Table(title="📊 Session Statistics", box=box.ROUNDED)
    stats_table.add_column("Metric", style="cyan")
    stats_table.add_column("Value", style="green")

    stats_table.add_row("Total Sessions", str(len(sessions)))
    stats_table.add_row("High Priority", str(len([s for s in sessions if s.get('priority') == 'high'])))
    stats_table.add_row("Medium Priority", str(len([s for s in sessions if s.get('priority') == 'medium'])))

    console.print(stats_table)
    console.print()

    # Sessions table
    if sessions:
        sessions_table = Table(title="📋 Recent Sessions", box=box.SIMPLE)
        sessions_table.add_column("ID", style="dim", width=8)
        sessions_table.add_column("Time", width=20)
        sessions_table.add_column("Method", width=6)
        sessions_table.add_column("URL", style="cyan")
        sessions_table.add_column("Priority", width=8)

        for session in sessions[:15]:  # Last 15 sessions
            priority = session.get('priority', 'low')
            priority_style = "red" if priority == 'high' else "yellow" if priority == 'medium' else "green"
            sessions_table.add_row(
                session['id'][:8],
                session['timestamp'][11:19] if 'T' in session['timestamp'] else session['timestamp'][:19],
                session['method'],
                session['url'][:60],
                f"[{priority_style}]{priority.upper()}[/{priority_style}]"
            )

        console.print(sessions_table)
    else:
        console.print("[dim]No sessions yet. Send a request from Burp![/dim]")

    console.print()
    console.print("[bold]Commands:[/bold]")
    console.print("  [cyan]target <id>[/cyan]    - Lock onto a session and open Active Attack Menu")
    console.print("  [cyan]show <id>[/cyan]      - View passive session details only")
    console.print("  [cyan]payloads xss[/cyan]   - Show XSS payloads")
    console.print("  [cyan]payloads sqli[/cyan]  - Show SQLi payloads")
    console.print("  [cyan]refresh[/cyan]        - Refresh dashboard")
    console.print("  [cyan]quit[/cyan]           - Exit")
    console.print()


def show_session_details(session_id):
    """Display detailed analysis for a session and return copyable items"""
    from .storage import StorageManager
    storage = StorageManager()
    session = storage.get_session(session_id)
    copyable_items = []

    if not session:
        console.print(f"[red]Session {session_id} not found[/red]")
        return copyable_items

    console.clear()
    console.print(Panel.fit(
        f"[bold blue]📋 Session Details: {session_id}[/bold blue]",
        border_style="blue"
    ))
    console.print()

    # Basic info
    console.print(f"[bold]URL:[/bold] {session['url']}")
    console.print(f"[bold]Method:[/bold] {session['method']}")
    console.print(f"[bold]Time:[/bold] {session['timestamp']}")
    console.print()

    analysis = session.get('analysis', {})

    # Injection points
    if analysis.get('injection_points'):
        points_table = Table(title="🎯 Injection Points", box=box.SIMPLE)
        points_table.add_column("Location", style="cyan")
        points_table.add_column("Parameter", style="yellow")
        points_table.add_column("Value", style="dim")
        points_table.add_column("Type", style="green")

        for point in analysis['injection_points'][:10]:
            points_table.add_row(
                point.get('location', ''),
                point.get('name', ''),
                str(point.get('value', ''))[:30],
                point.get('type', '')
            )

        console.print(points_table)
        console.print()

    # SQL/Server Analysis
    sql = analysis.get('server_analysis', analysis.get('sql_analysis', {}))
    if sql.get('vulnerable'):
        console.print(Panel(
            f"[red]⚠️ POTENTIAL SERVER INJECTION DETECTED[/red]\n"
            f"Type: {sql.get('vuln_type', 'Unknown')} | Database: {sql.get('db_type', 'Unknown')}\n"
            f"Confidence: {sql.get('confidence', 'low')}\n"
            f"Errors: {', '.join(sql.get('error_messages', [])[:3])}",
            title="🐍 Server Analysis",
            border_style="red"
        ))
    else:
        console.print(Panel(
            "[green]✅ No server-side injection indicators detected[/green]",
            title="🐍 Server Analysis",
            border_style="green"
        ))
    console.print()

    # XSS Analysis
    xss = analysis.get('xss_analysis', {})
    if xss.get('vulnerable'):
        console.print(Panel(
            f"[yellow]⚠️ POTENTIAL XSS DETECTED[/yellow]\n"
            f"Reflections: {len(xss.get('reflections', []))}\n"
            f"Context: {xss.get('context', 'unknown')}",
            title="🔍 XSS Analysis",
            border_style="yellow"
        ))
    else:
        console.print(Panel(
            "[green]✅ No XSS reflections detected[/green]",
            title="🔍 XSS Analysis",
            border_style="green"
        ))
    console.print()

    # Recommendations
    if analysis.get('recommendations'):
        rec_table = Table(title="💡 Recommended Payloads", box=box.SIMPLE)
        rec_table.add_column("#", style="dim", width=3)
        rec_table.add_column("Payload", style="cyan")

        for i, rec in enumerate(analysis['recommendations'][:15], 1):
            # Try to extract just the payload if formatted as "Context: payload"
            actual_payload = rec.split(": ", 1)[1] if ": " in rec else rec
            copyable_items.append(actual_payload)
            rec_table.add_row(str(i), rec)

        console.print(rec_table)
        console.print()

    # Quick copy options
    console.print("[bold]Quick Copy:[/bold]")
    console.print("  [cyan]copy <number>[/cyan] - Copy payload number to clipboard")
    console.print()

    return copyable_items


def show_payloads(payload_type):
    """Display available payloads and return list for copying"""
    import json
    import os

    payload_file = f'payloads/{payload_type}.json'
    copyable_items = []

    if os.path.exists(payload_file):
        try:
            with open(payload_file, 'r') as f:
                payloads = json.load(f)
        except json.JSONDecodeError:
            console.print(f"[red]⚠️ Error parsing {payload_file}. Using defaults.[/red]\n")
            payloads = get_default_payloads(payload_type)
    else:
        payloads = get_default_payloads(payload_type)

    console.clear()
    console.print(Panel.fit(
        f"[bold blue]💉 {payload_type.upper()} Payloads[/bold blue]",
        border_style="blue"
    ))
    console.print()

    # 1. Handle NEW Comprehensive Format (has "payloads" array)
    if isinstance(payloads, dict) and "payloads" in payloads:
        table = Table(box=box.SIMPLE)
        table.add_column("#", style="dim", width=3)
        table.add_column("Lvl", style="magenta", width=3)
        table.add_column("Category", style="yellow")
        table.add_column("Payload", style="cyan")

        for i, item in enumerate(payloads["payloads"], 1):
            payload_str = item.get("payload", "")
            copyable_items.append(payload_str)
            table.add_row(str(i), str(item.get("level", "-")), item.get("category", "General"), payload_str)

        console.print(table)

    # 2. Handle OLD Dictionary Format (categories as keys)
    elif isinstance(payloads, dict):
        idx = 1
        for category, items in payloads.items():
            table = Table(title=f"📁 {category}", box=box.SIMPLE)
            table.add_column("#", style="dim", width=3)
            table.add_column("Payload", style="cyan")
            table.add_column("Description", style="dim")

            for item in items:
                if isinstance(item, dict):
                    p_str = item.get('payload', '')
                    d_str = item.get('description', '')[:40]
                else:
                    p_str = item
                    d_str = ""

                copyable_items.append(p_str)
                table.add_row(str(idx), p_str, d_str)
                idx += 1

            console.print(table)
            console.print()
    else:
        # 3. Simple list fallback
        table = Table(box=box.SIMPLE)
        table.add_column("#", style="dim", width=3)
        table.add_column("Payload", style="cyan")

        for i, payload in enumerate(payloads, 1):
            copyable_items.append(payload)
            table.add_row(str(i), payload)

        console.print(table)

    console.print()
    console.print("[bold]Usage:[/bold]")
    console.print(f"  [cyan]copy <number>[/cyan] - Copy payload to clipboard")

    return copyable_items


def launch_attack_menu(session_id: str):
    """Unified Command Center for a Target"""
    from .storage import StorageManager
    
    storage = StorageManager()
    session = storage.get_session(session_id)
    
    if not session:
        console.print(f"[red]Session {session_id} not found.[/red]")
        return

    # Clear screen and show a mini-summary of the target
    console.clear()
    console.print(Panel.fit(
        f"[bold red]🎯 TARGET ACQUIRED: Session {session_id}[/bold red]\n"
        f"[bold]URL:[/bold] {session.get('url')}\n"
        f"[bold]Method:[/bold] {session.get('method')}\n"
        f"[bold]Params:[/bold] {', '.join([p.get('name') for p in session.get('request', {}).get('parameters', [])])}",
        border_style="red"
    ))
    
    # Immediately show the attack modules
    console.print("\n[bold]Available Attack Modules:[/bold]")
    console.print("  [cyan]1.[/cyan] Active XSS Canary Verification")
    console.print("  [cyan]2.[/cyan] Active SQLi Testing [dim](Pending)[/dim]")
    console.print("  [cyan]3.[/cyan] Send to SQLMap Wrapper")
    console.print("  [cyan]4.[/cyan] FUV & RCE Checks [dim](Pending)[/dim]")
    console.print("  [cyan]5.[/cyan] Fuzz with ffuf Wrapper")
    console.print("  [cyan]9.[/cyan] View Passive Details")
    console.print("  [cyan]0.[/cyan] Back to Dashboard\n")

    choice = Prompt.ask("[bold yellow]Select module[/bold yellow]", choices=["0", "1", "2", "3", "4", "5", "9"])

    scanner = ActiveScanner()

    if choice == "1":
        scanner.run_xss_verification(session)
        launch_attack_menu(session_id)  # Loop back to menu when done
    elif choice == "2":
        console.print("[yellow]Active SQLi module not built yet.[/yellow]")
        input("Press Enter to continue...")
        launch_attack_menu(session_id)
    elif choice == "3":
        scanner.launch_sqlmap(session)
        launch_attack_menu(session_id)
    elif choice == "4":
        console.print("[yellow]FUV & RCE module not built yet.[/yellow]")
        input("Press Enter to continue...")
        launch_attack_menu(session_id)
    elif choice == "5":
        scanner.launch_ffuf(session)
        launch_attack_menu(session_id)
    elif choice == "9":
        show_session_details(session_id)
        input("\nPress Enter to return to target menu...")
        launch_attack_menu(session_id)
    elif choice == "0":
        show_main_dashboard()


def get_default_payloads(payload_type):
    """Default payloads if files missing"""
    if payload_type == 'xss':
        return {
            "Basic": [
                {"payload": "<script>alert(1)</script>", "description": "Standard script tag"},
                {"payload": "<img src=x onerror=alert(1)>", "description": "Image error event"},
                {"payload": "<svg onload=alert(1)>", "description": "SVG load event"},
            ],
            "Bypass": [
                {"payload": "<ScRiPt>alert(1)</ScRiPt>", "description": "Case variation"},
                {"payload": "%3Cscript%3Ealert(1)%3C/script%3E", "description": "URL encoded"},
                {"payload": "<script>alert`1`</script>", "description": "Backticks instead of parentheses"},
            ]
        }
    else:
        return {
            "Error Based": [
                {"payload": "'", "description": "Single quote error"},
                {"payload": "\"", "description": "Double quote error"},
                {"payload": "' AND 1=1--", "description": "Boolean true"},
            ],
            "Union Based": [
                {"payload": "' UNION SELECT NULL--", "description": "Column count test"},
                {"payload": "' UNION SELECT @@version--", "description": "Version extraction"},
                {"payload": "' UNION SELECT database()--", "description": "Database name"},
            ],
            "Time Based": [
                {"payload": "' AND SLEEP(5)--", "description": "MySQL time delay"},
                {"payload": "'; WAITFOR DELAY '0:0:5'--", "description": "MSSQL time delay"},
            ]
        }