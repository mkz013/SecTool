# run.py
# !/usr/bin/env python3
"""
SecTool - Burp Integration Assistant
Lightweight terminal-based tool for manual pentesting
"""

import argparse
import threading
import sys
import os
from rich.console import Console
from rich.prompt import Prompt
import pyperclip

console = Console()


def main():
    parser = argparse.ArgumentParser(description='SecTool - Burp Integration')
    parser.add_argument('--port', type=int, default=8083, help='API port (default: 8083)')
    parser.add_argument('--no-server', action='store_true', help='Don\'t start server (just TUI)')

    args = parser.parse_args()

    # Start server in background if not disabled
    if not args.no_server:
        from sectool_core.server import start_server
        server_thread = threading.Thread(target=start_server, args=(args.port,), daemon=True)
        server_thread.start()

    # Create required directories
    os.makedirs('sessions', exist_ok=True)
    os.makedirs('payloads', exist_ok=True)

    # Import TUI components
    from sectool_core.tui import (
        show_main_dashboard,
        show_session_details,
        show_payloads,
        launch_attack_menu,
        console
    )
    from sectool_core.storage import StorageManager

    storage = StorageManager()
    
    # Track last session for quick access
    last_session_id = None

    # Main command loop
    console.print()
    console.print("[bold green]✅ SecTool Ready![/bold green]")
    console.print("[dim]Load the Burp extension and right-click any request → Send to SecTool[/dim]")
    console.print("[dim]Tip: Type 'target' (without ID) to use the latest session![/dim]")
    console.print()

    while True:
        try:
            cmd = Prompt.ask("[bold cyan]SecTool[/bold cyan]")

            if cmd == 'quit' or cmd == 'exit':
                console.print("[yellow]Goodbye![/yellow]")
                sys.exit(0)

            elif cmd == 'refresh' or cmd == 'ls':
                show_main_dashboard()

            elif cmd.startswith('show '):
                session_id = cmd.split(' ')[1]
                show_session_details(session_id)

            elif cmd.startswith('target ') or cmd.startswith('attack ') or cmd == 'target' or cmd == 'attack':
                # Allow 'target' without ID to use latest session
                if cmd in ['target', 'attack']:
                    # Get the most recent session
                    import glob as glob_module
                    session_files = glob_module.glob('sessions/*.json')
                    if not session_files:
                        console.print("[red]No sessions found. Send a request from Burp first.[/red]")
                        continue
                    
                    # Sort by modification time, get newest
                    session_files.sort(key=lambda x: os.path.getmtime(x), reverse=True)
                    session_id = os.path.basename(session_files[0]).replace('.json', '')
                    console.print(f"[dim]→ Using latest session: {session_id}[/dim]")
                else:
                    session_id = cmd.split(' ')[1]
                
                last_session_id = session_id
                launch_attack_menu(session_id)

            elif cmd.startswith('payloads '):
                ptype = cmd.split(' ')[1]
                if ptype in ['xss', 'sqli']:
                    show_payloads(ptype)
                else:
                    console.print(f"[red]Unknown payload type: {ptype}[/red]")

            elif cmd.startswith('copy '):
                parts = cmd.split(' ')
                if len(parts) >= 2:
                    if parts[1] == 'all':
                        # Copy all payloads from current view
                        console.print("[yellow]Feature: Copy specific payload number[/yellow]")
                    else:
                        # Copy specific payload (would need context)
                        console.print("[yellow]Use from payloads view[/yellow]")
                else:
                    console.print("[red]Usage: copy <number>[/red]")

            elif cmd == 'help':
                console.print("""
[bold]Commands:[/bold]
  [cyan]refresh[/cyan] or [cyan]ls[/cyan]     - Show main dashboard
  [cyan]target[/cyan]              - Launch attack menu for latest session
  [cyan]target <id>[/cyan]         - Lock onto a specific session for attacks
  [cyan]show <id>[/cyan]           - Show passive session details only
  [cyan]payloads xss[/cyan]        - Show XSS payloads
  [cyan]payloads sqli[/cyan]       - Show SQLi payloads
  [cyan]quit[/cyan]                - Exit
                """)

            else:
                console.print(f"[red]Unknown command: {cmd}[/red]")
                console.print("Type 'help' for available commands")

        except KeyboardInterrupt:
            console.print("\n[yellow]Goodbye![/yellow]")
            sys.exit(0)
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")


if __name__ == "__main__":
    main()