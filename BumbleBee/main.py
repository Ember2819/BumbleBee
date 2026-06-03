import os
import subprocess
import platform
from rich import print
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from sting import scan_devices, send_deauth

def clear_screen():
    """Clears the terminal screen based on the operating system."""
    if os.name == 'nt':
        os.system('cls')
    else:
        os.system('clear')

def get_wireless_interfaces():
    """Detects wireless interfaces across different operating systems."""
    interfaces = []
    system = platform.system()
    
    if system == "Linux":
        try:
            result = subprocess.run(['iw', 'dev'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            for line in lines:
                if 'Interface' in line:
                    iface = line.split('Interface')[1].strip()
                    interfaces.append(iface)
        except Exception:
            pass
        
        if not interfaces:
            try:
                net_path = '/sys/class/net'
                if os.path.exists(net_path):
                    for device in os.listdir(net_path):
                        wireless_path = os.path.join(net_path, device, 'wireless')
                        if os.path.exists(wireless_path):
                            interfaces.append(device)
            except Exception:
                pass

    elif system == "Darwin":  # macOS
        try:
            result = subprocess.run(['networksetup', '-listallhardwareports'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            for i, line in enumerate(lines):
                if 'Wi-Fi' in line or 'AirPort' in line:
                    if i + 1 < len(lines):
                        device_line = lines[i + 1]
                        if 'Device:' in device_line:
                            device = device_line.split(':')[1].strip()
                            interfaces.append(device)
        except Exception:
            pass

    elif system == "Windows":
        try:
            result = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            for line in lines:
                if 'Name' in line and 'Wireless' in line: # More reliable than 'Interface Name'
                    iface = line.split(':')[1].strip()
                    interfaces.append(iface)
        except Exception:
            pass

    return interfaces

def select_interface():
    interfaces = get_wireless_interfaces()
    if not interfaces:
        print("[bold yellow][!] No wireless interfaces detected automatically.[/bold yellow]")
        iface = input("[bold cyan]Enter the wireless interface name (e.g., wlan0mon): [/bold cyan]").strip()
        return iface

    if len(interfaces) == 1:
        print(f"[bold green][*] Using detected interface: {interfaces[0]}[/bold green]")
        return interfaces[0]

    print("[bold cyan][*] Multiple wireless interfaces detected:[/bold cyan]")
    for i, iface in enumerate(interfaces):
        print(f"  [{i+1}] {iface}")

    choice = input("[bold white]Select interface (number or name): [/bold white]").strip()
    if choice.isdigit():
        idx = int(choice) - 1
        if 0 <= idx < len(interfaces):
            return interfaces[idx]
    elif choice in interfaces:
        return choice

    print("[bold red][*] Invalid selection. Using first interface.[/bold red]")
    return interfaces[0]

def print_banner():
    clear_screen()
    logo = """
 ███████████                             █████     ████           ███████████                   
░░███░░░░░███                           ░░███     ░░███          ░░███░░░░░███                  
 ░███    ░███ █████ ████ █████████████   ░███████  ░███   ██████  ░███    ░███  ██████   ██████ 
 ░██████████ ░░███ ░███ ░░███░░███░░███  ░███░░███ ░███  ███░░███ ░██████████  ███░░███ ███░░███
 ░███░░░░░███ ░███ ░███  ░███ ░███ ░███  ░███ ░███ ░███ ░███████  ░███░░░░░███░███████ ░███████ 
 ░███    ░███ ░███ ░███  ░███ ░███ ░███  ░███ ░███ ░███ ░███░░░   ░███    ░███░███░░░  ░███░░░  
 ███████████  ░░████████ █████░███ █████ ████████  █████░░██████  ███████████ ░░██████ ░░██████ 
░░░░░░░░░░░    ░░░░░░░░ ░░░░░ ░░░ ░░░░░ ░░░░░░░░  ░░░░░  ░░░░░░  ░░░░░░░░░░░   ░░░░░░   ░░░░░░  
"""
    colored_logo = Text(logo, style="bold cyan")
    panel = Panel(
        colored_logo,
        title="[bold magenta]BumbleBee Wi-Fi Analyzer[/bold magenta]",
        subtitle="[dim]Educational Demonstration Tool[/dim]",
        border_style="bold blue",
        expand=False
    )
    print(panel)
    print("\n[bold green][*] BumbleBee is ready![/bold green]")

def main():
    target_bssid = None
    devices = []
    
    print_banner()
    iface = select_interface()

    while True:
        print("\n[bold white][*] Main Menu[/bold white]")
        print("  [1] Scan for nearby networks")
        print("  [2] View PMF status of scanned networks")
        print("  [3] Launch Deauthentication Test")
        print("  [4] Exit")
        
        choice = input("\nEnter your choice: ").strip()
        
        if choice == '1':
            print(f"\n[bold cyan][*] Scanning on {iface} for 10 seconds...[/bold cyan]")
            try:
                devices = scan_devices(iface)
                if devices:
                    table = Table(title="[bold]Nearby Networks[/bold]")
                    table.add_column("Idx", style="cyan", justify="right")
                    table.add_column("SSID", style="magenta")
                    table.add_column("BSSID", style="green")
                    table.add_column("Type", style="yellow")
                    table.add_column("PMF Req.", style="red")
                    
                    for i, device in enumerate(devices):
                        table.add_row(
                            str(i),
                            device['ssid'],
                            device['bssid'],
                            device.get('type', 'Unknown'),
                            "Yes" if device.get('pmf_required') else "No"
                        ) 
                    print(table)
                    
                    target_idx = input("\n[bold white]Select target index to save (or press Enter to skip): [/bold white]").strip()
                    if target_idx.isdigit() and 0 <= int(target_idx) < len(devices):
                        target_bssid = devices[int(target_idx)]['bssid']
                        print(f"[bold green][*] Target saved: {target_bssid}[/bold green]")
                else:
                    print("[bold red][*] No networks found. Ensure interface is in monitor mode.[/bold red]")
            except Exception as e:
                print(f"[bold red][*] Error scanning networks: {e}[/bold red]")
        
        elif choice == '2':
            print("\n[bold cyan][*] PMF Protection Status[/bold cyan]")
            if devices:
                table = Table(title="[bold]PMF Analysis[/bold]")
                table.add_column("SSID", style="magenta")
                table.add_column("BSSID", style="green")
                table.add_column("Type", style="yellow")
                table.add_column("PMF Status", style="cyan")
                
                for device in devices:
                    status = "[bold green]Protected (Required)[/bold green]" if device.get('pmf_required') else "[bold yellow]Vulnerable (Not Required)[/bold yellow]"
                    table.add_row(
                        device['ssid'],
                        device['bssid'],
                        device.get('type', 'Unknown'),
                        status
                    )
                print(table)
            else:
                print("[bold red][*] No networks scanned yet. Please run option 1 first.[/bold red]")
        
        elif choice == '3':
            if target_bssid:
                print("\n[bold yellow][*] Starting Deauthentication Test...[/bold yellow]")
                print(f"[bold cyan]Target BSSID: {target_bssid}[/bold cyan]")
                print("[bold cyan]Broadcast MAC: ff:ff:ff:ff:ff:ff[/bold cyan]")
                print("[bold red]WARNING: This will disconnect devices from the target network.[/bold red]")
                try:
                    confirm = input("\n[bold yellow]Type 'yes' to confirm: [/bold yellow]").strip().lower()
                    if confirm == 'yes':
                        print("[bold red][*] Launching deauthentication packets... (Press Ctrl+C to stop)[/bold red]")
                        send_deauth(target_bssid, "ff:ff:ff:ff:ff:ff", iface)
                        print("\n[bold green][*] Test completed.[/bold green]")
                    else:
                        print("[bold yellow][*] Test cancelled.[/bold yellow]")
                except KeyboardInterrupt:
                    print("\n[bold yellow][*] Test interrupted by user.[/bold yellow]")
                except Exception as e:
                    print(f"[bold red][*] Error during test: {e}[/bold red]")
            else:
                print("\n[bold red][*] No target selected. Please scan and select a target first (option 1).[/bold red]")
        
        elif choice == '4':
            print("\n[bold magenta][*] Exiting BumbleBee. Stay secure![/bold magenta]\n")
            break
        else:
            print("\n[bold red][*] Invalid choice. Please try again.[/bold red]")

if __name__ == "__main__":
    main()