#!/usr/bin/env python3
"""
Ultimate Vulnerability Scanner v2.1
Автор: [Ваше имя]
GitHub: [ссылка на репозиторий]
"""
import nmap
import socket
import sys
import os
import subprocess
import concurrent.futures
import requests
import pandas as pd
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.progress import Progress

# Инициализация Rich Console
console = Console()

# Конфигурация
CONFIG = {
    "CVE_API_URL": "https://cve.circl.lu/api/search",
    "MAX_THREADS": 100,
    "DEFAULT_PORTS": "1-1000",
    "TIMEOUT": 15
}

class VulnerabilityScanner:
    def __init__(self):
        if not self.check_dependencies():
            sys.exit(1)

    def check_dependencies(self):
        """Улучшенная проверка всех необходимых зависимостей"""
        required = {
            'python': [
                ('nmap', 'python-nmap'),
                ('requests', 'requests'),
                ('pandas', 'pandas'),
                ('rich', 'rich')
            ],
            'system': [
                ('nmap', 'nmap'),
                ('searchsploit', 'exploitdb')
            ]
        }

        console.print("\n[bold]🔍 Проверка зависимостей:[/bold]")
        
        # Проверка Python-пакетов
        missing_python = []
        for pkg, pip_name in required['python']:
            try:
                __import__(pkg)
                console.print(f"[green]✓ {pkg}[/green]")
            except ImportError:
                missing_python.append(pip_name)
                console.print(f"[red]✗ {pkg} (установите: pip install {pip_name})[/red]")

        # Улучшенная проверка системных утилит
        missing_system = []
        for cmd, pkg in required['system']:
            found = False
            
            # Специальная проверка для searchsploit
            if cmd == 'searchsploit':
                # 1. Проверка стандартных путей
                search_paths = [
                    '/usr/bin/searchsploit',
                    '/usr/local/bin/searchsploit',
                    '/opt/exploitdb/searchsploit',
                    os.path.expanduser('~/.local/bin/searchsploit')
                ]
                
                for path in search_paths:
                    if os.path.isfile(path):
                        found = True
                        break
                
                # 2. Проверка через which/whereis
                if not found:
                    try:
                        which_result = subprocess.run(['which', 'searchsploit'], 
                                                    capture_output=True, 
                                                    text=True)
                        if which_result.returncode == 0:
                            found = True
                    except:
                        pass

            # Стандартная проверка для других команд
            else:
                try:
                    subprocess.run([cmd, '--version'], 
                                 stdout=subprocess.DEVNULL, 
                                 stderr=subprocess.DEVNULL,
                                 check=True)
                    found = True
                except:
                    found = False

            # Вывод результата проверки
            if found:
                console.print(f"[green]✓ {cmd}[/green]")
            else:
                missing_system.append((cmd, pkg))
                console.print(f"[red]✗ {cmd} (установите: sudo apt install {pkg})[/red]")

        # Проверка базы exploitdb (если searchsploit найден)
        if not any(cmd == 'searchsploit' for cmd, pkg in missing_system):
            try:
                update_check = subprocess.run(['searchsploit', '-h'],
                                            stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE,
                                            text=True)
                if "--update" in update_check.stdout:
                    console.print("[green]✓ База exploitdb доступна[/green]")
                else:
                    console.print("[yellow]⚠ База exploitdb требует проверки[/yellow]")
            except:
                console.print("[yellow]⚠ Не удалось проверить базу exploitdb[/yellow]")

        # Обработка отсутствующих зависимостей
        if missing_python or missing_system:
            console.print("\n[red][!] Необходимые зависимости отсутствуют![/red]")
            
            # Установка Python-зависимостей
            if missing_python and Confirm.ask("Установить Python-зависимости автоматически?", default=True):
                if not self.install_python_deps(missing_python):
                    return False
                # Повторная проверка Python-зависимостей
                missing_python = []
                for pkg, pip_name in required['python']:
                    try:
                        __import__(pkg)
                    except ImportError:
                        missing_python.append(pip_name)

            # Если остались недостающие зависимости
            if missing_python or missing_system:
                # Рекомендации для системных зависимостей
                if missing_system:
                    console.print("\n[bold]Для установки системных зависимостей выполните:[/bold]")
                    for cmd, pkg in missing_system:
                        console.print(f"- [green]sudo apt install {pkg}[/green]")
                    
                    # Специальные рекомендации для searchsploit
                    if 'searchsploit' in [cmd for cmd, pkg in missing_system]:
                        console.print("\n[bold]Если searchsploit установлен, но не распознаётся:[/bold]")
                        console.print("1. Найдите его расположение: [green]sudo find / -name searchsploit 2>/dev/null[/green]")
                        console.print("2. Добавьте в PATH или создайте симлинк: [green]sudo ln -s /path/to/searchsploit /usr/bin/searchsploit[/green]")
                        console.print("3. Обновите базу данных: [green]sudo updatedb[/green]")
                
                return False
        
        return True

    def install_python_deps(self, packages):
        """Установка Python-зависимостей"""
        if not packages:
            return True
            
        console.print("\n[cyan]⚙️ Установка зависимостей Python...[/cyan]")
        try:
            subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade"] + packages,
                          check=True)
            console.print("[green]✓ Зависимости успешно установлены![/green]")
            return True
        except subprocess.CalledProcessError as e:
            console.print(f"[red]✗ Ошибка установки: {e}[/red]")
            return False

    def get_ip(self, domain):
        """Разрешение доменного имени в IP-адрес"""
        try:
            with console.status("[bold]Разрешение домена..."):
                ip = socket.gethostbyname(domain)
                console.print(f"[green]✓ IP для {domain}: {ip}[/green]")
                return ip
        except socket.gaierror:
            console.print(f"[red]✗ Не удалось разрешить {domain}[/red]")
            return None
        except Exception as e:
            console.print(f"[red]✗ Ошибка: {str(e)}[/red]")
            return None

    def scan_port(self, ip, port):
        try:
            nm = nmap.PortScanner()
            nm.scan(ip, str(port), arguments=f"-sV -T4 --open --host-timeout {CONFIG['TIMEOUT']}s")
            
            if ip not in nm.all_hosts():
                return None

            if 'tcp' not in nm[ip] or port not in nm[ip]['tcp']:
                return None

            service = nm[ip]['tcp'][port]['name']
            version = nm[ip]['tcp'][port]['version']
            product = nm[ip]['tcp'][port].get('product', '')
            
            return {
                'port': port,
                'service': service,
                'version': version,
                'product': product
            }

        except Exception as e:
            console.print(f"[yellow]⚠ Ошибка сканирования порта {port}: {str(e)}[/yellow]")
            return None

    def scan_ports(self, ip, port_range):
        """Многопоточное сканирование портов"""
        try:
            start_port, end_port = map(int, port_range.split('-'))
            if start_port > end_port:
                start_port, end_port = end_port, start_port
        except ValueError:
            console.print("[red]✗ Неверный формат диапазона портов![/red]")
            return []

        open_ports = []
        total_ports = end_port - start_port + 1
        
        console.print(f"\n[bold]🔍 Сканирую {ip} (порты {port_range})...[/bold]")
        
        with Progress() as progress:
            task = progress.add_task("[cyan]Сканирование...", total=total_ports)
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=CONFIG['MAX_THREADS']) as executor:
                futures = {executor.submit(self.scan_port, ip, port): port for port in range(start_port, end_port + 1)}
                
                for future in concurrent.futures.as_completed(futures):
                    progress.update(task, advance=1)
                    if result := future.result():
                        open_ports.append(result)
                        console.print(
                            f"[green]✓ Порт {result['port']}: "
                            f"{result['service']} {result['version']} "
                            f"({result['product']})[/green]"
                        )
        
        return open_ports

    def get_cve_info(self, service, version):
        """Получение информации об уязвимостях"""
        try:
            with console.status(f"[bold]Поиск CVE для {service} {version}..."):
                response = requests.get(
                    f"{CONFIG['CVE_API_URL']}/{service}/{version}",
                    timeout=CONFIG['TIMEOUT']
                )
                response.raise_for_status()
                return response.json().get('results', [])
        except Exception as e:
            console.print(f"[yellow]⚠ Ошибка получения CVE для {service} {version}: {str(e)}[/yellow]")
            return []

    def search_exploits(self, service, version):
        """Поиск эксплойтов через searchsploit"""
        try:
            result = subprocess.run(
                ["searchsploit", "--disable-colour", "--", f"{service} {version}"],
                capture_output=True,
                text=False,
                timeout=CONFIG['TIMEOUT']
            )
            
            output = result.stdout.decode("latin-1", errors="replace")
            exploits = [line.strip() for line in output.splitlines() if line.strip()]
            
            # Убираем заголовок вывода searchsploit
            return exploits[1:] if len(exploits) > 1 else []
            
        except subprocess.TimeoutExpired:
            console.print("[yellow]⚠ Поиск эксплойтов прерван по таймауту[/yellow]")
        except Exception as e:
            console.print(f"[yellow]⚠ Ошибка поиска эксплойтов: {str(e)}[/yellow]")
        
        return []

    def generate_report(self, ip, scan_results, filename=None):
        """Генерация HTML-отчета"""
        if not filename:
            report_dir = os.path.join(os.path.expanduser("~"), "vuln_scanner_reports")
            os.makedirs(report_dir, exist_ok=True)
            filename = os.path.join(report_dir, f"scan_report_{ip}.html")
        
        try:
            # Подготовка данных для отчета
            report_data = []
            for result in scan_results:
                cve_list = result.get('cves', [])
                exploits = result.get('exploits', [])
                
                report_data.append({
                    "Порт": result['port'],
                    "Сервис": result['service'],
                    "Версия": result['version'],
                    "Продукт": result['product'],
                    "CVE": "<br>".join(
                        f"<a href='https://nvd.nist.gov/vuln/detail/{cve['id']}' target='_blank'>{cve['id']}</a>: "
                        f"{cve.get('summary', '')[:100]}..."
                        for cve in cve_list
                    ) if cve_list else "Не найдено",
                    "Эксплойты": "<br>".join(
                        f"<code>{exp[:200]}</code>..."
                        for exp in exploits[:5]  # Ограничиваем количество для читаемости
                    ) if exploits else "Не найдено"
                })
            
            # Генерация HTML
            df = pd.DataFrame(report_data)
            html = df.to_html(index=False, escape=False, border=0, classes='report-table')
            
            # Добавляем CSS для красивого отображения
            full_html = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>Отчет сканирования {ip}</title>
                <style>
                    body {{ font-family: Arial, sans-serif; margin: 20px; }}
                    .report-table {{ width: 100%; border-collapse: collapse; }}
                    .report-table th {{ background-color: #f2f2f2; padding: 10px; text-align: left; }}
                    .report-table td {{ padding: 8px; border-bottom: 1px solid #ddd; }}
                    a {{ color: #d62728; text-decoration: none; }}
                    a:hover {{ text-decoration: underline; }}
                    code {{ background: #f5f5f5; padding: 2px 4px; border-radius: 3px; }}
                </style>
            </head>
            <body>
                <h1>Отчет сканирования {ip}</h1>
                <p>Сгенерировано: {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                {html}
            </body>
            </html>
            """
            
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(full_html)
            
            console.print(f"\n[green]✓ Отчёт сохранён: [bold]{filename}[/bold][/green]")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Ошибка генерации отчёта: {str(e)}[/red]")
            return False

    def run_scan(self, target, port_range):
        """Запуск полного сканирования"""
        # Определяем IP
        ip = target if self.is_valid_ip(target) else self.get_ip(target)
        if not ip:
            return False

        # Сканирование портов
        open_ports = self.scan_ports(ip, port_range)
        if not open_ports:
            console.print("\n[red]✗ Открытые порты не найдены[/red]")
            return False

        # Поиск уязвимостей
        console.print("\n[bold]🔎 Поиск уязвимостей...[/bold]")
        for result in open_ports:
            service, version = result['service'], result['version']
            
            # Поиск CVE
            if Confirm.ask(f"\nПроверить уязвимости для {service} {version}?", default=True):
                result['cves'] = self.get_cve_info(service, version)
                for cve in result['cves']:
                    console.print(
                        f"[yellow]⚠ {cve['id']}:[/yellow] "
                        f"{cve.get('summary', 'Описание отсутствует')[:200]}..."
                    )
            
            # Поиск эксплойтов
            if Confirm.ask(f"Искать эксплойты для {service} {version}?", default=True):
                result['exploits'] = self.search_exploits(service, version)
                for exp in result['exploits'][:3]:  # Показываем первые 3
                    console.print(f"[red]⚡ {exp[:150]}...[/red]")

        # Генерация отчета
        if Confirm.ask("\nСохранить отчет в HTML?", default=True):
            self.generate_report(ip, open_ports)

        return True

    def is_valid_ip(self, address):
        """Проверка валидности IP-адреса"""
        try:
            socket.inet_aton(address)
            return True
        except socket.error:
            return False

    def main_menu(self):
        """Интерактивное меню"""
        console.print(Panel.fit(
            "[bold]🔥 Ultimate Vulnerability Scanner v2.1[/bold]\n"
            "Автоматизированное сканирование уязвимостей",
            style="blue"
        ))
        
        while True:
            console.print("\n[bold]Главное меню:[/bold]")
            console.print("1. 🖥️  Определить IP по домену")
            console.print("2. 🔍  Полное сканирование")
            console.print("3. 📄  Показать README")
            console.print("4. 🚪  Выход")
            
            choice = Prompt.ask("Выберите действие", choices=["1", "2", "3", "4"])
            
            if choice == "1":
                domain = Prompt.ask("Введите доменное имя")
                self.get_ip(domain)
                input("\nНажмите Enter чтобы продолжить...")
                
            elif choice == "2":
                target = Prompt.ask("Введите IP/домен для сканирования")
                port_range = Prompt.ask(
                    f"Диапазон портов (например, {CONFIG['DEFAULT_PORTS']})",
                    default=CONFIG['DEFAULT_PORTS']
                )
                self.run_scan(target, port_range)
                input("\nНажмите Enter чтобы продолжить...")
                
            elif choice == "3":
                self.show_readme()
                
            elif choice == "4":
                console.print("\n[green]🛑 Скрипт завершен[/green]")
                break

    def show_readme(self):
        """Показать краткую справку"""
        console.print(Panel.fit("""
[bold]Инструкция по использованию:[/bold]

1. Для работы требуются:
   - Python 3.6+
   - nmap (sudo apt install nmap)
   - searchsploit (sudo apt install exploitdb)

2. Функционал:
   - Определение IP по домену
   - Сканирование портов
   - Поиск CVE уязвимостей
   - Поиск эксплойтов
   - Генерация HTML-отчетов

3. Рекомендации:
   - Не злоупотребляйте сканированием
   - Обновляйте базы:
     - sudo nmap --script-updatedb
     - searchsploit -u

[bold]Лицензия: MIT[/bold]
        """, title="📄 README"))

if __name__ == "__main__":
    try:
        scanner = VulnerabilityScanner()
        scanner.main_menu()
    except KeyboardInterrupt:
        console.print("\n[red]✗ Прервано пользователем[/red]")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[red]‼ Критическая ошибка: {str(e)}[/red]")
        sys.exit(1)